use std::{future::Future, sync::Arc};

use cipher::{
    Cipher,
    aes::{Aes128Tls12, Aes128Tls13},
};
use mpz_common::{Context, Flush};
use mpz_fields::gf2_128::Gf2_128;
use mpz_memory_core::{
    Array, Vector,
    binary::{Binary, U8},
};
use mpz_share_conversion::ShareConvert;
use mpz_vm_core::{Vm, prelude::*};
use tracing::instrument;

use super::{
    AeadError,
    ghash::{ComputeTagData, ComputeTags, Ghash, MpcGhash, VerifyTagData, VerifyTags},
    tls12, tls13,
};
use crate::{Role, decode::OneTimePadShared, record_layer::TagData};

/// The IV and nonce layout used to derive AES-CTR blocks.
///
/// The variant is the single source of truth for the record version: the IV
/// type and the nonce derivation are chosen together.
#[derive(Debug, Clone, Copy)]
enum AeadIv {
    /// TLS 1.2: a 4-byte IV concatenated with the public 8-byte explicit
    /// nonce.
    Tls12(Array<U8, 4>),
    /// TLS 1.3: a secret 12-byte IV XOR the public 12-byte sequence pad
    /// `0^4 || seq`, with no explicit nonce on the wire.
    Tls13(Array<U8, 12>),
}

enum CipherState {
    Tls12(tls12::Backend),
    Tls13(tls13::Backend),
}

impl CipherState {
    /// XORs `input` with the keystream, returning the result.
    ///
    /// `nonce_public` is the public nonce component used to key the
    /// keystream; it is combined with the secret IV inside the VM.
    fn apply_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
        input: Vector<U8>,
    ) -> Result<Vector<U8>, AeadError> {
        match self {
            Self::Tls12(backend) => backend.apply_keystream(vm, nonce_public, input),
            Self::Tls13(backend) => backend.apply_keystream(vm, nonce_public, input),
        }
    }

    /// Returns `len` bytes of the keystream without applying it.
    ///
    /// `nonce_public` is the public nonce component used to key the
    /// keystream; it is combined with the secret IV inside the VM.
    fn take_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
        len: usize,
    ) -> Result<Vector<U8>, AeadError> {
        match self {
            Self::Tls12(backend) => backend.take_keystream(vm, nonce_public, len),
            Self::Tls13(backend) => backend.take_keystream(vm, nonce_public, len),
        }
    }

    /// Assigns the public nonce component and counter for the next J0 block,
    /// returning the secret-shared J0 used to derive the tag mask.
    ///
    /// `nonce_public` is the public nonce component, not the final nonce: the
    /// actual J0 is formed from the secret IV, this public part, and a counter.
    fn assign_j0(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
    ) -> Result<OneTimePadShared<[u8; 16]>, AeadError> {
        match self {
            Self::Tls12(backend) => backend.assign_j0(vm, nonce_public),
            Self::Tls13(backend) => backend.assign_j0(vm, nonce_public),
        }
    }

    /// Returns the number of remaining J0 blocks that can still be assigned.
    fn j0_capacity(&self) -> usize {
        match self {
            Self::Tls12(backend) => backend.j0_capacity(),
            Self::Tls13(backend) => backend.j0_capacity(),
        }
    }
}

#[allow(clippy::type_complexity)]
enum State {
    Init {
        ghash: Box<dyn Ghash + Send + Sync>,
    },
    Setup {
        input: Vector<U8>,
        cipher: CipherState,
        ghash_key_share: OneTimePadShared<[u8; 16]>,
        ghash: Box<dyn Ghash + Send + Sync>,
        ghash_key: Array<U8, 16>,
    },
    Ready {
        input: Vector<U8>,
        cipher: CipherState,
        ghash: Arc<dyn Ghash + Send + Sync>,
        ghash_key: Array<U8, 16>,
    },
    Error,
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Error)
    }
}

pub(crate) struct MpcAesGcm {
    role: Role,
    key: Option<Array<U8, 16>>,
    iv: Option<AeadIv>,
    state: State,
}

impl MpcAesGcm {
    /// Creates a new AES-GCM instance.
    pub(crate) fn new<C>(converter: C, role: Role) -> Self
    where
        C: ShareConvert<Gf2_128> + Flush + Send + Sync + 'static,
    {
        Self {
            role,
            key: None,
            iv: None,
            state: State::Init {
                ghash: Box::new(MpcGhash::new(converter)),
            },
        }
    }

    /// Allocates resources.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine to allocate in.
    /// * `records` - Number of records to allocate.
    /// * `len` - Length of the input text in bytes.
    pub(crate) fn alloc(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        records: usize,
        len: usize,
    ) -> Result<(), AeadError> {
        let State::Init { mut ghash } = self.state.take() else {
            return Err(AeadError::state("must be in init state to allocate"));
        };

        let key = self
            .key
            .ok_or_else(|| AeadError::state("key not set before allocation"))?;

        let zero_block: Array<U8, 16> = vm.alloc()?;
        vm.mark_public(zero_block)?;
        vm.assign(zero_block, [0u8; 16])?;
        vm.commit(zero_block)?;

        // Size GHASH preprocessing to the largest single record this
        // allocation admits instead of always paying for a maximum-size TLS
        // record. `powers_for_len` clamps to the old bound, so a caller that
        // provisions more than one full record is unchanged.
        ghash.alloc(super::ghash::powers_for_len(len))?;

        // Round up the length to the nearest multiple of the block size.
        let padded_len = 16 * len.div_ceil(16);

        // Select the version-specific cipher at instantiation, so the rest of
        // the AEAD does not branch on the record version. The IV variant is the
        // single source of truth for the version.
        let iv = self
            .iv
            .ok_or_else(|| AeadError::state("iv not set before allocation"))?;

        let (cipher, ghash_key) = match iv {
            AeadIv::Tls12(iv) => {
                let mut aes = Aes128Tls12::default();
                aes.set_key(key);
                aes.set_iv(iv);

                let ghash_key = aes.alloc_block(vm, zero_block)?;
                let backend = tls12::Backend::alloc(&mut aes, vm, self.role, records, padded_len)?;

                (CipherState::Tls12(backend), ghash_key)
            }
            AeadIv::Tls13(iv) => {
                let mut aes = Aes128Tls13::default();
                aes.set_key(key);
                aes.set_iv(iv);

                let ghash_key = aes.alloc_block(vm, zero_block)?;
                let backend = tls13::Backend::alloc(&mut aes, vm, self.role, records, padded_len)?;

                (CipherState::Tls13(backend), ghash_key)
            }
        };

        let ghash_key_share = OneTimePadShared::<[u8; 16]>::new(self.role, ghash_key, vm)?;

        let input = vm.alloc_vec::<U8>(padded_len)?;
        match self.role {
            Role::Leader => {
                vm.mark_private(input)?;
            }
            Role::Follower => {
                vm.mark_blind(input)?;
            }
        }

        self.state = State::Setup {
            input,
            cipher,
            ghash,
            ghash_key_share,
            ghash_key,
        };

        Ok(())
    }

    pub(crate) async fn preprocess(&mut self, ctx: &mut Context) -> Result<(), AeadError> {
        let State::Setup { ghash, .. } = &mut self.state else {
            return Err(AeadError::state("must be in setup state to preprocess"));
        };

        ghash.preprocess(ctx).await?;

        Ok(())
    }

    pub(crate) fn set_key(&mut self, key: Array<U8, 16>) {
        self.key = Some(key);
    }

    /// Sets the secret 4-byte TLS 1.2 write IV and selects the TLS 1.2 nonce
    /// layout.
    pub(crate) fn set_iv(&mut self, iv: Array<U8, 4>) {
        self.iv = Some(AeadIv::Tls12(iv));
    }

    /// Sets the secret 12-byte TLS 1.3 write IV and selects the TLS 1.3 nonce
    /// layout.
    pub(crate) fn set_iv13(&mut self, iv: Array<U8, 12>) {
        self.iv = Some(AeadIv::Tls13(iv));
    }

    pub(crate) async fn setup(&mut self, ctx: &mut Context) -> Result<(), AeadError> {
        let State::Setup {
            input,
            cipher,
            ghash_key_share,
            mut ghash,
            ghash_key,
        } = self.state.take()
        else {
            return Err(AeadError::state("must be in setup state to set up"));
        };

        let key = ghash_key_share.await.map_err(AeadError::tag)?;
        ghash.set_key(key.to_vec())?;
        ghash.setup(ctx).await?;

        self.state = State::Ready {
            input,
            cipher,
            ghash: Arc::from(ghash),
            ghash_key,
        };

        Ok(())
    }

    /// Returns `len` bytes of input and output text.
    ///
    /// The outer context is responsible for assigning to the input text.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `nonce_public` - Public nonce component.
    /// * `len` - Number of bytes to take.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) fn apply_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
        len: usize,
    ) -> Result<(Vector<U8>, Vector<U8>), AeadError> {
        let State::Ready { input, cipher, .. } = &mut self.state else {
            return Err(AeadError::state(
                "must be in ready state to apply keystream",
            ));
        };

        let block_count = len.div_ceil(16);
        let padded_len = block_count * 16;
        let padding_len = padded_len - len;

        if padded_len > input.len() {
            return Err(AeadError::cipher(format!(
                "input length exceeds allocated: {} > {}",
                padded_len,
                input.len()
            )));
        }

        let mut input = input.split_off(input.len() - padded_len);

        let mut output = cipher.apply_keystream(vm, nonce_public, input)?;

        // Assign zeroes to the padding.
        if padding_len > 0 {
            let padding = input.split_off(input.len() - padding_len);
            // To simplify the impl, we don't mark the padding as public, that's
            // why only the prover assigns it.
            if let Role::Leader = self.role {
                vm.assign(padding, vec![0; padding_len])?;
            }
            vm.commit(padding)?;
            output.truncate(len);
        }

        Ok((input, output))
    }

    /// Returns `len` bytes of keystream.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `nonce_public` - Public nonce component.
    /// * `len` - Number of bytes to take.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) fn take_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
        len: usize,
    ) -> Result<Vector<U8>, AeadError> {
        let State::Ready { input, cipher, .. } = &mut self.state else {
            return Err(AeadError::state("must be in ready state to take keystream"));
        };

        let block_count = len.div_ceil(16);
        let padded_len = block_count * 16;

        if padded_len > input.len() {
            return Err(AeadError::cipher(format!(
                "input length exceeds allocated: {} > {}",
                padded_len,
                input.len()
            )));
        }

        cipher.take_keystream(vm, nonce_public, len)
    }

    /// Returns the VM reference to the GHASH key.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) fn ghash_key(&mut self) -> Result<Array<U8, 16>, AeadError> {
        let key = match self.state {
            State::Setup { ghash_key, .. } => ghash_key,
            State::Ready { ghash_key, .. } => ghash_key,
            _ => {
                return Err(AeadError::state(
                    "must be in setup or ready state to return ghash key",
                ));
            }
        };

        Ok(key)
    }

    /// Computes tags for the provided ciphertext. See
    /// [`verify_tags`](MpcAesGcm::verify_tags) for a method that verifies
    /// tags instead.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `ciphertexts` - Ciphertexts to compute tags for.
    /// * `data` - Per-record AAD and public nonce component.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) fn compute_tags<C>(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        ciphertexts: Vec<C>,
        data: Vec<TagData>,
    ) -> Result<ComputeTags, AeadError>
    where
        C: Future<Output = Result<Vec<u8>, AeadError>> + Send + Sync + 'static,
    {
        let State::Ready { cipher, ghash, .. } = &mut self.state else {
            return Err(AeadError::state("must be in ready state to compute tags"));
        };

        if ciphertexts.len() != data.len() {
            return Err(AeadError::tag("ciphertext and data length mismatch"));
        } else if ciphertexts.len() > cipher.j0_capacity() {
            return Err(AeadError::tag("ciphertext length exceeds allocated"));
        }

        let mut tag_data = Vec::with_capacity(ciphertexts.len());
        for (ciphertext, data) in ciphertexts.into_iter().zip(data) {
            let j0 = cipher.assign_j0(vm, data.nonce_public)?;

            tag_data.push(ComputeTagData {
                j0,
                ciphertext: Box::pin(ciphertext),
                aad: data.aad,
            });
        }

        let tags = ComputeTags::new(self.role, tag_data, ghash.clone());

        Ok(tags)
    }

    /// Verifies the tags for the provided ciphertexts.
    ///
    /// Ciphertexts are only authenticated from the leader's perspective.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `data` - Tag data associated with `tags`.
    /// * `ciphertexts` - Ciphertexts to verify the tags for.
    /// * `tags` - Tags to verify.
    pub(crate) fn verify_tags(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        data: Vec<TagData>,
        ciphertexts: Vec<Vec<u8>>,
        tags: Vec<Vec<u8>>,
    ) -> Result<VerifyTags, AeadError> {
        let State::Ready { cipher, ghash, .. } = &mut self.state else {
            return Err(AeadError::state("must be in ready state to verify tags"));
        };

        if ciphertexts.len() != data.len() {
            return Err(AeadError::tag("ciphertext and data length mismatch"));
        } else if ciphertexts.len() != tags.len() {
            return Err(AeadError::tag("ciphertext and tag length mismatch"));
        } else if ciphertexts.len() > cipher.j0_capacity() {
            return Err(AeadError::tag("ciphertext length exceeds allocated"));
        }

        let mut tag_data = Vec::with_capacity(ciphertexts.len());
        for ((ciphertext, data), tag) in ciphertexts.into_iter().zip(data).zip(tags) {
            let j0 = cipher.assign_j0(vm, data.nonce_public)?;

            tag_data.push(VerifyTagData {
                j0,
                ciphertext,
                aad: data.aad,
                tag,
            });
        }

        let tags = VerifyTags::new(self.role, tag_data, ghash.clone());

        Ok(tags)
    }
}
