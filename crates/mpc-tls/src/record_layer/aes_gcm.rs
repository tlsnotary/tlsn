use aes_gcm::{Aes128Gcm, KeyInit, aead::AeadInOut};
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    Array, DecodeFutureTyped,
    binary::{Binary, U8},
};
use mpz_vm_core::{Vm, prelude::*};
use rand::Rng;

use crate::{MpcTlsError, Role};

/// Secret IV shares set before allocation.
#[derive(Clone, Copy)]
enum Iv {
    Tls12(Array<U8, 4>),
    Tls13(Array<U8, 12>),
}

/// Masked IV shares in the allocated state.
enum MaskedIv {
    Tls12 {
        masked: Array<U8, 4>,
        otp: Option<[u8; 4]>,
    },
    Tls13 {
        masked: Array<U8, 12>,
        otp: Option<[u8; 12]>,
    },
}

/// Masked IV decode futures in the decode state.
enum DecodedIv {
    Tls12 {
        masked: DecodeFutureTyped<BitVec, [u8; 4]>,
        otp: Option<[u8; 4]>,
    },
    Tls13 {
        masked: DecodeFutureTyped<BitVec, [u8; 12]>,
        otp: Option<[u8; 12]>,
    },
}

/// Revealed IV in the ready state.
enum ReadyIv {
    Tls12([u8; 4]),
    Tls13([u8; 12]),
}

enum State {
    Init,
    Alloc {
        masked_key: Array<U8, 16>,
        key_otp: Option<[u8; 16]>,
        masked_iv: MaskedIv,
    },
    Decode {
        masked_key: DecodeFutureTyped<BitVec, [u8; 16]>,
        key_otp: Option<[u8; 16]>,
        masked_iv: DecodedIv,
    },
    Ready {
        key: Option<[u8; 16]>,
        iv: Option<ReadyIv>,
    },
    Error,
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Error)
    }
}

pub(crate) struct AesGcm {
    role: Role,
    key: Option<Array<U8, 16>>,
    iv: Option<Iv>,
    state: State,
}

impl AesGcm {
    pub(crate) fn new(role: Role) -> Self {
        Self {
            role,
            key: None,
            iv: None,
            state: State::Init,
        }
    }

    pub(crate) fn set_key12(&mut self, key: Array<U8, 16>, iv: Array<U8, 4>) {
        self.key = Some(key);
        self.iv = Some(Iv::Tls12(iv));
    }

    pub(crate) fn set_key13(&mut self, key: Array<U8, 16>, iv: Array<U8, 12>) {
        self.key = Some(key);
        self.iv = Some(Iv::Tls13(iv));
    }

    pub(crate) fn alloc(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), MpcTlsError> {
        let State::Init = self.state.take() else {
            Err(MpcTlsError::record_layer(
                "aes-ctr must be in initialized state to allocate",
            ))?
        };

        let key = self
            .key
            .ok_or_else(|| MpcTlsError::record_layer("key not set in aes-ctr"))?;
        let iv = self
            .iv
            .ok_or_else(|| MpcTlsError::record_layer("iv not set in aes-ctr"))?;

        let (masked_key, key_otp) = match self.role {
            Role::Leader => {
                let mut key_otp = [0u8; 16];
                rand::rng().fill_bytes(&mut key_otp);
                let masked_key = vm
                    .mask_private(key, key_otp)
                    .map_err(MpcTlsError::record_layer)?;
                (masked_key, Some(key_otp))
            }
            Role::Follower => {
                let masked_key = vm.mask_blind(key).map_err(MpcTlsError::record_layer)?;
                (masked_key, None)
            }
        };

        let masked_iv = match (self.role, iv) {
            (Role::Leader, Iv::Tls12(iv)) => {
                let mut otp = [0u8; 4];
                rand::rng().fill_bytes(&mut otp);
                let masked = vm
                    .mask_private(iv, otp)
                    .map_err(MpcTlsError::record_layer)?;
                MaskedIv::Tls12 {
                    masked,
                    otp: Some(otp),
                }
            }
            (Role::Follower, Iv::Tls12(iv)) => MaskedIv::Tls12 {
                masked: vm.mask_blind(iv).map_err(MpcTlsError::record_layer)?,
                otp: None,
            },
            (Role::Leader, Iv::Tls13(iv)) => {
                let mut otp = [0u8; 12];
                rand::rng().fill_bytes(&mut otp);
                let masked = vm
                    .mask_private(iv, otp)
                    .map_err(MpcTlsError::record_layer)?;
                MaskedIv::Tls13 {
                    masked,
                    otp: Some(otp),
                }
            }
            (Role::Follower, Iv::Tls13(iv)) => MaskedIv::Tls13 {
                masked: vm.mask_blind(iv).map_err(MpcTlsError::record_layer)?,
                otp: None,
            },
        };

        self.state = State::Alloc {
            masked_key,
            key_otp,
            masked_iv,
        };

        Ok(())
    }

    pub(crate) fn decode_key(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), MpcTlsError> {
        let State::Alloc {
            masked_key,
            key_otp,
            masked_iv,
        } = self.state.take()
        else {
            Err(MpcTlsError::record_layer(
                "aes-ctr must be in allocated state to decode key",
            ))?
        };

        let masked_key = vm.decode(masked_key).map_err(MpcTlsError::record_layer)?;
        let masked_iv = match masked_iv {
            MaskedIv::Tls12 { masked, otp } => DecodedIv::Tls12 {
                masked: vm.decode(masked).map_err(MpcTlsError::record_layer)?,
                otp,
            },
            MaskedIv::Tls13 { masked, otp } => DecodedIv::Tls13 {
                masked: vm.decode(masked).map_err(MpcTlsError::record_layer)?,
                otp,
            },
        };

        self.state = State::Decode {
            masked_key,
            key_otp,
            masked_iv,
        };

        Ok(())
    }

    /// Finishes the decoding of key and IV.
    #[allow(clippy::type_complexity)]
    pub(crate) fn finish_decode(&mut self) -> Result<(), MpcTlsError> {
        let State::Decode {
            mut masked_key,
            key_otp,
            masked_iv,
        } = self.state.take()
        else {
            Err(MpcTlsError::record_layer(
                "aes-ctr must be in decode state to finish decode",
            ))?
        };

        let (key, iv) = if let Role::Leader = self.role {
            let key_otp = key_otp.expect("leader knows key otp");

            let masked_key = masked_key
                .try_recv()
                .map_err(MpcTlsError::record_layer)?
                .ok_or_else(|| MpcTlsError::record_layer("masked key is not decoded"))?;

            let mut key = masked_key;
            key.iter_mut().zip(key_otp).for_each(|(key, otp)| {
                *key ^= otp;
            });

            let iv = match masked_iv {
                DecodedIv::Tls12 { mut masked, otp } => {
                    let otp = otp.expect("leader knows iv otp");
                    let mut iv = masked
                        .try_recv()
                        .map_err(MpcTlsError::record_layer)?
                        .ok_or_else(|| MpcTlsError::record_layer("masked iv is not decoded"))?;
                    iv.iter_mut().zip(otp).for_each(|(iv, otp)| {
                        *iv ^= otp;
                    });
                    ReadyIv::Tls12(iv)
                }
                DecodedIv::Tls13 { mut masked, otp } => {
                    let otp = otp.expect("leader knows iv otp");
                    let mut iv = masked
                        .try_recv()
                        .map_err(MpcTlsError::record_layer)?
                        .ok_or_else(|| MpcTlsError::record_layer("masked iv is not decoded"))?;
                    iv.iter_mut().zip(otp).for_each(|(iv, otp)| {
                        *iv ^= otp;
                    });
                    ReadyIv::Tls13(iv)
                }
            };

            (Some(key), Some(iv))
        } else {
            (None, None)
        };

        self.state = State::Ready { key, iv };

        Ok(())
    }

    pub(crate) fn decrypt(
        &mut self,
        explicit_nonce: Vec<u8>,
        aad: Vec<u8>,
        mut ciphertext: Vec<u8>,
        tag: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        let State::Ready { key, iv, .. } = &self.state else {
            Err(MpcTlsError::record_layer(
                "aes-ctr must be in ready state to decrypt",
            ))?
        };

        if let Role::Follower = self.role {
            return Err(MpcTlsError::record_layer(
                "aes-ctr must be in leader role to decrypt",
            ));
        }

        let key = key.as_ref().expect("leader knows key");
        let iv = iv.as_ref().expect("leader knows iv");

        let aes_gcm = Aes128Gcm::new(key.into());

        let full_iv = match iv {
            ReadyIv::Tls12(iv) => {
                let explicit_nonce: [u8; 8] = explicit_nonce.try_into().map_err(|_| {
                    MpcTlsError::record_layer("TLS 1.2 explicit nonce must be 8 bytes")
                })?;
                let mut full_iv = [0u8; 12];
                full_iv[..4].copy_from_slice(iv);
                full_iv[4..12].copy_from_slice(&explicit_nonce);
                full_iv
            }
            ReadyIv::Tls13(iv) => {
                let seq_pad: [u8; 12] = explicit_nonce.try_into().map_err(|_| {
                    MpcTlsError::record_layer("TLS 1.3 sequence pad must be 12 bytes")
                })?;
                let mut full_iv = *iv;
                full_iv
                    .iter_mut()
                    .zip(seq_pad)
                    .for_each(|(iv, seq_pad)| *iv ^= seq_pad);
                full_iv
            }
        };

        let tag: &aes_gcm::Tag = tag
            .as_slice()
            .try_into()
            .map_err(|_| MpcTlsError::record_layer("invalid tag length"))?;
        aes_gcm
            .decrypt_inout_detached(&full_iv.into(), &aad, ciphertext.as_mut_slice().into(), tag)
            .map_err(|_| MpcTlsError::record_layer("tag verification failed"))?;

        Ok(ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{Aes128Gcm, KeyInit, aead::AeadInOut};

    #[test]
    fn test_aes_gcm_local() {
        let key = [0u8; 16];
        let iv = [42u8; 4];
        let explicit_nonce = [69u8; 8];
        let aad = [33u8; 13];

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&iv);
        nonce[4..].copy_from_slice(&explicit_nonce);

        let mut aes_gcm_local = AesGcm::new(Role::Leader);
        aes_gcm_local.state = State::Ready {
            key: Some(key),
            iv: Some(ReadyIv::Tls12(iv)),
        };

        let aes_gcm = Aes128Gcm::new(&key.into());

        let msg = b"hello world";

        let mut ciphertext = msg.to_vec();
        let tag = aes_gcm
            .encrypt_inout_detached(&nonce.into(), &aad, ciphertext.as_mut_slice().into())
            .unwrap();

        let decrypted = aes_gcm_local
            .decrypt(
                explicit_nonce.to_vec(),
                aad.to_vec(),
                ciphertext,
                tag.to_vec(),
            )
            .unwrap();

        assert_eq!(msg, decrypted.as_slice());
    }

    fn tls13_ready_leader(key: [u8; 16], iv: [u8; 12]) -> AesGcm {
        let mut aes_gcm_local = AesGcm::new(Role::Leader);
        aes_gcm_local.state = State::Ready {
            key: Some(key),
            iv: Some(ReadyIv::Tls13(iv)),
        };
        aes_gcm_local
    }

    fn tls13_encrypt(
        key: [u8; 16],
        iv: [u8; 12],
        seq_pad: [u8; 12],
        aad: &[u8],
        msg: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut nonce = iv;
        nonce
            .iter_mut()
            .zip(seq_pad)
            .for_each(|(nonce, pad)| *nonce ^= pad);
        let mut ciphertext = msg.to_vec();
        let tag = Aes128Gcm::new(&key.into())
            .encrypt_inout_detached(&nonce.into(), aad, ciphertext.as_mut_slice().into())
            .unwrap();
        (ciphertext, tag.to_vec())
    }

    #[test]
    fn test_aes_gcm_local_tls13() {
        let key = [7u8; 16];
        let iv = [42u8; 12];
        let seq: u64 = 5;
        let mut seq_pad = [0u8; 12];
        seq_pad[4..].copy_from_slice(&seq.to_be_bytes());
        let aad = [33u8; 13];

        let mut aes_gcm_local = tls13_ready_leader(key, iv);

        let msg = b"hello tls 1.3";
        let (ciphertext, tag) = tls13_encrypt(key, iv, seq_pad, &aad, msg);

        let decrypted = aes_gcm_local
            .decrypt(seq_pad.to_vec(), aad.to_vec(), ciphertext, tag)
            .unwrap();

        assert_eq!(msg, decrypted.as_slice());
    }

    #[test]
    fn test_aes_gcm_local_tls13_rejects_bad_tag_and_wrong_sequence() {
        let key = [7u8; 16];
        let iv = [42u8; 12];
        let mut seq_pad = [0u8; 12];
        seq_pad[4..].copy_from_slice(&5u64.to_be_bytes());
        let aad = [33u8; 13];
        let (ciphertext, tag) = tls13_encrypt(key, iv, seq_pad, &aad, b"hello tls 1.3");

        // Corrupted tag.
        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 1;
        let mut local = tls13_ready_leader(key, iv);
        let err = local
            .decrypt(seq_pad.to_vec(), aad.to_vec(), ciphertext.clone(), bad_tag)
            .unwrap_err();
        assert!(err.to_string().contains("tag verification failed"));

        // Wrong per-record sequence pad produces a different nonce.
        let mut wrong_seq_pad = [0u8; 12];
        wrong_seq_pad[4..].copy_from_slice(&6u64.to_be_bytes());
        let mut local = tls13_ready_leader(key, iv);
        let err = local
            .decrypt(wrong_seq_pad.to_vec(), aad.to_vec(), ciphertext, tag)
            .unwrap_err();
        assert!(err.to_string().contains("tag verification failed"));
    }

    #[test]
    fn test_aes_gcm_local_rejects_wrong_role_and_state() {
        let key = [7u8; 16];
        let iv = [42u8; 12];
        let seq_pad = [0u8; 12];
        let aad = [33u8; 13];
        let (ciphertext, tag) = tls13_encrypt(key, iv, seq_pad, &aad, b"msg");

        // Followers must never perform local decryption.
        let mut follower = AesGcm::new(Role::Follower);
        follower.state = State::Ready {
            key: Some(key),
            iv: Some(ReadyIv::Tls13(iv)),
        };
        let err = follower
            .decrypt(
                seq_pad.to_vec(),
                aad.to_vec(),
                ciphertext.clone(),
                tag.clone(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("leader role"));

        // Decrypting before decode_key/finish_decode is rejected.
        let mut unready = AesGcm::new(Role::Leader);
        let err = unready
            .decrypt(seq_pad.to_vec(), aad.to_vec(), ciphertext, tag)
            .unwrap_err();
        assert!(err.to_string().contains("ready state"));
    }
}
