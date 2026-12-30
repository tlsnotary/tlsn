//! Proxy-specific proving and verifying logic.

use crate::Error as TlsnError;
use cipher::{
    Cipher, Keystream,
    aes::{Aes128Tls12, Aes128Tls13, ExplicitNonce},
};
use futures::{AsyncRead, ready};
use hmac_sha256::{KeySchedule13, Prf, SessionKeys13};
use mpc_tls::SessionKeys;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    Array, DecodeFutureTyped, MemoryExt, Vector, ViewExt,
    binary::{Binary, U8},
};
use mpz_vm_core::Vm;
use std::{io, pin::Pin, task::Poll};
use tlsn_core::connection::TlsVersion;

mod prover;
pub(crate) use prover::ProxyProver;

mod verifier;
pub(crate) use verifier::ProxyVerifier;

const AES_GCM_START_COUNTER: u32 = 2;

fn alloc_ghash_key<C>(vm: &mut dyn Vm<Binary>, cipher: &mut C) -> Result<Array<U8, 16>, TlsnError>
where
    C: Cipher<Block = Array<U8, 16>>,
{
    let zero_block: Array<U8, 16> = vm
        .alloc()
        .map_err(|e| TlsnError::internal().with_source(e))?;
    vm.mark_public(zero_block)
        .map_err(|e| TlsnError::internal().with_source(e))?;
    vm.assign(zero_block, [0u8; 16])
        .map_err(|e| TlsnError::internal().with_source(e))?;
    vm.commit(zero_block)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    let ghash_key = cipher
        .alloc_block(vm, zero_block)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    Ok(ghash_key)
}

/// Controls how the root key-schedule secret is marked in the VM during
/// allocation.
///
/// This applies to the TLS 1.2 master secret and the TLS 1.3 handshake secret.
enum SecretVisibility {
    /// Prover knows the secret value.
    Private,
    /// Verifier is blind to the secret value.
    Blind,
}

/// Allocates the proxy-mode resources for the expected TLS version.
///
/// Preprocessing runs before the connection, and the version is committed up
/// front, so only the graph for that version is allocated. If the server
/// negotiates a different version, the handshake fails before finalization.
fn alloc_proxy_refs<V: Vm<Binary>>(
    vm: &mut V,
    prf: &mut Prf,
    ks13: &mut KeySchedule13,
    cf_vd_check: &mut VerifyDataCheck,
    sf_vd_check: &mut VerifyDataCheck,
    secret_visibility: SecretVisibility,
    tls_version: TlsVersion,
) -> Result<References, TlsnError> {
    match tls_version {
        TlsVersion::V1_2 => {
            alloc_proxy_refs_v1_2(vm, prf, cf_vd_check, sf_vd_check, secret_visibility)
        }
        TlsVersion::V1_3 => alloc_proxy_refs_v1_3(vm, ks13, secret_visibility),
    }
}

fn alloc_proxy_refs_v1_2<V: Vm<Binary>>(
    vm: &mut V,
    prf: &mut Prf,
    cf_vd_check: &mut VerifyDataCheck,
    sf_vd_check: &mut VerifyDataCheck,
    secret_visibility: SecretVisibility,
) -> Result<References, TlsnError> {
    let ms: Array<U8, 48> = vm.alloc().map_err(|e| {
        TlsnError::internal()
            .with_msg("ms allocation failed")
            .with_source(e)
    })?;

    match secret_visibility {
        SecretVisibility::Private => vm.mark_private(ms),
        SecretVisibility::Blind => vm.mark_blind(ms),
    }
    .map_err(|e| TlsnError::internal().with_source(e))?;

    let prf_output = prf.alloc_ms(vm, ms).map_err(|e| {
        TlsnError::internal()
            .with_msg("prf allocation failed")
            .with_source(e)
    })?;

    let mut encrypt = Aes128Tls12::default();
    encrypt.set_key(prf_output.keys.client_write_key);
    encrypt.set_iv(prf_output.keys.client_iv);

    let mut decrypt = Aes128Tls12::default();
    decrypt.set_key(prf_output.keys.server_write_key);
    decrypt.set_iv(prf_output.keys.server_iv);

    let server_write_mac_key = alloc_ghash_key(vm, &mut decrypt)?;

    let keys = SessionKeys {
        client_write_key: prf_output.keys.client_write_key,
        client_write_iv: prf_output.keys.client_iv,
        server_write_key: prf_output.keys.server_write_key,
        server_write_iv: prf_output.keys.server_iv,
        server_write_mac_key,
    };

    let cf_vd = vm
        .decode(prf_output.cf_vd)
        .map_err(|e| TlsnError::internal().with_source(e))?;
    _ = vm
        .decode(prf_output.sf_vd)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    cf_vd_check.alloc(vm, &mut encrypt, prf_output.cf_vd)?;
    sf_vd_check.alloc(vm, &mut decrypt, prf_output.sf_vd)?;

    Ok(References::V1_2(V1_2References { ms, keys, cf_vd }))
}

fn alloc_proxy_refs_v1_3<V: Vm<Binary>>(
    vm: &mut V,
    ks13: &mut KeySchedule13,
    secret_visibility: SecretVisibility,
) -> Result<References, TlsnError> {
    let hs: Array<U8, 32> = vm.alloc().map_err(|e| {
        TlsnError::internal()
            .with_msg("handshake secret allocation failed")
            .with_source(e)
    })?;
    match secret_visibility {
        SecretVisibility::Private => vm.mark_private(hs),
        SecretVisibility::Blind => vm.mark_blind(hs),
    }
    .map_err(|e| TlsnError::internal().with_source(e))?;

    let schedule_out = ks13.alloc(vm, hs).map_err(|e| {
        TlsnError::internal()
            .with_msg("key schedule allocation failed")
            .with_source(e)
    })?;

    // 1.3 decrypt cipher + its GHASH key. `alloc_ghash_key` needs only the
    // key, so the IV is not set here.
    let mut decrypt13 = Aes128Tls13::default();
    decrypt13.set_key(schedule_out.keys.server_write_key);
    let server_write_mac_key13 = alloc_ghash_key(vm, &mut decrypt13)?;

    // Public decode of the handshake traffic secrets: prover asserts against
    // captured values, verifier learns them.
    let c_hs = vm
        .decode(schedule_out.c_hs)
        .map_err(|e| TlsnError::internal().with_source(e))?;
    let s_hs = vm
        .decode(schedule_out.s_hs)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    Ok(References::V1_3(V1_3References {
        hs,
        keys13: schedule_out.keys,
        server_write_mac_key13,
        c_hs,
        s_hs,
    }))
}

#[derive(Debug)]
enum References {
    V1_2(V1_2References),
    V1_3(V1_3References),
}

#[derive(Debug)]
struct V1_2References {
    ms: Array<U8, 48>,
    keys: SessionKeys,
    cf_vd: DecodeFutureTyped<BitVec, [u8; 12]>,
}

#[derive(Debug)]
struct V1_3References {
    hs: Array<U8, 32>,
    keys13: SessionKeys13,
    server_write_mac_key13: Array<U8, 16>,
    c_hs: DecodeFutureTyped<BitVec, [u8; 32]>,
    s_hs: DecodeFutureTyped<BitVec, [u8; 32]>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TlsBytes {
    pub(crate) tls_sent: Vec<u8>,
    pub(crate) tls_recv: Vec<u8>,
    pub(crate) app_sent: Vec<u8>,
    pub(crate) app_recv: Vec<u8>,
}

/// An [`AsyncRead`] adapter that records all bytes read into a buffer.
///
/// Used to intercept TLS traffic as it flows through the proxy,
/// extending the parser's transcript buffers on the fly.
pub(crate) struct InspectReader<'a, R> {
    inner: R,
    buf: &'a mut Vec<u8>,
    first_read: Option<u64>,
}

impl<'a, R> InspectReader<'a, R> {
    pub(crate) fn new(inner: R, buf: &'a mut Vec<u8>) -> Self {
        Self {
            inner,
            buf,
            first_read: None,
        }
    }

    pub(crate) fn first_read(&self) -> Option<u64> {
        self.first_read
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for InspectReader<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if this.first_read.is_none() && n > 0 {
            let now = web_time::UNIX_EPOCH
                .elapsed()
                .expect("system time is available")
                .as_secs();
            this.first_read = Some(now);
        }
        this.buf.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }
}

#[derive(Debug, Default)]
pub(crate) struct VerifyDataCheck {
    state: InnerState,
}

#[derive(Default)]
enum InnerState {
    #[default]
    Init,
    Alloc {
        keystream: Keystream<ExplicitNonce, Array<U8, 4>, Array<U8, 16>>,
        ciphertext_vd: Array<U8, 16>,
        expected_vd: Array<U8, 12>,
        actual_vd: Vector<U8>,
    },
    Assigned {
        expected_vd: Array<U8, 12>,
        actual_vd: Array<U8, 12>,
    },
}

opaque_debug::implement!(InnerState);

impl VerifyDataCheck {
    pub(crate) fn alloc(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        cipher: &mut Aes128Tls12,
        expected_vd: Array<U8, 12>,
    ) -> Result<(), TlsnError> {
        let InnerState::Init = self.state else {
            return Err(TlsnError::internal().with_msg("unable to alloc verify data check"));
        };

        let ciphertext_vd: Array<U8, 16> = vm
            .alloc()
            .map_err(|e| TlsnError::internal().with_source(e))?;
        vm.mark_public(ciphertext_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?;

        let keystream = cipher
            .alloc_keystream(vm, 16)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        let actual_vd = keystream
            .apply(vm, Vector::from(ciphertext_vd))
            .map_err(|e| TlsnError::internal().with_source(e))?;

        drop(
            vm.decode(actual_vd)
                .map_err(|e| TlsnError::internal().with_source(e))?,
        );

        self.state = InnerState::Alloc {
            keystream,
            ciphertext_vd,
            expected_vd,
            actual_vd,
        };
        Ok(())
    }

    pub(crate) fn assign(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        explicit_nonce: &[u8],
        ciphertext_vd: &[u8],
    ) -> Result<(), TlsnError> {
        let InnerState::Alloc {
            expected_vd,
            ciphertext_vd: ciphertext_vd_ref,
            actual_vd,
            keystream,
        } = &mut self.state
        else {
            return Err(TlsnError::internal().with_msg("unable to assign verify data check"));
        };
        let explicit_nonce = explicit_nonce
            .try_into()
            .map_err(|e| TlsnError::internal().with_source(e))?;
        let ciphertext_vd: [u8; 16] = ciphertext_vd
            .try_into()
            .map_err(|e| TlsnError::internal().with_source(e))?;

        keystream
            .assign(vm, explicit_nonce, || AES_GCM_START_COUNTER.to_be_bytes())
            .map_err(|e| TlsnError::internal().with_source(e))?;

        vm.assign(*ciphertext_vd_ref, ciphertext_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        vm.commit(*ciphertext_vd_ref)
            .map_err(|e| TlsnError::internal().with_source(e))?;

        // split off the handshake header first.
        let actual_vd = actual_vd.split_off(4);
        let actual_vd =
            Array::try_from(actual_vd).map_err(|e| TlsnError::internal().with_source(e))?;

        self.state = InnerState::Assigned {
            expected_vd: *expected_vd,
            actual_vd,
        };

        Ok(())
    }

    pub(crate) fn check(self, vm: &mut dyn Vm<Binary>) -> Result<(), TlsnError> {
        let InnerState::Assigned {
            expected_vd,
            actual_vd,
        } = self.state
        else {
            return Err(TlsnError::internal().with_msg("unable to check verify data"));
        };

        let expected_vd = vm
            .get(expected_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?
            .ok_or(TlsnError::internal().with_msg("could not retrieve expected verify data"))?;

        let actual_vd = vm
            .get(actual_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?
            .ok_or(TlsnError::internal().with_msg("could not retrieve actual verify data"))?;

        if expected_vd != actual_vd {
            return Err(TlsnError::user().with_msg("verify data check failed"));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{InspectReader, VerifyDataCheck};
    use aes::{
        Aes128,
        cipher::{BlockCipherEncrypt, KeyInit},
    };
    use cipher::Cipher;
    use futures::AsyncReadExt;
    use mpz_common::context::test_st_context;
    use mpz_ideal_vm::IdealVm;
    use mpz_memory_core::{Array, MemoryExt, ViewExt, binary::U8};
    use mpz_vm_core::Execute;

    #[tokio::test]
    async fn inspect_reader_records_bytes_and_first_read() {
        let data = b"hello tls bytes";
        let mut recorded = Vec::new();
        let mut reader = InspectReader::new(&data[..], &mut recorded);
        assert!(reader.first_read().is_none());

        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        let first_read = reader.first_read();

        assert_eq!(out, data);
        assert_eq!(recorded, data);
        assert!(first_read.is_some());
    }

    /// Computes the single AES-CTR keystream block used by `VerifyDataCheck`
    /// (fixed IV || explicit nonce || counter=2).
    fn keystream_block(key: [u8; 16], iv: [u8; 4], explicit_nonce: [u8; 8]) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&iv);
        block[4..12].copy_from_slice(&explicit_nonce);
        block[12..].copy_from_slice(&2u32.to_be_bytes());

        let cipher = Aes128::new(&key.into());
        let mut out = block.into();
        cipher.encrypt_block(&mut out);
        out.into()
    }

    async fn run_verify_data_check(
        expected_vd: [u8; 12],
        actual_vd: [u8; 12],
    ) -> Result<(), crate::Error> {
        let key = [0x11; 16];
        let iv = [0x22; 4];
        let explicit_nonce = [0x33; 8];

        let (mut ctx, _) = test_st_context(8);
        let mut vm = IdealVm::new();

        let key_ref: Array<U8, 16> = vm.alloc().unwrap();
        vm.mark_public(key_ref).unwrap();
        vm.assign(key_ref, key).unwrap();
        vm.commit(key_ref).unwrap();

        let iv_ref: Array<U8, 4> = vm.alloc().unwrap();
        vm.mark_public(iv_ref).unwrap();
        vm.assign(iv_ref, iv).unwrap();
        vm.commit(iv_ref).unwrap();

        let expected_ref: Array<U8, 12> = vm.alloc().unwrap();
        vm.mark_public(expected_ref).unwrap();
        vm.assign(expected_ref, expected_vd).unwrap();
        vm.commit(expected_ref).unwrap();

        let mut cipher = cipher::aes::Aes128Tls12::default();
        cipher.set_key(key_ref);
        cipher.set_iv(iv_ref);

        let mut check = VerifyDataCheck::default();
        check.alloc(&mut vm, &mut cipher, expected_ref).unwrap();

        // The plaintext record is a 4-byte handshake header followed by the
        // 12-byte verify_data; the ciphertext is XORed with the keystream.
        let mut plaintext = [0u8; 16];
        plaintext[4..].copy_from_slice(&actual_vd);
        let keystream = keystream_block(key, iv, explicit_nonce);
        let ciphertext: [u8; 16] = std::array::from_fn(|i| plaintext[i] ^ keystream[i]);

        check.assign(&mut vm, &explicit_nonce, &ciphertext).unwrap();
        vm.execute_all(&mut ctx).await.unwrap();
        check.check(&mut vm)
    }

    #[tokio::test]
    async fn verify_data_check_accepts_matching_verify_data() {
        let vd = [0x44; 12];
        run_verify_data_check(vd, vd)
            .await
            .expect("matching verify data should pass");
    }

    #[tokio::test]
    async fn verify_data_check_rejects_mismatched_verify_data() {
        let err = run_verify_data_check([0x44; 12], [0x45; 12])
            .await
            .expect_err("mismatched verify data should fail");
        assert!(err.to_string().contains("verify data check failed"));
    }

    #[test]
    fn verify_data_check_rejects_invalid_state_transitions() {
        let mut vm = IdealVm::new();
        let check = VerifyDataCheck::default();
        assert!(check.check(&mut vm).is_err());

        let mut check = VerifyDataCheck::default();
        assert!(check.assign(&mut vm, &[0u8; 8], &[0u8; 16]).is_err());
    }
}
