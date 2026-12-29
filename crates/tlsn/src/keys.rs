//! Version-tagged TLS session keys shared by MPC and proxy modes.

use mpc_tls::SessionKeys;
use mpz_memory_core::{Array, binary::U8};

use crate::{tag::TagKeyIv, transcript_internal::auth::CipherParams};

/// Version-tagged TLS session key handle, carried by [`TlsOutput`](crate::TlsOutput).
///
/// TLS 1.2 reuses [`mpc_tls::SessionKeys`] (4-byte implicit IVs, shared with
/// MPC mode — do not change that type). TLS 1.3 needs 12-byte IVs (RFC 8446
/// §5.3), carried separately. The helpers below produce the per-direction
/// inputs the record proofs consume ([`TagKeyIv`], [`CipherParams`]), so
/// callers never branch on the version.
#[derive(Clone)]
pub(crate) enum TlsKeys {
    V1_2(SessionKeys),
    V1_3 {
        client_write_key: Array<U8, 16>,
        client_write_iv: Array<U8, 12>,
        server_write_key: Array<U8, 16>,
        server_write_iv: Array<U8, 12>,
        /// GHASH key `H = AES_serverkey(0^16)` for the received-record tags.
        server_write_mac_key: Array<U8, 16>,
    },
}

impl TlsKeys {
    /// Tag-verification key/IV for the **received** (server) direction.
    pub(crate) fn recv_tag_key_iv(&self) -> TagKeyIv {
        match self {
            TlsKeys::V1_2(keys) => TagKeyIv::V1_2 {
                key: keys.server_write_key,
                iv: keys.server_write_iv,
            },
            TlsKeys::V1_3 {
                server_write_key,
                server_write_iv,
                ..
            } => TagKeyIv::V1_3 {
                key: *server_write_key,
                iv: *server_write_iv,
            },
        }
    }

    /// Plaintext-proof cipher params for the **sent** (client) direction.
    pub(crate) fn sent_cipher_params(&self) -> CipherParams {
        match self {
            TlsKeys::V1_2(keys) => CipherParams::V1_2 {
                key: keys.client_write_key,
                iv: keys.client_write_iv,
            },
            TlsKeys::V1_3 {
                client_write_key,
                client_write_iv,
                ..
            } => CipherParams::V1_3 {
                key: *client_write_key,
                iv: *client_write_iv,
            },
        }
    }

    /// Plaintext-proof cipher params for the **received** (server) direction.
    pub(crate) fn recv_cipher_params(&self) -> CipherParams {
        match self {
            TlsKeys::V1_2(keys) => CipherParams::V1_2 {
                key: keys.server_write_key,
                iv: keys.server_write_iv,
            },
            TlsKeys::V1_3 {
                server_write_key,
                server_write_iv,
                ..
            } => CipherParams::V1_3 {
                key: *server_write_key,
                iv: *server_write_iv,
            },
        }
    }

    /// GHASH key for the received-record tag verification.
    pub(crate) fn server_write_mac_key(&self) -> Array<U8, 16> {
        match self {
            TlsKeys::V1_2(keys) => keys.server_write_mac_key,
            TlsKeys::V1_3 {
                server_write_mac_key,
                ..
            } => *server_write_mac_key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_ideal_vm::IdealVm;
    use mpz_memory_core::MemoryExt;

    fn alloc<const N: usize>(vm: &mut IdealVm) -> Array<U8, N> {
        vm.alloc().unwrap()
    }

    /// The `TlsKeys::V1_3` helpers must select the right direction and the
    /// 12-byte (TLS 1.3) IV width for every downstream record-proof input.
    #[test]
    fn test_tls_keys_v1_3_mapping() {
        let mut vm = IdealVm::new();
        let cwk: Array<U8, 16> = alloc(&mut vm);
        let civ: Array<U8, 12> = alloc(&mut vm);
        let swk: Array<U8, 16> = alloc(&mut vm);
        let siv: Array<U8, 12> = alloc(&mut vm);
        let mac: Array<U8, 16> = alloc(&mut vm);

        let keys = TlsKeys::V1_3 {
            client_write_key: cwk,
            client_write_iv: civ,
            server_write_key: swk,
            server_write_iv: siv,
            server_write_mac_key: mac,
        };

        // Received-record tags use the server key/IV (12-byte IV).
        match keys.recv_tag_key_iv() {
            TagKeyIv::V1_3 { key, iv } => {
                assert_eq!(key, swk);
                assert_eq!(iv, siv);
            }
            _ => panic!("expected TLS 1.3 tag key/iv"),
        }

        // Sent plaintext proofs use the client key/IV.
        match keys.sent_cipher_params() {
            CipherParams::V1_3 { key, iv } => {
                assert_eq!(key, cwk);
                assert_eq!(iv, civ);
            }
            _ => panic!("expected TLS 1.3 cipher params"),
        }

        // Received plaintext proofs use the server key/IV.
        match keys.recv_cipher_params() {
            CipherParams::V1_3 { key, iv } => {
                assert_eq!(key, swk);
                assert_eq!(iv, siv);
            }
            _ => panic!("expected TLS 1.3 cipher params"),
        }

        assert_eq!(keys.server_write_mac_key(), mac);
    }

    /// The `TlsKeys::V1_2` helpers reproduce the original 1.2 mapping (4-byte
    /// IVs) byte-for-byte.
    #[test]
    fn test_tls_keys_v1_2_mapping() {
        let mut vm = IdealVm::new();
        let cwk: Array<U8, 16> = alloc(&mut vm);
        let civ: Array<U8, 4> = alloc(&mut vm);
        let swk: Array<U8, 16> = alloc(&mut vm);
        let siv: Array<U8, 4> = alloc(&mut vm);
        let mac: Array<U8, 16> = alloc(&mut vm);

        let keys = TlsKeys::V1_2(SessionKeys {
            client_write_key: cwk,
            client_write_iv: civ,
            server_write_key: swk,
            server_write_iv: siv,
            server_write_mac_key: mac,
        });

        match keys.recv_tag_key_iv() {
            TagKeyIv::V1_2 { key, iv } => {
                assert_eq!(key, swk);
                assert_eq!(iv, siv);
            }
            _ => panic!("expected TLS 1.2 tag key/iv"),
        }
        match keys.sent_cipher_params() {
            CipherParams::V1_2 { key, iv } => {
                assert_eq!(key, cwk);
                assert_eq!(iv, civ);
            }
            _ => panic!("expected TLS 1.2 cipher params"),
        }
        match keys.recv_cipher_params() {
            CipherParams::V1_2 { key, iv } => {
                assert_eq!(key, swk);
                assert_eq!(iv, siv);
            }
            _ => panic!("expected TLS 1.2 cipher params"),
        }
        assert_eq!(keys.server_write_mac_key(), mac);
    }
}
