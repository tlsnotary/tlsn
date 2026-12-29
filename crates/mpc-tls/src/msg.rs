use serde::{Deserialize, Serialize};
use tls_core::{
    key::PublicKey,
    msgs::enums::{ContentType, ProtocolVersion},
};
use tlsn_core::transcript::Tls13Metadata;

/// MPC-TLS protocol message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum Message {
    /// The client random of the TLS connection. TLS 1.2 only.
    SetClientRandom([u8; 32]),
    /// The server parameters of the TLS handshake.
    ServerHello(ServerHello),
    /// TLS 1.3 server parameters plus `h2 = H(ClientHello..ServerHello)`, the
    /// handshake traffic-secret derivation context.
    ServerHello13 {
        /// The server random and ephemeral key share.
        hello: ServerHello,
        /// Handshake transcript hash through the ServerHello.
        sh_hash: [u8; 32],
        /// The leader's own public key share for the joint client key.
        leader_key_share: PublicKey,
    },
    /// Hash commitment over the raw server handshake-epoch records, sent
    /// before the TLS 1.3 handshake traffic secrets are revealed.
    HandshakeCommit([u8; 32]),
    /// The handshake hash for computing the client Finished verify data.
    ClientFinishedVd([u8; 32]),
    /// The handshake hash for computing the server Finished verify data.
    ServerFinishedVd([u8; 32]),
    /// `h3 = H(ClientHello..server Finished)`, the TLS 1.3 application-secret
    /// derivation context. Public transcript data.
    Tls13ServerFinishedHash([u8; 32]),
    /// TLS 1.3 close: hands the per-record application framing metadata to
    /// the verifier.
    ///
    /// The raw handshake prefix, ServerHello and encrypted server flight are
    /// not sent here; they are opened later through the server identity
    /// disclosure and checked against the commitment from `HandshakeCommit`
    /// and the key-exchange transcript hashes.
    Tls13Close {
        /// Per-record TLS 1.3 application-epoch framing metadata.
        metadata: Tls13Metadata,
    },
    /// An outgoing record to encrypt.
    Encrypt(Encrypt),
    /// An incoming record to decrypt.
    Decrypt(Decrypt),
    /// Starts processing of application data.
    StartTraffic,
    /// Flushes the record layer.
    Flush {
        /// Whether application data is decrypted while the connection is
        /// active.
        is_decrypting: bool,
    },
    /// Closes the connection.
    CloseConnection,
}

/// Server parameters of the TLS handshake.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ServerHello {
    /// The server random.
    pub(crate) random: [u8; 32],
    /// The server ephemeral public key.
    pub(crate) key: PublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Decrypt {
    pub(crate) typ: ContentType,
    pub(crate) version: ProtocolVersion,
    /// Wire payload: `explicit_nonce || ciphertext || tag` (TLS 1.2) or
    /// `ciphertext || tag` (TLS 1.3).
    pub(crate) payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Encrypt {
    pub(crate) typ: ContentType,
    pub(crate) version: ProtocolVersion,
    pub(crate) len: usize,
    /// The plaintext of the record, if it is public.
    pub(crate) plaintext: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls_core::key::PublicKey;
    use tls_core::msgs::enums::NamedGroup;
    use tlsn_core::transcript::{Tls13Metadata, Tls13RecordMeta};

    fn roundtrip(msg: &Message) -> Message {
        let encoded = bincode::serialize(msg).unwrap();
        bincode::deserialize(&encoded).unwrap()
    }

    #[test]
    fn heartbeat_and_finished_messages_roundtrip() {
        let messages = vec![
            Message::SetClientRandom([1; 32]),
            Message::ServerHello(ServerHello {
                random: [2; 32],
                key: PublicKey::new(NamedGroup::secp256r1, &[3u8; 65]),
            }),
            Message::ServerHello13 {
                hello: ServerHello {
                    random: [4; 32],
                    key: PublicKey::new(NamedGroup::secp384r1, &[5u8; 97]),
                },
                sh_hash: [6; 32],
                leader_key_share: PublicKey::new(NamedGroup::secp256r1, &[7u8; 65]),
            },
            Message::HandshakeCommit([8; 32]),
            Message::ClientFinishedVd([9; 32]),
            Message::ServerFinishedVd([10; 32]),
            Message::Tls13ServerFinishedHash([11; 32]),
        ];
        for msg in messages {
            let decoded = roundtrip(&msg);
            match (msg, decoded) {
                (Message::SetClientRandom(a), Message::SetClientRandom(b)) => assert_eq!(a, b),
                (Message::ServerHello(a), Message::ServerHello(b)) => {
                    assert_eq!(a.random, b.random);
                    assert_eq!(a.key.group, b.key.group);
                    assert_eq!(a.key.key, b.key.key);
                }
                (
                    Message::ServerHello13 {
                        hello: a,
                        sh_hash: ha,
                        leader_key_share: ka,
                    },
                    Message::ServerHello13 {
                        hello: b,
                        sh_hash: hb,
                        leader_key_share: kb,
                    },
                ) => {
                    assert_eq!(a.random, b.random);
                    assert_eq!(a.key.key, b.key.key);
                    assert_eq!(ha, hb);
                    assert_eq!(ka.key, kb.key);
                }
                (Message::HandshakeCommit(a), Message::HandshakeCommit(b)) => assert_eq!(a, b),
                (Message::ClientFinishedVd(a), Message::ClientFinishedVd(b)) => assert_eq!(a, b),
                (Message::ServerFinishedVd(a), Message::ServerFinishedVd(b)) => assert_eq!(a, b),
                (Message::Tls13ServerFinishedHash(a), Message::Tls13ServerFinishedHash(b)) => {
                    assert_eq!(a, b)
                }
                _ => panic!("variant changed during roundtrip"),
            }
        }
    }

    #[test]
    fn tls13_close_carries_only_metadata() {
        let msg = Message::Tls13Close {
            metadata: Tls13Metadata {
                sent: vec![Tls13RecordMeta {
                    typ: 0x17,
                    content_len: 4,
                }],
                recv: vec![Tls13RecordMeta {
                    typ: 0x16,
                    content_len: 8,
                }],
            },
        };
        let Message::Tls13Close { metadata } = roundtrip(&msg) else {
            panic!("expected Tls13Close");
        };
        assert_eq!(metadata.sent.len(), 1);
        assert_eq!(metadata.sent[0].typ, 0x17);
        assert_eq!(metadata.recv[0].content_len, 8);
    }

    #[test]
    fn traffic_and_control_messages_roundtrip() {
        let encrypt = Message::Encrypt(Encrypt {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            len: 10,
            plaintext: Some(vec![1, 2, 3]),
        });
        assert!(matches!(roundtrip(&encrypt), Message::Encrypt(e) if e.len == 10));
        let decrypt = Message::Decrypt(Decrypt {
            typ: ContentType::Handshake,
            version: ProtocolVersion::TLSv1_3,
            payload: vec![4, 5],
        });
        assert!(matches!(roundtrip(&decrypt), Message::Decrypt(d) if d.payload == vec![4, 5]));
        assert!(matches!(
            roundtrip(&Message::StartTraffic),
            Message::StartTraffic
        ));
        assert!(matches!(
            roundtrip(&Message::Flush {
                is_decrypting: true
            }),
            Message::Flush {
                is_decrypting: true
            }
        ));
        assert!(matches!(
            roundtrip(&Message::CloseConnection),
            Message::CloseConnection
        ));
    }
}
