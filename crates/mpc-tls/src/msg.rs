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
    /// TLS 1.3 close: hands the prover's handshake transcript and handshake
    /// traffic secrets to the verifier for finalization. The verifier checks
    /// the secrets against the DEAP key-schedule outputs.
    Tls13Close {
        /// Raw handshake-epoch records sent by the client
        /// (ClientHello..client Finished), encoded with 5-byte headers.
        sent: Vec<u8>,
        /// Raw plaintext ServerHello record.
        server_hello: Vec<u8>,
        /// Raw server handshake-epoch records.
        flight: Vec<Vec<u8>>,
        /// Client handshake traffic secret `c_hs`.
        client_hs_traffic_secret: [u8; 32],
        /// Server handshake traffic secret `s_hs`.
        server_hs_traffic_secret: [u8; 32],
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
