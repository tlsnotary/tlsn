//! Fixtures for testing

pub mod transcript;

use hex::FromHex;
use rustls_pki_types as pki_types;
use tls_core::{
    key::Certificate,
    msgs::{
        base::Payload,
        codec::Codec,
        enums::{
            CipherSuite, Compression, HandshakeType, NamedGroup, ProtocolVersion, SignatureScheme,
        },
        handshake::{
            ClientExtension, ClientHelloPayload, DigitallySignedStruct, ECDHEServerKeyExchange,
            HandshakeMessagePayload, HandshakePayload, Random, ServerECDHParams,
            ServerHelloPayload, ServerKeyExchangePayload, SessionID,
        },
    },
};

use crate::{
    connection::{
        CertBinding, CertBindingV1_2, ConnectionInfo, DnsName, HandshakeData, KeyType,
        ServerEphemKey, ServerName, ServerSignature, SignatureAlgorithm, TlsVersion,
        TranscriptLength,
    },
    transcript::Tls12HandshakeTranscript,
    webpki::CertificateDer,
};

/// Builds a synthetic TLS 1.2 handshake transcript fixture matching the
/// connection's certificate, signature, binding, and server name.
pub fn tls12_handshake_transcript_fixture(
    connection: &ConnectionFixture,
) -> Tls12HandshakeTranscript {
    let HandshakeData {
        certs,
        sig,
        binding,
    } = &connection.server_cert_data;
    let CertBinding::V1_2(binding) = binding else {
        panic!("connection fixtures are TLS 1.2");
    };

    let scheme = match sig.alg {
        SignatureAlgorithm::ECDSA_NISTP256_SHA256 | SignatureAlgorithm::ECDSA_NISTP256_SHA384 => {
            SignatureScheme::ECDSA_NISTP256_SHA256
        }
        SignatureAlgorithm::ECDSA_NISTP384_SHA256 | SignatureAlgorithm::ECDSA_NISTP384_SHA384 => {
            SignatureScheme::ECDSA_NISTP384_SHA384
        }
        SignatureAlgorithm::ED25519 => SignatureScheme::ED25519,
        SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256 => SignatureScheme::RSA_PKCS1_SHA256,
        SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384 => SignatureScheme::RSA_PKCS1_SHA384,
        SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512 => SignatureScheme::RSA_PKCS1_SHA512,
        SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY => SignatureScheme::RSA_PSS_SHA256,
        SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY => SignatureScheme::RSA_PSS_SHA384,
        SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY => SignatureScheme::RSA_PSS_SHA512,
    };
    let cipher_suite = if matches!(
        scheme,
        SignatureScheme::ECDSA_NISTP256_SHA256 | SignatureScheme::ECDSA_NISTP384_SHA384
    ) {
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    } else {
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    };
    let server_name = connection.server_name.to_string();
    let sni = pki_types::DnsName::try_from(server_name.as_str())
        .unwrap()
        .to_owned();

    let client_hello = HandshakeMessagePayload {
        typ: HandshakeType::ClientHello,
        payload: HandshakePayload::ClientHello(ClientHelloPayload {
            client_version: ProtocolVersion::TLSv1_2,
            random: Random(binding.client_random),
            session_id: SessionID::empty(),
            cipher_suites: vec![cipher_suite],
            compression_methods: vec![Compression::Null],
            extensions: vec![ClientExtension::make_sni(sni)],
        }),
    };
    let server_hello = HandshakeMessagePayload {
        typ: HandshakeType::ServerHello,
        payload: HandshakePayload::ServerHello(ServerHelloPayload {
            legacy_version: ProtocolVersion::TLSv1_2,
            random: Random(binding.server_random),
            session_id: SessionID::empty(),
            cipher_suite,
            compression_method: Compression::Null,
            extensions: vec![],
        }),
    };
    let certificate = HandshakeMessagePayload {
        typ: HandshakeType::Certificate,
        payload: HandshakePayload::Certificate(
            certs
                .iter()
                .map(|cert| Certificate(cert.0.clone()))
                .collect(),
        ),
    };
    let ecdhe = ECDHEServerKeyExchange {
        params: ServerECDHParams::new(
            NamedGroup::secp256r1,
            binding.server_ephemeral_key.key.as_slice(),
        ),
        dss: DigitallySignedStruct::new(scheme, sig.sig.clone()),
    };
    let mut ske_bytes = Vec::new();
    ecdhe.encode(&mut ske_bytes);
    let server_key_exchange = HandshakeMessagePayload {
        typ: HandshakeType::ServerKeyExchange,
        payload: HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Unknown(
            Payload::new(ske_bytes),
        )),
    };
    let server_hello_done = HandshakeMessagePayload {
        typ: HandshakeType::ServerHelloDone,
        payload: HandshakePayload::ServerHelloDone,
    };
    let client_key_exchange = HandshakeMessagePayload {
        typ: HandshakeType::ClientKeyExchange,
        payload: HandshakePayload::ClientKeyExchange(Payload::new(vec![0x04; 65])),
    };
    let client_finished = HandshakeMessagePayload {
        typ: HandshakeType::Finished,
        payload: HandshakePayload::Finished(Payload::new(vec![0x11; 12])),
    };

    let mut bytes = Vec::new();
    for message in [
        client_hello,
        server_hello,
        certificate,
        server_key_exchange,
        server_hello_done,
        client_key_exchange,
        client_finished,
    ] {
        bytes.extend_from_slice(&message.get_encoding());
    }

    Tls12HandshakeTranscript::new(bytes)
}

/// A fixture containing various TLS connection data.
#[derive(Clone)]
#[allow(missing_docs)]
pub struct ConnectionFixture {
    pub server_name: ServerName,
    pub connection_info: ConnectionInfo,
    pub server_cert_data: HandshakeData,
}

impl ConnectionFixture {
    /// Returns a connection fixture for tlsnotary.org.
    pub fn tlsnotary(transcript_length: TranscriptLength) -> Self {
        ConnectionFixture {
            server_name: ServerName::Dns(DnsName::try_from("tlsnotary.org").unwrap()),
            connection_info: ConnectionInfo {
                time: 1671637529,
                version: TlsVersion::V1_2,
                transcript_length,
            },
            server_cert_data: HandshakeData {
                certs: vec![
                    CertificateDer(include_bytes!("fixtures/data/tlsnotary.org/ee.der").to_vec()),
                    CertificateDer(
                        include_bytes!("fixtures/data/tlsnotary.org/inter.der").to_vec(),
                    ),
                    CertificateDer(include_bytes!("fixtures/data/tlsnotary.org/ca.der").to_vec()),
                ],
                sig: ServerSignature {
                    alg: SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256,
                    sig: Vec::<u8>::from_hex(include_bytes!(
                        "fixtures/data/tlsnotary.org/signature"
                    ))
                    .unwrap(),
                },
                binding: CertBinding::V1_2(CertBindingV1_2 {
                    client_random: <[u8; 32]>::from_hex(include_bytes!(
                        "fixtures/data/tlsnotary.org/client_random"
                    ))
                    .unwrap(),
                    server_random: <[u8; 32]>::from_hex(include_bytes!(
                        "fixtures/data/tlsnotary.org/server_random"
                    ))
                    .unwrap(),
                    server_ephemeral_key: ServerEphemKey {
                        typ: KeyType::SECP256R1,
                        key: Vec::<u8>::from_hex(include_bytes!(
                            "fixtures/data/tlsnotary.org/pubkey"
                        ))
                        .unwrap(),
                    },
                }),
            },
        }
    }

    /// Returns a connection fixture for appliedzkp.org.
    pub fn appliedzkp(transcript_length: TranscriptLength) -> Self {
        ConnectionFixture {
            server_name: ServerName::Dns(DnsName::try_from("appliedzkp.org").unwrap()),
            connection_info: ConnectionInfo {
                time: 1671637529,
                version: TlsVersion::V1_2,
                transcript_length,
            },
            server_cert_data: HandshakeData {
                certs: vec![
                    CertificateDer(include_bytes!("fixtures/data/appliedzkp.org/ee.der").to_vec()),
                    CertificateDer(
                        include_bytes!("fixtures/data/appliedzkp.org/inter.der").to_vec(),
                    ),
                    CertificateDer(include_bytes!("fixtures/data/appliedzkp.org/ca.der").to_vec()),
                ],
                sig: ServerSignature {
                    alg: SignatureAlgorithm::ECDSA_NISTP256_SHA256,
                    sig: Vec::<u8>::from_hex(include_bytes!(
                        "fixtures/data/appliedzkp.org/signature"
                    ))
                    .unwrap(),
                },
                binding: CertBinding::V1_2(CertBindingV1_2 {
                    client_random: <[u8; 32]>::from_hex(include_bytes!(
                        "fixtures/data/appliedzkp.org/client_random"
                    ))
                    .unwrap(),
                    server_random: <[u8; 32]>::from_hex(include_bytes!(
                        "fixtures/data/appliedzkp.org/server_random"
                    ))
                    .unwrap(),
                    server_ephemeral_key: ServerEphemKey {
                        typ: KeyType::SECP256R1,
                        key: Vec::<u8>::from_hex(include_bytes!(
                            "fixtures/data/appliedzkp.org/pubkey"
                        ))
                        .unwrap(),
                    },
                }),
            },
        }
    }

    /// Returns the server_ephemeral_key fixture.
    ///
    /// The fixtures are TLS 1.2, so the binding is always
    /// [`CertBinding::V1_2`].
    pub fn server_ephemeral_key(&self) -> &ServerEphemKey {
        let CertBinding::V1_2(CertBindingV1_2 {
            server_ephemeral_key,
            ..
        }) = &self.server_cert_data.binding
        else {
            panic!("connection fixtures are TLS 1.2");
        };
        server_ephemeral_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript::Transcript;

    #[test]
    fn tls12_handshake_transcript_fixture_round_trips() {
        for connection in [
            ConnectionFixture::tlsnotary(TranscriptLength {
                sent: 1,
                received: 2,
            }),
            ConnectionFixture::appliedzkp(TranscriptLength {
                sent: 1,
                received: 2,
            }),
        ] {
            let transcript = tls12_handshake_transcript_fixture(&connection);
            let parsed = transcript
                .verify(&transcript.server_finished_hash())
                .unwrap();
            assert_eq!(parsed.sni(), Some(&connection.server_name));
            assert_eq!(
                parsed.handshake().certs.len(),
                connection.server_cert_data.certs.len()
            );
            for (parsed_cert, cert) in parsed
                .handshake()
                .certs
                .iter()
                .zip(&connection.server_cert_data.certs)
            {
                assert_eq!(parsed_cert.0, cert.0);
            }
            assert_eq!(
                parsed.handshake().sig.alg,
                connection.server_cert_data.sig.alg
            );
            assert_eq!(
                parsed.handshake().sig.sig,
                connection.server_cert_data.sig.sig
            );
            assert_eq!(
                parsed.handshake().binding,
                connection.server_cert_data.binding
            );
            assert_eq!(parsed.client_finished_vd(), &[0x11; 12]);
        }
    }

    #[test]
    fn connection_fixture_helpers_preserve_binding() {
        let connection = ConnectionFixture::tlsnotary(Transcript::new(b"a", b"b").length());
        let key = connection.server_ephemeral_key();
        let CertBinding::V1_2(binding) = &connection.server_cert_data.binding else {
            panic!("connection fixture is TLS 1.2");
        };
        assert_eq!(key, &binding.server_ephemeral_key);
        assert_eq!(connection.connection_info.version, TlsVersion::V1_2);
        assert_eq!(connection.connection_info.transcript_length.sent, 1);
        assert_eq!(connection.connection_info.transcript_length.received, 1);
    }
}
