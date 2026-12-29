use rand::{RngExt, SeedableRng, rngs::StdRng};
use rangeset::set::RangeSet;
use ring::{
    rand::SystemRandom,
    signature::{RSA_PSS_SHA256, RsaKeyPair},
};
use tls_core::{
    key::Certificate,
    msgs::{
        base::Payload,
        codec::Codec,
        enums::{
            CipherSuite, Compression, ContentType, HandshakeType, ProtocolVersion, SignatureScheme,
        },
        handshake::{
            CertificateEntry, CertificatePayloadTLS13, ClientExtension, ClientHelloPayload,
            DigitallySignedStruct, EncryptedExtensions, HandshakeMessagePayload, HandshakePayload,
            KeyShareEntry, Random, ServerExtension, ServerHelloPayload, SessionID,
        },
    },
};
use tlsn_attestation::{
    Attestation, AttestationConfig, CryptoProvider,
    connection::FlightCommitment,
    presentation::{PresentationError, PresentationOutput},
    request::{Request, RequestConfig},
    signing::SignatureAlgId,
};
use tlsn_core::{
    connection::{
        CertBinding, CertBindingV1_3, ConnectionInfo, HandshakeData, ServerName, ServerSignature,
        SignatureAlgorithm, SignatureScheme13, TlsVersion,
    },
    fixtures::{ConnectionFixture, tls12_handshake_transcript_fixture},
    hash::{Blake3, Blinder, HashAlgId},
    tls13::Tls13KeyExchangeBinding,
    transcript::{
        Direction, ServerFinishedTranscriptHash, Transcript, TranscriptCommitment,
        TranscriptSecret, finished_key,
        hash::{PlaintextHash, PlaintextHashSecret, hash_plaintext},
        seal_record_inner, tls13_flight_commitment, traffic_keys, verify_data,
    },
    webpki::{CertificateDer, RootCertStore, ServerCertVerifier},
};
use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_CERT_DER, SERVER_DOMAIN, SERVER_KEY_DER};

/// Tests that the attestation protocol and verification work end-to-end
#[test]
fn test_api() {
    let mut rng = StdRng::seed_from_u64(0);
    let mut provider = CryptoProvider::default();

    // Configure signer for Notary
    provider.signer.set_secp256k1(&[42u8; 32]).unwrap();

    let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
    let (sent_len, recv_len) = transcript.len();

    // At the end of the TLS connection the Prover holds the:
    let connection = ConnectionFixture::tlsnotary(transcript.length());
    let handshake_transcript = tls12_handshake_transcript_fixture(&connection);
    let server_finished_transcript_hash = handshake_transcript.server_finished_hash();
    let ConnectionFixture {
        server_name,
        connection_info,
        server_cert_data,
    } = connection;

    let cert_binding = server_cert_data.binding.clone();

    // Create hash commitments
    let hasher = Blake3::default();
    let sent_blinder: Blinder = rng.random();
    let recv_blinder: Blinder = rng.random();

    let sent_idx = RangeSet::from(0..sent_len);
    let recv_idx = RangeSet::from(0..recv_len);

    let sent_hash_commitment = PlaintextHash {
        direction: Direction::Sent,
        idx: sent_idx.clone(),
        hash: hash_plaintext(&hasher, transcript.sent(), &sent_blinder),
    };

    let recv_hash_commitment = PlaintextHash {
        direction: Direction::Received,
        idx: recv_idx.clone(),
        hash: hash_plaintext(&hasher, transcript.received(), &recv_blinder),
    };

    let sent_hash_secret = PlaintextHashSecret {
        direction: Direction::Sent,
        idx: sent_idx,
        alg: HashAlgId::BLAKE3,
        blinder: sent_blinder,
    };

    let recv_hash_secret = PlaintextHashSecret {
        direction: Direction::Received,
        idx: recv_idx,
        alg: HashAlgId::BLAKE3,
        blinder: recv_blinder,
    };

    let request_config = RequestConfig::default();
    let mut request_builder = Request::builder(&request_config);

    request_builder
        .server_name(server_name.clone())
        .handshake_data(server_cert_data)
        .handshake_transcript(handshake_transcript)
        .transcript(transcript)
        .transcript_commitments(
            vec![
                TranscriptSecret::Hash(sent_hash_secret),
                TranscriptSecret::Hash(recv_hash_secret),
            ],
            vec![
                TranscriptCommitment::Hash(sent_hash_commitment.clone()),
                TranscriptCommitment::Hash(recv_hash_commitment.clone()),
            ],
        );

    let (request, secrets) = request_builder.build(&provider).unwrap();

    let attestation_config = AttestationConfig::builder()
        .supported_signature_algs([SignatureAlgId::SECP256K1])
        .build()
        .unwrap();

    // Notary signs an attestation according to their view of the connection.
    let mut attestation_builder = Attestation::builder(&attestation_config)
        .accept_request(request.clone())
        .unwrap();

    attestation_builder
        // Notary's view of the connection
        .connection_info(connection_info.clone())
        // Certificate binding Notary observed during the handshake
        .cert_binding(cert_binding)
        .unwrap()
        .server_finished_transcript_hash(server_finished_transcript_hash)
        .transcript_commitments(vec![
            TranscriptCommitment::Hash(sent_hash_commitment),
            TranscriptCommitment::Hash(recv_hash_commitment),
        ]);

    let attestation = attestation_builder.build(&provider).unwrap();

    // Prover validates the attestation is consistent with its request.
    request.validate(&attestation, &provider).unwrap();

    let mut transcript_proof_builder = secrets.transcript_proof_builder();

    transcript_proof_builder
        .reveal(&(0..sent_len), Direction::Sent)
        .unwrap();
    transcript_proof_builder
        .reveal(&(0..recv_len), Direction::Received)
        .unwrap();

    let transcript_proof = transcript_proof_builder.build().unwrap();

    let mut builder = attestation.presentation_builder(&provider);

    builder.identity_proof(secrets.identity_proof());
    builder.transcript_proof(transcript_proof);

    let presentation = builder.build().unwrap();

    // Verifier verifies the presentation.
    let PresentationOutput {
        server_name: presented_server_name,
        connection_info: presented_connection_info,
        transcript: presented_transcript,
        ..
    } = presentation.verify(&provider).unwrap();

    assert_eq!(presented_server_name, server_name);
    assert_eq!(presented_connection_info, connection_info);

    let presented_transcript = presented_transcript.unwrap();

    assert_eq!(
        presented_transcript
            .sent_unsafe(presented_transcript.len_sent())
            .unwrap(),
        secrets.transcript().sent()
    );
    assert_eq!(
        presented_transcript
            .received_unsafe(presented_transcript.len_received())
            .unwrap(),
        secrets.transcript().received()
    );
}

#[test]
fn test_tls12_request_requires_handshake_transcript() {
    let provider = CryptoProvider::default();
    let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
    let ConnectionFixture {
        server_name,
        server_cert_data,
        ..
    } = ConnectionFixture::tlsnotary(transcript.length());

    let config = RequestConfig::default();
    let mut builder = Request::builder(&config);
    builder
        .server_name(server_name)
        .handshake_data(server_cert_data)
        .transcript(transcript);

    assert!(builder.build(&provider).is_err());
}

/// UNIX time within the fixture certificate's validity window
/// (`test-server.io`, valid Aug 2024 – Aug 2124).
const V1_3_TIME: u64 = 1_750_000_000;

/// Crypto provider trusting the fixture CA, with a notary signing key.
fn v1_3_provider() -> CryptoProvider {
    let mut provider = CryptoProvider::default();
    provider.signer.set_secp256k1(&[42u8; 32]).unwrap();
    provider.cert = ServerCertVerifier::new(&RootCertStore {
        roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
    })
    .unwrap();
    provider
}

fn wire_record(typ: ContentType, body: &[u8]) -> Vec<u8> {
    let mut out = vec![
        typ.get_u8(),
        0x03,
        0x03,
        (body.len() >> 8) as u8,
        (body.len() & 0xff) as u8,
    ];
    out.extend_from_slice(body);
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .try_into()
        .unwrap()
}

struct Tls13Fixture {
    handshake_data: HandshakeData,
    sent: Vec<u8>,
    server_hello: Vec<u8>,
    flight: Vec<Vec<u8>>,
    c_hs: [u8; 32],
    s_hs: [u8; 32],
    sh_hash: [u8; 32],
    sf_hash: [u8; 32],
    flight_commitment: [u8; 32],
}

/// Builds a complete synthetic TLS 1.3 handshake wire transcript with valid
/// Finished MACs and CertificateVerify signature.
fn tls13_handshake_fixture() -> Tls13Fixture {
    let c_hs = [0x44; 32];
    let s_hs = [0x55; 32];

    let client_hello = HandshakeMessagePayload {
        typ: HandshakeType::ClientHello,
        payload: HandshakePayload::ClientHello(ClientHelloPayload {
            client_version: ProtocolVersion::TLSv1_2,
            random: Random([0x11; 32]),
            session_id: SessionID::empty(),
            cipher_suites: vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
            compression_methods: vec![Compression::Null],
            extensions: vec![
                ClientExtension::SupportedVersions(vec![ProtocolVersion::TLSv1_3]),
                ClientExtension::KeyShare(vec![KeyShareEntry::new(
                    tls_core::msgs::enums::NamedGroup::secp256r1,
                    &[0x04; 65],
                )]),
            ],
        }),
    };
    let server_hello = HandshakeMessagePayload {
        typ: HandshakeType::ServerHello,
        payload: HandshakePayload::ServerHello(ServerHelloPayload {
            legacy_version: ProtocolVersion::TLSv1_2,
            random: Random([0x22; 32]),
            session_id: SessionID::empty(),
            cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            compression_method: Compression::Null,
            extensions: vec![
                ServerExtension::SupportedVersions(ProtocolVersion::TLSv1_3),
                ServerExtension::KeyShare(tls_core::msgs::handshake::KeyShareEntry::new(
                    tls_core::msgs::enums::NamedGroup::secp256r1,
                    &[0x04; 65],
                )),
            ],
        }),
    };
    let encrypted_extensions = HandshakeMessagePayload {
        typ: HandshakeType::EncryptedExtensions,
        payload: HandshakePayload::EncryptedExtensions(EncryptedExtensions::default()),
    };
    let certificate = HandshakeMessagePayload {
        typ: HandshakeType::Certificate,
        payload: HandshakePayload::CertificateTLS13(CertificatePayloadTLS13::new(vec![
            CertificateEntry::new(Certificate(SERVER_CERT_DER.to_vec())),
        ])),
    };

    let ch_bytes = client_hello.get_encoding();
    let sh_bytes = server_hello.get_encoding();
    let ee_bytes = encrypted_extensions.get_encoding();
    let cert_bytes = certificate.get_encoding();

    let mut before_cv = Vec::new();
    before_cv.extend_from_slice(&ch_bytes);
    before_cv.extend_from_slice(&sh_bytes);
    before_cv.extend_from_slice(&ee_bytes);
    before_cv.extend_from_slice(&cert_bytes);
    let cv_transcript_hash = sha256(&before_cv);

    let key_pair = RsaKeyPair::from_pkcs8(SERVER_KEY_DER).unwrap();
    let rng = SystemRandom::new();
    let mut message = Vec::with_capacity(64 + 33 + 1 + 32);
    message.extend_from_slice(&[0x20; 64]);
    message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    message.push(0x00);
    message.extend_from_slice(&cv_transcript_hash);
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PSS_SHA256, &rng, &message, &mut sig)
        .unwrap();

    let certificate_verify = HandshakeMessagePayload {
        typ: HandshakeType::CertificateVerify,
        payload: HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
            SignatureScheme::RSA_PSS_SHA256,
            sig.clone(),
        )),
    };
    let cv_bytes = certificate_verify.get_encoding();

    let mut server_before_finished = before_cv.clone();
    server_before_finished.extend_from_slice(&cv_bytes);
    let server_finished_vd = verify_data(&finished_key(&s_hs), &sha256(&server_before_finished));
    let server_finished = HandshakeMessagePayload {
        typ: HandshakeType::Finished,
        payload: HandshakePayload::Finished(Payload::new(server_finished_vd.to_vec())),
    };
    let server_finished_bytes = server_finished.get_encoding();

    let mut server_flight_plaintext = Vec::new();
    server_flight_plaintext.extend_from_slice(&ee_bytes);
    server_flight_plaintext.extend_from_slice(&cert_bytes);
    server_flight_plaintext.extend_from_slice(&cv_bytes);
    server_flight_plaintext.extend_from_slice(&server_finished_bytes);

    let (s_key, s_iv) = traffic_keys(&s_hs);
    let mut server_inner = server_flight_plaintext.clone();
    server_inner.push(0x16);
    let server_flight_body = seal_record_inner(&s_key, &s_iv, 0, &server_inner);
    let server_flight_record = wire_record(ContentType::ApplicationData, &server_flight_body);
    let flight = vec![server_flight_record];

    let mut canonical_bytes = Vec::new();
    canonical_bytes.extend_from_slice(&ch_bytes);
    canonical_bytes.extend_from_slice(&sh_bytes);
    canonical_bytes.extend_from_slice(&server_flight_plaintext);
    let sf_hash = sha256(&canonical_bytes);

    let client_finished_vd = verify_data(&finished_key(&c_hs), &sf_hash);
    let client_finished = HandshakeMessagePayload {
        typ: HandshakeType::Finished,
        payload: HandshakePayload::Finished(Payload::new(client_finished_vd.to_vec())),
    };
    let client_finished_bytes = client_finished.get_encoding();
    let (c_key, c_iv) = traffic_keys(&c_hs);
    let mut client_inner = client_finished_bytes.clone();
    client_inner.push(0x16);
    let client_finished_body = seal_record_inner(&c_key, &c_iv, 0, &client_inner);
    let client_finished_record = wire_record(ContentType::ApplicationData, &client_finished_body);

    let ch_record = wire_record(ContentType::Handshake, &ch_bytes);
    let sh_record = wire_record(ContentType::Handshake, &sh_bytes);
    let mut sent = ch_record;
    sent.extend_from_slice(&client_finished_record);

    let sh_hash = sha256(&[ch_bytes.as_slice(), sh_bytes.as_slice()].concat());
    let flight_commitment = tls13_flight_commitment(&flight);

    let binding = CertBinding::V1_3(CertBindingV1_3 {
        cv_transcript_hash,
        sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
    });
    let handshake_data = HandshakeData {
        certs: vec![CertificateDer(SERVER_CERT_DER.to_vec())],
        sig: ServerSignature {
            alg: SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            sig,
        },
        binding,
    };

    Tls13Fixture {
        handshake_data,
        sent,
        server_hello: sh_record,
        flight,
        c_hs,
        s_hs,
        sh_hash,
        sf_hash,
        flight_commitment,
    }
}

fn run_v1_3_at(
    fixture: Tls13Fixture,
    time: u64,
    c_hs: [u8; 32],
    s_hs: [u8; 32],
    server_cert_data: HandshakeData,
) -> Result<PresentationOutput, PresentationError> {
    let key_exchange_binding =
        Tls13KeyExchangeBinding::from_raw(&fixture.sent, &fixture.server_hello).unwrap();
    run_v1_3_with_binding(
        fixture,
        time,
        c_hs,
        s_hs,
        server_cert_data,
        key_exchange_binding,
    )
}

fn run_v1_3_with_binding(
    fixture: Tls13Fixture,
    time: u64,
    c_hs: [u8; 32],
    s_hs: [u8; 32],
    server_cert_data: HandshakeData,
    key_exchange_binding: Tls13KeyExchangeBinding,
) -> Result<PresentationOutput, PresentationError> {
    let mut rng = StdRng::seed_from_u64(0);
    let provider = v1_3_provider();

    let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
    let (sent_len, recv_len) = transcript.len();
    let transcript_length = transcript.length();

    let server_name = ServerName::Dns(SERVER_DOMAIN.try_into().unwrap());

    let hasher = Blake3::default();
    let sent_blinder: Blinder = rng.random();
    let recv_blinder: Blinder = rng.random();
    let sent_idx = RangeSet::from(0..sent_len);
    let recv_idx = RangeSet::from(0..recv_len);
    let sent_hash_commitment = PlaintextHash {
        direction: Direction::Sent,
        idx: sent_idx.clone(),
        hash: hash_plaintext(&hasher, transcript.sent(), &sent_blinder),
    };
    let recv_hash_commitment = PlaintextHash {
        direction: Direction::Received,
        idx: recv_idx.clone(),
        hash: hash_plaintext(&hasher, transcript.received(), &recv_blinder),
    };
    let sent_hash_secret = PlaintextHashSecret {
        direction: Direction::Sent,
        idx: sent_idx,
        alg: HashAlgId::BLAKE3,
        blinder: sent_blinder,
    };
    let recv_hash_secret = PlaintextHashSecret {
        direction: Direction::Received,
        idx: recv_idx,
        alg: HashAlgId::BLAKE3,
        blinder: recv_blinder,
    };

    let request_config = RequestConfig::default();
    let mut request_builder = Request::builder(&request_config);
    request_builder
        .server_name(server_name.clone())
        .handshake_data(server_cert_data)
        .tls13_handshake_raw(
            fixture.sent.clone(),
            fixture.server_hello.clone(),
            fixture.flight.clone(),
        )
        .tls13_handshake_traffic_secrets(c_hs, s_hs)
        .server_hello_transcript_hash(fixture.sh_hash)
        .server_finished_transcript_hash(ServerFinishedTranscriptHash::new(fixture.sf_hash))
        .tls13_key_exchange_binding(key_exchange_binding.clone())
        .transcript(transcript)
        .transcript_commitments(
            vec![
                TranscriptSecret::Hash(sent_hash_secret),
                TranscriptSecret::Hash(recv_hash_secret),
            ],
            vec![
                TranscriptCommitment::Hash(sent_hash_commitment.clone()),
                TranscriptCommitment::Hash(recv_hash_commitment.clone()),
            ],
        );

    let (request, secrets) = request_builder.build(&provider).unwrap();

    let attestation_config = AttestationConfig::builder()
        .supported_signature_algs([SignatureAlgId::SECP256K1])
        .build()
        .unwrap();

    let mut attestation_builder = Attestation::builder(&attestation_config)
        .accept_request(request.clone())
        .unwrap();
    attestation_builder
        .connection_info(ConnectionInfo {
            time,
            version: TlsVersion::V1_3,
            transcript_length,
        })
        .server_hello_transcript_hash(fixture.sh_hash)
        .unwrap()
        .server_finished_transcript_hash(ServerFinishedTranscriptHash::new(fixture.sf_hash))
        .tls13_handshake_traffic_secrets(c_hs, s_hs)
        .unwrap()
        .flight_commitment(FlightCommitment::new(fixture.flight_commitment))
        .unwrap()
        .key_exchange_binding(key_exchange_binding)
        .unwrap()
        .transcript_commitments(vec![
            TranscriptCommitment::Hash(sent_hash_commitment),
            TranscriptCommitment::Hash(recv_hash_commitment),
        ]);

    let attestation = attestation_builder.build(&provider).unwrap();
    request.validate(&attestation, &provider).unwrap();

    let mut transcript_proof_builder = secrets.transcript_proof_builder();
    transcript_proof_builder
        .reveal(&(0..sent_len), Direction::Sent)
        .unwrap();
    transcript_proof_builder
        .reveal(&(0..recv_len), Direction::Received)
        .unwrap();
    let transcript_proof = transcript_proof_builder.build().unwrap();

    let mut presentation_builder = attestation.presentation_builder(&provider);
    presentation_builder.identity_proof(secrets.identity_proof());
    presentation_builder.transcript_proof(transcript_proof);
    let presentation = presentation_builder.build().unwrap();

    presentation.verify(&provider)
}

fn run_v1_3_at_default_time(
    fixture: Tls13Fixture,
) -> Result<PresentationOutput, PresentationError> {
    let c_hs = fixture.c_hs;
    let s_hs = fixture.s_hs;
    let server_cert_data = fixture.handshake_data.clone();
    run_v1_3_at(fixture, V1_3_TIME, c_hs, s_hs, server_cert_data)
}

/// Hidden-flight TLS 1.3 attestation: the Notary attests the handshake anchors
/// and traffic secrets without seeing the server identity; the presentation
/// verifier decrypts/verifies the disclosed handshake and authenticates the
/// server.
#[test]
fn test_api_v1_3_hidden_flight() {
    let PresentationOutput {
        server_name,
        connection_info,
        transcript,
        ..
    } = run_v1_3_at_default_time(tls13_handshake_fixture()).unwrap();

    assert_eq!(
        server_name,
        ServerName::Dns(SERVER_DOMAIN.try_into().unwrap())
    );
    assert_eq!(connection_info.version, TlsVersion::V1_3);
    let transcript = transcript.unwrap();
    assert_eq!(
        transcript.sent_unsafe(GET_WITH_HEADER.len()).unwrap(),
        GET_WITH_HEADER
    );
    assert_eq!(transcript.received_unsafe(OK_JSON.len()).unwrap(), OK_JSON);
}

#[test]
fn test_api_v1_3_tampered_handshake_secret() {
    let fixture = tls13_handshake_fixture();
    let mut bad_c_hs = fixture.c_hs;
    bad_c_hs[0] ^= 0xff;
    let s_hs = fixture.s_hs;
    let handshake_data = fixture.handshake_data.clone();
    assert!(run_v1_3_at(fixture, V1_3_TIME, bad_c_hs, s_hs, handshake_data).is_err());
}

#[test]
fn test_api_v1_3_tampered_signature() {
    let fixture = tls13_handshake_fixture();
    let mut handshake_data = fixture.handshake_data.clone();
    handshake_data.sig.sig[0] ^= 0xff;
    let c_hs = fixture.c_hs;
    let s_hs = fixture.s_hs;
    assert!(run_v1_3_at(fixture, V1_3_TIME, c_hs, s_hs, handshake_data).is_err());
}

#[test]
fn test_api_v1_3_mismatched_key_exchange_binding_is_rejected() {
    let fixture = tls13_handshake_fixture();
    let binding = Tls13KeyExchangeBinding::from_raw(&fixture.sent, &fixture.server_hello).unwrap();
    let wrong_key =
        tls_core::key::PublicKey::new(tls_core::msgs::enums::NamedGroup::secp256r1, &[0x05; 65]);
    let wrong_binding = Tls13KeyExchangeBinding::new(
        binding.server_hello_random(),
        wrong_key,
        binding.joint_client_key().clone(),
    );
    let c_hs = fixture.c_hs;
    let s_hs = fixture.s_hs;
    let handshake_data = fixture.handshake_data.clone();
    let err = run_v1_3_with_binding(
        fixture,
        V1_3_TIME,
        c_hs,
        s_hs,
        handshake_data,
        wrong_binding,
    )
    .unwrap_err();
    assert!(err.to_string().contains("ServerHello"));
}

#[test]
fn test_api_v1_3_outside_certificate_validity() {
    let fixture = tls13_handshake_fixture();
    let c_hs = fixture.c_hs;
    let s_hs = fixture.s_hs;
    let handshake_data = fixture.handshake_data.clone();
    assert!(run_v1_3_at(fixture, 0, c_hs, s_hs, handshake_data).is_err());
}

#[test]
fn test_api_v1_2_missing_identity_proof_is_rejected() {
    let mut provider = CryptoProvider::default();
    provider.signer.set_secp256k1(&[42u8; 32]).unwrap();
    let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
    let connection = ConnectionFixture::tlsnotary(transcript.length());
    let handshake_transcript = tls12_handshake_transcript_fixture(&connection);
    let hash = handshake_transcript.server_finished_hash();
    let ConnectionFixture {
        server_name,
        connection_info,
        server_cert_data,
    } = connection;

    let request_config = RequestConfig::default();
    let mut request_builder = Request::builder(&request_config);
    request_builder
        .server_name(server_name)
        .handshake_data(server_cert_data.clone())
        .handshake_transcript(handshake_transcript)
        .transcript(transcript);
    let (request, _secrets) = request_builder.build(&provider).unwrap();

    let config = AttestationConfig::builder()
        .supported_signature_algs([SignatureAlgId::SECP256K1])
        .build()
        .unwrap();
    let mut builder = Attestation::builder(&config)
        .accept_request(request)
        .unwrap();
    builder
        .connection_info(connection_info)
        .cert_binding(server_cert_data.binding)
        .unwrap()
        .server_finished_transcript_hash(hash);
    let attestation = builder.build(&provider).unwrap();

    let err = attestation
        .presentation_builder(&provider)
        .build()
        .unwrap_err();
    assert!(err.to_string().contains("missing server identity proof"));
}

#[test]
fn test_api_v1_2_mismatched_handshake_transcript_is_rejected() {
    let mut provider = CryptoProvider::default();
    provider.signer.set_secp256k1(&[42u8; 32]).unwrap();
    let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
    let connection = ConnectionFixture::tlsnotary(transcript.length());
    let other = ConnectionFixture::appliedzkp(transcript.length());
    // Intentional mismatch: identity is tlsnotary, attested transcript is
    // appliedzkp's (different certificate chain).
    let handshake_transcript = tls12_handshake_transcript_fixture(&other);
    let hash = handshake_transcript.server_finished_hash();
    let ConnectionFixture {
        server_name,
        connection_info,
        server_cert_data,
    } = connection;

    let request_config = RequestConfig::default();
    let mut request_builder = Request::builder(&request_config);
    request_builder
        .server_name(server_name)
        .handshake_data(server_cert_data.clone())
        .handshake_transcript(handshake_transcript)
        .transcript(transcript);
    let (request, secrets) = request_builder.build(&provider).unwrap();

    let config = AttestationConfig::builder()
        .supported_signature_algs([SignatureAlgId::SECP256K1])
        .build()
        .unwrap();
    let mut builder = Attestation::builder(&config)
        .accept_request(request)
        .unwrap();
    builder
        .connection_info(connection_info)
        .cert_binding(server_cert_data.binding)
        .unwrap()
        .server_finished_transcript_hash(hash);
    let attestation = builder.build(&provider).unwrap();

    let mut presentation_builder = attestation.presentation_builder(&provider);
    presentation_builder.identity_proof(secrets.identity_proof());
    let presentation = presentation_builder.build().unwrap();
    let err = presentation.verify(&provider).unwrap_err();
    assert!(err.to_string().contains("certificate chain"));
}

/// TLS 1.3 presentations must reveal the server identity.
#[test]
fn test_api_v1_3_requires_identity_proof() {
    let mut rng = StdRng::seed_from_u64(0);
    let provider = v1_3_provider();
    let fixture = tls13_handshake_fixture();
    let key_exchange_binding =
        Tls13KeyExchangeBinding::from_raw(&fixture.sent, &fixture.server_hello).unwrap();
    let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
    let (sent_len, recv_len) = transcript.len();
    let _ = rng.random::<u8>();

    let request_config = RequestConfig::default();
    let mut request_builder = Request::builder(&request_config);
    request_builder
        .server_name(ServerName::Dns(SERVER_DOMAIN.try_into().unwrap()))
        .handshake_data(fixture.handshake_data)
        .tls13_handshake_raw(fixture.sent, fixture.server_hello, fixture.flight)
        .tls13_handshake_traffic_secrets(fixture.c_hs, fixture.s_hs)
        .server_hello_transcript_hash(fixture.sh_hash)
        .server_finished_transcript_hash(ServerFinishedTranscriptHash::new(fixture.sf_hash))
        .tls13_key_exchange_binding(key_exchange_binding.clone())
        .transcript(transcript);
    let (request, secrets) = request_builder.build(&provider).unwrap();
    let attestation_config = AttestationConfig::builder()
        .supported_signature_algs([SignatureAlgId::SECP256K1])
        .build()
        .unwrap();
    let mut attestation_builder = Attestation::builder(&attestation_config)
        .accept_request(request)
        .unwrap();
    attestation_builder
        .connection_info(ConnectionInfo {
            time: V1_3_TIME,
            version: TlsVersion::V1_3,
            transcript_length: tlsn_core::connection::TranscriptLength {
                sent: sent_len as u32,
                received: recv_len as u32,
            },
        })
        .server_hello_transcript_hash(fixture.sh_hash)
        .unwrap()
        .server_finished_transcript_hash(ServerFinishedTranscriptHash::new(fixture.sf_hash))
        .tls13_handshake_traffic_secrets(fixture.c_hs, fixture.s_hs)
        .unwrap()
        .flight_commitment(FlightCommitment::new(fixture.flight_commitment))
        .unwrap()
        .key_exchange_binding(key_exchange_binding)
        .unwrap();
    let attestation = attestation_builder.build(&provider).unwrap();
    let _ = secrets;

    let err = attestation
        .presentation_builder(&provider)
        .build()
        .unwrap_err();
    assert!(err.to_string().contains("missing server identity proof"));
}
