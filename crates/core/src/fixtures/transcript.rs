//! Transcript fixtures for testing.

use aead::Payload as AeadPayload;
use aes_gcm::{Aes128Gcm, NewAead, aead::Aead};
#[allow(deprecated)]
use generic_array::GenericArray;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use tls_core::msgs::{
    base::Payload,
    codec::Codec,
    enums::{HandshakeType, ProtocolVersion},
    handshake::{HandshakeMessagePayload, HandshakePayload},
    message::{OpaqueMessage, PlainMessage},
};

use crate::{
    connection::TranscriptLength,
    fixtures::ConnectionFixture,
    transcript::{ContentType, Record, Tls12Transcript, TlsTranscript, TlsTranscriptBody},
};

/// The key used for encryption of the sent and received transcript.
pub const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// The iv used for encryption of the sent and received transcript.
pub const IV: [u8; 4] = [1, 3, 3, 7];

/// The record size in bytes.
pub const RECORD_SIZE: usize = 512;

/// Creates a transript fixture for testing.
pub fn transcript_fixture(sent: &[u8], recv: &[u8]) -> TlsTranscript {
    TranscriptGenerator::new(KEY, IV).generate(sent, recv)
}

struct TranscriptGenerator {
    key: [u8; 16],
    iv: [u8; 4],
}

impl TranscriptGenerator {
    fn new(key: [u8; 16], iv: [u8; 4]) -> Self {
        Self { key, iv }
    }

    fn generate(&self, sent: &[u8], recv: &[u8]) -> TlsTranscript {
        let mut rng = StdRng::from_seed([1; 32]);

        let transcript_len = TranscriptLength {
            sent: sent.len() as u32,
            received: recv.len() as u32,
        };
        let tlsn = ConnectionFixture::tlsnotary(transcript_len);

        let time = tlsn.connection_info.time;

        let cf_vd: [u8; 12] = rng.random();
        let sf_vd: [u8; 12] = rng.random();

        let client_finished = self.gen_finished_record(cf_vd);
        let server_finished = self.gen_finished_record(sf_vd);

        let mut sent = self.gen_app_records(sent);
        let mut recv = self.gen_app_records(recv);

        sent.insert(0, client_finished);
        recv.insert(0, server_finished);

        TlsTranscript {
            time,
            server_signature: Some(tlsn.server_cert_data.sig),
            server_cert_chain: Some(tlsn.server_cert_data.certs),
            client_sni: None,
            sent,
            recv,
            body: TlsTranscriptBody::Tls12(Tls12Transcript {
                certificate_binding: tlsn.server_cert_data.binding,
                cf_hash: None,
                session_hash: None,
                sf_hash: None,
                server_finished_transcript_hash: None,
            }),
        }
    }

    fn gen_app_records(&self, plaintext: &[u8]) -> Vec<Record> {
        (1_u64..)
            .zip(plaintext.chunks(RECORD_SIZE))
            .map(|(seq, msg)| self.gen_app_data(seq, msg))
            .collect()
    }

    fn gen_app_data(&self, seq: u64, plaintext: &[u8]) -> Record {
        assert!(
            plaintext.len() <= 1 << 14,
            "plaintext len per record must be smaller than 2^14 bytes"
        );

        let explicit_nonce: [u8; 8] = seq.to_be_bytes();
        let msg = PlainMessage {
            typ: ContentType::ApplicationData.into(),
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(plaintext),
        };
        let opaque = aes_gcm_encrypt(self.key, self.iv, seq, explicit_nonce, &msg);

        let mut payload = opaque.payload.0;
        let mut ciphertext = payload.split_off(8);
        let tag = ciphertext.split_off(ciphertext.len() - 16);

        Record::tls12(
            seq,
            ContentType::ApplicationData,
            Some(plaintext.to_vec()),
            explicit_nonce.to_vec(),
            ciphertext,
            Some(tag),
        )
    }

    fn gen_finished_record(&self, vd: [u8; 12]) -> Record {
        let seq = 0_u64;
        let explicit_nonce = seq.to_be_bytes();

        let mut plaintext = Vec::new();

        let payload = Payload(vd.to_vec());
        let hs_payload = HandshakePayload::Finished(payload);
        let handshake_message = HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: hs_payload,
        };
        handshake_message.encode(&mut plaintext);

        let msg = PlainMessage {
            typ: ContentType::Handshake.into(),
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(plaintext.clone()),
        };

        let opaque = aes_gcm_encrypt(self.key, self.iv, seq, explicit_nonce, &msg);
        let mut payload = opaque.payload.0;
        let mut ciphertext = payload.split_off(8);
        let tag = ciphertext.split_off(ciphertext.len() - 16);

        Record::tls12(
            0,
            ContentType::Handshake,
            Some(plaintext),
            explicit_nonce.to_vec(),
            ciphertext,
            Some(tag),
        )
    }
}

fn aes_gcm_encrypt(
    key: [u8; 16],
    iv: [u8; 4],
    seq: u64,
    explicit_nonce: [u8; 8],
    msg: &PlainMessage,
) -> OpaqueMessage {
    let mut aad = [0u8; 13];

    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = msg.typ.get_u8();
    aad[9..11].copy_from_slice(&msg.version.get_u16().to_be_bytes());
    aad[11..13].copy_from_slice(&(msg.payload.0.len() as u16).to_be_bytes());
    let payload = AeadPayload {
        msg: &msg.payload.0,
        aad: &aad,
    };

    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&iv);
    nonce[4..].copy_from_slice(&explicit_nonce);
    #[allow(deprecated)]
    let nonce = GenericArray::from_slice(&nonce);
    let cipher = Aes128Gcm::new_from_slice(&key).unwrap();

    // ciphertext will have the MAC appended
    let ciphertext = cipher.encrypt(nonce, payload).unwrap();

    // prepend the explicit nonce
    let mut nonce_ct_mac = vec![0u8; 0];
    nonce_ct_mac.extend(explicit_nonce.iter());
    nonce_ct_mac.extend(ciphertext.iter());

    OpaqueMessage {
        typ: msg.typ,
        version: msg.version,
        payload: Payload::new(nonce_ct_mac),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::CertBinding;

    #[test]
    fn transcript_fixture_contains_finished_and_app_records() {
        let sent = vec![b'a'; RECORD_SIZE + 1];
        let recv = vec![b'b'; 2];
        let transcript = transcript_fixture(&sent, &recv);

        assert_eq!(transcript.version(), crate::connection::TlsVersion::V1_2);
        assert_eq!(transcript.sent().len(), 3);
        assert_eq!(transcript.recv().len(), 2);
        assert_eq!(transcript.sent()[0].typ, ContentType::Handshake);
        assert_eq!(transcript.recv()[0].typ, ContentType::Handshake);
        assert_eq!(transcript.sent()[1].typ, ContentType::ApplicationData);
        assert_eq!(transcript.sent()[2].typ, ContentType::ApplicationData);
        assert_eq!(transcript.recv()[1].typ, ContentType::ApplicationData);
        assert_eq!(transcript.recv()[0].seq, 0);
        assert!(matches!(
            transcript.certificate_binding(),
            CertBinding::V1_2(_)
        ));

        let plain = transcript.to_transcript().unwrap();
        assert_eq!(plain.sent(), sent.as_slice());
        assert_eq!(plain.received(), recv.as_slice());
    }

    #[test]
    fn transcript_fixture_handles_empty_directions() {
        let transcript = transcript_fixture(b"", b"");
        assert_eq!(transcript.sent().len(), 1);
        assert_eq!(transcript.recv().len(), 1);
        let plain = transcript.to_transcript().unwrap();
        assert!(plain.sent().is_empty());
        assert!(plain.received().is_empty());
    }
}
