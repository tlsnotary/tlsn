use ring::digest;
use tls_core::{
    msgs::{
        codec::Codec,
        handshake::HandshakeMessagePayload,
        message::{Message, MessagePayload},
    },
    suites::HashAlgorithm,
};

/// Early stage buffering of handshake payloads.
///
/// Before we know the hash algorithm to use to verify the handshake, we just buffer the messages.
/// During the handshake, we may restart the transcript due to a HelloRetryRequest, reverting
/// from the `HandshakeHash` to a `HandshakeHashBuffer` again.
pub(crate) struct HandshakeHashBuffer {
    buffer: Vec<u8>,
    client_auth_enabled: bool,
}

fn map_algorithm(algorithm: &'static HashAlgorithm) -> &'static digest::Algorithm {
    match algorithm {
        HashAlgorithm::SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::SHA256 => &digest::SHA256,
        HashAlgorithm::SHA384 => &digest::SHA384,
        HashAlgorithm::SHA512 => &digest::SHA512,
        HashAlgorithm::SHA512_256 => &digest::SHA512_256,
    }
}

impl HandshakeHashBuffer {
    pub(crate) fn new() -> Self {
        Self {
            buffer: Vec::new(),
            client_auth_enabled: false,
        }
    }

    /// We might be doing client auth, so need to keep a full
    /// log of the handshake.
    pub(crate) fn set_client_auth_enabled(&mut self) {
        self.client_auth_enabled = true;
    }

    /// Hash/buffer a handshake message.
    pub(crate) fn add_message(&mut self, m: &Message) {
        if let MessagePayload::Handshake(hs) = &m.payload {
            self.buffer.extend_from_slice(&hs.get_encoding());
        }
    }

    /// Hash or buffer a byte slice.
    #[cfg(test)]
    fn update_raw(&mut self, buf: &[u8]) {
        self.buffer.extend_from_slice(buf);
    }

    /// We now know what hash function the verify_data will use.
    pub(crate) fn start_hash(self, alg: &'static HashAlgorithm) -> HandshakeHash {
        let mut ctx = digest::Context::new(map_algorithm(alg));
        ctx.update(&self.buffer);
        let client_auth = self.client_auth_enabled.then(|| self.buffer.clone());
        HandshakeHash {
            ctx,
            client_auth,
            transcript: self.buffer,
        }
    }
}

/// This deals with keeping a running hash of the handshake
/// payloads.  This is computed by buffering initially.  Once
/// we know what hash function we need to use we switch to
/// incremental hashing.
///
/// For client auth, we also need to buffer all the messages.
/// This is disabled in cases where client auth is not possible.
pub(crate) struct HandshakeHash {
    /// None before we know what hash function we're using
    ctx: digest::Context,

    /// buffer for client-auth.
    client_auth: Option<Vec<u8>>,

    /// Raw encoded handshake messages hashed so far. Retained regardless of
    /// client auth so the TLS 1.2 server Finished transcript can be retrieved.
    transcript: Vec<u8>,
}

impl HandshakeHash {
    /// We decided not to do client auth after all, so discard
    /// the transcript.
    pub(crate) fn abandon_client_auth(&mut self) {
        self.client_auth = None;
    }

    /// Hash/buffer a handshake message.
    pub(crate) fn add_message(&mut self, m: &Message) -> &mut Self {
        if let MessagePayload::Handshake(hs) = &m.payload {
            let buf = hs.get_encoding();
            self.update_raw(&buf);
        }
        self
    }

    /// Hash or buffer a byte slice.
    fn update_raw(&mut self, buf: &[u8]) -> &mut Self {
        self.ctx.update(buf);
        self.transcript.extend_from_slice(buf);

        if let Some(buffer) = &mut self.client_auth {
            buffer.extend_from_slice(buf);
        }

        self
    }

    pub(crate) fn into_hrr_buffer(self) -> HandshakeHashBuffer {
        let old_hash = self.ctx.finish();
        let old_handshake_hash_msg =
            HandshakeMessagePayload::build_handshake_hash(old_hash.as_ref());

        HandshakeHashBuffer {
            client_auth_enabled: self.client_auth.is_some(),
            buffer: old_handshake_hash_msg.get_encoding(),
        }
    }

    /// Get the current hash value.
    pub(crate) fn get_current_hash(&self) -> digest::Digest {
        self.ctx.clone().finish()
    }

    /// Takes this object's buffer containing all handshake messages
    /// so far.  This method only works once; it resets the buffer
    /// to empty.
    pub(crate) fn take_handshake_buf(&mut self) -> Option<Vec<u8>> {
        self.client_auth.take()
    }

    /// Takes the raw handshake transcript hashed so far, leaving it empty.
    pub(crate) fn take_transcript(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.transcript)
    }
}

#[cfg(test)]
mod test {
    use super::HandshakeHashBuffer;
    use tls_core::suites::HashAlgorithm;

    #[test]
    fn hashes_correctly() {
        let mut hhb = HandshakeHashBuffer::new();
        hhb.update_raw(b"hello");
        assert_eq!(hhb.buffer.len(), 5);
        let mut hh = hhb.start_hash(&HashAlgorithm::SHA256);
        assert!(hh.client_auth.is_none());
        hh.update_raw(b"world");
        let h = hh.get_current_hash();
        let h = h.as_ref();
        assert_eq!(h[0], 0x93);
        assert_eq!(h[1], 0x6a);
        assert_eq!(h[2], 0x18);
        assert_eq!(h[3], 0x5c);
    }

    #[test]
    fn retains_raw_transcript_without_client_auth() {
        let mut hhb = HandshakeHashBuffer::new();
        hhb.update_raw(b"hello");
        let mut hh = hhb.start_hash(&HashAlgorithm::SHA256);
        assert!(hh.client_auth.is_none());
        hh.update_raw(b"world");
        assert_eq!(hh.take_transcript(), b"helloworld".to_vec());
        assert!(hh.take_transcript().is_empty());
    }

    #[test]
    fn buffers_correctly() {
        let mut hhb = HandshakeHashBuffer::new();
        hhb.set_client_auth_enabled();
        hhb.update_raw(b"hello");
        assert_eq!(hhb.buffer.len(), 5);
        let mut hh = hhb.start_hash(&HashAlgorithm::SHA256);
        assert_eq!(hh.client_auth.as_ref().map(|buf| buf.len()), Some(5));
        hh.update_raw(b"world");
        assert_eq!(hh.client_auth.as_ref().map(|buf| buf.len()), Some(10));
        let h = hh.get_current_hash();
        let h = h.as_ref();
        assert_eq!(h[0], 0x93);
        assert_eq!(h[1], 0x6a);
        assert_eq!(h[2], 0x18);
        assert_eq!(h[3], 0x5c);
        let buf = hh.take_handshake_buf();
        assert_eq!(Some(b"helloworld".to_vec()), buf);
    }

    #[test]
    fn abandon() {
        let mut hhb = HandshakeHashBuffer::new();
        hhb.set_client_auth_enabled();
        hhb.update_raw(b"hello");
        assert_eq!(hhb.buffer.len(), 5);
        let mut hh = hhb.start_hash(&HashAlgorithm::SHA256);
        assert_eq!(hh.client_auth.as_ref().map(|buf| buf.len()), Some(5));
        hh.abandon_client_auth();
        assert_eq!(hh.client_auth, None);
        hh.update_raw(b"world");
        assert_eq!(hh.client_auth, None);
        let h = hh.get_current_hash();
        let h = h.as_ref();
        assert_eq!(h[0], 0x93);
        assert_eq!(h[1], 0x6a);
        assert_eq!(h[2], 0x18);
        assert_eq!(h[3], 0x5c);
    }

    #[test]
    fn transcript_retained_with_and_after_abandoned_client_auth() {
        let mut hhb = HandshakeHashBuffer::new();
        hhb.set_client_auth_enabled();
        hhb.update_raw(b"hello");
        let mut hh = hhb.start_hash(&HashAlgorithm::SHA256);
        hh.update_raw(b"world");

        // Taking the client-auth buffer must not consume the full transcript.
        assert_eq!(hh.take_handshake_buf(), Some(b"helloworld".to_vec()));
        assert_eq!(hh.take_transcript(), b"helloworld".to_vec());
        assert!(hh.take_transcript().is_empty());

        hh.update_raw(b"again");
        hh.abandon_client_auth();
        hh.update_raw(b"done");
        assert!(hh.client_auth.is_none());
        assert_eq!(hh.take_transcript(), b"againdone".to_vec());
    }

    #[test]
    fn start_hash_discards_initial_buffer_for_transcript_taking() {
        let mut hhb = HandshakeHashBuffer::new();
        hhb.update_raw(b"prefix");
        let mut hh = hhb.start_hash(&HashAlgorithm::SHA256);
        hh.update_raw(b"suffix");
        assert_eq!(hh.take_transcript(), b"prefixsuffix".to_vec());
        assert!(hh.take_handshake_buf().is_none());
    }
}
