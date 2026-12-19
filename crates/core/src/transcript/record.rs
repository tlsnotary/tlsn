//! A TLS record.

use crate::{connection::TlsVersion, transcript::ContentType};

/// A TLS record.
#[derive(Clone)]
pub struct Record {
    /// Sequence number.
    pub seq: u64,
    /// Content type.
    pub typ: ContentType,
    /// Plaintext, if known.
    pub plaintext: Option<Vec<u8>>,
    /// Ciphertext.
    pub ciphertext: Vec<u8>,
    /// Authentication tag, if known to this party.
    pub tag: Option<Vec<u8>>,
    /// Version-specific fields.
    pub body: RecordBody,
}

opaque_debug::implement!(Record);

impl Record {
    /// Creates a TLS 1.2 record.
    ///
    /// The explicit nonce is carried on the wire and must be provided.
    pub fn tls12(
        seq: u64,
        typ: ContentType,
        plaintext: Option<Vec<u8>>,
        explicit_nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        tag: Option<Vec<u8>>,
    ) -> Self {
        Self {
            seq,
            typ,
            plaintext,
            ciphertext,
            tag,
            body: RecordBody::Tls12 { explicit_nonce },
        }
    }

    /// Creates a TLS 1.3 record.
    ///
    /// TLS 1.3 has no explicit nonce. `content_len` is the hidden inner content
    /// length, when known.
    pub fn tls13(
        seq: u64,
        typ: ContentType,
        plaintext: Option<Vec<u8>>,
        content_len: Option<usize>,
        ciphertext: Vec<u8>,
        tag: Option<Vec<u8>>,
    ) -> Self {
        Self {
            seq,
            typ,
            plaintext,
            ciphertext,
            tag,
            body: RecordBody::Tls13 { content_len },
        }
    }

    /// Returns the TLS version of this record.
    pub fn version(&self) -> TlsVersion {
        match &self.body {
            RecordBody::Tls12 { .. } => TlsVersion::V1_2,
            RecordBody::Tls13 { .. } => TlsVersion::V1_3,
        }
    }

    /// Returns the wire explicit nonce, if this is a TLS 1.2 record.
    pub fn explicit_nonce(&self) -> Option<&[u8]> {
        match &self.body {
            RecordBody::Tls12 { explicit_nonce } => Some(explicit_nonce),
            RecordBody::Tls13 { .. } => None,
        }
    }

    /// Returns the hidden inner content length, if this is a TLS 1.3 record and
    /// it is known.
    pub fn content_len(&self) -> Option<usize> {
        match &self.body {
            RecordBody::Tls12 { .. } => None,
            RecordBody::Tls13 { content_len } => *content_len,
        }
    }
}

/// The version-specific fields of a [`Record`].
///
/// Each variant stores only the field that is actual data (or must be declared)
/// for that version; the field the version derives is not stored.
#[derive(Debug, Clone)]
pub enum RecordBody {
    /// TLS 1.2.
    Tls12 {
        /// The explicit nonce, carried on the wire.
        explicit_nonce: Vec<u8>,
    },
    /// TLS 1.3.
    Tls13 {
        /// The hidden inner content length, when known.
        content_len: Option<usize>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls12_record_exposes_explicit_nonce_only() {
        let record = Record::tls12(
            3,
            ContentType::ApplicationData,
            Some(vec![1]),
            vec![2; 8],
            vec![3; 4],
            Some(vec![4; 16]),
        );

        assert_eq!(record.version(), TlsVersion::V1_2);
        assert_eq!(record.explicit_nonce(), Some(&[2u8; 8][..]));
        assert_eq!(record.content_len(), None);
    }

    #[test]
    fn tls13_record_exposes_content_len_only() {
        let record = Record::tls13(
            7,
            ContentType::Handshake,
            None,
            Some(12),
            vec![3; 4],
            Some(vec![4; 16]),
        );

        assert_eq!(record.version(), TlsVersion::V1_3);
        assert_eq!(record.explicit_nonce(), None);
        assert_eq!(record.content_len(), Some(12));

        let unknown = Record::tls13(0, ContentType::ApplicationData, None, None, vec![], None);
        assert_eq!(unknown.content_len(), None);
    }
}
