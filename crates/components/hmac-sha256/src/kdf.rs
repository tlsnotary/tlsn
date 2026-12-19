//! HKDF-Expand-Label encoding for TLS 1.3 (RFC 8446).
//!
//! The schedule itself lives in [`crate::KeySchedule13`]; this module only
//! owns the public `HkdfLabel` byte encoding and its length.

/// Prefix of every HkdfLabel label field (RFC 8446).
const LABEL_PREFIX: &[u8] = b"tls13 ";

/// HMAC message of `HKDF-Expand-Label(., label, ctx, output_len)`, i.e.
/// `HkdfLabel || 0x01` (RFC 8446, RFC 5869 with `T(1)` only).
pub(crate) fn expand_label_msg(output_len: u16, label: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(expand_label_msg_len(label, ctx.len()));
    msg.extend_from_slice(&output_len.to_be_bytes());
    msg.push((LABEL_PREFIX.len() + label.len()) as u8);
    msg.extend_from_slice(LABEL_PREFIX);
    msg.extend_from_slice(label);
    msg.push(ctx.len() as u8);
    msg.extend_from_slice(ctx);
    msg.push(0x01);
    msg
}

/// Returns the length of [`expand_label_msg`] for the given label and context
/// length.
pub(crate) fn expand_label_msg_len(label: &[u8], ctx_len: usize) -> usize {
    2 + 1 + LABEL_PREFIX.len() + label.len() + 1 + ctx_len + 1
}

#[cfg(test)]
mod tests {
    use super::{expand_label_msg, expand_label_msg_len};

    #[test]
    fn label_length_matches_encoding() {
        for (out_len, label, ctx) in [
            (32u16, &b"c hs traffic"[..], &[7u8; 32][..]),
            (16, &b"key"[..], &[][..]),
            (12, &b"iv"[..], &[][..]),
            (32, &b"derived"[..], &[9u8; 32][..]),
        ] {
            assert_eq!(
                expand_label_msg(out_len, label, ctx).len(),
                expand_label_msg_len(label, ctx.len())
            );
        }
    }

    #[test]
    fn encodes_tls13_derived_label() {
        // RFC 8448 / draft-ietf-tls-tls13-vectors: 00 20 0d "tls13 derived" 20 <hash> 01
        let empty_hash = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        let msg = expand_label_msg(32, b"derived", &empty_hash);

        assert_eq!(&msg[..2], &[0x00, 0x20]);
        assert_eq!(msg[2], 13);
        assert_eq!(&msg[3..16], b"tls13 derived");
        assert_eq!(msg[16], 32);
        assert_eq!(&msg[17..49], &empty_hash);
        assert_eq!(msg[49], 0x01);
    }
}
