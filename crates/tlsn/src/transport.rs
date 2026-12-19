//! Transport error classification shared by the prover and verifier.

use std::io;

/// Returns whether an I/O error means the transport peer is gone.
///
/// TCP reports `BrokenPipe`/`ConnectionReset`/`ConnectionAborted`, while the
/// wasm WebSocket transport reports `NotConnected` when writing after close.
pub(crate) fn is_transport_gone(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}

#[cfg(test)]
mod tests {
    use super::is_transport_gone;
    use std::io;

    #[test]
    fn classifies_gone_transport_errors() {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::NotConnected,
        ] {
            assert!(is_transport_gone(&io::Error::from(kind)), "{kind:?}");
        }
    }

    #[test]
    fn leaves_other_transport_errors_alone() {
        for kind in [
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::Other,
        ] {
            assert!(!is_transport_gone(&io::Error::from(kind)), "{kind:?}");
        }
    }
}
