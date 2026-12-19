//! Unit tests for the prover.

mod abandoned;
mod close_ordering;
mod constant_write_readiness;
mod drain;
mod harness;
mod io;
mod plaintext;
mod readiness;
mod server_error;
mod tls_input;

use super::validate_server_identity_config;
use tlsn_core::connection::TlsVersion;

#[test]
fn tls12_allows_hidden_identity() {
    validate_server_identity_config(TlsVersion::V1_2, false).unwrap();
    validate_server_identity_config(TlsVersion::V1_2, true).unwrap();
}

#[test]
fn tls13_rejects_hidden_identity() {
    let err = validate_server_identity_config(TlsVersion::V1_3, false).unwrap_err();
    assert!(err.is_config());
    assert!(err.to_string().contains("does not support hiding"));
    validate_server_identity_config(TlsVersion::V1_3, true).unwrap();
}
