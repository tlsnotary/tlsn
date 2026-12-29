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

#[test]
fn hidden_identity_is_mpc_only() {
    validate_server_identity_config(false, true).unwrap();
    validate_server_identity_config(true, true).unwrap();
    validate_server_identity_config(true, false).unwrap();

    let err = validate_server_identity_config(false, false).unwrap_err();
    assert!(err.is_config());
    assert!(err.to_string().contains("MPC"));
}
