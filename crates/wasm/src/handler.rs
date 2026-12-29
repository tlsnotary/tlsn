//! WASM bindings for handler-based range extraction.
//!
//! Exposes [`compute_reveal`] to JavaScript, which parses HTTP transcripts
//! and maps plugin handlers to byte ranges for selective disclosure.

use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::js_error;

/// Parses HTTP request/response transcripts and maps handlers to byte ranges.
///
/// This is the WASM wrapper around `tlsn_sdk_core::compute_reveal`.
///
/// # Arguments
///
/// * `sent` - Raw bytes of the HTTP request (sent data).
/// * `recv` - Raw bytes of the HTTP response (received data).
/// * `handlers` - Array of handler objects (deserialized from JS).
///
/// # Returns
///
/// A `ComputeRevealOutput` object containing:
/// - `sentRanges` / `recvRanges`: byte ranges for `Prover.reveal()`
/// - `sentRangesWithHandlers` / `recvRangesWithHandlers`: ranges annotated with
///   handlers
/// - `commit` (optional): ranges to hash-commit, with per-range algorithm
#[wasm_bindgen(js_name = compute_reveal)]
pub fn compute_reveal(sent: &[u8], recv: &[u8], handlers: JsValue) -> Result<JsValue, JsError> {
    let handlers: Vec<tlsn_sdk_core::Handler> = serde_wasm_bindgen::from_value(handlers)
        .map_err(|e| JsError::new(&format!("failed to deserialize handlers: {e}")))?;

    let output = tlsn_sdk_core::compute_reveal(sent, recv, &handlers).map_err(js_error)?;
    serialize_output(output)
}

/// Parses HTTP transcripts and maps handlers to byte ranges, with control over
/// whether the server identity is revealed.
#[wasm_bindgen(js_name = compute_reveal_with_server_identity)]
pub fn compute_reveal_with_server_identity(
    sent: &[u8],
    recv: &[u8],
    handlers: JsValue,
    server_identity: bool,
) -> Result<JsValue, JsError> {
    let handlers: Vec<tlsn_sdk_core::Handler> = serde_wasm_bindgen::from_value(handlers)
        .map_err(|e| JsError::new(&format!("failed to deserialize handlers: {e}")))?;

    let output =
        tlsn_sdk_core::compute_reveal_with_server_identity(sent, recv, &handlers, server_identity)
            .map_err(js_error)?;
    serialize_output(output)
}

fn serialize_output(
    output: tlsn_sdk_core::handler::ComputeRevealOutput,
) -> Result<JsValue, JsError> {
    // Use the JSON-compatible serializer so Handler produces plain JS Objects
    // instead of `Map` instances. `JSON.stringify(Map)` returns "{}", so a
    // non-Object handler would silently lose all its fields when the
    // extension forwards the reveal_config to the verifier over WebSocket.
    let serializer = serde_wasm_bindgen::Serializer::json_compatible();
    output.serialize(&serializer).map_err(js_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_sdk_core::{Handler, HandlerAction, HandlerPart, HandlerType};
    use wasm_bindgen_test::wasm_bindgen_test;

    fn js_message(err: JsError) -> String {
        let value: JsValue = err.into();
        js_sys::Reflect::get(&value, &"message".into())
            .expect("error should have a message property")
            .as_string()
            .expect("message should be a string")
    }

    #[wasm_bindgen_test]
    fn compute_reveal_error_message_reaches_javascript() {
        // A non-`All` handler requires HTTP parsing, which fails on malformed
        // transcripts.
        let handlers = vec![Handler {
            handler_type: HandlerType::Sent,
            part: HandlerPart::StartLine,
            action: HandlerAction::Reveal,
            params: None,
        }];
        let handlers = serde_wasm_bindgen::to_value(&handlers).unwrap();
        let err = compute_reveal(b"not http", b"not http", handlers)
            .expect_err("invalid transcripts should fail");

        let message = js_message(err);
        let prefix = "Handler: failed to parse HTTP request: ";
        assert!(message.starts_with(prefix), "{message}");
        assert!(message.len() > prefix.len(), "{message}");
    }
}
