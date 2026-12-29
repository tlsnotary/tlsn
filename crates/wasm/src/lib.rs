//! TLSNotary WASM bindings.

#![cfg(target_arch = "wasm32")]
#![deny(unreachable_pub, unused_must_use, clippy::all)]
#![allow(non_snake_case)]

pub mod handler;
pub(crate) mod io;
mod log;
pub mod prover;
pub mod session;
mod strict;
#[cfg(test)]
mod test_utils;
pub mod types;
pub mod verifier;

pub use log::{LoggingConfig, LoggingLevel};
pub use session::SessionOptions;

use tsify::Ts;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Converts an error into a JS error whose message carries the error's sources.
///
/// The SDK wraps lower-level failures, such as a `hyper::Error` behind
/// "HTTP error", and keeps the cause only as a source, which `to_string`
/// leaves out.
pub(crate) fn js_error(err: impl std::error::Error) -> JsError {
    JsError::new(&error_chain(&err))
}

/// Renders an error followed by each of its sources, separated by ": ".
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// Initializes the module.
#[wasm_bindgen]
pub async fn initialize(
    logging_config: Option<Ts<LoggingConfig>>,
    thread_count: usize,
) -> Result<(), JsError> {
    let logging_config = logging_config
        .map(|config| {
            config
                .to_rust()
                .map_err(|err| JsError::new(&err.to_string()))
        })
        .transpose()?;
    log::init_logging(logging_config);

    JsFuture::from(web_spawn::start_spawner())
        .await
        .map_err(|err| JsError::new(&format!("failed to start spawner: {err:?}")))?;

    // Initialize rayon global thread pool.
    rayon::ThreadPoolBuilder::new()
        .num_threads(thread_count)
        .spawn_handler(|thread| {
            // Drop join handle.
            let _ = web_spawn::spawn(move || thread.run());
            Ok(())
        })
        .build_global()
        .unwrap_throw();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{error_chain, js_error};
    use std::{error::Error, fmt};
    use tlsn_sdk_core::{SdkError, error::ErrorKind};
    use wasm_bindgen::JsValue;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);

    impl fmt::Display for Layer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl Error for Layer {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.1.as_deref().map(|err| err as &(dyn Error + 'static))
        }
    }

    #[wasm_bindgen_test]
    fn error_chain_appends_each_source() {
        let cause = Layer("connection closed before message completed", None);
        let err = Layer("Http: HTTP error", Some(Box::new(cause)));

        assert_eq!(
            error_chain(&err),
            "Http: HTTP error: connection closed before message completed"
        );
    }

    #[wasm_bindgen_test]
    fn error_chain_keeps_an_error_without_sources() {
        assert_eq!(error_chain(&Layer("Io: IO error", None)), "Io: IO error");
    }

    #[wasm_bindgen_test]
    fn error_chain_appends_every_source() {
        let inner = Layer("root cause", None);
        let middle = Layer("middle layer", Some(Box::new(inner)));
        let outer = Layer("outer layer", Some(Box::new(middle)));

        assert_eq!(error_chain(&outer), "outer layer: middle layer: root cause");
    }

    #[wasm_bindgen_test]
    fn error_chain_renders_wrapped_sdk_error() {
        let cause = Layer(
            "connection closed before message completed",
            Some(Box::new(Layer("transport error", None))),
        );
        let err = SdkError::with_source(ErrorKind::Http, "HTTP error", cause);

        assert_eq!(
            error_chain(&err),
            "Http: HTTP error: connection closed before message completed: transport error"
        );
    }

    #[wasm_bindgen_test]
    fn error_chain_renders_sdk_io_error_conversion() {
        let err = SdkError::from(std::io::Error::other("connection reset by peer"));

        assert_eq!(error_chain(&err), "Io: IO error: connection reset by peer");
    }

    #[wasm_bindgen_test]
    fn js_error_exposes_sources_in_js_error_message() {
        let cause = Layer("connection closed before message completed", None);
        let err = Layer("Http: HTTP error", Some(Box::new(cause)));

        let value: JsValue = js_error(err).into();
        let message = js_sys::Reflect::get(&value, &"message".into())
            .expect("error should have a message property")
            .as_string()
            .expect("message should be a string");

        assert_eq!(
            message,
            "Http: HTTP error: connection closed before message completed"
        );
    }
}
