//! WASM session bindings.

use serde::Deserialize;
use tsify::Tsify;

/// Options for the mux session shared by the prover and verifier.
#[derive(Debug, Default, Tsify, Deserialize)]
pub struct SessionOptions {
    /// Maximum number of concurrent mux streams per session.
    ///
    /// Defaults to 512 when unset. This limits active stream slots and is
    /// independent of the receive windows.
    pub max_num_streams: Option<usize>,
    /// Maximum memory budget for the mux receive buffers per session, in
    /// bytes.
    ///
    /// Defaults to 20 MiB when unset. This bounds both the connection-wide and
    /// per-stream mux receive windows.
    pub max_mux_memory: Option<usize>,
}
