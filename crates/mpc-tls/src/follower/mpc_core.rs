//! Version-neutral MPC core for the TLS 1.2 and 1.3 followers.

use crate::{Vm, record_layer::RecordLayer};
use key_exchange::{KeyExchange, PublicKey as KePublicKey};
use mpz_memory_core::{Array, binary::U8};

/// The version-independent MPC core of a follower session.
pub(super) struct MpcCore {
    pub(super) vm: Vm,
    pub(super) ke: Option<Box<dyn KeyExchange<Key = KePublicKey> + Send + Sync + 'static>>,
    pub(super) pms_out: Option<Array<U8, 64>>,
    pub(super) record_layer: RecordLayer,
}
