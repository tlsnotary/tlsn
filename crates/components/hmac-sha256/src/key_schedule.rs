//! TLS 1.3 key schedule ([`KeySchedule13`]).
//!
//! The schedule is a fixed DAG of HMAC-SHA256 evaluations. Two evaluation
//! modes are supported, mirroring [`NetworkMode`]:
//!
//! * [`NetworkMode::Normal`] evaluates every HMAC entirely in the VM
//!   (2 compressions per HMAC).
//! * [`NetworkMode::Reduced`] evaluates the key-dependent `inner_partial`
//!   state once per HMAC *key*, reveals it, and then hashes messages locally.
//!   Each message then costs a single compression. The `inner_partial` reveal
//!   is the same tradeoff as the reduced TLS 1.2 PRF.
//!
//! Every HMAC in this schedule has a *secret key* and a *public message*,
//! except `hs = HKDF-Extract(EARLY_DERIVED, ECDHE)`, whose key is a public
//! constant and whose message is the secret ECDHE share. That one op is
//! evaluated with precomputed public pad states and needs no reveal.

use crate::{
    NetworkMode, PrfError,
    hmac::{HmacKey, HmacNode, IPAD, OPAD, hmac_sha256, local_partial, public_state},
    kdf::{expand_label_msg, expand_label_msg_len},
    serialize_state,
};
use mpz_circuits::circuits::xor;
use mpz_vm_core::{
    Call, CallableExt, Vm,
    memory::{
        Array, MemoryExt, Vector, ViewExt,
        binary::{Binary, U8},
    },
};
use std::{fmt::Debug, sync::Arc};
use tracing::instrument;

/// SHA-256 of the empty string, used as the "derived" label context (RFC 8446).
const EMPTY_HASH: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// `Derive-Secret(HKDF-Extract(0, 0), "derived", "")` for SHA-256 (RFC 8446
/// §7.1, no-PSK case).
///
/// This is the salt of the handshake-secret extraction
/// `hs = HKDF-Extract(derived, ECDHE)`. It is a universal constant: the early
/// secret is `HKDF-Extract(0, 0)` when no PSK is in use, so it does not depend
/// on the connection. Value from RFC 8448 §3 ("derive secret tls13 derived").
const EARLY_DERIVED: [u8; 32] = [
    0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5, 0x67, 0x8f, 0x54, 0xfc, 0x9d, 0xba, 0xb6, 0x97,
    0x16, 0xc0, 0x76, 0x18, 0x9c, 0x48, 0x25, 0x0c, 0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba,
];

const C_HS_LABEL: &[u8] = b"c hs traffic";
const S_HS_LABEL: &[u8] = b"s hs traffic";
const DERIVED_LABEL: &[u8] = b"derived";
const C_AP_LABEL: &[u8] = b"c ap traffic";
const S_AP_LABEL: &[u8] = b"s ap traffic";
const KEY_LABEL: &[u8] = b"key";
const IV_LABEL: &[u8] = b"iv";

/// TLS 1.3 key schedule (RFC 8446) for SHA-256 suites.
///
/// Evaluates the schedule inside the VM, from a caller-supplied
/// `handshake_secret` down to the application-traffic AES-128-GCM key/IV
/// references. The handshake traffic secrets are exposed so the caller can
/// decode them; in proxy mode that decode is the disclosure mechanism.
#[derive(Debug)]
pub struct KeySchedule13 {
    mode: NetworkMode,
    state: State,
}

impl Default for KeySchedule13 {
    fn default() -> Self {
        Self::new()
    }
}

/// Output references of the TLS 1.3 key schedule.
#[derive(Debug, Clone, Copy)]
pub struct ScheduleOutput13 {
    /// Application traffic keys.
    pub keys: SessionKeys13,
    /// Client handshake traffic secret.
    pub c_hs: Array<U8, 32>,
    /// Server handshake traffic secret.
    pub s_hs: Array<U8, 32>,
}

/// TLS 1.3 application-epoch session keys.
///
/// IVs are 12 bytes, unlike the 4-byte TLS 1.2
/// [`SessionKeys`](crate::SessionKeys).
#[derive(Debug, Clone, Copy)]
pub struct SessionKeys13 {
    /// Client write key.
    pub client_write_key: Array<U8, 16>,
    /// Server write key.
    pub server_write_key: Array<U8, 16>,
    /// Client IV.
    pub client_iv: Array<U8, 12>,
    /// Server IV.
    pub server_iv: Array<U8, 12>,
}

#[derive(Debug)]
enum State {
    Initialized,
    Setup { nodes: Box<Nodes> },
    Complete,
    Error,
}

impl State {
    fn take(&mut self) -> State {
        std::mem::replace(self, State::Error)
    }
}

/// Assignment state of the public SHA-256 padding for a padded shared-secret
/// block.
#[derive(Debug, Clone, Copy)]
enum SharedSecretPad {
    /// The schedule was allocated directly from the handshake secret.
    NotUsed,
    /// Allocated from a padded shared secret; the padding must be assigned once
    /// the negotiated curve is known.
    Pending(Array<U8, 64>),
    /// The padding has been assigned and committed.
    Set,
}

impl SharedSecretPad {
    fn is_pending(&self) -> bool {
        matches!(self, Self::Pending(_))
    }
}

/// The derivation graph.
///
/// `keys` are indexed by the `key` field of [`HmacNode::Reduced`]. The tree shape
/// is fixed, so the nodes are named rather than stored in a map.
#[derive(Debug)]
struct Nodes {
    keys: Vec<HmacKey>,
    shared_secret_pad: SharedSecretPad,
    c_hs: HmacNode,
    s_hs: HmacNode,
    derived: HmacNode,
    master: HmacNode,
    c_ap: HmacNode,
    s_ap: HmacNode,
    cwk: HmacNode,
    civ: HmacNode,
    swk: HmacNode,
    siv: HmacNode,
}

impl Nodes {
    fn nodes(&self) -> [&HmacNode; 10] {
        [
            &self.c_hs,
            &self.s_hs,
            &self.derived,
            &self.master,
            &self.c_ap,
            &self.s_ap,
            &self.cwk,
            &self.civ,
            &self.swk,
            &self.siv,
        ]
    }

    /// Only nodes whose message is known can make progress. This is also the
    /// liveness condition of the driver: a key whose consumers have no message
    /// yet must not keep [`Self::wants_flush`] true.
    fn wants_flush(&self) -> bool {
        // The shared-secret derivation references the padding input, so the
        // schedule cannot be flushed until the curve-dependent pad is assigned.
        !self.shared_secret_pad.is_pending() && self.nodes().into_iter().any(HmacNode::wants_flush)
    }

    fn is_done(&self) -> bool {
        self.nodes().into_iter().all(HmacNode::is_done)
    }

    fn flush(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), PrfError> {
        let Nodes {
            keys,
            shared_secret_pad: _,
            c_hs,
            s_hs,
            derived,
            master,
            c_ap,
            s_ap,
            cwk,
            civ,
            swk,
            siv,
        } = self;

        for key in keys.iter_mut() {
            key.flush()?;
        }

        for node in [c_hs, s_hs, derived, master, c_ap, s_ap, cwk, civ, swk, siv] {
            node.flush(vm, keys.as_slice())?;
        }

        Ok(())
    }
}

impl KeySchedule13 {
    /// Creates a normal-mode key schedule.
    pub fn new() -> Self {
        Self::with_mode(NetworkMode::Normal)
    }

    /// Creates a key schedule with the given evaluation mode.
    pub fn with_mode(mode: NetworkMode) -> Self {
        Self {
            mode,
            state: State::Initialized,
        }
    }

    /// Allocates the full derivation graph from the handshake secret `hs`.
    ///
    /// The caller sets `hs` visibility (private for the prover, blind for the
    /// verifier) before calling, like [`Prf::alloc_ms`](crate::Prf::alloc_ms).
    #[instrument(level = "debug", skip_all, err)]
    pub fn alloc(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        hs: Array<U8, 32>,
    ) -> Result<ScheduleOutput13, PrfError> {
        self.start(vm, hs, SharedSecretPad::NotUsed)
    }

    /// Allocates the schedule from a raw shared secret zero-padded to a
    /// 64-byte PMS block.
    ///
    /// The first `byte_len` bytes of `pms` are the ECDHE shared secret and the
    /// rest are zero padding. The exact SHA-256 padding for the inner HMAC
    /// message depends on `byte_len`, which is not known until the negotiated
    /// curve is selected. This allocates a public reference for that padding;
    /// the caller must assign it with [`Self::set_shared_secret_len`] before
    /// flushing the schedule.
    #[instrument(level = "debug", skip_all, err)]
    pub fn alloc_from_padded_shared_secret(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms: Array<U8, 64>,
    ) -> Result<ScheduleOutput13, PrfError> {
        let shared_secret_pad: Array<U8, 64> = vm.alloc().map_err(PrfError::vm)?;
        vm.mark_public(shared_secret_pad).map_err(PrfError::vm)?;

        let hs = derive_handshake_secret(vm, pms, shared_secret_pad)?;
        self.start(vm, hs, SharedSecretPad::Pending(shared_secret_pad))
    }

    /// Sets the raw shared-secret length used by
    /// [`Self::alloc_from_padded_shared_secret`].
    ///
    /// `byte_len` is the length of the ECDHE shared secret in bytes: 32 for
    /// P-256 and 48 for P-384. Must be called after
    /// [`Self::alloc_from_padded_shared_secret`] and before flushing.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_shared_secret_len(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        byte_len: usize,
    ) -> Result<(), PrfError> {
        let State::Setup { nodes } = &mut self.state else {
            return Err(PrfError::state("key schedule not set up"));
        };

        let SharedSecretPad::Pending(pad_ref) = nodes.shared_secret_pad else {
            return Err(PrfError::state(
                "key schedule was not allocated from a shared secret",
            ));
        };
        let pad = shared_secret_padding(byte_len)?;

        vm.assign(pad_ref, pad).map_err(PrfError::vm)?;
        vm.commit(pad_ref).map_err(PrfError::vm)?;
        nodes.shared_secret_pad = SharedSecretPad::Set;

        Ok(())
    }

    fn start(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        hs: Array<U8, 32>,
        shared_secret_pad: SharedSecretPad,
    ) -> Result<ScheduleOutput13, PrfError> {
        let State::Initialized = self.state.take() else {
            return Err(PrfError::state("key schedule not in initialized state"));
        };

        let mode = self.mode;
        let mut keys = Vec::new();

        // -- handshake epoch -------------------------------------------------
        let hs_key = keys.len();
        keys.push(HmacKey::new(vm, hs, mode)?);

        let traffic_len = expand_label_msg_len(C_HS_LABEL, 32);
        let c_hs = HmacNode::new(vm, &keys[hs_key], hs_key, traffic_len)?;
        let s_hs = HmacNode::new(vm, &keys[hs_key], hs_key, traffic_len)?;

        let mut derived = HmacNode::new(
            vm,
            &keys[hs_key],
            hs_key,
            expand_label_msg_len(DERIVED_LABEL, 32),
        )?;
        // Constant context: does not wait for the transcript.
        derived.set_msg(expand_label_msg(32, DERIVED_LABEL, &EMPTY_HASH));

        // MS = HKDF-Extract(salt = derived, ikm = 0^32) = HMAC(derived, 0^32).
        let derived_key = keys.len();
        keys.push(HmacKey::new(vm, derived.output(), mode)?);
        let mut master = HmacNode::new(vm, &keys[derived_key], derived_key, 32)?;
        master.set_msg(vec![0_u8; 32]);

        // -- application epoch ----------------------------------------------
        let master_key = keys.len();
        keys.push(HmacKey::new(vm, master.output(), mode)?);
        let c_ap = HmacNode::new(vm, &keys[master_key], master_key, traffic_len)?;
        let s_ap = HmacNode::new(vm, &keys[master_key], master_key, traffic_len)?;

        let c_ap_key = keys.len();
        keys.push(HmacKey::new(vm, c_ap.output(), mode)?);
        // The app key/IV messages are constant, but they are only set in
        // `set_sf_hash`. Setting them earlier would make the driver wait on
        // `c_ap`/`s_ap`, which need the handshake hash.
        let cwk = HmacNode::new(
            vm,
            &keys[c_ap_key],
            c_ap_key,
            expand_label_msg_len(KEY_LABEL, 0),
        )?;
        let civ = HmacNode::new(
            vm,
            &keys[c_ap_key],
            c_ap_key,
            expand_label_msg_len(IV_LABEL, 0),
        )?;

        let s_ap_key = keys.len();
        keys.push(HmacKey::new(vm, s_ap.output(), mode)?);
        let swk = HmacNode::new(
            vm,
            &keys[s_ap_key],
            s_ap_key,
            expand_label_msg_len(KEY_LABEL, 0),
        )?;
        let siv = HmacNode::new(
            vm,
            &keys[s_ap_key],
            s_ap_key,
            expand_label_msg_len(IV_LABEL, 0),
        )?;

        let session_keys = SessionKeys13 {
            client_write_key: cwk.output().get::<16>(0).expect("HMAC output is 32 bytes"),
            server_write_key: swk.output().get::<16>(0).expect("HMAC output is 32 bytes"),
            client_iv: civ.output().get::<12>(0).expect("HMAC output is 32 bytes"),
            server_iv: siv.output().get::<12>(0).expect("HMAC output is 32 bytes"),
        };

        let output = ScheduleOutput13 {
            keys: session_keys,
            c_hs: c_hs.output(),
            s_hs: s_hs.output(),
        };

        self.state = State::Setup {
            nodes: Box::new(Nodes {
                keys,
                shared_secret_pad,
                c_hs,
                s_hs,
                derived,
                master,
                c_ap,
                s_ap,
                cwk,
                civ,
                swk,
                siv,
            }),
        };

        Ok(output)
    }

    /// Sets h2 = SHA-256(ClientHello..ServerHello), unblocking the c_hs / s_hs
    /// expansions.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_sh_hash(&mut self, hash: [u8; 32]) -> Result<(), PrfError> {
        let State::Setup { nodes } = &mut self.state else {
            return Err(PrfError::state("key schedule not set up"));
        };

        nodes.c_hs.set_msg(expand_label_msg(32, C_HS_LABEL, &hash));
        nodes.s_hs.set_msg(expand_label_msg(32, S_HS_LABEL, &hash));

        Ok(())
    }

    /// Sets h3 = SHA-256(ClientHello..server Finished), unblocking the
    /// application traffic secrets and keys.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_sf_hash(&mut self, hash: [u8; 32]) -> Result<(), PrfError> {
        let State::Setup { nodes } = &mut self.state else {
            return Err(PrfError::state("key schedule not set up"));
        };

        nodes.c_ap.set_msg(expand_label_msg(32, C_AP_LABEL, &hash));
        nodes.s_ap.set_msg(expand_label_msg(32, S_AP_LABEL, &hash));

        // Constant `key`/`iv` messages are set here so the driver does not
        // wait on the app secrets before the handshake hash is known.
        nodes.cwk.set_msg(expand_label_msg(16, KEY_LABEL, &[]));
        nodes.civ.set_msg(expand_label_msg(12, IV_LABEL, &[]));
        nodes.swk.set_msg(expand_label_msg(16, KEY_LABEL, &[]));
        nodes.siv.set_msg(expand_label_msg(12, IV_LABEL, &[]));

        Ok(())
    }

    /// Returns if the key schedule needs to be flushed.
    pub fn wants_flush(&self) -> bool {
        match &self.state {
            State::Setup { nodes } => nodes.wants_flush(),
            _ => false,
        }
    }

    /// Flushes the key schedule.
    #[instrument(level = "debug", skip_all, err)]
    pub fn flush(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), PrfError> {
        self.state = match self.state.take() {
            State::Setup { mut nodes } => {
                // Flushing would execute the shared-secret derivation against
                // an unassigned public input, so reject it until the
                // curve-dependent padding is set.
                if nodes.shared_secret_pad.is_pending() {
                    self.state = State::Setup { nodes };
                    return Err(PrfError::state("shared secret padding is not set"));
                }

                nodes.flush(vm)?;

                if nodes.is_done() {
                    State::Complete
                } else {
                    State::Setup { nodes }
                }
            }
            other => other,
        };

        Ok(())
    }
}

/// Returns the SHA-256 padding suffix that turns a padded shared secret into
/// the final 64-byte block of the HMAC inner message.
fn shared_secret_padding(byte_len: usize) -> Result<[u8; 64], PrfError> {
    if byte_len == 0 || byte_len > 55 {
        return Err(PrfError::config(format!(
            "unsupported padded shared secret length {byte_len}; expected 1..=55 bytes"
        )));
    }

    let mut pad = [0_u8; 64];
    pad[byte_len] = 0x80;

    // The SHA-256 length field covers both the 64-byte HMAC ipad block and the
    // shared secret.
    let len_bits = ((64 + byte_len) as u64) * 8;
    pad[56..].copy_from_slice(&len_bits.to_be_bytes());

    Ok(pad)
}

/// Derives `hs = HKDF-Extract(derived, ECDHE)` for SHA-256 with no PSK.
///
/// `HKDF-Extract(salt, ikm) = HMAC(key = salt, message = ikm)`. The salt is
/// the constant [`EARLY_DERIVED`], so both pad states are computed locally and
/// only the two compressions that touch the secret ECDHE share run in the VM.
///
/// `pms` contains `ECDHE || 0...`, and `pad` is the public SHA-256 padding for
/// that message. XORing them produces the exact final SHA-256 block for the
/// inner HMAC message.
fn derive_handshake_secret(
    vm: &mut dyn Vm<Binary>,
    pms: Array<U8, 64>,
    pad: Array<U8, 64>,
) -> Result<Array<U8, 32>, PrfError> {
    let inner_state = public_state(vm, local_partial(&EARLY_DERIVED, &IPAD))?;
    let outer = public_state(vm, local_partial(&EARLY_DERIVED, &OPAD))?;

    let call = Call::builder(Arc::new(xor(8 * 64)))
        .arg(pms)
        .arg(pad)
        .build()
        .map_err(PrfError::vm)?;
    let block: Vector<U8> = vm.call(call).map_err(PrfError::vm)?;

    // Both P-256 (32-byte) and P-384 (48-byte) shared secrets fit in a single
    // SHA-256 block together with their padding.
    let mut inner = inner_state;
    inner.update(&block);
    inner.compress(vm)?;
    let (state, processed) = inner
        .state()
        .ok_or_else(|| PrfError::state("SHA-256 state missing after compression"))?;
    debug_assert_eq!(processed, 2);

    let inner_local = serialize_state(vm, state)?;
    hmac_sha256(vm, outer, inner_local)
}

#[cfg(test)]
mod tests {
    use super::{KeySchedule13, ScheduleOutput13, SessionKeys13, State, shared_secret_padding};
    use crate::{NetworkMode, test_utils::tls13::key_schedule13 as reference_schedule};
    use mpz_common::context::test_st_context;
    use mpz_ideal_vm::IdealVm;
    use mpz_vm_core::{
        Execute,
        memory::{Array, MemoryExt, ViewExt, binary::U8},
    };
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    // Test vectors from RFC 8448 §3, "Simple 1-RTT Handshake".

    /// `{server} extract secret "handshake"` → secret.
    const RFC8448_HS: &str = "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac";
    /// `{server} derive secret "tls13 c hs traffic"` → hash (h2).
    const RFC8448_H2: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";
    /// `{server} derive secret "tls13 c ap traffic"` → hash (h3).
    const RFC8448_H3: &str = "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13";
    /// `{server} derive secret "tls13 c hs traffic"` → expanded.
    const RFC8448_C_HS: &str = "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21";
    /// `{server} derive secret "tls13 s hs traffic"` → expanded.
    const RFC8448_S_HS: &str = "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38";
    /// `{server} derive secret for master "tls13 derived"` → expanded.
    const RFC8448_DERIVED: &str =
        "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4";
    /// `{server} extract secret "master"` → secret.
    const RFC8448_MASTER: &str = "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919";
    /// `{server} derive secret "tls13 c ap traffic"` → expanded.
    const RFC8448_C_AP: &str = "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5";
    /// `{server} derive secret "tls13 s ap traffic"` → expanded.
    const RFC8448_S_AP: &str = "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643";
    /// `{client} derive write traffic keys for application data` → key.
    const RFC8448_CLIENT_KEY: &str = "17422dda596ed5d9acd890e3c63f5051";
    /// `{client} derive write traffic keys for application data` → iv.
    const RFC8448_CLIENT_IV: &str = "5b78923dee08579033e523d9";
    /// `{server} derive write traffic keys for application data` → key.
    const RFC8448_SERVER_KEY: &str = "9f02283b6c9c07efc26bb9f2ac92e356";
    /// `{server} derive write traffic keys for application data` → iv.
    const RFC8448_SERVER_IV: &str = "cf782b88dd83549aadf1e984";

    fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// Visibility of the handshake secret in the two-party tests.
    enum Visibility {
        /// Public on both parties.
        Public,
        /// Private on the leader, blind on the follower (the realistic
        /// proxy-mode split).
        Split,
    }

    /// (derived, master, c_ap, s_ap) node values.
    type InternalValues = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);
    /// (derived, master, c_ap, s_ap) decode futures.
    type InternalDecodes = (Decode32, Decode32, Decode32, Decode32);

    /// Decoded values of the full derivation graph.
    struct ScheduleValues {
        c_hs: [u8; 32],
        s_hs: [u8; 32],
        /// (derived, master, c_ap, s_ap), only decoded when requested.
        internal: Option<InternalValues>,
        client_write_key: [u8; 16],
        server_write_key: [u8; 16],
        client_iv: [u8; 12],
        server_iv: [u8; 12],
    }

    /// Runs the key schedule on two `IdealVm`s in phase order, asserts
    /// leader/follower equality, and returns the leader's decoded values.
    async fn run_key_schedule(
        vis: Visibility,
        decode_internal: bool,
        mode: NetworkMode,
        hs: [u8; 32],
        h2: [u8; 32],
        h3: [u8; 32],
    ) -> ScheduleValues {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut leader = IdealVm::new();
        let mut follower = IdealVm::new();

        let hs_leader: Array<U8, 32> = leader.alloc().unwrap();
        let hs_follower: Array<U8, 32> = follower.alloc().unwrap();
        match vis {
            Visibility::Public => {
                leader.mark_public(hs_leader).unwrap();
                leader.assign(hs_leader, hs).unwrap();
                leader.commit(hs_leader).unwrap();

                follower.mark_public(hs_follower).unwrap();
                follower.assign(hs_follower, hs).unwrap();
                follower.commit(hs_follower).unwrap();
            }
            Visibility::Split => {
                leader.mark_private(hs_leader).unwrap();
                leader.assign(hs_leader, hs).unwrap();
                leader.commit(hs_leader).unwrap();

                follower.mark_blind(hs_follower).unwrap();
                follower.commit(hs_follower).unwrap();
            }
        }

        let mut ks_leader = KeySchedule13::with_mode(mode);
        let mut ks_follower = KeySchedule13::with_mode(mode);

        let out_leader = ks_leader.alloc(&mut leader, hs_leader).unwrap();
        let out_follower = ks_follower.alloc(&mut follower, hs_follower).unwrap();

        let mut decoded_leader = decode_output(&mut leader, &out_leader);
        let mut decoded_follower = decode_output(&mut follower, &out_follower);

        let mut internal_leader =
            decode_internal.then(|| decode_internal_nodes(&mut leader, &ks_leader));
        let mut internal_follower =
            decode_internal.then(|| decode_internal_nodes(&mut follower, &ks_follower));

        // Phase 1: constants progress.
        flush(
            &mut ks_leader,
            &mut leader,
            &mut ctx_a,
            &mut ks_follower,
            &mut follower,
            &mut ctx_b,
        )
        .await;

        // Phase 2: handshake traffic secrets.
        ks_leader.set_sh_hash(h2).unwrap();
        ks_follower.set_sh_hash(h2).unwrap();
        flush(
            &mut ks_leader,
            &mut leader,
            &mut ctx_a,
            &mut ks_follower,
            &mut follower,
            &mut ctx_b,
        )
        .await;

        // Phase 3: application traffic secrets and keys.
        ks_leader.set_sf_hash(h3).unwrap();
        ks_follower.set_sf_hash(h3).unwrap();
        flush(
            &mut ks_leader,
            &mut leader,
            &mut ctx_a,
            &mut ks_follower,
            &mut follower,
            &mut ctx_b,
        )
        .await;

        let values_leader = recv_values(&mut decoded_leader, internal_leader.as_mut());
        let values_follower = recv_values(&mut decoded_follower, internal_follower.as_mut());

        assert_eq!(values_leader.c_hs, values_follower.c_hs);
        assert_eq!(values_leader.s_hs, values_follower.s_hs);
        assert_eq!(values_leader.internal, values_follower.internal);
        assert_eq!(
            values_leader.client_write_key,
            values_follower.client_write_key
        );
        assert_eq!(
            values_leader.server_write_key,
            values_follower.server_write_key
        );
        assert_eq!(values_leader.client_iv, values_follower.client_iv);
        assert_eq!(values_leader.server_iv, values_follower.server_iv);

        values_leader
    }

    type Decode32 = mpz_vm_core::memory::DecodeFutureTyped<mpz_core::bitvec::BitVec, [u8; 32]>;
    type Decode16 = mpz_vm_core::memory::DecodeFutureTyped<mpz_core::bitvec::BitVec, [u8; 16]>;
    type Decode12 = mpz_vm_core::memory::DecodeFutureTyped<mpz_core::bitvec::BitVec, [u8; 12]>;

    struct DecodedOutput {
        c_hs: Decode32,
        s_hs: Decode32,
        client_write_key: Decode16,
        server_write_key: Decode16,
        client_iv: Decode12,
        server_iv: Decode12,
    }

    fn decode_output(vm: &mut IdealVm, output: &ScheduleOutput13) -> DecodedOutput {
        let ScheduleOutput13 {
            keys:
                SessionKeys13 {
                    client_write_key,
                    server_write_key,
                    client_iv,
                    server_iv,
                },
            c_hs,
            s_hs,
        } = *output;

        DecodedOutput {
            c_hs: vm.decode(c_hs).unwrap(),
            s_hs: vm.decode(s_hs).unwrap(),
            client_write_key: vm.decode(client_write_key).unwrap(),
            server_write_key: vm.decode(server_write_key).unwrap(),
            client_iv: vm.decode(client_iv).unwrap(),
            server_iv: vm.decode(server_iv).unwrap(),
        }
    }

    fn decode_internal_nodes(vm: &mut IdealVm, ks: &KeySchedule13) -> InternalDecodes {
        let State::Setup { nodes } = &ks.state else {
            panic!("key schedule should be set up");
        };

        (
            vm.decode(nodes.derived.output()).unwrap(),
            vm.decode(nodes.master.output()).unwrap(),
            vm.decode(nodes.c_ap.output()).unwrap(),
            vm.decode(nodes.s_ap.output()).unwrap(),
        )
    }

    fn recv_values(
        decoded: &mut DecodedOutput,
        internal: Option<&mut InternalDecodes>,
    ) -> ScheduleValues {
        ScheduleValues {
            c_hs: decoded.c_hs.try_recv().unwrap().unwrap(),
            s_hs: decoded.s_hs.try_recv().unwrap().unwrap(),
            internal: internal.map(|(derived, master, c_ap, s_ap)| {
                (
                    derived.try_recv().unwrap().unwrap(),
                    master.try_recv().unwrap().unwrap(),
                    c_ap.try_recv().unwrap().unwrap(),
                    s_ap.try_recv().unwrap().unwrap(),
                )
            }),
            client_write_key: decoded.client_write_key.try_recv().unwrap().unwrap(),
            server_write_key: decoded.server_write_key.try_recv().unwrap().unwrap(),
            client_iv: decoded.client_iv.try_recv().unwrap().unwrap(),
            server_iv: decoded.server_iv.try_recv().unwrap().unwrap(),
        }
    }

    async fn flush(
        ks_leader: &mut KeySchedule13,
        leader: &mut IdealVm,
        ctx_a: &mut mpz_common::context::Context,
        ks_follower: &mut KeySchedule13,
        follower: &mut IdealVm,
        ctx_b: &mut mpz_common::context::Context,
    ) {
        while ks_leader.wants_flush() || ks_follower.wants_flush() {
            tokio::try_join!(
                async {
                    ks_leader.flush(leader).unwrap();
                    leader.execute_all(ctx_a).await
                },
                async {
                    ks_follower.flush(follower).unwrap();
                    follower.execute_all(ctx_b).await
                }
            )
            .unwrap();
        }
    }

    fn assert_rfc8448(values: &ScheduleValues) {
        assert_eq!(values.c_hs, hex_arr::<32>(RFC8448_C_HS));
        assert_eq!(values.s_hs, hex_arr::<32>(RFC8448_S_HS));

        let (derived, master, c_ap, s_ap) = values
            .internal
            .as_ref()
            .expect("internal values should be decoded");
        assert_eq!(*derived, hex_arr::<32>(RFC8448_DERIVED));
        assert_eq!(*master, hex_arr::<32>(RFC8448_MASTER));
        assert_eq!(*c_ap, hex_arr::<32>(RFC8448_C_AP));
        assert_eq!(*s_ap, hex_arr::<32>(RFC8448_S_AP));

        assert_eq!(values.client_write_key, hex_arr::<16>(RFC8448_CLIENT_KEY));
        assert_eq!(values.client_iv, hex_arr::<12>(RFC8448_CLIENT_IV));
        assert_eq!(values.server_write_key, hex_arr::<16>(RFC8448_SERVER_KEY));
        assert_eq!(values.server_iv, hex_arr::<12>(RFC8448_SERVER_IV));
    }

    /// Tests the full derivation graph against the RFC 8448 §3 "Simple 1-RTT
    /// Handshake" vectors.
    #[tokio::test]
    async fn test_key_schedule13_rfc8448() {
        let values = run_key_schedule(
            Visibility::Public,
            true,
            NetworkMode::Normal,
            hex_arr(RFC8448_HS),
            hex_arr(RFC8448_H2),
            hex_arr(RFC8448_H3),
        )
        .await;

        assert_rfc8448(&values);
    }

    /// Same vectors in reduced mode.
    #[tokio::test]
    async fn test_key_schedule13_rfc8448_reduced() {
        let values = run_key_schedule(
            Visibility::Public,
            true,
            NetworkMode::Reduced,
            hex_arr(RFC8448_HS),
            hex_arr(RFC8448_H2),
            hex_arr(RFC8448_H3),
        )
        .await;

        assert_rfc8448(&values);
    }

    /// `{server} extract secret "handshake"` IKM (ECDHE shared secret) from
    /// RFC 8448 §3.
    const RFC8448_ECDHE: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";

    /// Recomputes the universal no-PSK `derived` salt, guarding the constant.
    #[test]
    fn test_early_derived_constant() {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::{Digest, Sha256 as Sha};

        let zero = [0u8; 32];
        let mut mac = Hmac::<Sha>::new_from_slice(&zero).unwrap();
        mac.update(&zero);
        let early = mac.finalize().into_bytes();

        let empty_hash = Sha::digest(b"");
        let mut info = Vec::new();
        info.extend_from_slice(&32u16.to_be_bytes());
        info.push(13);
        info.extend_from_slice(b"tls13 derived");
        info.push(32);
        info.extend_from_slice(&empty_hash);
        info.push(0x01);

        let mut mac = Hmac::<Sha>::new_from_slice(&early).unwrap();
        mac.update(&info);
        let derived = mac.finalize().into_bytes();

        assert_eq!(derived.as_slice(), super::EARLY_DERIVED);
    }

    /// Like [`test_key_schedule13_rfc8448`], but the handshake secret is
    /// derived from the zero-padded shared secret inside the VM.
    #[tokio::test]
    async fn test_key_schedule13_from_padded_shared_secret_rfc8448() {
        let values = run_from_padded_shared_secret(
            NetworkMode::Normal,
            padded_pms(RFC8448_ECDHE, 32),
            32,
            hex_arr(RFC8448_H2),
            hex_arr(RFC8448_H3),
        )
        .await;
        assert_rfc8448(&values);
    }

    /// Same, in reduced mode.
    #[tokio::test]
    async fn test_key_schedule13_from_padded_shared_secret_rfc8448_reduced() {
        let values = run_from_padded_shared_secret(
            NetworkMode::Reduced,
            padded_pms(RFC8448_ECDHE, 32),
            32,
            hex_arr(RFC8448_H2),
            hex_arr(RFC8448_H3),
        )
        .await;
        assert_rfc8448(&values);
    }

    /// P-384 uses a 48-byte shared secret in the same 64-byte padded block.
    #[tokio::test]
    async fn test_key_schedule13_from_padded_shared_secret_p384() {
        run_p384_schedule(NetworkMode::Normal).await;
    }

    /// Same, in reduced mode.
    #[tokio::test]
    async fn test_key_schedule13_from_padded_shared_secret_p384_reduced() {
        run_p384_schedule(NetworkMode::Reduced).await;
    }

    async fn run_p384_schedule(mode: NetworkMode) {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;

        let mut rng = StdRng::seed_from_u64(10);
        let secret: [u8; 48] = rng.random();
        let h2: [u8; 32] = rng.random();
        let h3: [u8; 32] = rng.random();

        let mut mac = Hmac::<Sha256>::new_from_slice(&super::EARLY_DERIVED).unwrap();
        mac.update(&secret);
        let hs: [u8; 32] = mac.finalize().into_bytes().into();
        let expected = reference_schedule(hs, h2, h3);

        let mut pms = [0u8; 64];
        pms[..48].copy_from_slice(&secret);
        let values = run_from_padded_shared_secret(mode, pms, 48, h2, h3).await;

        assert_eq!(values.c_hs, expected.c_hs);
        assert_eq!(values.s_hs, expected.s_hs);
        let (derived, master, c_ap, s_ap) = values.internal.unwrap();
        assert_eq!(derived, expected.derived);
        assert_eq!(master, expected.master);
        assert_eq!(c_ap, expected.c_ap);
        assert_eq!(s_ap, expected.s_ap);
        assert_eq!(values.client_write_key, expected.client_write_key);
        assert_eq!(values.server_write_key, expected.server_write_key);
        assert_eq!(values.client_iv, expected.client_iv);
        assert_eq!(values.server_iv, expected.server_iv);
    }

    fn padded_pms(hex_secret: &str, byte_len: usize) -> [u8; 64] {
        let mut pms = [0u8; 64];
        pms[..byte_len].copy_from_slice(&hex::decode(hex_secret).unwrap());
        pms
    }

    async fn run_from_padded_shared_secret(
        mode: NetworkMode,
        pms_bytes: [u8; 64],
        byte_len: usize,
        h2: [u8; 32],
        h3: [u8; 32],
    ) -> ScheduleValues {
        let (mut ctx, _) = test_st_context(8);
        let mut vm = IdealVm::new();

        let pms: Array<U8, 64> = vm.alloc().unwrap();
        vm.mark_public(pms).unwrap();
        vm.assign(pms, pms_bytes).unwrap();
        vm.commit(pms).unwrap();

        let mut ks = KeySchedule13::with_mode(mode);
        let out = ks.alloc_from_padded_shared_secret(&mut vm, pms).unwrap();
        ks.set_shared_secret_len(&mut vm, byte_len).unwrap();

        let mut decoded = decode_output(&mut vm, &out);

        // The internal values are not part of this test.
        let mut internal = decode_internal_nodes(&mut vm, &ks);

        while ks.wants_flush() {
            ks.flush(&mut vm).unwrap();
            vm.execute_all(&mut ctx).await.unwrap();
        }

        ks.set_sh_hash(h2).unwrap();
        while ks.wants_flush() {
            ks.flush(&mut vm).unwrap();
            vm.execute_all(&mut ctx).await.unwrap();
        }

        ks.set_sf_hash(h3).unwrap();
        while ks.wants_flush() {
            ks.flush(&mut vm).unwrap();
            vm.execute_all(&mut ctx).await.unwrap();
        }

        recv_values(&mut decoded, Some(&mut internal))
    }

    /// Tests random inputs against the cleartext reference implementation.
    #[tokio::test]
    async fn test_key_schedule13_random() {
        let mut rng = StdRng::seed_from_u64(7);

        let hs: [u8; 32] = rng.random();
        let h2: [u8; 32] = rng.random();
        let h3: [u8; 32] = rng.random();

        let expected = reference_schedule(hs, h2, h3);
        let values =
            run_key_schedule(Visibility::Public, true, NetworkMode::Normal, hs, h2, h3).await;

        assert_eq!(values.c_hs, expected.c_hs);
        assert_eq!(values.s_hs, expected.s_hs);

        let (derived, master, c_ap, s_ap) = values.internal.unwrap();
        assert_eq!(derived, expected.derived);
        assert_eq!(master, expected.master);
        assert_eq!(c_ap, expected.c_ap);
        assert_eq!(s_ap, expected.s_ap);

        assert_eq!(values.client_write_key, expected.client_write_key);
        assert_eq!(values.server_write_key, expected.server_write_key);
        assert_eq!(values.client_iv, expected.client_iv);
        assert_eq!(values.server_iv, expected.server_iv);
    }

    /// Same, in reduced mode.
    #[tokio::test]
    async fn test_key_schedule13_random_reduced() {
        let mut rng = StdRng::seed_from_u64(7);

        let hs: [u8; 32] = rng.random();
        let h2: [u8; 32] = rng.random();
        let h3: [u8; 32] = rng.random();

        let expected = reference_schedule(hs, h2, h3);
        let values =
            run_key_schedule(Visibility::Public, true, NetworkMode::Reduced, hs, h2, h3).await;

        assert_eq!(values.c_hs, expected.c_hs);
        assert_eq!(values.s_hs, expected.s_hs);

        let (derived, master, c_ap, s_ap) = values.internal.unwrap();
        assert_eq!(derived, expected.derived);
        assert_eq!(master, expected.master);
        assert_eq!(c_ap, expected.c_ap);
        assert_eq!(s_ap, expected.s_ap);

        assert_eq!(values.client_write_key, expected.client_write_key);
        assert_eq!(values.server_write_key, expected.server_write_key);
        assert_eq!(values.client_iv, expected.client_iv);
        assert_eq!(values.server_iv, expected.server_iv);
    }

    /// Tests the realistic proxy-mode visibility split: the leader provides
    /// the handshake secret as a private input, the follower is blind.
    #[tokio::test]
    async fn test_key_schedule13_private_hs() {
        let mut rng = StdRng::seed_from_u64(8);

        let hs: [u8; 32] = rng.random();
        let h2: [u8; 32] = rng.random();
        let h3: [u8; 32] = rng.random();

        let expected = reference_schedule(hs, h2, h3);
        let values =
            run_key_schedule(Visibility::Split, false, NetworkMode::Normal, hs, h2, h3).await;

        assert_eq!(values.c_hs, expected.c_hs);
        assert_eq!(values.s_hs, expected.s_hs);
        assert_eq!(values.client_write_key, expected.client_write_key);
        assert_eq!(values.server_write_key, expected.server_write_key);
        assert_eq!(values.client_iv, expected.client_iv);
        assert_eq!(values.server_iv, expected.server_iv);
    }

    /// Same split-visibility test in reduced mode.
    #[tokio::test]
    async fn test_key_schedule13_private_hs_reduced() {
        let mut rng = StdRng::seed_from_u64(8);

        let hs: [u8; 32] = rng.random();
        let h2: [u8; 32] = rng.random();
        let h3: [u8; 32] = rng.random();

        let expected = reference_schedule(hs, h2, h3);
        let values =
            run_key_schedule(Visibility::Split, false, NetworkMode::Reduced, hs, h2, h3).await;

        assert_eq!(values.c_hs, expected.c_hs);
        assert_eq!(values.s_hs, expected.s_hs);
        assert_eq!(values.client_write_key, expected.client_write_key);
        assert_eq!(values.server_write_key, expected.server_write_key);
        assert_eq!(values.client_iv, expected.client_iv);
        assert_eq!(values.server_iv, expected.server_iv);
    }

    /// Tests the two-phase driver flow and that calls in the wrong state
    /// return errors instead of panicking.
    #[tokio::test]
    async fn test_key_schedule13_driver_order() {
        let mut rng = StdRng::seed_from_u64(9);

        let hs: [u8; 32] = rng.random();
        let h2: [u8; 32] = rng.random();
        let h3: [u8; 32] = rng.random();

        let expected = reference_schedule(hs, h2, h3);

        // Setters before allocation must fail.
        let mut ks = KeySchedule13::new();
        assert!(ks.set_sh_hash(h2).is_err());
        assert!(ks.set_sf_hash(h3).is_err());
        assert!(!ks.wants_flush());

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut leader = IdealVm::new();
        let mut follower = IdealVm::new();

        let hs_leader: Array<U8, 32> = leader.alloc().unwrap();
        leader.mark_public(hs_leader).unwrap();
        leader.assign(hs_leader, hs).unwrap();
        leader.commit(hs_leader).unwrap();

        let hs_follower: Array<U8, 32> = follower.alloc().unwrap();
        follower.mark_public(hs_follower).unwrap();
        follower.assign(hs_follower, hs).unwrap();
        follower.commit(hs_follower).unwrap();

        let mut ks_leader = KeySchedule13::new();
        let mut ks_follower = KeySchedule13::new();

        let _ = ks_leader.alloc(&mut leader, hs_leader).unwrap();
        let out_follower = ks_follower.alloc(&mut follower, hs_follower).unwrap();

        // Double allocation must fail.
        assert!(ks_leader.alloc(&mut leader, hs_leader).is_err());
        ks_leader = KeySchedule13::new();
        let out_leader = ks_leader.alloc(&mut leader, hs_leader).unwrap();

        let mut decoded_leader = decode_output(&mut leader, &out_leader);
        let mut decoded_follower = decode_output(&mut follower, &out_follower);

        // Constant-message nodes progress on the first flush.
        assert!(ks_leader.wants_flush());
        assert!(ks_follower.wants_flush());
        flush(
            &mut ks_leader,
            &mut leader,
            &mut ctx_a,
            &mut ks_follower,
            &mut follower,
            &mut ctx_b,
        )
        .await;

        // Without the transcript hashes, nothing is decodable yet.
        assert!(decoded_leader.c_hs.try_recv().unwrap().is_none());
        assert!(
            decoded_leader
                .client_write_key
                .try_recv()
                .unwrap()
                .is_none()
        );

        // h2 unblocks the handshake traffic secrets...
        ks_leader.set_sh_hash(h2).unwrap();
        ks_follower.set_sh_hash(h2).unwrap();
        assert!(ks_leader.wants_flush());
        flush(
            &mut ks_leader,
            &mut leader,
            &mut ctx_a,
            &mut ks_follower,
            &mut follower,
            &mut ctx_b,
        )
        .await;

        assert_eq!(
            decoded_leader.c_hs.try_recv().unwrap().unwrap(),
            expected.c_hs
        );
        assert_eq!(
            decoded_leader.s_hs.try_recv().unwrap().unwrap(),
            expected.s_hs
        );
        // ... but not the application keys.
        assert!(
            decoded_leader
                .client_write_key
                .try_recv()
                .unwrap()
                .is_none()
        );
        assert!(decoded_leader.server_iv.try_recv().unwrap().is_none());

        // h3 unblocks the application keys.
        ks_leader.set_sf_hash(h3).unwrap();
        ks_follower.set_sf_hash(h3).unwrap();
        flush(
            &mut ks_leader,
            &mut leader,
            &mut ctx_a,
            &mut ks_follower,
            &mut follower,
            &mut ctx_b,
        )
        .await;

        assert_eq!(
            decoded_leader.client_write_key.try_recv().unwrap().unwrap(),
            expected.client_write_key
        );
        assert_eq!(
            decoded_leader.server_write_key.try_recv().unwrap().unwrap(),
            expected.server_write_key
        );
        assert_eq!(
            decoded_leader.client_iv.try_recv().unwrap().unwrap(),
            expected.client_iv
        );
        assert_eq!(
            decoded_leader.server_iv.try_recv().unwrap().unwrap(),
            expected.server_iv
        );

        assert_eq!(
            decoded_follower
                .client_write_key
                .try_recv()
                .unwrap()
                .unwrap(),
            expected.client_write_key
        );

        // The schedule is complete: no more flushing, setters must fail.
        assert!(!ks_leader.wants_flush());
        assert!(ks_leader.set_sh_hash(h2).is_err());
        assert!(ks_leader.set_sf_hash(h3).is_err());
    }

    #[test]
    fn shared_secret_padding_encodes_length_and_rejects_invalid() {
        for len in [1usize, 32, 48, 55] {
            let pad = shared_secret_padding(len).unwrap();
            assert_eq!(pad[len], 0x80);
            assert!(pad[..len].iter().all(|&b| b == 0));
            assert!(pad[len + 1..56].iter().all(|&b| b == 0));
            let expected_len = (((64 + len) as u64) * 8).to_be_bytes();
            assert_eq!(&pad[56..], &expected_len);
        }

        for len in [0usize, 56, 64, usize::MAX] {
            let err = shared_secret_padding(len).unwrap_err();
            assert!(
                err.to_string()
                    .contains("unsupported padded shared secret length"),
                "{len}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn key_schedule_rejects_premature_padding_and_late_setter() {
        let (mut ctx, _) = test_st_context(8);
        let mut vm = IdealVm::new();

        let hs: Array<U8, 32> = vm.alloc().unwrap();
        vm.mark_public(hs).unwrap();
        vm.assign(hs, [0x11; 32]).unwrap();
        vm.commit(hs).unwrap();

        // Setters before allocation fail.
        let mut ks = KeySchedule13::new();
        assert!(ks.set_shared_secret_len(&mut vm, 32).is_err());

        // A schedule allocated from `hs` is not using curve-dependent padding.
        let _ = ks.alloc(&mut vm, hs).unwrap();
        assert!(ks.set_shared_secret_len(&mut vm, 32).is_err());

        // A padded-shared-secret schedule cannot flush until padding is set,
        // and the padding setter only succeeds once.
        let pms: Array<U8, 64> = vm.alloc().unwrap();
        vm.mark_public(pms).unwrap();
        vm.assign(pms, [0x22; 64]).unwrap();
        vm.commit(pms).unwrap();

        let mut padded = KeySchedule13::new();
        let _ = padded
            .alloc_from_padded_shared_secret(&mut vm, pms)
            .unwrap();
        assert!(!padded.wants_flush());
        let err = padded.flush(&mut vm).unwrap_err();
        assert!(err.to_string().contains("shared secret padding is not set"));

        padded.set_shared_secret_len(&mut vm, 32).unwrap();
        assert!(padded.set_shared_secret_len(&mut vm, 32).is_err());
        assert!(padded.wants_flush());
        padded.flush(&mut vm).unwrap();
        vm.execute_all(&mut ctx).await.unwrap();
    }
}
