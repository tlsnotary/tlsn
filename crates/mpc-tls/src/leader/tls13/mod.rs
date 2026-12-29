//! TLS 1.3 leader session.
//!
//! Owns the TLS 1.3 key schedule, committed flight, local handshake epochs and
//! the application-epoch handoff. The version-neutral VM, key-exchange and
//! record-layer plumbing lives in [`super::mpc_core::MpcCore`].

use super::mpc_core::MpcCore;
use super::{HandshakeData13, MpcTlsLeader, Pending, State};
use crate::tls13::Tls13HandshakeRaw;
use crate::{
    MpcTlsError,
    config::{curve_from_named_group, named_group_from_curve},
    msg::{Message, ServerHello},
    tls13::flush_ks13,
    tls13::{
        HandshakeTrafficSecrets, RecordProtection13, contains_server_finished,
        decrypt_server_flight, flight_commitment,
    },
};
use hmac_sha256::{KeySchedule13, ScheduleOutput13};
use key_exchange::PublicKey as KePublicKey;
use mpz_common::Context;
use mpz_memory_core::MemoryExt;
use serio::SinkExt;
use std::collections::VecDeque;
use tls_core::{
    key::PublicKey,
    msgs::{
        base::Payload,
        enums::{ContentType, ProtocolVersion},
        message::{OpaqueMessage, PlainMessage},
    },
};
use tlsn_core::{
    connection::{CertBinding, CertBindingV1_3, SignatureScheme13, TlsVersion},
    transcript::{Tls13HandshakeTranscript, TlsTranscript},
};
use tracing::{debug, instrument};

type Tls13CloseOutput = (
    Context,
    crate::record_layer::RecordLayer,
    TlsTranscript,
    Option<Tls13HandshakeTranscript>,
    Tls13HandshakeRaw,
    HandshakeTrafficSecrets,
);

/// TLS 1.3 leader state.
pub(super) struct Tls13Session {
    /// Version-neutral I/O, VM, key-exchange and record-layer plumbing.
    pub(super) core: MpcCore,
    /// TLS 1.3 key schedule.
    pub(super) ks13: KeySchedule13,
    /// Key-schedule output references, decoded through DEAP once the flight is
    /// committed so the ZK side checks them at finalization.
    pub(super) output: ScheduleOutput13,
    /// Handshake traffic secrets, set once the flight is committed.
    pub(super) secrets: Option<HandshakeTrafficSecrets>,
    /// Raw encrypted server handshake-epoch records after ServerHello. Kept
    /// by the leader for local transcript construction and returned to the
    /// prover for the deferred server identity disclosure.
    pub(super) flight: Vec<Vec<u8>>,
    /// Whether the buffered server handshake flight has been committed and
    /// decrypted.
    pub(super) flight_decrypted: bool,
    /// Server handshake-epoch messages decrypted locally from the committed
    /// flight, served by `next_incoming` before any MPC-decrypted records.
    pub(super) plain: VecDeque<PlainMessage>,
    /// Local client handshake-epoch record protection.
    pub(super) client_protection: Option<RecordProtection13>,
    /// Locally sealed client handshake-epoch records awaiting transmission.
    pub(super) out: VecDeque<OpaqueMessage>,
    /// Whether the application epoch has started.
    pub(super) app_epoch: bool,
    /// Connection start time, recorded when preparing the ServerHello.
    pub(super) time: Option<u64>,
    /// Certificate binding derived from the server flight.
    pub(super) binding: Option<CertBindingV1_3>,
    /// Raw client handshake prefix, sent in `Tls13Close` for replay.
    pub(super) sent_raw: Vec<u8>,
    /// Raw ServerHello record, sent in `Tls13Close` for replay.
    pub(super) server_hello_raw: Vec<u8>,
}

impl MpcTlsLeader {
    /// Prepares the TLS 1.3 handshake keys.
    ///
    /// Computes the ECDHE shared secret, drives the key schedule through
    /// `h2 = H(ClientHello..ServerHello)`, and defers the handshake traffic
    /// secret reveal until the server flight is committed.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn prepare_handshake_keys(
        &mut self,
        hs: HandshakeData13,
        sh_hash: [u8; 32],
    ) -> Result<(), MpcTlsError> {
        let State::Ready { core, pending, .. } = self.state.take() else {
            return Err(MpcTlsError::state(
                "must be in ready state to prepare handshake keys",
            ));
        };

        let Pending::Tls13 { mut ks13, output } = pending else {
            return Err(MpcTlsError::state(
                "TLS 1.3 prepare_handshake_keys used with a non-TLS 1.3 session",
            ));
        };

        let MpcCore {
            mut ctx,
            vm,
            ke,
            pms_out,
            record_layer,
        } = core;

        let curve = curve_from_named_group(hs.server_key.group)
            .ok_or_else(|| MpcTlsError::hs("unsupported server public key group"))?;

        let mut ke = ke.ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;
        let pms_out =
            pms_out.ok_or_else(|| MpcTlsError::state("padded PMS output is not allocated"))?;

        debug!("preparing TLS 1.3 handshake keys");

        ke.set_server_key(KePublicKey::new(curve, hs.server_key.key.clone()))?;

        let local_key = ke.local_key()?;
        let leader_key_share =
            PublicKey::new(named_group_from_curve(local_key.curve()), local_key.sec1());

        ctx.io_mut()
            .send(Message::ServerHello13 {
                hello: ServerHello {
                    random: hs.server_random.0,
                    key: hs.server_key.clone(),
                },
                sh_hash,
                leader_key_share,
            })
            .await?;

        {
            let mut vm = vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            ks13.set_shared_secret_len(&mut *vm, curve.byte_size())?;
            ke.alloc_vm(&mut *vm, pms_out)?;
        }

        let vm_join = vm.clone();
        let (_, mut ke) = ctx
            .try_join(
                move |ctx| {
                    Box::pin(async move {
                        let mut vm = vm_join
                            .try_lock_owned()
                            .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                        vm.preprocess(ctx).await.map_err(MpcTlsError::preprocess)?;
                        Ok::<_, MpcTlsError>(())
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        let mut ke = ke;
                        ke.compute_shares(ctx).await?;
                        Ok::<_, MpcTlsError>(ke)
                    })
                },
            )
            .await
            .map_err(MpcTlsError::preprocess)??;

        {
            let mut vm = vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;

            ke.assign(&mut *vm)?;
            vm.flush(&mut ctx).await.map_err(MpcTlsError::preprocess)?;

            // One flush drives both the constant nodes and the h2-dependent
            // traffic secrets in dependency order.
            ks13.set_sh_hash(sh_hash)?;
            flush_ks13(&mut ks13, &mut *vm, &mut ctx).await?;

            // The traffic secrets stay hidden until the server flight is
            // committed; `commit_and_reveal_handshake` decodes them.
            ke.finalize().await?;
        }

        let time = Some(
            web_time::UNIX_EPOCH
                .elapsed()
                .expect("system time is available")
                .as_secs(),
        );

        self.state = State::Active13(Tls13Session {
            core: MpcCore {
                ctx,
                vm,
                ke: Some(ke),
                pms_out: Some(pms_out),
                record_layer,
            },
            ks13,
            output,
            secrets: None,
            flight: Vec::new(),
            flight_decrypted: false,
            plain: VecDeque::new(),
            client_protection: None,
            out: VecDeque::new(),
            app_epoch: false,
            time,
            binding: None,
            sent_raw: Vec::new(),
            server_hello_raw: Vec::new(),
        });

        debug!("TLS 1.3 handshake keys prepared");

        Ok(())
    }

    /// Stores the raw handshake records returned in `Tls13Close`.
    ///
    /// `sent` is the client handshake prefix and `server_hello` is the
    /// plaintext ServerHello record. The encrypted server handshake flight is
    /// buffered separately in the session's `flight` field and handed to the
    /// prover for the deferred server identity disclosure.
    pub(crate) fn set_tls13_handshake_raw(&mut self, sent: Vec<u8>, server_hello: Vec<u8>) {
        if let State::Active13(session) = &mut self.state {
            session.sent_raw = sent;
            session.server_hello_raw = server_hello;
        }
    }

    /// Records the TLS 1.3 certificate binding.
    pub(crate) fn set_tls13_cert_binding(
        &mut self,
        cv_transcript_hash: [u8; 32],
        sig_scheme: SignatureScheme13,
    ) {
        if let State::Active13(session) = &mut self.state {
            session.binding = Some(CertBindingV1_3 {
                cv_transcript_hash,
                sig_scheme,
            });
        }
    }
}

impl Tls13Session {
    async fn commit_and_reveal_handshake(&mut self) -> Result<(), MpcTlsError> {
        let commitment = flight_commitment(&self.flight);

        self.core
            .ctx
            .io_mut()
            .send(Message::HandshakeCommit(commitment))
            .await?;

        let (client, server) = {
            let mut vm = self
                .core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            // Decode the actual handshake traffic secrets through DEAP. This
            // mirrors the follower and makes the MPC-side outputs participate
            // in DEAP's finalize equality check.
            let mut c_hs_fut = vm.decode(self.output.c_hs).map_err(MpcTlsError::hs)?;
            let mut s_hs_fut = vm.decode(self.output.s_hs).map_err(MpcTlsError::hs)?;
            vm.execute_all(&mut self.core.ctx)
                .await
                .map_err(MpcTlsError::hs)?;

            let client = c_hs_fut
                .try_recv()
                .map_err(MpcTlsError::hs)?
                .ok_or_else(|| MpcTlsError::hs("client handshake secret is not decoded"))?;
            let server = s_hs_fut
                .try_recv()
                .map_err(MpcTlsError::hs)?
                .ok_or_else(|| MpcTlsError::hs("server handshake secret is not decoded"))?;
            (client, server)
        };

        self.secrets = Some(HandshakeTrafficSecrets { client, server });

        Ok(())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn finish_handshake_flight(&mut self) -> Result<(), MpcTlsError> {
        if self.flight_decrypted {
            return Err(MpcTlsError::state(
                "TLS 1.3 handshake flight is already decrypted",
            ));
        }

        if self.flight.is_empty() {
            return Err(MpcTlsError::hs("no buffered TLS 1.3 server flight"));
        }

        self.commit_and_reveal_handshake().await?;

        let secrets = self
            .secrets
            .ok_or_else(|| MpcTlsError::hs("handshake traffic secrets are not revealed"))?;

        let flight = self.flight.clone();
        let messages = decrypt_server_flight(&flight, &secrets.server)?;

        // Fail closed rather than letting the FSM interpret a truncated or
        // replayed flight.
        if !contains_server_finished(&messages) {
            return Err(MpcTlsError::peer(
                "TLS 1.3 server flight does not contain a Finished message",
            ));
        }

        debug!(records = messages.len(), "decrypted TLS 1.3 server flight");

        // The client-direction protection is needed both for the Finished and
        // for any alert the FSM sends while processing the flight.
        self.client_protection = Some(RecordProtection13::from_secret(&secrets.client));

        self.flight_decrypted = true;
        self.plain.extend(messages);

        Ok(())
    }

    /// Completes the server handshake: advances the key schedule through `h3`
    /// and brings up the application record layer.
    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn finish_server_handshake(&mut self, h3: Vec<u8>) -> Result<(), MpcTlsError> {
        let h3: [u8; 32] = h3
            .try_into()
            .map_err(|_| MpcTlsError::hs("server finished handshake hash is not 32 bytes"))?;

        self.core
            .ctx
            .io_mut()
            .send(Message::Tls13ServerFinishedHash(h3))
            .await?;

        self.ks13.set_sf_hash(h3)?;

        {
            let mut vm = self
                .core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            flush_ks13(&mut self.ks13, &mut *vm, &mut self.core.ctx).await?;
        }

        self.core.setup_record_layer().await?;

        Ok(())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn get_client_finished_vd(
        &mut self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        debug!("computing TLS 1.3 client finished verify data");

        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| MpcTlsError::hs("client finished handshake hash is not 32 bytes"))?;

        let secrets = self
            .secrets
            .ok_or_else(|| MpcTlsError::hs("handshake traffic secrets are not revealed"))?;

        let vd = secrets.client_finished(&hash);
        if self.client_protection.is_none() {
            self.client_protection = Some(RecordProtection13::from_secret(&secrets.client));
        }

        Ok(vd.to_vec())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn get_server_finished_vd(
        &mut self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        debug!("computing TLS 1.3 server finished verify data");

        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| MpcTlsError::hs("server finished handshake hash is not 32 bytes"))?;

        let secrets = self
            .secrets
            .ok_or_else(|| MpcTlsError::hs("handshake traffic secrets are not revealed"))?;

        Ok(secrets.server_finished(&hash).to_vec())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn push_incoming(&mut self, msg: OpaqueMessage) -> Result<(), MpcTlsError> {
        // TLS 1.3 handshake records are not decrypted in MPC: buffer the raw
        // bytes until the prover commits the flight and reveals the handshake
        // traffic secrets.
        if !self.app_epoch {
            self.flight.push(msg.encode());
            return Ok(());
        }

        // TLS 1.3 application epoch: the wire payload is
        // `ciphertext || tag`, with no explicit nonce.
        let OpaqueMessage {
            typ,
            version,
            payload,
        } = msg;

        self.core.push_decrypt(typ, version, payload.0).await?;

        Ok(())
    }

    pub(super) fn next_incoming(&mut self) -> Result<Option<PlainMessage>, MpcTlsError> {
        // The TLS 1.3 handshake epoch is decrypted locally, outside the MPC
        // record layer, once the flight has been committed.
        if let Some(message) = self.plain.pop_front() {
            debug!(
                "processing incoming TLS 1.3 message, type: {:?}, len: {}",
                message.typ,
                message.payload.0.len()
            );

            return Ok(Some(message));
        }

        Ok(self.core.next_decrypted())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn push_outgoing(&mut self, msg: PlainMessage) -> Result<(), MpcTlsError> {
        // The TLS 1.3 client handshake epoch is sealed locally with the client
        // handshake traffic secret. Only the application epoch goes through
        // the MPC record layer.
        if !self.app_epoch {
            let protection = self.client_protection.as_mut().ok_or_else(|| {
                MpcTlsError::state("TLS 1.3 client handshake protection is not initialized")
            })?;

            debug!(
                "sealing outgoing TLS 1.3 message, type: {:?}, len: {}",
                msg.typ,
                msg.payload.0.len()
            );

            let payload = protection.seal(msg.typ.get_u8(), &msg.payload.0);

            self.out.push_back(OpaqueMessage {
                typ: ContentType::ApplicationData,
                // RFC 8446 §5.1: TLS 1.3 records use the legacy TLS 1.2
                // record version on the wire; the real version is negotiated
                // separately.
                version: ProtocolVersion::TLSv1_2,
                payload: Payload::new(payload),
            });

            return Ok(());
        }

        self.core.push_outgoing(msg).await
    }

    pub(super) fn next_outgoing(&mut self) -> Result<Option<OpaqueMessage>, MpcTlsError> {
        // Locally sealed TLS 1.3 handshake records take precedence.
        if let Some(message) = self.out.pop_front() {
            debug!(
                "sending outgoing TLS 1.3 message, type: {:?}, len: {}",
                message.typ,
                message.payload.0.len()
            );

            return Ok(Some(message));
        }

        Ok(self.core.next_encrypted())
    }

    pub(super) async fn start_traffic(&mut self) -> Result<(), MpcTlsError> {
        self.core.start_traffic().await?;
        self.app_epoch = true;

        Ok(())
    }

    pub(super) async fn flush(&mut self, is_decrypting: bool) -> Result<(), MpcTlsError> {
        self.core.flush_record_layer(is_decrypting).await
    }

    /// Returns whether the session has no buffered TLS data.
    pub(super) fn is_empty(&self) -> bool {
        self.core.is_empty() && self.plain.is_empty() && self.out.is_empty()
    }

    /// Closes the connection and builds the TLS 1.3 transcript.
    #[instrument(name = "close_connection_tls13", level = "debug", skip_all, err)]
    pub(super) async fn close(self) -> Result<Tls13CloseOutput, MpcTlsError> {
        let Tls13Session {
            core:
                MpcCore {
                    mut ctx,
                    vm,
                    mut record_layer,
                    ..
                },
            sent_raw,
            server_hello_raw,
            flight,
            secrets,
            time,
            binding,
            ..
        } = self;

        let secrets = secrets
            .ok_or_else(|| MpcTlsError::state("TLS 1.3 handshake traffic secrets not revealed"))?;

        debug!("closing TLS 1.3 connection");

        ctx.io_mut().send(Message::CloseConnection).await?;

        let (sent_records, recv_records) = record_layer.commit(&mut ctx, vm).await?;

        let time =
            time.ok_or_else(|| MpcTlsError::state("TLS 1.3 connection closed before ServerHello"))?;

        let binding =
            binding.ok_or_else(|| MpcTlsError::state("TLS 1.3 certificate binding was not set"))?;

        let mut recv_raw = server_hello_raw.clone();
        for record in &flight {
            recv_raw.extend_from_slice(record);
        }

        // Supplying the raw handshake bytes and secrets lets the builder
        // decrypt the flight and extract the server cert chain/signature,
        // while the supplied app records take precedence for the app epoch.
        // The leader keeps the raw encrypted flight in its TlsOutput so the
        // prover can disclose it later with the server identity proof.
        let (transcript, tls13_handshake_transcript) = TlsTranscript::builder()
            .time(time)
            .version(TlsVersion::V1_3)
            .certificate_binding(CertBinding::V1_3(binding))
            .handshake_secrets(secrets.client, secrets.server)
            .tls_sent(&sent_raw)
            .tls_recv(&recv_raw)
            .records_sent(sent_records)
            .records_recv(recv_records)
            .build_with_handshake_transcript()
            .map_err(MpcTlsError::other)?;

        let metadata = transcript
            .tls13_record_metadata()
            .map_err(MpcTlsError::other)?;

        ctx.io_mut().send(Message::Tls13Close { metadata }).await?;

        Ok((
            ctx,
            record_layer,
            transcript,
            tls13_handshake_transcript,
            Tls13HandshakeRaw::new(sent_raw, server_hello_raw, flight),
            secrets,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use mpz_common::context::test_st_context;
    use mpz_core::Block;
    use mpz_ideal_vm::IdealVm;
    use mpz_ot::ideal::rcot::ideal_rcot;
    use mpz_ot::rcot::shared::{SharedRCOTReceiver, SharedRCOTSender};
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::sync::Arc;
    use tls_core::msgs::handshake::Random;
    use tokio::sync::Mutex;

    fn make_leader() -> MpcTlsLeader {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .tls_version(TlsVersion::V1_3)
            .build()
            .unwrap();
        let (ctx, _) = test_st_context(1024);
        let mut rng = StdRng::seed_from_u64(10);
        let (send, recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));
        let vm: crate::Vm = Arc::new(Mutex::new(IdealVm::new()));
        MpcTlsLeader::new(
            config,
            ctx,
            vm,
            SharedRCOTSender::new(send),
            SharedRCOTReceiver::new(recv),
        )
    }

    #[tokio::test]
    async fn tls13_prepare_handshake_keys_requires_ready_state() {
        let mut leader = make_leader();
        leader.set_tls13_handshake_raw(vec![1], vec![2]);
        leader.set_tls13_cert_binding([3; 32], SignatureScheme13::RsaPssRsaeSha256);
        assert!(leader.finish().is_none());

        let hs = HandshakeData13 {
            server_random: Random([0; 32]),
            server_key: PublicKey::new(tls_core::msgs::enums::NamedGroup::secp256r1, &[0x04; 65]),
        };
        let err = leader
            .prepare_handshake_keys(hs, [0; 32])
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("must be in ready state to prepare handshake keys")
        );
        assert!(leader.finish().is_none());
    }
}
