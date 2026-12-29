//! TLS 1.2 leader session.
//!
//! Owns the PRF and TLS 1.2 handshake/record state. The version-neutral VM,
//! key-exchange and record-layer plumbing lives in [`super::mpc_core::MpcCore`].

use super::mpc_core::MpcCore;
use super::{HandshakeData, MpcTlsLeader, Pending, State};
use crate::{
    MpcTlsError,
    config::{curve_from_named_group, named_group_from_curve},
    msg::{Message, ServerHello},
    tls12::{flush_prf, verify_transcript},
};
use hmac_sha256::Prf;
use key_exchange::PublicKey as KePublicKey;
use mpz_common::Context;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::DecodeFutureTyped;
use serio::SinkExt;
use tls_core::{
    key::PublicKey,
    msgs::{
        handshake::Random,
        message::{OpaqueMessage, PlainMessage},
    },
    verify::verify_sig_determine_alg,
};
use tlsn_core::{
    connection::{CertBinding, CertBindingV1_2, ServerSignature, TlsVersion},
    transcript::{ServerFinishedTranscriptHash, Tls12HandshakeTranscript, TlsTranscript},
    webpki::CertificateDer,
};
use tracing::{debug, instrument};

/// TLS 1.2 leader state.
pub(super) struct Tls12Session {
    pub(super) core: MpcCore,
    pub(super) prf: Prf,
    pub(super) client_random: Random,
    pub(super) cf_vd_fut: DecodeFutureTyped<BitVec, [u8; 12]>,
    pub(super) sf_vd_fut: DecodeFutureTyped<BitVec, [u8; 12]>,
    pub(super) cf_vd: Option<[u8; 12]>,
    pub(super) sf_vd: Option<[u8; 12]>,
    pub(super) time: u64,
    pub(super) hs: HandshakeData,
    /// Canonical TLS 1.2 handshake transcript hashed for the server Finished
    /// message (`ClientHello..client Finished`), handed over by the client
    /// before close. `None` if the connection closed before it was captured.
    pub(super) sf_transcript: Option<Vec<u8>>,
    /// Hash of the server Finished handshake transcript.
    pub(super) sf_hash: Option<ServerFinishedTranscriptHash>,
}

impl MpcTlsLeader {
    /// Initializes the key exchange for the server-selected curve.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn begin_key_exchange(
        &mut self,
        server_random: [u8; 32],
        server_key: PublicKey,
    ) -> Result<(), MpcTlsError> {
        let curve = curve_from_named_group(server_key.group)
            .ok_or_else(|| MpcTlsError::hs("unsupported server public key group"))?;

        let State::Ready {
            core, client_key, ..
        } = &mut self.state
        else {
            return Err(MpcTlsError::state(
                "must be in ready state to begin key exchange",
            ));
        };

        let mut ke = core
            .ke
            .take()
            .ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;
        let pms_out = core
            .pms_out
            .ok_or_else(|| MpcTlsError::state("padded PMS output is not allocated"))?;

        core.ctx
            .io_mut()
            .send(Message::ServerHello(ServerHello {
                random: server_random,
                key: server_key.clone(),
            }))
            .await?;

        ke.set_server_key(KePublicKey::new(curve, server_key.key))?;

        {
            let mut vm = core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            ke.alloc_vm(&mut *vm, pms_out)?;
        }

        let vm = core.vm.clone();
        let (_, (mut ke, key_share)) = core
            .ctx
            .try_join(
                move |ctx| {
                    Box::pin(async move {
                        let mut vm = vm
                            .try_lock_owned()
                            .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                        vm.preprocess(ctx).await.map_err(MpcTlsError::preprocess)?;
                        Ok::<_, MpcTlsError>(())
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        let mut ke = ke;
                        let pk = ke.client_key()?;
                        let key_share =
                            PublicKey::new(named_group_from_curve(pk.curve()), pk.sec1());
                        ke.compute_shares(ctx).await?;
                        Ok::<_, MpcTlsError>((ke, key_share))
                    })
                },
            )
            .await
            .map_err(MpcTlsError::preprocess)??;

        {
            let mut vm = core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            ke.assign(&mut *vm)?;
            vm.flush(&mut core.ctx)
                .await
                .map_err(MpcTlsError::preprocess)?;
        }

        *client_key = Some(key_share);
        core.ke = Some(ke);

        Ok(())
    }

    /// Computes the session keys from the handshake data collected by the
    /// client, preparing the record layer for encryption.
    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn prepare_encryption(
        &mut self,
        hs: HandshakeData,
    ) -> Result<(), MpcTlsError> {
        let State::Ready {
            core,
            client_random,
            pending,
            ..
        } = self.state.take()
        else {
            return Err(MpcTlsError::state(
                "must be in ready state to prepare encryption",
            ));
        };

        let Pending::Tls12 {
            mut prf,
            cf_vd_fut,
            sf_vd_fut,
        } = pending
        else {
            return Err(MpcTlsError::state(
                "TLS 1.2 prepare_encryption used with a non-TLS 1.2 session",
            ));
        };

        let MpcCore {
            mut ctx,
            vm,
            ke,
            pms_out,
            record_layer,
        } = core;

        let mut ke = ke.ok_or_else(|| MpcTlsError::state("key exchange is not initialized"))?;

        debug!("preparing encryption");

        let time = web_time::UNIX_EPOCH
            .elapsed()
            .expect("system time is available")
            .as_secs();

        prf.set_server_random(hs.server_random.0)?;

        {
            let mut vm = vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            flush_prf(&mut prf, &mut *vm, &mut ctx).await?;
        }

        ke.finalize().await?;

        let mut core = MpcCore {
            ctx,
            vm,
            ke: Some(ke),
            pms_out,
            record_layer,
        };
        core.setup_record_layer().await?;

        debug!("encryption prepared");

        self.state = State::Active12(Tls12Session {
            core,
            prf,
            client_random,
            cf_vd_fut,
            sf_vd_fut,
            cf_vd: None,
            sf_vd: None,
            time,
            hs,
            sf_transcript: None,
            sf_hash: None,
        });

        Ok(())
    }

    /// Stores the raw TLS 1.2 handshake transcript hashed for the server
    /// Finished message (`ClientHello..client Finished`).
    pub(crate) fn set_tls12_sf_transcript(&mut self, transcript: Vec<u8>) {
        if let State::Active12(session) = &mut self.state {
            session.sf_transcript = Some(transcript);
        }
    }
}

impl Tls12Session {
    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn get_client_finished_vd(
        &mut self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        debug!("computing client finished verify data");

        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| MpcTlsError::hs("client finished handshake hash is not 32 bytes"))?;

        self.core
            .ctx
            .io_mut()
            .send(Message::ClientFinishedVd(hash))
            .await?;

        self.prf.set_cf_hash(hash)?;

        {
            let mut vm = self
                .core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            flush_prf(&mut self.prf, &mut *vm, &mut self.core.ctx).await?;
        }

        let vd = self
            .cf_vd_fut
            .try_recv()
            .map_err(MpcTlsError::hs)?
            .ok_or_else(|| MpcTlsError::hs("cf_vd is not decoded"))?;

        self.cf_vd = Some(vd);

        Ok(vd.to_vec())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn get_server_finished_vd(
        &mut self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        debug!("computing server finished verify data");

        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| MpcTlsError::hs("server finished handshake hash is not 32 bytes"))?;

        self.sf_hash = Some(ServerFinishedTranscriptHash::new(hash));

        self.core
            .ctx
            .io_mut()
            .send(Message::ServerFinishedVd(hash))
            .await?;

        self.prf.set_sf_hash(hash)?;

        {
            let mut vm = self
                .core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            flush_prf(&mut self.prf, &mut *vm, &mut self.core.ctx).await?;
        }

        let vd = self
            .sf_vd_fut
            .try_recv()
            .map_err(MpcTlsError::hs)?
            .ok_or_else(|| MpcTlsError::hs("sf_vd is not decoded"))?;

        self.sf_vd = Some(vd);

        Ok(vd.to_vec())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn push_incoming(&mut self, msg: OpaqueMessage) -> Result<(), MpcTlsError> {
        let OpaqueMessage {
            typ,
            version,
            payload,
        } = msg;

        debug!(
            "received incoming message, type: {:?}, len: {}",
            typ,
            payload.0.len()
        );

        self.core.push_decrypt(typ, version, payload.0).await?;

        Ok(())
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(super) async fn push_outgoing(&mut self, msg: PlainMessage) -> Result<(), MpcTlsError> {
        self.core.push_outgoing(msg).await
    }

    pub(super) async fn start_traffic(&mut self) -> Result<(), MpcTlsError> {
        self.core.start_traffic().await
    }

    /// Closes the connection and builds the TLS 1.2 transcript.
    #[instrument(name = "close_connection_tls12", level = "debug", skip_all, err)]
    pub(super) async fn close(
        self,
    ) -> Result<
        (
            Context,
            crate::record_layer::RecordLayer,
            TlsTranscript,
            Option<Tls12HandshakeTranscript>,
        ),
        MpcTlsError,
    > {
        let Tls12Session {
            core:
                MpcCore {
                    mut ctx,
                    vm,
                    mut record_layer,
                    ..
                },
            client_random,
            cf_vd,
            sf_vd,
            time,
            hs,
            sf_transcript,
            sf_hash,
            ..
        } = self;

        let tls12_handshake_transcript = sf_transcript.map(Tls12HandshakeTranscript::new);

        let sf_hash = sf_hash.ok_or(MpcTlsError::state("server finished hash not set"))?;

        debug!("closing connection");

        ctx.io_mut().send(Message::CloseConnection).await?;

        debug!("committing to transcript");

        let (sent_records, recv_records) = record_layer.commit(&mut ctx, vm).await?;

        debug!("committed to transcript");

        let cf_vd = cf_vd.ok_or(MpcTlsError::state("client finished verify data not set"))?;
        let sf_vd = sf_vd.ok_or(MpcTlsError::state("server finished verify data not set"))?;

        let server_cert_chain = hs
            .server_cert_details
            .cert_chain()
            .iter()
            .map(|cert| CertificateDer(cert.0.clone()))
            .collect();

        let mut sig_msg = Vec::new();
        sig_msg.extend_from_slice(&client_random.0);
        sig_msg.extend_from_slice(&hs.server_random.0);
        sig_msg.extend_from_slice(hs.server_kx_details.kx_params());

        let server_signature_alg = verify_sig_determine_alg(
            &hs.server_cert_details.cert_chain()[0],
            &sig_msg,
            hs.server_kx_details.kx_sig(),
        )
        .expect("only supported signature should have been accepted");

        let server_signature = ServerSignature {
            alg: server_signature_alg.into(),
            sig: hs.server_kx_details.kx_sig().sig.0.clone(),
        };

        let binding = CertBinding::V1_2(CertBindingV1_2 {
            client_random: client_random.0,
            server_random: hs.server_random.0,
            server_ephemeral_key: hs
                .server_key
                .try_into()
                .expect("only supported key scheme should have been accepted"),
        });

        let transcript = TlsTranscript::builder()
            .time(time)
            .version(TlsVersion::V1_2)
            .server_signature(server_signature)
            .server_cert_chain(server_cert_chain)
            .certificate_binding(binding)
            .server_finished_transcript_hash(sf_hash)
            .records_sent(sent_records)
            .records_recv(recv_records)
            .build()
            .map_err(MpcTlsError::other)?;

        verify_transcript(&transcript, cf_vd, sf_vd)?;

        Ok((ctx, record_layer, transcript, tls12_handshake_transcript))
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
    use tls_core::cert::ServerCertDetails;
    use tls_core::ke::ServerKxDetails;
    use tls_core::msgs::enums::{NamedGroup, SignatureScheme};
    use tls_core::msgs::handshake::{DigitallySignedStruct, Random};
    use tokio::sync::Mutex;

    fn make_leader() -> MpcTlsLeader {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .build()
            .unwrap();
        let (ctx, _) = test_st_context(1024);
        let mut rng = StdRng::seed_from_u64(9);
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

    fn dummy_handshake_data() -> HandshakeData {
        HandshakeData {
            server_random: Random([0; 32]),
            server_key: PublicKey::new(NamedGroup::secp256r1, &[0x04; 65]),
            server_cert_details: ServerCertDetails::new(vec![], vec![], None),
            server_kx_details: ServerKxDetails::new(
                vec![],
                DigitallySignedStruct::new(SignatureScheme::RSA_PKCS1_SHA256, vec![]),
            ),
        }
    }

    #[tokio::test]
    async fn tls12_transitions_require_ready_state() {
        let mut leader = make_leader();
        leader.set_tls12_sf_transcript(vec![1, 2, 3]);
        assert!(leader.finish().is_none());

        let err = leader
            .begin_key_exchange([0; 32], PublicKey::new(NamedGroup::secp256r1, &[0x04; 65]))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("must be in ready state to begin key exchange")
        );

        let err = leader
            .prepare_encryption(dummy_handshake_data())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("must be in ready state to prepare encryption")
        );
        assert!(leader.finish().is_none());
    }

    #[tokio::test]
    async fn tls12_begin_key_exchange_rejects_unsupported_group() {
        let mut leader = make_leader();
        let err = leader
            .begin_key_exchange([0; 32], PublicKey::new(NamedGroup::secp521r1, &[0x04; 133]))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported server public key group")
        );
    }
}
