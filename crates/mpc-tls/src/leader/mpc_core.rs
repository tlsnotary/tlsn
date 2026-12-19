//! Version-neutral MPC core for the TLS 1.2 and 1.3 leaders.

use crate::{
    MpcTlsError, Vm,
    msg::{Decrypt, Encrypt, Message},
    record_layer::RecordLayer,
};
use key_exchange::{KeyExchange, PublicKey as KePublicKey};
use mpz_common::Context;
use mpz_memory_core::{Array, binary::U8};
use serio::SinkExt;
use tls_core::msgs::{
    base::Payload,
    enums::{ContentType, ProtocolVersion},
    message::{OpaqueMessage, PlainMessage},
};
use tracing::debug;

/// The version-independent MPC core of a leader session.
pub(super) struct MpcCore {
    pub(super) ctx: Context,
    pub(super) vm: Vm,
    pub(super) ke: Option<Box<dyn KeyExchange<Key = KePublicKey> + Send + Sync + 'static>>,
    pub(super) pms_out: Option<Array<U8, 64>>,
    pub(super) record_layer: RecordLayer,
}

/// Pops the next decrypted plaintext record from a record layer.
pub(super) fn decrypted(record_layer: &mut RecordLayer) -> Option<PlainMessage> {
    let record = record_layer.next_decrypted().map(|record| PlainMessage {
        typ: record.typ,
        version: record.version,
        payload: Payload::new(
            record
                .plaintext
                .expect("leader should always know plaintext"),
        ),
    });

    if let Some(record) = &record {
        debug!(
            "processing incoming message, type: {:?}, len: {}",
            record.typ,
            record.payload.0.len()
        );
    }

    record
}

/// Pops the next encrypted wire record from a record layer.
pub(super) fn encrypted(record_layer: &mut RecordLayer) -> Option<OpaqueMessage> {
    let record = record_layer.next_encrypted().map(|record| {
        let mut payload = record.explicit_nonce;
        payload.extend_from_slice(&record.ciphertext);
        payload.extend_from_slice(&record.tag.expect("leader should always know tag"));
        OpaqueMessage {
            typ: record.typ,
            version: record.version,
            payload: Payload::new(payload),
        }
    });

    if let Some(record) = &record {
        debug!(
            "sending outgoing message, type: {:?}, len: {}",
            record.typ,
            record.payload.0.len()
        );
    }

    record
}

impl MpcCore {
    /// Pops the next decrypted plaintext record.
    pub(super) fn next_decrypted(&mut self) -> Option<PlainMessage> {
        decrypted(&mut self.record_layer)
    }

    /// Pops the next encrypted wire record.
    pub(super) fn next_encrypted(&mut self) -> Option<OpaqueMessage> {
        encrypted(&mut self.record_layer)
    }

    /// Encrypts and queues an outgoing plaintext record.
    pub(super) async fn push_outgoing(&mut self, msg: PlainMessage) -> Result<(), MpcTlsError> {
        debug!(
            "encrypting outgoing message, type: {:?}, len: {}",
            msg.typ,
            msg.payload.0.len()
        );

        let PlainMessage {
            typ,
            version,
            payload,
        } = msg;
        let plaintext = payload.0;
        let len = plaintext.len();

        // Only the contents of application data is hidden from the follower.
        let public_plaintext = match typ {
            ContentType::ApplicationData => None,
            _ => Some(plaintext.clone()),
        };

        self.record_layer
            .push_encrypt(typ, version, len, Some(plaintext))?;

        self.ctx
            .io_mut()
            .send(Message::Encrypt(Encrypt {
                typ,
                version,
                len,
                plaintext: public_plaintext,
            }))
            .await?;

        Ok(())
    }

    /// Queues an incoming ciphertext for MPC decryption.
    pub(super) async fn push_decrypt(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        payload: Vec<u8>,
    ) -> Result<(), MpcTlsError> {
        self.record_layer
            .push_decrypt(typ, version, payload.clone())?;

        self.ctx
            .io_mut()
            .send(Message::Decrypt(Decrypt {
                typ,
                version,
                payload,
            }))
            .await?;

        Ok(())
    }

    /// Starts application traffic on the record layer.
    pub(super) async fn start_traffic(&mut self) -> Result<(), MpcTlsError> {
        self.record_layer.start_traffic();
        self.ctx.io_mut().send(Message::StartTraffic).await?;

        Ok(())
    }

    /// Sets up the record layer for the negotiated version.
    pub(super) async fn setup_record_layer(&mut self) -> Result<(), MpcTlsError> {
        self.record_layer.setup(&mut self.ctx).await?;

        Ok(())
    }

    /// Returns whether the record layer has no buffered data.
    pub(super) fn is_empty(&self) -> bool {
        self.record_layer.is_empty()
    }

    /// Flushes the MPC record layer, if it has buffered work.
    pub(super) async fn flush_record_layer(
        &mut self,
        is_decrypting: bool,
    ) -> Result<(), MpcTlsError> {
        if !self.record_layer.wants_flush() {
            debug!("record layer is empty, skipping flush");
            return Ok(());
        }

        debug!("flushing record layer");

        self.ctx
            .io_mut()
            .send(Message::Flush { is_decrypting })
            .await?;

        self.record_layer
            .flush(&mut self.ctx, self.vm.clone(), is_decrypting)
            .await
    }
}
