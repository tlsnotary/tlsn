//! TLS 1.2 helpers shared by the MPC-TLS roles.

use hmac_sha256::{Prf, PrfOutput};
use key_exchange::{KeyExchange, PublicKey as KePublicKey};
use mpz_common::Context;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    Array, DecodeFutureTyped, MemoryExt,
    binary::{Binary, U8},
};
use mpz_vm_core::{CallableExt, Vm};
use tls_core::msgs::{
    alert::AlertMessagePayload,
    codec::{Codec, Reader},
    enums::AlertDescription,
};
use tlsn_core::transcript::{ContentType, Record, TlsTranscript};

use crate::{Config, MpcTlsError, SessionKeysVersion, record_layer::RecordLayer};

/// TLS session keys.
#[derive(Debug, Clone)]
pub struct SessionKeys {
    /// Client write key.
    pub client_write_key: Array<U8, 16>,
    /// Client write IV.
    pub client_write_iv: Array<U8, 4>,
    /// Server write key.
    pub server_write_key: Array<U8, 16>,
    /// Server write IV.
    pub server_write_iv: Array<U8, 4>,
    /// Server write MAC key.
    pub server_write_mac_key: Array<U8, 16>,
}

/// Allocates the MPC resources for a connection: the key exchange, the PRFs
/// and the record layer.
///
/// Both the TLS 1.2 PRF and the TLS 1.3 key schedule are allocated up front;
/// only the negotiated one is driven after the handshake version is known,
/// matching the proxy-mode finalize flow.
///
/// Returns the TLS 1.2 session keys, the TLS 1.3 schedule output and the
/// decode futures for the client and server Finished verify data.
#[allow(clippy::type_complexity)]
pub(crate) fn alloc_session12(
    vm: &mut (dyn Vm<Binary> + Send + Sync),
    config: &Config,
    ke: &mut (dyn KeyExchange<Key = KePublicKey> + Send + Sync),
    prf: &mut Prf,
    record_layer: &mut RecordLayer,
) -> Result<
    (
        SessionKeysVersion,
        DecodeFutureTyped<BitVec, [u8; 12]>,
        DecodeFutureTyped<BitVec, [u8; 12]>,
        Array<U8, 64>,
    ),
    MpcTlsError,
> {
    ke.alloc_mpc()?;
    let pms_out: Array<U8, 64> = vm.alloc_output().map_err(MpcTlsError::alloc)?;
    let PrfOutput { keys, cf_vd, sf_vd } = prf.alloc_pms(&mut *vm, pms_out)?;

    // The record layer's AEAD state (key schedule, GHASH key and keystream) is
    // built here, before the handshake reveals the negotiated version, so the
    // expected version must be configured up front.
    record_layer.set_keys12(
        keys.client_write_key,
        keys.client_iv,
        keys.server_write_key,
        keys.server_iv,
    )?;

    let cf_vd = vm.decode(cf_vd).map_err(MpcTlsError::alloc)?;
    let sf_vd = vm.decode(sf_vd).map_err(MpcTlsError::alloc)?;

    let server_write_mac_key = record_layer.alloc(
        &mut *vm,
        config.max_sent_records,
        config.max_recv_records_online,
        config.max_sent,
        config.max_recv_online,
        config.max_recv,
    )?;

    let keys = SessionKeysVersion::V1_2(SessionKeys {
        client_write_key: keys.client_write_key,
        client_write_iv: keys.client_iv,
        server_write_key: keys.server_write_key,
        server_write_iv: keys.server_iv,
        server_write_mac_key,
    });

    Ok((keys, cf_vd, sf_vd, pms_out))
}

/// Flushes the PRF, executing the VM until the PRF has no more work.
pub(crate) async fn flush_prf(
    prf: &mut Prf,
    vm: &mut (dyn Vm<Binary> + Send + Sync),
    ctx: &mut Context,
) -> Result<(), MpcTlsError> {
    while prf.wants_flush() {
        prf.flush(&mut *vm).map_err(MpcTlsError::hs)?;
        vm.execute_all(ctx).await.map_err(MpcTlsError::hs)?;
    }

    Ok(())
}

/// Verifies the Finished verify data in `transcript` against the values
/// computed in MPC, and that both directions of the connection were closed
/// properly.
pub(crate) fn verify_transcript(
    transcript: &TlsTranscript,
    expected_cf_vd: [u8; 12],
    expected_sf_vd: [u8; 12],
) -> Result<(), MpcTlsError> {
    let cf_vd = transcript
        .cf_vd()
        .expect("client finished verify data should be available");
    if cf_vd != expected_cf_vd {
        return Err(MpcTlsError::peer("client verify data is incorrect"));
    }

    let sf_vd = transcript
        .sf_vd()
        .expect("server finished verify data should be available");
    if sf_vd != expected_sf_vd {
        return Err(MpcTlsError::peer("server verify data is incorrect"));
    }

    check_close_notify(transcript.sent())?;
    check_close_notify(transcript.recv())?;

    Ok(())
}

pub(crate) fn check_close_notify(records: &[Record]) -> Result<(), MpcTlsError> {
    let Some(last_record) = records.last() else {
        return Ok(());
    };

    match last_record.typ {
        ContentType::ApplicationData => {}
        ContentType::Alert => {
            let payload = last_record
                .plaintext
                .as_ref()
                .ok_or_else(|| MpcTlsError::peer("alert content was hidden from the follower"))?;

            let mut reader = Reader::init(payload);
            let alert = AlertMessagePayload::read(&mut reader)
                .ok_or_else(|| MpcTlsError::peer("alert message was malformed"))?;

            let AlertDescription::CloseNotify = alert.description else {
                return Err(MpcTlsError::peer(
                    "last record is an alert that is not close notify",
                ));
            };
        }
        typ => {
            return Err(MpcTlsError::peer(format!(
                "last record has unexpected record content type: {typ:?}",
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_close_notify() {
        fn record(typ: ContentType, plaintext: Option<Vec<u8>>) -> Record {
            Record::tls12(0, typ, plaintext, Vec::new(), Vec::new(), None)
        }

        let close_notify = AlertMessagePayload {
            level: tls_core::msgs::enums::AlertLevel::Warning,
            description: AlertDescription::CloseNotify,
        };
        let mut payload = Vec::new();
        close_notify.encode(&mut payload);

        // No records, application data, or a trailing close_notify are fine.
        assert!(check_close_notify(&[]).is_ok());
        assert!(check_close_notify(&[record(ContentType::ApplicationData, None)]).is_ok());
        assert!(check_close_notify(&[record(ContentType::Alert, Some(payload))]).is_ok());

        // Hidden alert content, malformed alerts, other alerts and other
        // content types are rejected.
        assert!(check_close_notify(&[record(ContentType::Alert, None)]).is_err());
        assert!(check_close_notify(&[record(ContentType::Alert, Some(vec![0xff]))]).is_err());
        let unexpected = AlertMessagePayload {
            level: tls_core::msgs::enums::AlertLevel::Fatal,
            description: AlertDescription::HandshakeFailure,
        };
        let mut payload = Vec::new();
        unexpected.encode(&mut payload);
        assert!(check_close_notify(&[record(ContentType::Alert, Some(payload))]).is_err());
        assert!(check_close_notify(&[record(ContentType::Handshake, None)]).is_err());
    }
}
