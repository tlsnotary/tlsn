//! TLS record layer.

pub(crate) mod aead;
mod aes_gcm;
mod decrypt;
mod encrypt;

use std::{collections::VecDeque, mem::take, sync::Arc};

use aead::MpcAesGcm;
use futures::TryFutureExt;
use mpz_common::{Context, Task};
use mpz_memory_core::{
    Array,
    binary::{Binary, U8},
};
use mpz_vm_core::Vm as VmTrait;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tls_core::{
    cipher::{make_tls12_aad, make_tls13_aad},
    msgs::enums::{ContentType, ProtocolVersion},
};
use tlsn_core::transcript::Record;
use tokio::sync::Mutex;
use tracing::{debug, instrument};

use crate::{
    MpcTlsError, Role, Vm,
    record_layer::{aes_gcm::AesGcm, decrypt::DecryptOp, encrypt::EncryptOp},
    tls13::strip_inner_plaintext,
};
pub(crate) use decrypt::DecryptMode;
pub(crate) use encrypt::EncryptMode;

const MAX_RECORD_SIZE: usize = 1026 * 16;
// This limits how much the leader can cause the follower to allocate.
const MAX_BUFFER_SIZE: usize = (16 * (1 << 20)) / MAX_RECORD_SIZE;

/// AEAD tag length, identical for TLS 1.2 and TLS 1.3 record protection.
const TAG_LEN: usize = 16;

/// AES-GCM explicit nonce length (TLS 1.2).
const EXPLICIT_NONCE_LEN: usize = 8;

/// The record protection in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RecordVersion {
    /// TLS 1.2: 4-byte IV and an 8-byte explicit nonce on the wire.
    #[default]
    Tls12,
    /// TLS 1.3: 12-byte IV, no explicit nonce, and an inner content type.
    Tls13,
}

/// Builds the public TLS 1.3 sequence pad `0^4 || seq`.
fn tls13_seq_pad(seq: u64) -> Vec<u8> {
    let mut pad = Vec::with_capacity(12);
    pad.extend_from_slice(&[0u8; 4]);
    pad.extend_from_slice(&seq.to_be_bytes());

    pad
}

type SplitPayload = (Option<Vec<u8>>, Vec<u8>, Vec<u8>);

/// Splits a wire payload into `(explicit nonce, ciphertext, tag)`.
///
/// TLS 1.3 has no explicit nonce; the record layer derives it from the
/// sequence number.
fn split_payload(
    version: RecordVersion,
    mut payload: Vec<u8>,
) -> Result<SplitPayload, MpcTlsError> {
    if payload.len() < TAG_LEN {
        return Err(MpcTlsError::record_layer("ciphertext record is too short"));
    }

    let tag = payload.split_off(payload.len() - TAG_LEN);
    let (explicit_nonce, ciphertext) = match version {
        RecordVersion::Tls12 => {
            if payload.len() < EXPLICIT_NONCE_LEN {
                return Err(MpcTlsError::record_layer("ciphertext record is too short"));
            }

            let ciphertext = payload.split_off(EXPLICIT_NONCE_LEN);
            (Some(payload), ciphertext)
        }
        RecordVersion::Tls13 => (None, payload),
    };

    Ok((explicit_nonce, ciphertext, tag))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PlainRecord {
    pub(crate) typ: ContentType,
    pub(crate) version: ProtocolVersion,
    pub(crate) plaintext: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EncryptedRecord {
    pub(crate) typ: ContentType,
    pub(crate) version: ProtocolVersion,
    pub(crate) explicit_nonce: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) tag: Option<Vec<u8>>,
}

enum State {
    Init,
    Online {
        recv_otp: Option<Vec<u8>>,
        sent_records: Vec<Record>,
        recv_records: Vec<Record>,
    },
    Complete,
    Error,
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Error)
    }
}

/// MPC-TLS record layer.
pub(crate) struct RecordLayer {
    role: Role,
    version: RecordVersion,
    write_seq: u64,
    read_seq: u64,
    encrypter: Arc<Mutex<MpcAesGcm>>,
    decrypter: Arc<Mutex<MpcAesGcm>>,
    aes_gcm: AesGcm,
    state: State,
    /// Whether the record layer has started processing application data.
    started: bool,
    /// Number of bytes sent.
    sent: usize,
    /// Number of bytes received and decrypted online.
    recv_online: usize,
    /// Number of bytes received.
    recv: usize,
    /// Maximum number of bytes sent.
    max_sent: usize,
    /// Maximum number of bytes received to be decrypted online.
    max_recv_online: usize,
    /// Maximum number of bytes received.
    max_recv: usize,

    encrypt_buffer: Vec<EncryptOp>,
    decrypt_buffer: Vec<DecryptOp>,
    encrypted_buffer: VecDeque<EncryptedRecord>,
    decrypted_buffer: VecDeque<PlainRecord>,
}

impl RecordLayer {
    /// Creates a new record layer.
    pub(crate) fn new(role: Role, encrypter: MpcAesGcm, decrypter: MpcAesGcm) -> Self {
        Self {
            role,
            version: RecordVersion::default(),
            write_seq: 0,
            read_seq: 0,
            encrypter: Arc::new(Mutex::new(encrypter)),
            decrypter: Arc::new(Mutex::new(decrypter)),
            aes_gcm: AesGcm::new(role),
            state: State::Init,
            started: false,
            sent: 0,
            recv_online: 0,
            recv: 0,
            max_sent: 0,
            max_recv_online: 0,
            max_recv: 0,
            encrypt_buffer: Vec::new(),
            decrypt_buffer: Vec::new(),
            encrypted_buffer: VecDeque::new(),
            decrypted_buffer: VecDeque::new(),
        }
    }

    /// Allocates resources for the record layer, returning a reference
    /// to the server write MAC key.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `sent_records` - Number of sent records to allocate.
    /// * `recv_records` - Number of received records to allocate.
    /// * `sent_len` - Total length of sent records to allocate.
    /// * `recv_len_online` - Total length of received records to be decrypted
    ///   online.
    /// * `recv_len` - Total length of received records to allocate.
    pub(crate) fn alloc(
        &mut self,
        vm: &mut dyn VmTrait<Binary>,
        sent_records: usize,
        recv_records: usize,
        sent_len: usize,
        recv_len_online: usize,
        recv_len: usize,
    ) -> Result<Array<U8, 16>, MpcTlsError> {
        let State::Init = self.state.take() else {
            return Err(MpcTlsError::other("record layer is already allocated"));
        };

        let mut encrypt = self
            .encrypter
            .try_lock()
            .map_err(|_| MpcTlsError::other("encrypt lock is held"))?;

        let mut decrypt = self
            .decrypter
            .try_lock()
            .map_err(|_| MpcTlsError::other("decrypt lock is held"))?;

        // TLS 1.3 appends an inner content type to every encrypted record.
        // Provision one extra byte per record unconditionally; TLS 1.2 simply
        // leaves the slack unused.
        encrypt
            .alloc(vm, sent_records, sent_len + sent_records)
            .map_err(MpcTlsError::record_layer)?;

        decrypt
            .alloc(vm, recv_records, recv_len_online)
            .map_err(MpcTlsError::record_layer)?;

        let recv_otp = match self.role {
            Role::Leader => {
                let mut recv_otp = vec![0u8; recv_len_online];
                rand::rng().fill_bytes(&mut recv_otp);

                Some(recv_otp)
            }
            Role::Follower => None,
        };

        // The local finalization decrypter decrypts deferred received records
        // on the leader after the connection closes.
        self.aes_gcm.alloc(vm)?;

        self.max_sent += sent_len;
        self.max_recv_online += recv_len_online;
        self.max_recv += recv_len;

        self.state = State::Online {
            recv_otp,
            sent_records: Vec::new(),
            recv_records: Vec::new(),
        };

        decrypt.ghash_key().map_err(MpcTlsError::record_layer)
    }

    pub(crate) async fn preprocess(&mut self, ctx: &mut Context) -> Result<(), MpcTlsError> {
        let mut encrypt = self
            .encrypter
            .clone()
            .try_lock_owned()
            .map_err(|_| MpcTlsError::other("encrypt lock is held"))?;
        let mut decrypt = self
            .decrypter
            .clone()
            .try_lock_owned()
            .map_err(|_| MpcTlsError::other("decrypt lock is held"))?;

        // Preprocesses GHASH keys in parallel.
        ctx.try_join(
            move |ctx| Box::pin(async move { encrypt.preprocess(ctx).await }),
            move |ctx| Box::pin(async move { decrypt.preprocess(ctx).await }),
        )
        .await
        .map_err(MpcTlsError::record_layer)?
        .map_err(MpcTlsError::record_layer)?;

        Ok(())
    }

    /// Sets the TLS 1.2 keys for the record layer.
    pub(crate) fn set_keys12(
        &mut self,
        client_write_key: Array<U8, 16>,
        client_iv: Array<U8, 4>,
        server_write_key: Array<U8, 16>,
        server_iv: Array<U8, 4>,
    ) -> Result<(), MpcTlsError> {
        let mut encrypt = self
            .encrypter
            .try_lock()
            .map_err(|_| MpcTlsError::other("encrypt lock is held"))?;
        let mut decrypt = self
            .decrypter
            .try_lock()
            .map_err(|_| MpcTlsError::other("decrypt lock is held"))?;

        encrypt.set_key(client_write_key);
        encrypt.set_iv(client_iv);
        decrypt.set_key(server_write_key);
        decrypt.set_iv(server_iv);
        self.aes_gcm.set_key12(server_write_key, server_iv);

        Ok(())
    }

    /// Sets TLS 1.3 application-epoch keys.
    ///
    /// Unlike [`RecordLayer::set_keys12`], IVs are 12 bytes and the nonce is
    /// derived as `iv XOR (0^4 || seq)`.
    pub(crate) fn set_keys13(
        &mut self,
        client_write_key: Array<U8, 16>,
        client_iv: Array<U8, 12>,
        server_write_key: Array<U8, 16>,
        server_iv: Array<U8, 12>,
    ) -> Result<(), MpcTlsError> {
        let mut encrypt = self
            .encrypter
            .try_lock()
            .map_err(|_| MpcTlsError::other("encrypt lock is held"))?;
        let mut decrypt = self
            .decrypter
            .try_lock()
            .map_err(|_| MpcTlsError::other("decrypt lock is held"))?;

        encrypt.set_key(client_write_key);
        encrypt.set_iv13(client_iv);
        decrypt.set_key(server_write_key);
        decrypt.set_iv13(server_iv);
        self.aes_gcm.set_key13(server_write_key, server_iv);

        self.version = RecordVersion::Tls13;

        Ok(())
    }

    /// Sets up the record layer.
    pub(crate) async fn setup(&mut self, ctx: &mut Context) -> Result<(), MpcTlsError> {
        let mut encrypt = self
            .encrypter
            .clone()
            .try_lock_owned()
            .map_err(|_| MpcTlsError::other("encrypt lock is held"))?;
        let mut decrypt = self
            .decrypter
            .clone()
            .try_lock_owned()
            .map_err(|_| MpcTlsError::other("decrypt lock is held"))?;

        // Computes GHASH keys in parallel.
        ctx.try_join(
            move |ctx| Box::pin(async move { encrypt.setup(ctx).await }),
            move |ctx| Box::pin(async move { decrypt.setup(ctx).await }),
        )
        .await
        .map_err(MpcTlsError::record_layer)?
        .map_err(MpcTlsError::record_layer)?;

        Ok(())
    }

    /// Returns whether the record layer has no buffered data.
    pub(crate) fn is_empty(&self) -> bool {
        self.encrypt_buffer.is_empty()
            && self.decrypt_buffer.is_empty()
            && self.encrypted_buffer.is_empty()
            && self.decrypted_buffer.is_empty()
    }

    /// Returns whether an alert record is waiting to be decrypted.
    ///
    /// With deferred decryption an alert that follows application data stays
    /// queued behind it. Its content type is public, but its description is
    /// only known once the record is decrypted.
    pub(crate) fn has_pending_alert(&self) -> bool {
        self.decrypt_buffer
            .iter()
            .any(|op| op.typ == ContentType::Alert)
    }

    pub(crate) fn wants_flush(&self) -> bool {
        !self.encrypt_buffer.is_empty() || !self.decrypt_buffer.is_empty()
    }

    pub(crate) fn start_traffic(&mut self) {
        self.started = true;
        debug!("started processing application data");
    }

    pub(crate) fn push_encrypt(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        len: usize,
        plaintext: Option<Vec<u8>>,
    ) -> Result<(), MpcTlsError> {
        if self.encrypt_buffer.len() >= MAX_BUFFER_SIZE {
            return Err(MpcTlsError::peer("encrypt buffer is full"));
        } else if self.sent + len > self.max_sent {
            return Err(MpcTlsError::record_layer(format!(
                "attempted to send more data than was configured, increase `max_sent` in the config: current={}, additional={}, max={}",
                self.sent, len, self.max_sent
            )));
        }

        // Only the contents of application data records is private, everything
        // else is public so both parties can follow the connection state.
        // The content type is asserted by the leader, which is safe because
        // mislabeling can only hurt the leader itself: claiming
        // `ApplicationData` for a protocol record hides nothing from the
        // follower that the protocol depends on (the transcript still commits
        // to it, and `check_close_notify` rejects a hidden closing alert),
        // while the converse reveals the leader's own data.
        let mode = match typ {
            ContentType::ApplicationData => EncryptMode::Private,
            _ => EncryptMode::Public,
        };

        // TLS 1.3 carries the real content type inside the encrypted payload,
        // as `content || type` (no padding is added).
        let (len, plaintext) = match self.version {
            RecordVersion::Tls12 => (len, plaintext),
            RecordVersion::Tls13 => {
                let plaintext = plaintext.map(|mut content| {
                    content.push(typ.get_u8());
                    content
                });

                (len + 1, plaintext)
            }
        };

        let (seq, explicit_nonce, aad) = self.next_write(typ, version, len);
        self.sent += len;
        self.encrypt_buffer.push(EncryptOp::new(
            seq,
            typ,
            version,
            len,
            plaintext,
            explicit_nonce,
            aad,
            mode,
        )?);

        Ok(())
    }

    pub(crate) fn push_decrypt(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        payload: Vec<u8>,
    ) -> Result<(), MpcTlsError> {
        if self.decrypt_buffer.len() >= MAX_BUFFER_SIZE {
            return Err(MpcTlsError::peer("decrypt buffer is full"));
        }

        let (explicit_nonce, ciphertext, tag) = split_payload(self.version, payload)?;

        if self.recv + ciphertext.len() > self.max_recv {
            return Err(MpcTlsError::record_layer(format!(
                "attempted to receive more data than was configured, increase `max_recv` in the config: current={}, additional={}, max={}",
                self.recv,
                ciphertext.len(),
                self.max_recv
            )));
        }

        // See `push_encrypt` for why deriving the mode from the leader-asserted
        // content type is safe.
        let mode = match typ {
            ContentType::ApplicationData => DecryptMode::Private,
            _ => DecryptMode::Public,
        };

        // TLS 1.3 authenticates the on-wire ciphertext length, which includes
        // the tag; TLS 1.2 authenticates the plaintext length.
        let aad_len = match self.version {
            RecordVersion::Tls12 => ciphertext.len(),
            RecordVersion::Tls13 => ciphertext.len() + tag.len(),
        };

        let (seq, seq_pad, aad) = self.next_read(typ, version, aad_len);

        // TLS 1.3 has no explicit nonce on the wire: the record layer owns the
        // sequence number, so it supplies the pad itself.
        let explicit_nonce = match (self.version, explicit_nonce, seq_pad) {
            (RecordVersion::Tls12, Some(nonce), None) => nonce,
            (RecordVersion::Tls13, None, Some(pad)) => pad,
            _ => {
                return Err(MpcTlsError::record_layer(
                    "record nonce does not match the record version",
                ));
            }
        };

        self.recv += ciphertext.len();
        self.decrypt_buffer.push(DecryptOp::new(
            seq,
            typ,
            version,
            explicit_nonce,
            ciphertext,
            aad,
            tag,
            mode,
        ));

        Ok(())
    }

    /// Returns the next encrypted record.
    pub(crate) fn next_encrypted(&mut self) -> Option<EncryptedRecord> {
        let typ = self.encrypted_buffer.front().map(|r| r.typ)?;
        // If we haven't started processing application data we return None.
        if !self.started && typ == ContentType::ApplicationData {
            None
        } else {
            self.encrypted_buffer.pop_front()
        }
    }

    /// Returns the next decrypted record.
    pub(crate) fn next_decrypted(&mut self) -> Option<PlainRecord> {
        let typ = self.decrypted_buffer.front().map(|r| r.typ)?;
        // If we haven't started processing application data we return None.
        if !self.started && typ == ContentType::ApplicationData {
            None
        } else {
            self.decrypted_buffer.pop_front()
        }
    }

    #[instrument(level = "debug", skip(self, ctx, vm), err)]
    pub(crate) async fn flush(
        &mut self,
        ctx: &mut Context,
        vm: Vm,
        is_decrypting: bool,
    ) -> Result<(), MpcTlsError> {
        let State::Online {
            recv_otp,
            sent_records,
            recv_records,
            ..
        } = &mut self.state
        else {
            return Err(MpcTlsError::state(
                "record layer must be in online state to flush",
            ));
        };

        let mut vm = vm
            .try_lock_owned()
            .map_err(|_| MpcTlsError::record_layer("VM lock is held"))?;

        let mut encrypter = self
            .encrypter
            .try_lock()
            .map_err(|_| MpcTlsError::record_layer("encrypt lock is held"))?;

        let mut decrypter = self
            .decrypter
            .try_lock()
            .map_err(|_| MpcTlsError::record_layer("decrypt lock is held"))?;

        let encrypt_ops: Vec<_> = std::mem::take(&mut self.encrypt_buffer);
        let decrypt_ops: Vec<_> = if is_decrypting {
            std::mem::take(&mut self.decrypt_buffer)
        } else {
            // Process non-application data even if we're not decrypting.
            let decrypt_pos = self
                .decrypt_buffer
                .iter()
                .position(|op| op.typ == ContentType::ApplicationData)
                .unwrap_or(self.decrypt_buffer.len());

            self.decrypt_buffer.drain(..decrypt_pos).collect()
        };

        if encrypt_ops.is_empty() && decrypt_ops.is_empty() {
            debug!("no operations to process, skipping");
            return Ok(());
        }

        if is_decrypting {
            let decrypt_len: usize = decrypt_ops.iter().map(|op| op.ciphertext.len()).sum();
            if self.recv_online + decrypt_len > self.max_recv_online {
                return Err(MpcTlsError::record_layer(format!(
                    "attempted to decrypt more data in the online phase than was configured, increase `max_recv_online` in the config: current={}, additional={}, max={}",
                    self.recv_online, decrypt_len, self.max_recv_online
                )));
            } else {
                self.recv_online += decrypt_len;
            }
        }

        debug!(
            "processing {} encrypt ops and {} decrypt ops",
            encrypt_ops.len(),
            decrypt_ops.len()
        );

        let (pending_encrypt, compute_tags) =
            encrypt::encrypt(&mut (*vm), &mut encrypter, &encrypt_ops)?;

        let pending_decrypt =
            decrypt::decrypt_mpc(&mut (*vm), &mut decrypter, recv_otp.as_mut(), &decrypt_ops)?;
        let verify_tags = decrypt::verify_tags(&mut (*vm), &mut decrypter, &decrypt_ops)?;

        // Run tag computation and VM in parallel.
        let (mut tags, _) = ctx
            .try_join(
                move |ctx| {
                    Box::pin(async move {
                        verify_tags
                            .run(ctx)
                            .map_err(MpcTlsError::record_layer)
                            .await?;

                        compute_tags
                            .run(ctx)
                            .map_err(MpcTlsError::record_layer)
                            .await
                    })
                },
                move |ctx| {
                    Box::pin(
                        async move { vm.execute_all(ctx).map_err(MpcTlsError::record_layer).await },
                    )
                },
            )
            .await
            .map_err(MpcTlsError::record_layer)??;

        // Reverse tags, as we will be popping from the back.
        if let Some(tags) = tags.as_mut() {
            tags.reverse();
        }

        for (op, pending) in encrypt_ops.into_iter().zip(pending_encrypt) {
            let ciphertext = pending.output.try_encrypt()?;
            let tag = tags.as_mut().and_then(Vec::pop);

            let (wire_typ, explicit_nonce, plaintext, content_len) = match self.version {
                RecordVersion::Tls12 => {
                    (op.typ, op.nonce_public.clone(), op.plaintext.clone(), None)
                }
                // TLS 1.3 records are wire-typed application_data and carry
                // no explicit nonce. The prover knows the content, which
                // `to_transcript` needs; the trailing byte is the inner type.
                RecordVersion::Tls13 => (
                    ContentType::ApplicationData,
                    Vec::new(),
                    op.plaintext
                        .as_ref()
                        .map(|plaintext| plaintext[..plaintext.len() - 1].to_vec()),
                    Some(op.len - 1),
                ),
            };

            self.encrypted_buffer.push_back(EncryptedRecord {
                typ: wire_typ,
                version: op.version,
                explicit_nonce: explicit_nonce.clone(),
                ciphertext: ciphertext.clone(),
                tag: tag.clone(),
            });

            let record = match self.version {
                RecordVersion::Tls12 => Record::tls12(
                    op.seq,
                    op.typ.into(),
                    plaintext,
                    explicit_nonce,
                    ciphertext,
                    tag,
                ),
                RecordVersion::Tls13 => Record::tls13(
                    op.seq,
                    op.typ.into(),
                    plaintext,
                    content_len,
                    ciphertext,
                    tag,
                ),
            };
            sent_records.push(record);
        }

        for (op, pending) in decrypt_ops.into_iter().zip(pending_decrypt) {
            let plaintext = pending.output.try_decrypt()?;

            let (typ, plaintext, record_plaintext, content_len, explicit_nonce) = match self.version
            {
                RecordVersion::Tls12 => {
                    (op.typ, plaintext.clone(), plaintext, None, op.nonce_public)
                }
                RecordVersion::Tls13 => match &plaintext {
                    // The leader holds the plaintext, so it can strip the
                    // padding and the inner content type.
                    Some(inner) => {
                        let (inner_typ, content) = strip_inner_plaintext(inner)?;
                        let content = content.to_vec();

                        (
                            ContentType::from(inner_typ),
                            Some(content.clone()),
                            Some(content.clone()),
                            Some(content.len()),
                            Vec::new(),
                        )
                    }
                    // The follower only learns the masked keystream for
                    // private records; the framing metadata arrives over
                    // `Tls13Close`.
                    None => (ContentType::ApplicationData, None, None, None, Vec::new()),
                },
            };

            self.decrypted_buffer.push_back(PlainRecord {
                typ,
                // TLS 1.3 record headers carry the legacy TLS 1.2 wire
                // version; message parsing needs the real TLS 1.3 version to
                // select TLS 1.3 layouts (e.g. NewSessionTicket, Certificate).
                version: match self.version {
                    RecordVersion::Tls12 => op.version,
                    RecordVersion::Tls13 => ProtocolVersion::TLSv1_3,
                },
                plaintext: plaintext.clone(),
            });

            let record = match self.version {
                RecordVersion::Tls12 => Record::tls12(
                    op.seq,
                    typ.into(),
                    record_plaintext,
                    explicit_nonce,
                    op.ciphertext,
                    Some(op.tag),
                ),
                RecordVersion::Tls13 => Record::tls13(
                    op.seq,
                    typ.into(),
                    record_plaintext,
                    content_len,
                    op.ciphertext,
                    Some(op.tag),
                ),
            };
            recv_records.push(record);
        }

        Ok(())
    }

    /// Commits the record layer and returns the `(sent, recv)` record lists.
    ///
    /// This finalizes the record layer state: buffered operations are flushed,
    /// deferred received records are decrypted, and no further record-layer
    /// operations are accepted. The returned records are fixed and cannot be
    /// changed from this point on.
    ///
    /// The commitment does not imply the records are valid or authenticated;
    /// additional validation must be performed on them before use.
    pub(crate) async fn commit(
        &mut self,
        ctx: &mut Context,
        vm: Vm,
    ) -> Result<(Vec<Record>, Vec<Record>), MpcTlsError> {
        let State::Online {
            sent_records,
            mut recv_records,
            ..
        } = self.state.take()
        else {
            return Err(MpcTlsError::state(
                "record layer must be in online state to commit",
            ));
        };

        if !self.encrypt_buffer.is_empty() {
            return Err(MpcTlsError::state(
                "record layer cannot commit with pending encrypt operations",
            ));
        }

        let buffered_ops = take(&mut self.decrypt_buffer);

        // Only reveal and decode the local key when deferred records remain to
        // be decrypted after the connection closes.
        if !buffered_ops.is_empty() {
            let mut vm = vm
                .try_lock_owned()
                .map_err(|_| MpcTlsError::record_layer("VM lock is held"))?;

            let mut decrypter = self
                .decrypter
                .try_lock()
                .map_err(|_| MpcTlsError::record_layer("decrypt lock is held"))?;

            // Reveal decryption key to the leader.
            self.aes_gcm.decode_key(&mut (*vm))?;
            vm.flush(ctx).await.map_err(MpcTlsError::record_layer)?;
            self.aes_gcm.finish_decode()?;

            let pending_decrypts = decrypt::decrypt_local(
                self.role,
                &mut (*vm),
                &mut decrypter,
                &mut self.aes_gcm,
                &buffered_ops,
            )?;

            vm.execute_all(ctx)
                .await
                .map_err(MpcTlsError::record_layer)?;

            for (op, pending) in buffered_ops.into_iter().zip(pending_decrypts) {
                let plaintext = pending.output.try_decrypt()?;

                let (typ, plaintext, record_plaintext, content_len, explicit_nonce) =
                    match self.version {
                        RecordVersion::Tls12 => {
                            (op.typ, plaintext.clone(), plaintext, None, op.nonce_public)
                        }
                        RecordVersion::Tls13 => match &plaintext {
                            // The leader holds the plaintext, so it can strip
                            // the padding and the inner content type.
                            Some(inner) => {
                                let (inner_typ, content) = strip_inner_plaintext(inner)?;
                                let content = content.to_vec();

                                (
                                    ContentType::from(inner_typ),
                                    Some(content.clone()),
                                    Some(content.clone()),
                                    Some(content.len()),
                                    Vec::new(),
                                )
                            }
                            // The follower only learns the masked keystream
                            // for private records; framing metadata arrives
                            // over `Tls13Close`.
                            None => (ContentType::ApplicationData, None, None, None, Vec::new()),
                        },
                    };

                self.decrypted_buffer.push_back(PlainRecord {
                    typ,
                    // TLS 1.3 record headers carry the legacy TLS 1.2 wire
                    // version; message parsing needs the real TLS 1.3 version
                    // to select TLS 1.3 layouts (e.g. NewSessionTicket,
                    // Certificate).
                    version: match self.version {
                        RecordVersion::Tls12 => op.version,
                        RecordVersion::Tls13 => ProtocolVersion::TLSv1_3,
                    },
                    plaintext: plaintext.clone(),
                });

                let record = match self.version {
                    RecordVersion::Tls12 => Record::tls12(
                        op.seq,
                        typ.into(),
                        record_plaintext,
                        explicit_nonce,
                        op.ciphertext,
                        Some(op.tag),
                    ),
                    RecordVersion::Tls13 => Record::tls13(
                        op.seq,
                        typ.into(),
                        record_plaintext,
                        content_len,
                        op.ciphertext,
                        Some(op.tag),
                    ),
                };
                recv_records.push(record);
            }
        }

        self.state = State::Complete;

        Ok((sent_records, recv_records))
    }

    fn next_write(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        len: usize,
    ) -> (u64, Vec<u8>, Vec<u8>) {
        let seq = self.write_seq;
        self.write_seq += 1;

        match self.version {
            RecordVersion::Tls12 => {
                let explicit_nonce = seq.to_be_bytes().to_vec();
                let aad = make_tls12_aad(seq, typ, version, len).to_vec();

                (seq, explicit_nonce, aad)
            }
            RecordVersion::Tls13 => {
                // `len` is the ciphertext length without the tag.
                let aad = make_tls13_aad(len + TAG_LEN).to_vec();

                (seq, tls13_seq_pad(seq), aad)
            }
        }
    }

    fn next_read(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        len: usize,
    ) -> (u64, Option<Vec<u8>>, Vec<u8>) {
        let seq = self.read_seq;
        self.read_seq += 1;

        match self.version {
            RecordVersion::Tls12 => {
                let aad = make_tls12_aad(seq, typ, version, len).to_vec();

                (seq, None, aad)
            }
            RecordVersion::Tls13 => {
                let aad = make_tls13_aad(len).to_vec();

                (seq, Some(tls13_seq_pad(seq)), aad)
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct TagData {
    pub(crate) nonce_public: Vec<u8>,
    pub(crate) aad: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_core::Block;
    use mpz_share_conversion::ideal::ideal_share_convert;
    use rand::{SeedableRng, rngs::StdRng};

    fn dummy_layer() -> RecordLayer {
        let mut rng = StdRng::seed_from_u64(0);
        let (enc_c, _) =
            ideal_share_convert::<mpz_fields::gf2_128::Gf2_128>(Block::random(&mut rng));
        let (dec_c, _) =
            ideal_share_convert::<mpz_fields::gf2_128::Gf2_128>(Block::random(&mut rng));
        let encrypter = MpcAesGcm::new(enc_c, Role::Leader);
        let decrypter = MpcAesGcm::new(dec_c, Role::Leader);
        RecordLayer::new(Role::Leader, encrypter, decrypter)
    }

    #[test]
    fn tls13_seq_pad_layout() {
        assert_eq!(tls13_seq_pad(0), [0u8; 12]);
        assert_eq!(tls13_seq_pad(1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            tls13_seq_pad(u64::MAX),
            [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn push_encrypt_tls13_adds_inner_type_and_uses_sequence_pad() {
        let mut layer = dummy_layer();
        layer.version = RecordVersion::Tls13;
        layer.max_sent = 100;

        layer
            .push_encrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                4,
                Some(b"test".to_vec()),
            )
            .unwrap();

        assert_eq!(layer.sent, 5);
        assert_eq!(layer.encrypt_buffer.len(), 1);
        let op = &layer.encrypt_buffer[0];
        assert_eq!(op.seq, 0);
        assert_eq!(op.len, 5);
        assert_eq!(op.plaintext.as_deref(), Some(&b"test\x17"[..]));
        assert_eq!(op.nonce_public, tls13_seq_pad(0));
        assert_eq!(op.aad, make_tls13_aad(op.len + TAG_LEN));

        // A second record increments the sequence number and byte counter.
        layer
            .push_encrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                2,
                Some(b"ok".to_vec()),
            )
            .unwrap();
        assert_eq!(layer.sent, 8);
        let op = &layer.encrypt_buffer[1];
        assert_eq!(op.seq, 1);
        assert_eq!(op.nonce_public, tls13_seq_pad(1));

        // Over-budget plaintext is rejected.
        let err = layer
            .push_encrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                100,
                Some(vec![0; 100]),
            )
            .unwrap_err();
        assert!(err.to_string().contains("max_sent"));
    }

    #[test]
    fn push_decrypt_tls13_strips_tag_and_uses_sequence_pad() {
        let mut layer = dummy_layer();
        layer.version = RecordVersion::Tls13;
        layer.max_recv = 7;

        let mut payload = vec![1u8, 2, 3, 4];
        payload.extend_from_slice(&[0xaa; TAG_LEN]);
        layer
            .push_decrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload.clone(),
            )
            .unwrap();

        assert_eq!(layer.recv, 4);
        let op = &layer.decrypt_buffer[0];
        assert_eq!(op.seq, 0);
        assert_eq!(op.ciphertext, vec![1, 2, 3, 4]);
        assert_eq!(op.tag, vec![0xaa; TAG_LEN]);
        assert_eq!(op.nonce_public, tls13_seq_pad(0));
        // TLS 1.3 authenticates the ciphertext length plus the tag.
        assert_eq!(op.aad, make_tls13_aad(4 + TAG_LEN));
        assert!(matches!(op.mode, DecryptMode::Private));

        // Non-application records use public decryption mode.
        layer
            .push_decrypt(
                ContentType::Alert,
                ProtocolVersion::TLSv1_2,
                [0u8; 2].into_iter().chain([0u8; TAG_LEN]).collect(),
            )
            .unwrap();
        let op = &layer.decrypt_buffer[1];
        assert_eq!(op.seq, 1);
        assert!(matches!(op.mode, DecryptMode::Public));

        // A record that would exceed the receive budget is rejected.
        let payload: Vec<u8> = [1u8, 2].into_iter().chain([0u8; TAG_LEN]).collect();
        let err = layer
            .push_decrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload,
            )
            .unwrap_err();
        assert!(err.to_string().contains("max_recv"));
    }

    #[test]
    fn push_decrypt_tls12_preserves_explicit_nonce_and_plaintext_aad() {
        let mut layer = dummy_layer();
        layer.version = RecordVersion::Tls12;
        layer.max_recv = 100;

        let explicit_nonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let ciphertext = [9u8, 10, 11, 12];
        let tag = [0xbb; TAG_LEN];
        let mut payload = explicit_nonce.to_vec();
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);

        layer
            .push_decrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload,
            )
            .unwrap();

        assert_eq!(layer.recv, ciphertext.len());
        let op = &layer.decrypt_buffer[0];
        assert_eq!(op.seq, 0);
        assert_eq!(op.nonce_public, explicit_nonce);
        assert_eq!(op.ciphertext, ciphertext);
        assert_eq!(op.tag, tag);
        // TLS 1.2 authenticates the plaintext (ciphertext) length.
        assert_eq!(
            op.aad,
            make_tls12_aad(
                0,
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                ciphertext.len()
            )
            .to_vec()
        );
    }

    #[test]
    fn push_decrypt_rejects_short_records() {
        let mut layer = dummy_layer();
        layer.version = RecordVersion::Tls12;
        layer.max_recv = 100;
        assert!(
            layer
                .push_decrypt(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    vec![0u8; 23]
                )
                .is_err()
        );

        let mut layer = dummy_layer();
        layer.version = RecordVersion::Tls13;
        layer.max_recv = 100;
        assert!(
            layer
                .push_decrypt(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    vec![0u8; TAG_LEN - 1]
                )
                .is_err()
        );
    }

    #[test]
    fn split_payload_tls12() {
        let payload = (0u8..32).collect::<Vec<_>>();
        let (nonce, ciphertext, tag) = split_payload(RecordVersion::Tls12, payload).unwrap();

        assert_eq!(nonce, Some((0..8).collect::<Vec<_>>()));
        assert_eq!(ciphertext, (8..16).collect::<Vec<_>>());
        assert_eq!(tag, (16..32).collect::<Vec<_>>());
    }

    #[test]
    fn split_payload_tls13() {
        let payload = (0u8..32).collect::<Vec<_>>();
        let (nonce, ciphertext, tag) = split_payload(RecordVersion::Tls13, payload).unwrap();

        assert!(nonce.is_none());
        assert_eq!(ciphertext, (0..16).collect::<Vec<_>>());
        assert_eq!(tag, (16..32).collect::<Vec<_>>());
    }

    #[test]
    fn split_payload_rejects_short_records() {
        for len in 0..24 {
            assert!(split_payload(RecordVersion::Tls12, vec![0; len]).is_err());
        }
        assert!(split_payload(RecordVersion::Tls12, vec![0; 24]).is_ok());

        for len in 0..16 {
            assert!(split_payload(RecordVersion::Tls13, vec![0; len]).is_err());
        }
        assert!(split_payload(RecordVersion::Tls13, vec![0; 16]).is_ok());
    }
}
