mod core;
mod ghash;
mod tls12;
mod tls13;

use cipher::{CipherError, aes::AesError};
pub(crate) use core::MpcAesGcm;
pub(crate) use ghash::{ComputeTags, VerifyTags, rcot_count_for_len};

use mpz_memory_core::{Array, binary::U8};
use mpz_vm_core::VmError;

type Ctr = Array<U8, 4>;
type Block = Array<U8, 16>;

/// Counter value at which the GCM data keystream starts (J0 uses 1).
const START_CTR: u32 = 2;

/// Parses the public nonce component into its fixed-width form.
fn parse_nonce<const N: usize>(nonce_public: Vec<u8>) -> Result<[u8; N], AeadError> {
    nonce_public.try_into().map_err(|nonce_public: Vec<_>| {
        AeadError::cipher(format!(
            "nonce_public length: expected {}, got {}",
            N,
            nonce_public.len()
        ))
    })
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct AeadError(ErrorRepr);

impl AeadError {
    pub(crate) fn state<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        Self(ErrorRepr::State(err.into()))
    }

    pub(crate) fn cipher<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        Self(ErrorRepr::Cipher(err.into()))
    }

    pub(crate) fn tag<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        Self(ErrorRepr::Tag(err.into()))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("aead error: {0}")]
enum ErrorRepr {
    #[error("state error: {0}")]
    State(Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error("cipher error: {0}")]
    Cipher(Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error("tag error: {0}")]
    Tag(Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl From<VmError> for AeadError {
    fn from(err: VmError) -> Self {
        Self(ErrorRepr::Cipher(Box::new(err)))
    }
}

impl From<CipherError> for AeadError {
    fn from(err: CipherError) -> Self {
        Self(ErrorRepr::Cipher(Box::new(err)))
    }
}

impl From<AesError> for AeadError {
    fn from(err: AesError) -> Self {
        Self(ErrorRepr::Cipher(Box::new(err)))
    }
}

#[cfg(test)]
mod tests;
