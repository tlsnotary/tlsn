//! Proving configuration.

use rangeset::{
    iter::{FromRangeIterator, IntoRangeIterator},
    set::RangeSet,
};
use serde::{Deserialize, Serialize};

use crate::transcript::{Direction, Transcript, TranscriptCommitConfig, TranscriptCommitRequest};

/// Configuration to prove information to the verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProveConfig {
    server_identity: bool,
    reveal: Option<(RangeSet<usize>, RangeSet<usize>)>,
    transcript_commit: Option<TranscriptCommitConfig>,
}

impl ProveConfig {
    /// Creates a new builder.
    ///
    /// Server identity disclosure is enabled by default.
    pub fn builder(transcript: &Transcript) -> ProveConfigBuilder<'_> {
        ProveConfigBuilder::new(transcript)
    }

    /// Returns `true` if the server identity is to be proven.
    pub fn server_identity(&self) -> bool {
        self.server_identity
    }

    /// Returns whether the server identity is requested to be hidden.
    ///
    /// Hidden server identity is supported only in MPC mode (TLS 1.2 and
    /// TLS 1.3). Proxy mode always exposes the server identity to the verifier.
    pub fn hide_server_identity(&self) -> bool {
        !self.server_identity
    }

    /// Returns the sent and received ranges of the transcript to be revealed,
    /// respectively.
    pub fn reveal(&self) -> Option<&(RangeSet<usize>, RangeSet<usize>)> {
        self.reveal.as_ref()
    }

    /// Returns the transcript commitment configuration.
    pub fn transcript_commit(&self) -> Option<&TranscriptCommitConfig> {
        self.transcript_commit.as_ref()
    }

    /// Returns a request.
    pub fn to_request(&self) -> ProveRequest {
        ProveRequest {
            server_identity: self.server_identity,
            reveal: self.reveal.clone(),
            transcript_commit: self
                .transcript_commit
                .clone()
                .map(|config| config.to_request()),
        }
    }
}

/// Builder for [`ProveConfig`].
#[derive(Debug)]
pub struct ProveConfigBuilder<'a> {
    transcript: &'a Transcript,
    server_identity: bool,
    reveal: Option<(RangeSet<usize>, RangeSet<usize>)>,
    transcript_commit: Option<TranscriptCommitConfig>,
}

impl<'a> ProveConfigBuilder<'a> {
    /// Creates a new builder.
    ///
    /// Server identity disclosure is enabled by default. Call
    /// [`hide_server_identity`](Self::hide_server_identity) to explicitly
    /// omit it in MPC mode; proxy mode rejects hidden server identity.
    pub fn new(transcript: &'a Transcript) -> Self {
        Self {
            transcript,
            server_identity: true,
            reveal: None,
            transcript_commit: None,
        }
    }

    /// Proves the server identity.
    pub fn server_identity(&mut self) -> &mut Self {
        self.server_identity = true;
        self
    }

    /// Hides the server identity.
    ///
    /// Supported only in MPC mode (TLS 1.2 and TLS 1.3). Proxy mode rejects
    /// hidden server identity because the server certificate passes through
    /// the verifier.
    pub fn hide_server_identity(&mut self) -> &mut Self {
        self.server_identity = false;
        self
    }

    /// Configures transcript commitments.
    pub fn transcript_commit(&mut self, transcript_commit: TranscriptCommitConfig) -> &mut Self {
        self.transcript_commit = Some(transcript_commit);
        self
    }

    /// Reveals the given ranges of the transcript.
    pub fn reveal(
        &mut self,
        direction: Direction,
        ranges: impl IntoRangeIterator<usize>,
    ) -> Result<&mut Self, ProveConfigError> {
        self.reveal_inner(direction, RangeSet::from_range_iter(ranges))
    }

    fn reveal_inner(
        &mut self,
        direction: Direction,
        idx: RangeSet<usize>,
    ) -> Result<&mut Self, ProveConfigError> {
        if idx.end().unwrap_or(0) > self.transcript.len_of_direction(direction) {
            return Err(ProveConfigError(ErrorRepr::IndexOutOfBounds {
                direction,
                actual: idx.end().unwrap_or(0),
                len: self.transcript.len_of_direction(direction),
            }));
        }

        let (sent, recv) = self.reveal.get_or_insert_default();
        match direction {
            Direction::Sent => sent.union_mut(&idx),
            Direction::Received => recv.union_mut(&idx),
        }

        Ok(self)
    }

    /// Reveals the given ranges of the sent data transcript.
    pub fn reveal_sent(
        &mut self,
        ranges: impl IntoRangeIterator<usize>,
    ) -> Result<&mut Self, ProveConfigError> {
        self.reveal_inner(Direction::Sent, RangeSet::from_range_iter(ranges))
    }

    /// Reveals all of the sent data transcript.
    pub fn reveal_sent_all(&mut self) -> Result<&mut Self, ProveConfigError> {
        let len = self.transcript.len_of_direction(Direction::Sent);
        let (sent, _) = self.reveal.get_or_insert_default();
        sent.union_mut(0..len);
        Ok(self)
    }

    /// Reveals the given ranges of the received data transcript.
    pub fn reveal_recv(
        &mut self,
        ranges: impl IntoRangeIterator<usize>,
    ) -> Result<&mut Self, ProveConfigError> {
        self.reveal_inner(Direction::Received, RangeSet::from_range_iter(ranges))
    }

    /// Reveals all of the received data transcript.
    pub fn reveal_recv_all(&mut self) -> Result<&mut Self, ProveConfigError> {
        let len = self.transcript.len_of_direction(Direction::Received);
        let (_, recv) = self.reveal.get_or_insert_default();
        recv.union_mut(&(0..len));
        Ok(self)
    }

    /// Builds the configuration.
    pub fn build(self) -> Result<ProveConfig, ProveConfigError> {
        Ok(ProveConfig {
            server_identity: self.server_identity,
            reveal: self.reveal,
            transcript_commit: self.transcript_commit,
        })
    }
}

/// Request to prove statements about the connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProveRequest {
    server_identity: bool,
    reveal: Option<(RangeSet<usize>, RangeSet<usize>)>,
    transcript_commit: Option<TranscriptCommitRequest>,
}

impl ProveRequest {
    /// Returns `true` if the server identity is to be proven.
    pub fn server_identity(&self) -> bool {
        self.server_identity
    }

    /// Returns the sent and received ranges of the transcript to be revealed,
    /// respectively.
    pub fn reveal(&self) -> Option<&(RangeSet<usize>, RangeSet<usize>)> {
        self.reveal.as_ref()
    }

    /// Returns the transcript commitment configuration.
    pub fn transcript_commit(&self) -> Option<&TranscriptCommitRequest> {
        self.transcript_commit.as_ref()
    }
}

/// Error for [`ProveConfig`].
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct ProveConfigError(#[from] ErrorRepr);

#[derive(Debug, thiserror::Error)]
enum ErrorRepr {
    #[error("range is out of bounds of the transcript ({direction}): {actual} > {len}")]
    IndexOutOfBounds {
        direction: Direction,
        actual: usize,
        len: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript::Transcript;

    #[test]
    fn server_identity_is_enabled_by_default() {
        let transcript = Transcript::new(b"", b"");
        let config = ProveConfig::builder(&transcript).build().unwrap();
        assert!(config.server_identity());
        assert!(!config.hide_server_identity());
    }

    #[test]
    fn server_identity_can_be_explicitly_hidden() {
        let transcript = Transcript::new(b"", b"");
        let mut builder = ProveConfig::builder(&transcript);
        builder.hide_server_identity();
        let config = builder.build().unwrap();
        assert!(!config.server_identity());
        assert!(config.hide_server_identity());
    }

    #[test]
    fn server_identity_can_be_reenabled_after_hiding() {
        let transcript = Transcript::new(b"", b"");
        let mut builder = ProveConfig::builder(&transcript);
        builder.hide_server_identity();
        builder.server_identity();
        let config = builder.build().unwrap();
        assert!(config.server_identity());
        assert!(!config.hide_server_identity());
    }

    #[test]
    fn reveal_ranges_merge_and_are_reported_in_request() {
        let transcript = Transcript::new(b"abcdefghij", b"0123456789");
        let mut builder = ProveConfig::builder(&transcript);
        builder.reveal_sent(RangeSet::from(0..2)).unwrap();
        builder
            .reveal(Direction::Sent, RangeSet::from(2..4))
            .unwrap();
        builder.reveal_recv(RangeSet::from(5..7)).unwrap();
        builder.reveal_recv_all().unwrap();

        let config = builder.build().unwrap();
        let (sent, recv) = config.reveal().unwrap();
        assert_eq!(sent.iter().collect::<Vec<_>>(), vec![0..4]);
        assert_eq!(recv.iter().collect::<Vec<_>>(), vec![0..10]);

        let request = config.to_request();
        assert!(request.server_identity());
        let (req_sent, req_recv) = request.reveal().unwrap();
        assert_eq!(req_sent.iter().collect::<Vec<_>>(), vec![0..4]);
        assert_eq!(req_recv.iter().collect::<Vec<_>>(), vec![0..10]);
        assert!(request.transcript_commit().is_none());
    }

    #[test]
    fn reveal_all_sent_and_out_of_bounds_errors() {
        let transcript = Transcript::new(b"abc", b"defg");
        let mut builder = ProveConfig::builder(&transcript);
        assert!(builder.reveal_sent(RangeSet::from(0..4)).is_err());
        assert!(builder.reveal_recv(RangeSet::from(1..6)).is_err());

        builder.reveal_sent_all().unwrap();
        let config = builder.build().unwrap();
        let (sent, _) = config.reveal().unwrap();
        assert_eq!(sent.iter().collect::<Vec<_>>(), vec![0..3]);
    }
}
