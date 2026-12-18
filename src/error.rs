//! Error type shared across the crate.

use crate::record::RecordId;

/// Convenience alias for results returned by this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by replication, storage, and encryption operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The vault key could not decrypt a record, or the ciphertext is malformed.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// A record was requested by id but does not exist in this replica.
    #[error("record not found: {0}")]
    NotFound(RecordId),

    /// Stored data could not be decoded into a valid record.
    #[error("corrupt record: {0}")]
    Corrupt(String),

    /// An iroh or iroh-docs operation failed.
    #[error("iroh error: {0}")]
    Iroh(String),

    /// A record could not be serialized or deserialized.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// A vault ticket string could not be parsed.
    #[error("invalid vault ticket: {0}")]
    Ticket(String),

    /// A merge policy returned an invalid decision or failed to resolve.
    #[error("merge error: {0}")]
    Merge(String),

    /// The replica has been shut down.
    #[error("replica is shut down")]
    Closed,
}
