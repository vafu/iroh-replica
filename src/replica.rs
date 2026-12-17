//! The replication contract.
//!
//! [`Replica`] is the behavioral boundary between the encrypted vault API and
//! the transport/storage implementation. Consumers depend on this trait rather
//! than on `iroh-docs` or `iroh-blobs` directly, which keeps the record and
//! vault semantics independent of the replication backend.
//!
//! In this version the replica stores an append-only set of immutable records:
//! a [`RecordId`] maps to an opaque ciphertext blob. Later layers (mutable
//! documents, conflict records, resolution records) are expected to be built
//! from the same immutable record primitive rather than by adding mutable
//! entries to this contract.

use async_trait::async_trait;
use futures_util::stream::BoxStream;

use crate::error::Result;
use crate::record::{DeviceId, RecordId};

/// Opaque identifier of a replicated vault namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VaultId(String);

impl VaultId {
    /// Creates a vault id from its string representation.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the vault id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VaultId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A shareable capability to join a replicated vault.
///
/// The ticket carries the namespace capability and peer addressing information.
/// It intentionally does **not** carry the [`VaultKey`](crate::crypto::VaultKey):
/// replication access and decryption access are separate grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultTicket(String);

impl VaultTicket {
    /// Wraps an already-encoded ticket string.
    pub fn new(encoded: impl Into<String>) -> Self {
        Self(encoded.into())
    }

    /// Returns the encoded ticket string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VaultTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Append-only replication backend for immutable records.
///
/// Implementations own device identity, transport, content addressing, and
/// membership (tickets). They do not perform encryption; they only ever see
/// ciphertext keyed by [`RecordId`].
#[async_trait]
pub trait Replica: Send + Sync + 'static {
    /// Identity of the local device.
    ///
    /// This is derived from the device's transport key and is used as the
    /// provenance device id for records created here.
    fn device_id(&self) -> DeviceId;

    /// Identifier of the replicated vault namespace.
    fn vault_id(&self) -> VaultId;

    /// Publishes the ciphertext of an immutable record under `id`.
    ///
    /// Publishing the same `id` with the same bytes again is idempotent.
    /// Publishing a different payload under an existing `id` must not silently
    /// replace it; implementations should return an error in that case.
    async fn append(&self, id: &RecordId, ciphertext: &[u8]) -> Result<()>;

    /// Returns the ciphertext stored for `id`, if the record is known locally.
    ///
    /// Implementations may download missing content from peers before
    /// returning. Returns `Ok(None)` when the record id is not present in the
    /// replicated set.
    async fn get(&self, id: &RecordId) -> Result<Option<Vec<u8>>>;

    /// Lists the ids of all records in the replicated set, in a stable order.
    async fn list(&self) -> Result<Vec<RecordId>>;

    /// Streams record ids as they are inserted locally or received from peers.
    ///
    /// The stream yields each newly observed id once. It does not guarantee
    /// that the corresponding content has been downloaded yet; call
    /// [`Replica::get`] to fetch it.
    async fn watch(&self) -> Result<BoxStream<'static, Result<RecordId>>>;

    /// Creates a shareable ticket for this vault.
    async fn ticket(&self) -> Result<VaultTicket>;

    /// Shuts down the replica, releasing transport and storage resources.
    async fn shutdown(&self) -> Result<()>;
}
