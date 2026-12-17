//! High-level encrypted vault API.
//!
//! [`Vault`] combines a [`Replica`] with a [`VaultKey`]. Callers interact with
//! decoded [`Record`] values; encryption and serialization stay inside this
//! module.
//!
//! In this version records are immutable: creating a record publishes a new
//! uniquely identified ciphertext and never mutates an existing one. The same
//! API is intended to host later mutable and conflict layers, which will be
//! expressed as additional immutable records rather than by changing
//! [`Vault::append_note`] or [`Vault::publish`].

use std::sync::Arc;

use futures_util::stream::BoxStream;

use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::record::{Record, RecordId, RecordKind, RecordMeta, record_aad};
use crate::replica::{Replica, VaultId, VaultTicket};

/// Encrypted, append-only store of immutable records.
///
/// A `Vault` is cheap to clone; clones share the same underlying replica.
#[derive(Clone)]
pub struct Vault {
    replica: Arc<dyn Replica>,
    key: VaultKey,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("vault_id", &self.vault_id())
            .field("device_id", &self.device_id())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Wraps a replica and vault key into a vault.
    pub fn new(replica: Arc<dyn Replica>, key: VaultKey) -> Self {
        Self { replica, key }
    }

    /// Returns the identifier of the replicated vault namespace.
    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.replica.vault_id()
    }

    /// Returns the identity of the local device.
    #[must_use]
    pub fn device_id(&self) -> crate::record::DeviceId {
        self.replica.device_id()
    }

    /// Creates and publishes a new immutable note record.
    ///
    /// The record receives a fresh random id. Its sequence number is `0` and it
    /// has no parents, as required for immutable notes.
    pub async fn append_note(
        &self,
        path: Option<String>,
        body: impl Into<Vec<u8>>,
    ) -> Result<Record> {
        let id = RecordId::generate();
        let meta = RecordMeta::new(
            id.clone(),
            RecordKind::Note,
            self.replica.device_id(),
            0,
            path,
        );
        let record = Record {
            meta,
            body: body.into(),
        };
        self.publish(&record).await?;
        Ok(record)
    }

    /// Publishes an already-constructed record.
    ///
    /// This is the lower-level entry point used by higher layers. Publishing
    /// the same logical record again is idempotent; publishing different
    /// content under an existing id fails with [`Error::Corrupt`].
    pub async fn publish(&self, record: &Record) -> Result<()> {
        if let Some(sealed) = self.replica.get(&record.meta.id).await? {
            let plaintext = self.key.decrypt(&record_aad(&record.meta.id), &sealed)?;
            let existing = Record::from_plaintext(&plaintext)?;
            if &existing == record {
                return Ok(());
            }
            return Err(Error::Corrupt(format!(
                "record {} already exists with different content",
                record.meta.id
            )));
        }
        let plaintext = record.to_plaintext()?;
        let aad = record_aad(&record.meta.id);
        let sealed = self.key.encrypt(&aad, &plaintext)?;
        self.replica.append(&record.meta.id, &sealed).await
    }

    /// Fetches and decrypts a record by id.
    ///
    /// Returns [`Error::NotFound`] if the id is not present in the replica.
    pub async fn get(&self, id: &RecordId) -> Result<Record> {
        let sealed = self
            .replica
            .get(id)
            .await?
            .ok_or_else(|| Error::NotFound(id.clone()))?;
        let plaintext = self.key.decrypt(&record_aad(id), &sealed)?;
        let record = Record::from_plaintext(&plaintext)?;
        if &record.meta.id != id {
            return Err(Error::Corrupt(format!(
                "record id mismatch: keyed as {id}, payload claims {}",
                record.meta.id
            )));
        }
        Ok(record)
    }

    /// Lists the ids of all records currently known to the replica.
    pub async fn list(&self) -> Result<Vec<RecordId>> {
        self.replica.list().await
    }

    /// Lists and decrypts all records currently known to the replica.
    ///
    /// Records are returned in the replica's stable id order.
    pub async fn list_records(&self) -> Result<Vec<Record>> {
        let ids = self.replica.list().await?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.get(&id).await?);
        }
        Ok(out)
    }

    /// Streams newly observed record ids from the replica.
    pub async fn watch(&self) -> Result<BoxStream<'static, Result<RecordId>>> {
        self.replica.watch().await
    }

    /// Creates a shareable ticket for this vault's replicated namespace.
    ///
    /// The ticket does not include the vault key.
    pub async fn ticket(&self) -> Result<VaultTicket> {
        self.replica.ticket().await
    }

    /// Shuts down the underlying replica.
    pub async fn shutdown(&self) -> Result<()> {
        self.replica.shutdown().await
    }
}
