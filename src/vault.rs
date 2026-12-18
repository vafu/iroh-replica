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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use futures_util::StreamExt;
use futures_util::stream::{self, BoxStream};

use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::merge::{Conflict, MergeDecision, MergePolicy};
use crate::record::{DocumentId, Record, RecordId, RecordKind, RecordMeta, record_aad};
use crate::replica::{Replica, VaultId, VaultTicket};

/// Encrypted, append-only store of immutable records.
///
/// A `Vault` is cheap to clone; clones share the same underlying replica.
#[derive(Clone)]
pub struct Vault {
    replica: Arc<dyn Replica>,
    key: VaultKey,
    /// Next per-device sequence number, or [`SEQUENCE_UNINITIALIZED`] until the
    /// first record is created and existing records have been scanned.
    sequence: Arc<AtomicU64>,
}

/// Sentinel meaning the local device's sequence counter has not been loaded.
const SEQUENCE_UNINITIALIZED: u64 = u64::MAX;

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
        Self {
            replica,
            key,
            sequence: Arc::new(AtomicU64::new(SEQUENCE_UNINITIALIZED)),
        }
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
    /// The record receives a fresh random id, the next local device sequence
    /// number, and no parents.
    pub async fn append_note(
        &self,
        path: Option<String>,
        body: impl Into<Vec<u8>>,
    ) -> Result<Record> {
        let id = RecordId::generate();
        let sequence = self.next_sequence().await?;
        let meta = RecordMeta::new(
            id.clone(),
            RecordKind::Note,
            self.replica.device_id(),
            sequence,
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

    /// Creates a new logical document with an initial revision.
    ///
    /// The document gets a fresh random [`DocumentId`] independent of its path,
    /// so the identity survives renames. The initial revision has no parents.
    pub async fn create_document(
        &self,
        path: Option<String>,
        body: impl Into<Vec<u8>>,
    ) -> Result<Record> {
        let document = DocumentId::generate();
        let record = self
            .new_record(RecordKind::Revision, path, body, Some(document), Vec::new())
            .await?;
        self.publish(&record).await?;
        Ok(record)
    }

    /// Appends a revision to an existing document.
    ///
    /// `parents` are the heads the revision is based on. Passing the current
    /// single head extends the document linearly; passing several heads
    /// records a merge of concurrent branches. An empty `parents` list is only
    /// valid if the document has no records yet.
    pub async fn append_revision(
        &self,
        document: &DocumentId,
        parents: Vec<RecordId>,
        path: Option<String>,
        body: impl Into<Vec<u8>>,
    ) -> Result<Record> {
        for parent in &parents {
            let record = self.get(parent).await?;
            if record.meta.document.as_ref() != Some(document) {
                return Err(Error::Merge(format!(
                    "parent {parent} does not belong to document {document}"
                )));
            }
        }
        let record = self
            .new_record(
                RecordKind::Revision,
                path,
                body,
                Some(document.clone()),
                parents,
            )
            .await?;
        self.publish(&record).await?;
        Ok(record)
    }

    /// Returns all records that belong to `document`.
    pub async fn document_records(&self, document: &DocumentId) -> Result<Vec<Record>> {
        let records = self.list_records().await?;
        Ok(records
            .into_iter()
            .filter(|record| record.meta.document.as_ref() == Some(document))
            .collect())
    }

    /// Returns the current heads of `document`.
    ///
    /// A head is a record that no other record in the document lists as a
    /// parent. More than one head means the document has concurrent branches.
    pub async fn heads(&self, document: &DocumentId) -> Result<Vec<Record>> {
        let records = self.document_records(document).await?;
        let superseded: BTreeSet<RecordId> = records
            .iter()
            .flat_map(|record| record.meta.parents.iter().cloned())
            .collect();
        let mut heads: Vec<Record> = records
            .into_iter()
            .filter(|record| !superseded.contains(&record.meta.id))
            .collect();
        heads.sort_by(|a, b| a.meta.id.cmp(&b.meta.id));
        Ok(heads)
    }

    /// Returns every document with more than one head.
    pub async fn conflicts(&self) -> Result<Vec<Conflict>> {
        let records = self.list_records().await?;
        let mut by_document: BTreeMap<DocumentId, Vec<Record>> = BTreeMap::new();
        for record in records {
            if let Some(document) = record.meta.document.clone() {
                by_document.entry(document).or_default().push(record);
            }
        }
        let mut conflicts = Vec::new();
        for (document, records) in by_document {
            let superseded: BTreeSet<RecordId> = records
                .iter()
                .flat_map(|record| record.meta.parents.iter().cloned())
                .collect();
            let mut heads: Vec<Record> = records
                .into_iter()
                .filter(|record| !superseded.contains(&record.meta.id))
                .collect();
            if heads.len() > 1 {
                heads.sort_by(|a, b| a.meta.id.cmp(&b.meta.id));
                conflicts.push(Conflict::new(document, heads));
            }
        }
        Ok(conflicts)
    }

    /// Applies a merge policy to a document's conflict, if it has one.
    ///
    /// Returns the published resolution record, or `None` when the document is
    /// not conflicted or the policy chose [`MergeDecision::Unresolved`].
    ///
    /// The resolution is an ordinary immutable record whose parents are all
    /// conflicting heads; neither head is ever deleted.
    pub async fn resolve_with(
        &self,
        document: &DocumentId,
        policy: &dyn MergePolicy,
    ) -> Result<Option<Record>> {
        let heads = self.heads(document).await?;
        if heads.len() <= 1 {
            return Ok(None);
        }
        let conflict = Conflict::new(document.clone(), heads);
        let decision = policy.resolve(&conflict).await?;
        let MergeDecision::Resolve { body, path } = decision else {
            return Ok(None);
        };
        let parents: Vec<RecordId> = conflict.head_ids();
        let fallback_path = conflict.heads().first().and_then(|r| r.meta.path.clone());
        let record = self
            .new_record(
                RecordKind::Resolution,
                path.or(fallback_path),
                body,
                Some(document.clone()),
                parents,
            )
            .await?;
        self.publish(&record).await?;
        Ok(Some(record))
    }

    /// Resolves every currently conflicted document with `policy`.
    ///
    /// Returns the published resolution records in deterministic document
    /// order. Documents the policy leaves unresolved are skipped.
    pub async fn resolve_all(&self, policy: &dyn MergePolicy) -> Result<Vec<Record>> {
        let mut resolved = Vec::new();
        for conflict in self.conflicts().await? {
            if let Some(record) = self.resolve_with(conflict.document(), policy).await? {
                resolved.push(record);
            }
        }
        Ok(resolved)
    }

    /// Streams resolution records as newly observed records create conflicts.
    ///
    /// Watches the replica for new record ids. Whenever a record causes its
    /// document to have more than one head, `policy` is consulted and, if it
    /// resolves, the published resolution record is yielded. Policies are
    /// awaited sequentially, so an application-provided policy may prompt the
    /// user without racing other resolutions.
    ///
    /// The stream ends when the underlying replica watch stream ends.
    pub async fn watch_and_resolve(
        &self,
        policy: Arc<dyn MergePolicy>,
    ) -> Result<BoxStream<'static, Result<Record>>> {
        let ids = self.replica.watch().await?;
        let state = (self.clone(), ids, policy);
        let stream = stream::unfold(state, |(vault, mut ids, policy)| async move {
            loop {
                let id = match ids.next().await? {
                    Ok(id) => id,
                    Err(error) => return Some((Err(error), (vault, ids, policy))),
                };
                let record = match vault.get(&id).await {
                    Ok(record) => record,
                    Err(error) => return Some((Err(error), (vault, ids, policy))),
                };
                let Some(document) = record.meta.document.clone() else {
                    continue;
                };
                let heads = match vault.heads(&document).await {
                    Ok(heads) => heads,
                    Err(error) => return Some((Err(error), (vault, ids, policy))),
                };
                if heads.len() <= 1 {
                    continue;
                }
                match vault.resolve_with(&document, policy.as_ref()).await {
                    Ok(Some(resolution)) => {
                        return Some((Ok(resolution), (vault, ids, policy)));
                    }
                    Ok(None) => {}
                    Err(error) => return Some((Err(error), (vault, ids, policy))),
                }
            }
        });
        Ok(stream.boxed())
    }

    /// Returns the next sequence number for this device.
    ///
    /// On first use, scans existing records to find the highest sequence
    /// created by the local device and continues after it, so a reopened vault
    /// never reuses a sequence number.
    async fn next_sequence(&self) -> Result<u64> {
        if self.sequence.load(Ordering::SeqCst) == SEQUENCE_UNINITIALIZED {
            let device = self.replica.device_id();
            let mut max: Option<u64> = None;
            for record in self.list_records().await? {
                if record.meta.device == device {
                    max = Some(max.map_or(record.meta.sequence, |m| m.max(record.meta.sequence)));
                }
            }
            let next = max.map_or(0, |m| m.saturating_add(1));
            // If another task initialized concurrently, keep its value.
            let _ = self.sequence.compare_exchange(
                SEQUENCE_UNINITIALIZED,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        Ok(self.sequence.fetch_add(1, Ordering::SeqCst))
    }

    /// Builds a new record for this device without publishing it.
    async fn new_record(
        &self,
        kind: RecordKind,
        path: Option<String>,
        body: impl Into<Vec<u8>>,
        document: Option<DocumentId>,
        parents: Vec<RecordId>,
    ) -> Result<Record> {
        let id = RecordId::generate();
        let sequence = self.next_sequence().await?;
        let mut meta = RecordMeta::new(id, kind, self.replica.device_id(), sequence, path);
        meta.document = document;
        meta.parents = parents;
        Ok(Record {
            meta,
            body: body.into(),
        })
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
