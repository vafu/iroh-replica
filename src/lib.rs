//! Encrypted, append-only record replication over Iroh.
//!
//! `iroh-replica` provides the transport-independent contract and a concrete
//! Iroh implementation for replicating immutable, end-to-end encrypted records
//! across devices.
//!
//! # Layers
//!
//! - [`crypto::VaultKey`] — symmetric vault key and authenticated encryption.
//! - [`record`] — record ids, metadata, and record kinds.
//! - [`replica::Replica`] — the replication contract: append and read opaque
//!   ciphertext keyed by [`record::RecordId`].
//! - [`vault::Vault`] — the high-level encrypted API over a [`Replica`].
//! - [`merge`] — document conflict detection and asynchronous [`MergePolicy`]s.
//! - [`iroh_backend::IrohReplica`] — a `Replica` backed by `iroh-docs` and
//!   `iroh-blobs`.
//!
//! # Documents and conflicts
//!
//! Every record is write-once; records are never mutated or deleted. Mutable
//! documents are modelled as a causal graph of immutable records sharing a
//! [`DocumentId`]. A document with more than one *head* (a record no other
//! record lists as a parent) is in conflict.
//!
//! What to do about a conflict is a [`MergePolicy`]. Policies are asynchronous
//! so an application can consult the user (for example through a UI prompt).
//! [`Vault::resolve_with`] applies a policy and, when it resolves, publishes a
//! [`RecordKind::Resolution`] record whose parents are all conflicting heads;
//! no head is ever discarded. [`KeepBoth`] (the safe default), [`PreferNewest`],
//! [`PreferDevice`], and the closure adapter [`FnPolicy`] are provided out of
//! the box.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use iroh_replica::{crypto::VaultKey, iroh_backend::IrohReplicaBuilder, Vault};
//!
//! # async fn demo() -> iroh_replica::Result<()> {
//! let replica = IrohReplicaBuilder::memory().create_vault().await?;
//! let vault = Vault::new(Arc::new(replica), VaultKey::generate());
//! let record = vault
//!     .append_note(Some("Daily/2026-12-16.md".into()), b"hello".to_vec())
//!     .await?;
//! let fetched = vault.get(&record.meta.id).await?;
//! assert_eq!(fetched.body, b"hello");
//!
//! let doc = vault.create_document(Some("note.md".into()), b"v1".to_vec()).await?;
//! let document = doc.meta.document.clone().unwrap();
//! let rev = vault
//!     .append_revision(&document, vec![doc.meta.id], Some("note.md".into()), b"v2".to_vec())
//!     .await?;
//! let heads = vault.heads(&document).await?;
//! assert_eq!(heads[0].meta.id, rev.meta.id);
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod crypto;
pub mod error;
pub mod iroh_backend;
pub mod merge;
pub mod record;
pub mod replica;
pub mod vault;

pub use crypto::VaultKey;
pub use error::{Error, Result};
pub use merge::{
    Conflict, FnPolicy, KeepBoth, MergeDecision, MergePolicy, PreferDevice, PreferNewest,
    shared_policy,
};
pub use record::{DeviceId, DocumentId, Record, RecordId, RecordKind, RecordMeta};
pub use replica::{Replica, VaultId, VaultTicket};
pub use vault::Vault;
