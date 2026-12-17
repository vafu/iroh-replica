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
//! - [`iroh_backend::IrohReplica`] — a `Replica` backed by `iroh-docs` and
//!   `iroh-blobs`.
//!
//! # Scope of this version
//!
//! Only immutable records are implemented. Every record is a write-once note;
//! records are never mutated or deleted. The wire format and [`record::RecordKind`]
//! already reserve fields for a later mutable-document and conflict layer, which
//! is expected to be built from additional immutable records rather than by
//! changing the record primitive.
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
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod crypto;
pub mod error;
pub mod iroh_backend;
pub mod record;
pub mod replica;
pub mod vault;

pub use crypto::VaultKey;
pub use error::{Error, Result};
pub use record::{DeviceId, Record, RecordId, RecordKind, RecordMeta};
pub use replica::{Replica, VaultId, VaultTicket};
pub use vault::Vault;
