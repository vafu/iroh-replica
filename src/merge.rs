//! Conflict detection and merge policies.
//!
//! A document is a causal graph of immutable records sharing a
//! [`DocumentId`]. Concurrency is detected structurally: when a document has
//! more than one *head* (a record that no other record in the document lists as
//! a parent), two devices branched independently and neither branch has been
//! superseded.
//!
//! What to do about a conflict is a [`MergePolicy`]. Policies are asynchronous
//! so a client can consult the user (for example through a UI prompt) before
//! deciding. A policy returns a [`MergeDecision`]: leave the conflict open, or
//! publish a [`RecordKind::Resolution`](crate::RecordKind::Resolution) record
//! whose parents are all conflicting heads.
//!
//! The crate ships conservative default policies ([`KeepBoth`],
//! [`PreferNewest`], [`PreferDevice`]) and a closure adapter ([`FnPolicy`]) so
//! applications can supply their own logic without depending on the library
//! internals.

use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::Result;
use crate::record::{DeviceId, DocumentId, Record, RecordId};

/// A document with more than one concurrent head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    document: DocumentId,
    heads: Vec<Record>,
}

impl Conflict {
    pub(crate) fn new(document: DocumentId, heads: Vec<Record>) -> Self {
        Self { document, heads }
    }

    /// Returns the document that is in conflict.
    #[must_use]
    pub fn document(&self) -> &DocumentId {
        &self.document
    }

    /// Returns the concurrent heads, in a deterministic record-id order.
    #[must_use]
    pub fn heads(&self) -> &[Record] {
        &self.heads
    }

    /// Returns the ids of the concurrent heads.
    #[must_use]
    pub fn head_ids(&self) -> Vec<RecordId> {
        self.heads.iter().map(|r| r.meta.id.clone()).collect()
    }
}

/// What a [`MergePolicy`] decided for a [`Conflict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeDecision {
    /// Leave the conflict open. Both (all) heads remain heads and no record is
    /// published; a later resolution can still be attempted.
    Unresolved,
    /// Publish a resolution record with the given body (and optional path) that
    /// causally follows every conflicting head.
    Resolve {
        /// Resolved document body.
        body: Vec<u8>,
        /// Path for the resolution; if `None`, the first head's path is used.
        path: Option<String>,
    },
}

/// Strategy applied to a [`Conflict`].
///
/// Implementations must be `Send + Sync` and asynchronous; the library invokes
/// the policy from [`Vault::resolve_with`](crate::Vault::resolve_with).
#[async_trait]
pub trait MergePolicy: Send + Sync + 'static {
    /// Decides how to handle a conflict.
    async fn resolve(&self, conflict: &Conflict) -> Result<MergeDecision>;
}

/// Default policy: never auto-resolve. Both heads stay visible until a caller
/// resolves the conflict explicitly or with another policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeepBoth;

#[async_trait]
impl MergePolicy for KeepBoth {
    async fn resolve(&self, _conflict: &Conflict) -> Result<MergeDecision> {
        Ok(MergeDecision::Unresolved)
    }
}

/// Policy that keeps the most recently created head.
///
/// Ties on creation time are broken by the greater record id so the outcome is
/// deterministic across devices.
#[derive(Clone, Copy, Debug, Default)]
pub struct PreferNewest;

#[async_trait]
impl MergePolicy for PreferNewest {
    async fn resolve(&self, conflict: &Conflict) -> Result<MergeDecision> {
        let Some(newest) = conflict
            .heads
            .iter()
            .max_by(|a, b| {
                a.meta
                    .created_at_ms
                    .cmp(&b.meta.created_at_ms)
                    .then_with(|| a.meta.id.cmp(&b.meta.id))
            })
        else {
            return Ok(MergeDecision::Unresolved);
        };
        Ok(MergeDecision::Resolve {
            body: newest.body.clone(),
            path: newest.meta.path.clone(),
        })
    }
}

/// Policy that prefers a head created by the given device, if one exists.
///
/// If no head comes from that device the conflict stays unresolved.
#[derive(Clone, Debug)]
pub struct PreferDevice(DeviceId);

impl PreferDevice {
    /// Creates a policy preferring records authored by `device`.
    #[must_use]
    pub fn new(device: DeviceId) -> Self {
        Self(device)
    }
}

#[async_trait]
impl MergePolicy for PreferDevice {
    async fn resolve(&self, conflict: &Conflict) -> Result<MergeDecision> {
        let Some(preferred) = conflict.heads.iter().find(|r| r.meta.device == self.0) else {
            return Ok(MergeDecision::Unresolved);
        };
        Ok(MergeDecision::Resolve {
            body: preferred.body.clone(),
            path: preferred.meta.path.clone(),
        })
    }
}

/// Adapter turning an async closure into a [`MergePolicy`].
///
/// Useful for client-provided policies (for example a UI prompt):
///
/// ```
/// use std::sync::Arc;
/// use iroh_replica::{Conflict, FnPolicy, MergeDecision, MergePolicy};
///
/// let policy = FnPolicy::new(|_conflict: Conflict| async { Ok(MergeDecision::Unresolved) });
/// let _: Arc<dyn MergePolicy> = Arc::new(policy);
/// ```
pub struct FnPolicy<F> {
    f: F,
}

impl<F, Fut> FnPolicy<F>
where
    F: Fn(Conflict) -> Fut,
{
    /// Wraps a closure returning a future of a [`MergeDecision`].
    ///
    /// The closure receives an owned [`Conflict`], so the future it returns is
    /// independent of the borrow of the argument.
    pub fn new(f: F) -> Self {
        Self { f }
    }
}

impl<F> std::fmt::Debug for FnPolicy<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnPolicy(..)")
    }
}

#[async_trait]
impl<F, Fut> MergePolicy for FnPolicy<F>
where
    F: Fn(Conflict) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<MergeDecision>> + Send + 'static,
{
    async fn resolve(&self, conflict: &Conflict) -> Result<MergeDecision> {
        (self.f)(conflict.clone()).await
    }
}

/// Convenience: share a policy behind an `Arc`.
#[must_use]
pub fn shared_policy<P: MergePolicy>(policy: P) -> Arc<dyn MergePolicy> {
    Arc::new(policy)
}
