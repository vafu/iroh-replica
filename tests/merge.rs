use std::sync::Arc;
use std::time::Duration;

use iroh_replica::crypto::VaultKey;
use iroh_replica::iroh_backend::IrohReplicaBuilder;
use iroh_replica::{
    FnPolicy, KeepBoth, MergeDecision, MergePolicy, PreferDevice, PreferNewest, Vault,
};

const TIMEOUT: Duration = Duration::from_secs(30);

async fn wait_for<F, Fut>(mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        if check().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn two_vaults() -> (Vault, Vault, VaultKey) {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());
    (vault_a, vault_b, key)
}

async fn sync_pair(vault_a: &Vault, vault_b: &Vault, id: &iroh_replica::RecordId) {
    let synced = wait_for(|| async {
        vault_a.get(id).await.is_ok() && vault_b.get(id).await.is_ok()
    })
    .await;
    assert!(synced, "record {id} did not reach both peers");
}

/// Two devices edit the same document offline; both revisions survive as heads.
#[tokio::test]
async fn concurrent_revisions_become_two_heads() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(Some("note.md".into()), b"base".to_vec())
        .await
        .unwrap();
    sync_pair(&vault_a, &vault_b, &root.meta.id).await;
    let document = root.meta.document.clone().unwrap();

    let rev_a = vault_a
        .append_revision(&document, vec![root.meta.id.clone()], Some("note.md".into()), b"from a".to_vec())
        .await
        .unwrap();
    let rev_b = vault_b
        .append_revision(&document, vec![root.meta.id.clone()], Some("note.md".into()), b"from b".to_vec())
        .await
        .unwrap();
    assert_ne!(rev_a.meta.id, rev_b.meta.id);

    let converged = wait_for(|| async {
        let heads_a = vault_a.heads(&document).await.unwrap_or_default();
        let heads_b = vault_b.heads(&document).await.unwrap_or_default();
        heads_a.len() == 2 && heads_b.len() == 2
    })
    .await;
    assert!(converged, "both revisions should remain as heads");

    let heads = vault_a.heads(&document).await.unwrap();
    let ids: Vec<_> = heads.iter().map(|r| r.meta.id.clone()).collect();
    assert!(ids.contains(&rev_a.meta.id));
    assert!(ids.contains(&rev_b.meta.id));

    let conflicts = vault_a.conflicts().await.unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].document(), &document);
    assert_eq!(conflicts[0].heads().len(), 2);

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// `KeepBoth` leaves the conflict open and publishes nothing.
#[tokio::test]
async fn keep_both_leaves_conflict_unresolved() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(None, b"base".to_vec())
        .await
        .unwrap();
    sync_pair(&vault_a, &vault_b, &root.meta.id).await;
    let document = root.meta.document.clone().unwrap();
    let rev_a = vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"a".to_vec())
        .await
        .unwrap();
    let rev_b = vault_b
        .append_revision(&document, vec![root.meta.id.clone()], None, b"b".to_vec())
        .await
        .unwrap();
    wait_for(|| async {
        vault_a.heads(&document).await.map(|h| h.len() == 2).unwrap_or(false)
    })
    .await;
    assert!(rev_a.meta.id != rev_b.meta.id);

    let resolved = vault_a.resolve_with(&document, &KeepBoth).await.unwrap();
    assert!(resolved.is_none());
    assert_eq!(vault_a.heads(&document).await.unwrap().len(), 2);

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// `PreferNewest` resolves to the latest head with a resolution record listing
/// both heads as parents; neither head is deleted.
#[tokio::test]
async fn prefer_newest_publishes_resolution_with_both_parents() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(None, b"base".to_vec())
        .await
        .unwrap();
    sync_pair(&vault_a, &vault_b, &root.meta.id).await;
    let document = root.meta.document.clone().unwrap();
    let rev_a = vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"a".to_vec())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let rev_b = vault_b
        .append_revision(&document, vec![root.meta.id.clone()], None, b"b".to_vec())
        .await
        .unwrap();
    wait_for(|| async {
        vault_a.heads(&document).await.map(|h| h.len() == 2).unwrap_or(false)
    })
    .await;

    let resolution = vault_a
        .resolve_with(&document, &PreferNewest)
        .await
        .unwrap()
        .expect("resolution published");
    assert_eq!(resolution.meta.parents.len(), 2);
    assert!(resolution.meta.parents.contains(&rev_a.meta.id));
    assert!(resolution.meta.parents.contains(&rev_b.meta.id));
    assert_eq!(resolution.body, b"b".to_vec());

    let heads = vault_a.heads(&document).await.unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].meta.id, resolution.meta.id);
    // Both original revisions remain fetchable.
    assert!(vault_a.get(&rev_a.meta.id).await.is_ok());
    assert!(vault_a.get(&rev_b.meta.id).await.is_ok());

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// A client-supplied async policy (e.g. UI prompt) is invoked and its choice
/// becomes the resolution.
#[tokio::test]
async fn async_client_policy_is_awaited() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(None, b"base".to_vec())
        .await
        .unwrap();
    sync_pair(&vault_a, &vault_b, &root.meta.id).await;
    let document = root.meta.document.clone().unwrap();
    let rev_a = vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"a".to_vec())
        .await
        .unwrap();
    let rev_b = vault_b
        .append_revision(&document, vec![root.meta.id.clone()], None, b"b".to_vec())
        .await
        .unwrap();
    wait_for(|| async {
        vault_a.heads(&document).await.map(|h| h.len() == 2).unwrap_or(false)
    })
    .await;

    let policy = FnPolicy::new(|conflict: iroh_replica::Conflict| {
        let count = conflict.heads().len();
        async move {
            assert_eq!(count, 2);
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(MergeDecision::Resolve {
                body: b"merged by client".to_vec(),
                path: Some("merged.md".into()),
            })
        }
    });
    let resolution = vault_a
        .resolve_with(&document, &policy)
        .await
        .unwrap()
        .expect("resolution published");
    assert_eq!(resolution.body, b"merged by client".to_vec());
    assert_eq!(resolution.meta.path.as_deref(), Some("merged.md"));
    assert_eq!(resolution.meta.parents.len(), 2);
    assert_eq!(resolution.meta.kind, iroh_replica::RecordKind::Resolution);
    assert!(resolution.meta.parents.contains(&rev_a.meta.id));
    assert!(resolution.meta.parents.contains(&rev_b.meta.id));

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// `PreferDevice` picks a head from the named device, and leaves the conflict
/// unresolved if that device has no head.
#[tokio::test]
async fn prefer_device_policy() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(None, b"base".to_vec())
        .await
        .unwrap();
    sync_pair(&vault_a, &vault_b, &root.meta.id).await;
    let document = root.meta.document.clone().unwrap();
    vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"a".to_vec())
        .await
        .unwrap();
    vault_b
        .append_revision(&document, vec![root.meta.id.clone()], None, b"b".to_vec())
        .await
        .unwrap();
    wait_for(|| async {
        vault_a.heads(&document).await.map(|h| h.len() == 2).unwrap_or(false)
    })
    .await;

    let prefer_b = PreferDevice::new(vault_b.device_id());
    let resolution = vault_a
        .resolve_with(&document, &prefer_b)
        .await
        .unwrap()
        .expect("resolution");
    assert_eq!(resolution.body, b"b".to_vec());

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// Linear revisions keep a single head and never register as conflicts.
#[tokio::test]
async fn linear_history_has_no_conflict() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(None, b"v1".to_vec())
        .await
        .unwrap();
    let document = root.meta.document.clone().unwrap();
    let rev = vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"v2".to_vec())
        .await
        .unwrap();
    let heads = vault_a.heads(&document).await.unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].meta.id, rev.meta.id);
    assert!(vault_a.conflicts().await.unwrap().is_empty());

    // A parent from another document is rejected.
    let other = vault_a
        .create_document(None, b"other".to_vec())
        .await
        .unwrap();
    let err = vault_a
        .append_revision(&document, vec![other.meta.id.clone()], None, b"x".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, iroh_replica::Error::Merge(_)));

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// A policy shared as a trait object works through `resolve_with`.
#[tokio::test]
async fn dyn_policy_object_works() {
    let (vault_a, vault_b, _key) = two_vaults().await;
    let root = vault_a
        .create_document(None, b"base".to_vec())
        .await
        .unwrap();
    sync_pair(&vault_a, &vault_b, &root.meta.id).await;
    let document = root.meta.document.clone().unwrap();
    vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"a".to_vec())
        .await
        .unwrap();
    vault_b
        .append_revision(&document, vec![root.meta.id.clone()], None, b"b".to_vec())
        .await
        .unwrap();
    wait_for(|| async {
        vault_a.heads(&document).await.map(|h| h.len() == 2).unwrap_or(false)
    })
    .await;

    let policy: Arc<dyn MergePolicy> = iroh_replica::shared_policy(KeepBoth);
    assert!(vault_a
        .resolve_with(&document, policy.as_ref())
        .await
        .unwrap()
        .is_none());

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}
