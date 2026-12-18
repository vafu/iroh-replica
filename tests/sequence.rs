use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use iroh_replica::crypto::VaultKey;
use iroh_replica::iroh_backend::IrohReplicaBuilder;
use iroh_replica::{FnPolicy, MergeDecision, PreferNewest, Vault};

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

#[tokio::test]
async fn sequences_increase_per_device_and_are_independent_across_devices() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let a1 = vault_a.append_note(None, b"a1".to_vec()).await.unwrap();
    let a2 = vault_a.append_note(None, b"a2".to_vec()).await.unwrap();
    let a3 = vault_a.create_document(None, b"d1".to_vec()).await.unwrap();
    assert_eq!((a1.meta.sequence, a2.meta.sequence, a3.meta.sequence), (0, 1, 2));

    let b1 = vault_b.append_note(None, b"b1".to_vec()).await.unwrap();
    let b2 = vault_b.append_note(None, b"b2".to_vec()).await.unwrap();
    assert_eq!((b1.meta.sequence, b2.meta.sequence), (0, 1));

    let document = a3.meta.document.clone().unwrap();
    let rev = vault_a
        .append_revision(&document, vec![a3.meta.id.clone()], None, b"d2".to_vec())
        .await
        .unwrap();
    assert_eq!(rev.meta.sequence, 3);

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn reopened_vault_continues_after_highest_sequence() {
    let key = VaultKey::generate();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica");
    let replica = IrohReplicaBuilder::persistent(&path)
        .create_vault()
        .await
        .unwrap();
    let vault = Vault::new(Arc::new(replica), key.clone());
    let first = vault.append_note(None, b"one".to_vec()).await.unwrap();
    let second = vault.append_note(None, b"two".to_vec()).await.unwrap();
    assert_eq!((first.meta.sequence, second.meta.sequence), (0, 1));
    vault.shutdown().await.unwrap();

    let replica = IrohReplicaBuilder::persistent(&path)
        .open_vault()
        .await
        .unwrap();
    let vault = Vault::new(Arc::new(replica), key);
    let third = vault.append_note(None, b"three".to_vec()).await.unwrap();
    assert_eq!(third.meta.sequence, 2);

    vault.shutdown().await.unwrap();
}

#[tokio::test]
async fn resolve_all_resolves_every_conflicted_document() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let doc1 = vault_a.create_document(None, b"base".to_vec()).await.unwrap();
    let doc2 = vault_a.create_document(None, b"base".to_vec()).await.unwrap();
    for doc in [&doc1, &doc2] {
        let id = &doc.meta.id;
        assert!(
            wait_for(|| async { vault_b.get(id).await.is_ok() }).await,
            "root did not replicate"
        );
    }
    for doc in [&doc1, &doc2] {
        let document = doc.meta.document.clone().unwrap();
        vault_a
            .append_revision(&document, vec![doc.meta.id.clone()], None, b"a".to_vec())
            .await
            .unwrap();
        vault_b
            .append_revision(&document, vec![doc.meta.id.clone()], None, b"b".to_vec())
            .await
            .unwrap();
    }
    assert!(
        wait_for(|| async {
            vault_a.conflicts().await.map(|c| c.len() == 2).unwrap_or(false)
        })
        .await,
        "both documents should conflict"
    );

    let resolved = vault_a.resolve_all(&PreferNewest).await.unwrap();
    assert_eq!(resolved.len(), 2);
    assert!(vault_a.conflicts().await.unwrap().is_empty());

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// A policy that auto-resolves is applied as records arrive through
/// `watch_and_resolve`; a keep-both policy yields nothing.
#[tokio::test]
async fn watch_and_resolve_applies_policy_on_conflict_arrival() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let root = vault_a.create_document(None, b"base".to_vec()).await.unwrap();
    assert!(
        wait_for(|| async { vault_b.get(&root.meta.id).await.is_ok() }).await,
        "root did not replicate"
    );
    let document = root.meta.document.clone().unwrap();

    let policy = FnPolicy::new(|conflict: iroh_replica::Conflict| async move {
        assert_eq!(conflict.heads().len(), 2);
        Ok(MergeDecision::Resolve {
            body: b"auto-merged".to_vec(),
            path: None,
        })
    });
    let mut stream = vault_a
        .watch_and_resolve(Arc::new(policy))
        .await
        .unwrap();

    // Both sides edit concurrently.
    vault_a
        .append_revision(&document, vec![root.meta.id.clone()], None, b"a".to_vec())
        .await
        .unwrap();
    vault_b
        .append_revision(&document, vec![root.meta.id.clone()], None, b"b".to_vec())
        .await
        .unwrap();

    let resolution = tokio::time::timeout(TIMEOUT, stream.next())
        .await
        .expect("resolution should arrive")
        .expect("stream yielded")
        .expect("no error");
    assert_eq!(resolution.body, b"auto-merged".to_vec());
    assert_eq!(resolution.meta.parents.len(), 2);
    assert_eq!(resolution.meta.kind, iroh_replica::RecordKind::Resolution);

    let heads = vault_a.heads(&document).await.unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].meta.id, resolution.meta.id);

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}
