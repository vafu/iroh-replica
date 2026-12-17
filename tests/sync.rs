use std::sync::Arc;
use std::time::Duration;

use iroh_replica::crypto::VaultKey;
use iroh_replica::iroh_backend::IrohReplicaBuilder;
use iroh_replica::{Replica, Vault};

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
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn two_devices_replicate_a_note() {
    let key = VaultKey::generate();

    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();

    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    assert_ne!(vault_a.device_id(), vault_b.device_id());
    assert_eq!(vault_a.vault_id(), vault_b.vault_id());

    let record = vault_a
        .append_note(Some("Daily/2026-12-16.md".into()), b"- synced".to_vec())
        .await
        .unwrap();

    let synced = wait_for(|| async {
        matches!(vault_b.get(&record.meta.id).await, Ok(r) if r == record)
    })
    .await;
    assert!(synced, "record did not replicate to device B in time");

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn persistent_replica_reopens_with_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device-a");

    let replica = IrohReplicaBuilder::persistent(&path)
        .create_vault()
        .await
        .unwrap();
    let device_id = replica.device_id();
    let vault_id = replica.vault_id();
    let key = VaultKey::generate();
    let vault = Vault::new(Arc::new(replica), key.clone());
    let record = vault.append_note(None, b"persisted".to_vec()).await.unwrap();
    vault.shutdown().await.unwrap();

    let reopened = IrohReplicaBuilder::persistent(&path)
        .open_vault()
        .await
        .unwrap();
    assert_eq!(reopened.device_id(), device_id);
    assert_eq!(reopened.vault_id(), vault_id);

    let vault = Vault::new(Arc::new(reopened), key);
    let fetched = vault.get(&record.meta.id).await.unwrap();
    assert_eq!(fetched, record);
    vault.shutdown().await.unwrap();
}
