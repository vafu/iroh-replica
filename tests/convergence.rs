use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use iroh_replica::crypto::VaultKey;
use iroh_replica::iroh_backend::IrohReplicaBuilder;
use iroh_replica::{RecordId, Replica, Vault};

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

/// Two devices each append several records, then converge on the full set.
#[tokio::test]
async fn concurrent_appends_converge_without_loss() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();

    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let mut written = Vec::new();
    for i in 0..3 {
        written.push(
            vault_a
                .append_note(Some(format!("a/{i}.md")), format!("from a {i}").into_bytes())
                .await
                .unwrap(),
        );
        written.push(
            vault_b
                .append_note(Some(format!("b/{i}.md")), format!("from b {i}").into_bytes())
                .await
                .unwrap(),
        );
    }

    let expected: BTreeSet<RecordId> = written.iter().map(|r| r.meta.id.clone()).collect();

    let converged = wait_for(|| async {
        let Ok(ids_a) = vault_a.list().await else {
            return false;
        };
        let Ok(ids_b) = vault_b.list().await else {
            return false;
        };
        let set_a: BTreeSet<_> = ids_a.into_iter().collect();
        let set_b: BTreeSet<_> = ids_b.into_iter().collect();
        set_a == expected && set_b == expected
    })
    .await;
    assert!(converged, "replicas did not converge on the expected record set");

    for record in &written {
        assert_eq!(vault_a.get(&record.meta.id).await.unwrap(), *record);
        assert_eq!(vault_b.get(&record.meta.id).await.unwrap(), *record);
    }

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// Publishing the same record twice on one device does not duplicate it, and a
/// peer receives it exactly once in its listing.
#[tokio::test]
async fn duplicate_publish_is_idempotent_and_single_entry() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let record = vault_a.append_note(None, b"once".to_vec()).await.unwrap();
    vault_a.publish(&record).await.unwrap();
    vault_a.publish(&record).await.unwrap();

    let synced = wait_for(|| async {
        vault_b.get(&record.meta.id).await.is_ok()
    })
    .await;
    assert!(synced, "record did not reach peer");

    let ids_b = vault_b.list().await.unwrap();
    assert_eq!(
        ids_b.iter().filter(|id| **id == record.meta.id).count(),
        1,
        "peer list contains duplicate entries"
    );
    let ids_a = vault_a.list().await.unwrap();
    assert_eq!(ids_a, vec![record.meta.id.clone()]);

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// The watch stream yields a newly replicated record at least once, and the
/// record is fetchable after the event.
#[tokio::test]
async fn watch_yields_new_record_and_get_succeeds() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let mut stream = vault_b.watch().await.unwrap();
    let record = vault_a.append_note(None, b"watched".to_vec()).await.unwrap();

    let seen = tokio::time::timeout(TIMEOUT, async {
        while let Some(item) = stream.next().await {
            let id = item.unwrap();
            if id == record.meta.id {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(seen, "watch stream did not yield the new record");

    // After the watch event, get() must eventually succeed.
    let fetched = wait_for(|| async {
        matches!(vault_b.get(&record.meta.id).await, Ok(r) if r == record)
    })
    .await;
    assert!(fetched, "record not fetchable after watch event");

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// Both peers keep records and identities across a full restart.
#[tokio::test]
async fn restart_both_peers_preserves_records_and_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a");
    let path_b = dir.path().join("b");
    let key = VaultKey::generate();

    let replica_a = IrohReplicaBuilder::persistent(&path_a)
        .create_vault()
        .await
        .unwrap();
    let device_a = replica_a.device_id();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();

    let replica_b = IrohReplicaBuilder::persistent(&path_b)
        .join_vault(&ticket)
        .await
        .unwrap();
    let device_b = replica_b.device_id();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let rec_a = vault_a
        .append_note(Some("a.md".into()), b"alpha".to_vec())
        .await
        .unwrap();
    let rec_b = vault_b
        .append_note(Some("b.md".into()), b"beta".to_vec())
        .await
        .unwrap();

    let converged = wait_for(|| async {
        vault_a.get(&rec_b.meta.id).await.is_ok() && vault_b.get(&rec_a.meta.id).await.is_ok()
    })
    .await;
    assert!(converged, "peers did not sync before restart");

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();

    let replica_a = IrohReplicaBuilder::persistent(&path_a)
        .open_vault()
        .await
        .unwrap();
    assert_eq!(replica_a.device_id(), device_a);
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let replica_b = IrohReplicaBuilder::persistent(&path_b)
        .open_vault()
        .await
        .unwrap();
    assert_eq!(replica_b.device_id(), device_b);
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    for vault in [&vault_a, &vault_b] {
        let ids = vault.list().await.unwrap();
        assert_eq!(ids.len(), 2, "expected two persisted records");
        assert_eq!(vault.get(&rec_a.meta.id).await.unwrap(), rec_a);
        assert_eq!(vault.get(&rec_b.meta.id).await.unwrap(), rec_b);
    }

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// A record's provenance device id matches the device that created it.
#[tokio::test]
async fn record_provenance_matches_creating_device() {
    let key = VaultKey::generate();
    let replica_a = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = IrohReplicaBuilder::memory()
        .join_vault(&ticket)
        .await
        .unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let rec_a = vault_a.append_note(None, b"a".to_vec()).await.unwrap();
    let rec_b = vault_b.append_note(None, b"b".to_vec()).await.unwrap();
    assert_eq!(rec_a.meta.device, vault_a.device_id());
    assert_eq!(rec_b.meta.device, vault_b.device_id());
    assert_ne!(rec_a.meta.device, rec_b.meta.device);

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}

/// Documents what iroh-docs does if two authors ever publish the same key:
/// both entries coexist in the store, but the flat key_exact query the vault
/// uses surfaces only one of them. This is why RecordIds are random and
/// globally unique rather than derived from paths.
#[tokio::test]
async fn same_key_from_two_authors_keeps_both_entries_but_exposes_one() {
    let key = VaultKey::generate();
    let replica_a = Arc::new(IrohReplicaBuilder::memory().create_vault().await.unwrap());
    let vault_a = Vault::new(replica_a.clone(), key.clone());
    let ticket = vault_a.ticket().await.unwrap();
    let replica_b = Arc::new(
        IrohReplicaBuilder::memory()
            .join_vault(&ticket)
            .await
            .unwrap(),
    );
    let vault_b = Vault::new(replica_b.clone(), key.clone());

    let doc_a = replica_a.doc();
    let doc_b = replica_b.doc();
    let key_bytes = b"collision-key";
    let author_a = replica_a.author_id();
    let author_b = replica_b.author_id();
    let hash_a = doc_a
        .set_bytes(author_a, key_bytes.to_vec(), b"a".to_vec())
        .await
        .unwrap();
    let hash_b = doc_b
        .set_bytes(author_b, key_bytes.to_vec(), b"b".to_vec())
        .await
        .unwrap();
    assert_ne!(hash_a, hash_b);

    let synced = wait_for(|| async {
        let stream = doc_a
            .get_many(iroh_docs::store::Query::key_exact(key_bytes))
            .await
            .unwrap();
        tokio::pin!(stream);
        let mut count = 0;
        while stream.next().await.is_some() {
            count += 1;
        }
        count == 2
    })
    .await;
    assert!(synced, "both authors' entries should coexist after sync");

    // ... but key_exact without an author filter yields a single latest entry,
    // so the vault's flat get()/list() view cannot represent both.
    let one = doc_a
        .get_one(iroh_docs::store::Query::key_exact(key_bytes))
        .await
        .unwrap();
    assert!(one.is_some());

    vault_a.shutdown().await.unwrap();
    vault_b.shutdown().await.unwrap();
}
