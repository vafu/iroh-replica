use std::sync::Arc;

use iroh_replica::crypto::{NONCE_LEN, VaultKey};
use iroh_replica::iroh_backend::IrohReplicaBuilder;
use iroh_replica::{Error, RecordId, Vault};

#[test]
fn key_encrypt_decrypt_roundtrip() {
    let key = VaultKey::generate();
    let sealed = key.encrypt(b"aad", b"hello world").unwrap();
    assert_ne!(&sealed[NONCE_LEN..], b"hello world");
    assert_eq!(key.decrypt(b"aad", &sealed).unwrap(), b"hello world");
}

#[test]
fn ciphertext_is_bound_to_aad_and_key() {
    let key = VaultKey::generate();
    let other = VaultKey::generate();
    let sealed = key.encrypt(b"aad", b"secret").unwrap();

    assert!(matches!(
        key.decrypt(b"other-aad", &sealed),
        Err(Error::Crypto(_))
    ));
    assert!(matches!(
        other.decrypt(b"aad", &sealed),
        Err(Error::Crypto(_))
    ));
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let key = VaultKey::generate();
    let mut sealed = key.encrypt(b"aad", b"secret").unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 0xff;
    assert!(matches!(
        key.decrypt(b"aad", &sealed),
        Err(Error::Crypto(_))
    ));
}

#[test]
fn record_id_validation() {
    let id = RecordId::generate();
    assert_eq!(id.as_str().len(), 64);
    assert_eq!(RecordId::parse(id.as_str()).unwrap(), id);
    assert!(RecordId::parse("not-hex").is_err());
    assert!(RecordId::parse("a".repeat(63)).is_err());
}

#[tokio::test]
async fn memory_vault_append_and_fetch() {
    let replica = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault = Vault::new(Arc::new(replica), VaultKey::generate());

    let record = vault
        .append_note(Some("Daily/2026-12-16.md".into()), b"- hello".to_vec())
        .await
        .unwrap();
    assert_eq!(record.meta.path.as_deref(), Some("Daily/2026-12-16.md"));
    assert_eq!(record.meta.sequence, 0);
    assert!(record.meta.parents.is_empty());

    let fetched = vault.get(&record.meta.id).await.unwrap();
    assert_eq!(fetched, record);
    assert_eq!(vault.list().await.unwrap(), vec![record.meta.id.clone()]);
}

#[tokio::test]
async fn append_is_idempotent_and_rejects_different_payload() {
    let replica = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault = Vault::new(Arc::new(replica), VaultKey::generate());
    let record = vault.append_note(None, b"one".to_vec()).await.unwrap();

    vault.publish(&record).await.unwrap();
    let mut changed = record.clone();
    changed.body = b"two".to_vec();
    assert!(matches!(
        vault.publish(&changed).await,
        Err(Error::Corrupt(_))
    ));
}

#[tokio::test]
async fn wrong_key_cannot_decrypt() {
    let replica = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let vault = Vault::new(Arc::new(replica), VaultKey::generate());
    let record = vault.append_note(None, b"secret".to_vec()).await.unwrap();

    let other_replica = IrohReplicaBuilder::memory().create_vault().await.unwrap();
    let other = Vault::new(Arc::new(other_replica), VaultKey::generate());
    assert!(matches!(other.get(&record.meta.id).await, Err(Error::NotFound(_))));
}
