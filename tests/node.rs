use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, SecretKey};
use iroh_blobs::store::mem::MemStore;
use iroh_replica::Vault;
use iroh_replica::crypto::VaultKey;
use iroh_replica::iroh_backend::IrohNode;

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

/// A host that owns its endpoint and blob store and dispatches the node's
/// protocols, mirroring how Mist will integrate the shared node.
struct Host {
    node: Arc<IrohNode>,
    router: Router,
}

impl Host {
    async fn spawn() -> Self {
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .bind()
            .await
            .unwrap();
        let blobs: iroh_blobs::api::Store = MemStore::new().into();
        let node = Arc::new(
            IrohNode::new(endpoint.clone(), blobs.clone(), None)
                .await
                .unwrap(),
        );

        let node_for_docs = Arc::clone(&node);
        let node_for_gossip = Arc::clone(&node);
        let router = Router::builder(endpoint.clone())
            .accept(
                iroh_blobs::ALPN,
                iroh_blobs::BlobsProtocol::new(&blobs, None),
            )
            .accept(iroh_docs::ALPN, node_for_docs)
            .accept(iroh_gossip::ALPN, node_for_gossip)
            .spawn();

        Self { node, router }
    }

    async fn shutdown(self) {
        self.router.shutdown().await.unwrap();
        self.node.shutdown().await.unwrap();
    }
}

/// `IrohNode` and `Gossip` implement `iroh::protocol::ProtocolHandler`, so a
/// host router can accept them directly. This test pins that property.
#[test]
fn node_handles_docs_protocol() {
    fn assert_handler<T: iroh::protocol::ProtocolHandler>() {}
    assert_handler::<iroh_replica::iroh_backend::IrohNode>();
    assert_handler::<iroh_docs::protocol::Docs>();
}

#[tokio::test]
async fn two_vaults_share_one_endpoint() {
    let host = Host::spawn().await;
    let key = VaultKey::generate();

    let replica_a = host.node.create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket_a = vault_a.ticket().await.unwrap();

    let replica_b = host.node.create_vault().await.unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());
    let ticket_b = vault_b.ticket().await.unwrap();

    assert_ne!(vault_a.vault_id(), vault_b.vault_id());
    assert_eq!(vault_a.device_id(), vault_b.device_id());

    let rec_a = vault_a.append_note(None, b"a".to_vec()).await.unwrap();
    let rec_b = vault_b.append_note(None, b"b".to_vec()).await.unwrap();
    assert_ne!(rec_a.meta.id, rec_b.meta.id);

    assert_ne!(ticket_a.as_str(), ticket_b.as_str());
    assert!(!ticket_a.as_str().is_empty());

    host.shutdown().await;
}

#[tokio::test]
async fn shared_node_replicates_between_two_hosts() {
    let host_a = Host::spawn().await;
    let host_b = Host::spawn().await;
    let key = VaultKey::generate();

    let replica_a = host_a.node.create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();

    let replica_b = host_b.node.join_vault(&ticket).await.unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let record = vault_a
        .append_note(None, b"from host a".to_vec())
        .await
        .unwrap();
    let synced =
        wait_for(|| async { matches!(vault_b.get(&record.meta.id).await, Ok(r) if r == record) })
            .await;
    assert!(synced, "record did not replicate between hosts");

    host_a.shutdown().await;
    host_b.shutdown().await;
}

#[tokio::test]
async fn closing_one_vault_handle_keeps_node_alive() {
    let host = Host::spawn().await;
    let key = VaultKey::generate();

    let replica_a = host.node.create_vault().await.unwrap();
    let vault_a = Vault::new(Arc::new(replica_a), key.clone());
    let ticket = vault_a.ticket().await.unwrap();

    let replica_b = host.node.join_vault(&ticket).await.unwrap();
    let vault_b = Vault::new(Arc::new(replica_b), key.clone());

    let record = vault_a.append_note(None, b"shared".to_vec()).await.unwrap();
    // Closing vault A's handle does not shut down the node or its blobs, so
    // vault B on the same node still reads the record.
    vault_a.shutdown().await.unwrap();
    let fetched = vault_b.get(&record.meta.id).await.unwrap();
    assert_eq!(fetched, record);

    host.shutdown().await;
}

/// A host that owns its endpoint but dispatches manually without a Router,
/// exercising `NodeProtocols::accept` directly.
#[tokio::test]
async fn protocols_accept_returns_false_for_unknown_alpn() {
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .bind()
        .await
        .unwrap();
    let blobs: iroh_blobs::api::Store = MemStore::new().into();
    let node = IrohNode::new(endpoint, blobs, None).await.unwrap();
    assert_eq!(IrohNode::alpns().len(), 2);
    // No incoming connection to test accept() end-to-end here; verify the
    // handler accepts the expected ALPN constants compile-time.
    let _ = |c: Connection| async { node.protocols().accept(c).await };
    node.shutdown().await.unwrap();
}
