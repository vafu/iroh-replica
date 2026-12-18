//! Iroh-backed implementation of [`Replica`].
//!
//! Records are stored as entries in an `iroh-docs` namespace keyed by the
//! record id, with the ciphertext stored in `iroh-blobs` and content-addressed
//! by its BLAKE3 hash. `iroh-docs` handles set reconciliation and metadata
//! replication; `iroh-blobs` handles content transfer.
//!
//! There are two ways to run the backend:
//!
//! - **Own endpoint** ([`IrohReplicaBuilder`]) — the backend spawns and owns an
//!   Iroh endpoint, blob store, docs engine, gossip, and router. Convenient for
//!   tests and standalone tools.
//! - **Shared endpoint** ([`IrohNode`]) — the host application owns the
//!   endpoint and blob store and dispatches the `iroh-docs` and `iroh-gossip`
//!   ALPNs to the node. Vaults are opened as [`IrohReplica`] handles on that
//!   node; shutting down a handle does not shut down the shared node. This is
//!   how Mist runs many vaults over one device identity.
//!
//! Layout of a standalone persistent replica directory:
//!
//! ```text
//! <dir>/
//!   device.key   32-byte endpoint secret key (stable device identity)
//!   vault        namespace id of the vault this replica serves
//!   blobs.db     iroh-blobs filesystem store database
//!   docs/        iroh-docs replica and default author storage
//! ```

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::{ProtocolHandler, Router};
use iroh::{Endpoint, EndpointId, PublicKey, SecretKey};
use iroh_blobs::api::Store as BlobsApi;
use iroh_blobs::api::downloader::Downloader;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::fs::options::Options as FsOptions;
use iroh_blobs::store::mem::MemStore;
use iroh_docs::api::Doc;
use iroh_docs::api::protocol::{AddrInfoOptions, ShareMode};
use iroh_docs::engine::LiveEvent;
use iroh_docs::protocol::Docs;
use iroh_docs::store::Query;
use iroh_docs::{AuthorId, DocTicket, NamespaceId};
use iroh_gossip::net::Gossip;

use crate::error::{Error, Result};
use crate::record::{DeviceId, RecordId};
use crate::replica::{Replica, VaultId, VaultTicket};

/// How long a single on-demand blob download may take before failing.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Storage backend for an owned-endpoint replica.
#[derive(Clone, Debug)]
enum Storage {
    Memory,
    Persistent(PathBuf),
}

/// Builder for a standalone [`IrohReplica`] that owns its endpoint.
///
/// Use [`IrohReplicaBuilder::memory`] for ephemeral replicas (tests, throwaway
/// sessions) and [`IrohReplicaBuilder::persistent`] for replicas backed by a
/// directory. A builder can create a new vault, join an existing one from a
/// ticket, or reopen a previously persisted vault.
///
/// Host applications that already own an Iroh endpoint (for example Mist)
/// should use [`IrohNode`] instead.
#[derive(Clone, Debug)]
pub struct IrohReplicaBuilder {
    storage: Storage,
    secret_key: Option<SecretKey>,
}

impl IrohReplicaBuilder {
    /// Creates a builder for an in-memory replica.
    #[must_use]
    pub fn memory() -> Self {
        Self {
            storage: Storage::Memory,
            secret_key: None,
        }
    }

    /// Creates a builder for a persistent replica rooted at `path`.
    #[must_use]
    pub fn persistent(path: impl Into<PathBuf>) -> Self {
        Self {
            storage: Storage::Persistent(path.into()),
            secret_key: None,
        }
    }

    /// Sets the endpoint secret key (the device identity) explicitly.
    ///
    /// When unset, persistent replicas load or generate `<path>/device.key`
    /// and in-memory replicas generate an ephemeral key.
    #[must_use]
    pub fn secret_key(mut self, key: SecretKey) -> Self {
        self.secret_key = Some(key);
        self
    }

    /// Creates a new vault with a fresh replicated namespace.
    pub async fn create_vault(self) -> Result<IrohReplica> {
        let node = self.spawn_node().await?;
        let doc = node
            .node
            .docs
            .create()
            .await
            .map_err(|e| iroh_err("create namespace", e))?;
        node.persist_vault(&doc).await?;
        Ok(node.finish(doc))
    }

    /// Joins an existing vault from a ticket with write access.
    pub async fn join_vault(self, ticket: &VaultTicket) -> Result<IrohReplica> {
        let ticket =
            DocTicket::from_str(ticket.as_str()).map_err(|e| Error::Ticket(format!("{e}")))?;
        let node = self.spawn_node().await?;
        let doc = node
            .node
            .docs
            .import(ticket)
            .await
            .map_err(|e| iroh_err("import vault ticket", e))?;
        node.persist_vault(&doc).await?;
        Ok(node.finish(doc))
    }

    /// Reopens the persisted vault in a persistent replica directory.
    ///
    /// Fails for in-memory storage and for directories that have never created
    /// or joined a vault.
    pub async fn open_vault(self) -> Result<IrohReplica> {
        let vault_file = match &self.storage {
            Storage::Memory => {
                return Err(Error::Iroh(
                    "cannot reopen an in-memory replica; use create_vault or join_vault".into(),
                ));
            }
            Storage::Persistent(path) => path.join("vault"),
        };
        let raw = tokio::fs::read_to_string(&vault_file)
            .await
            .map_err(|e| Error::Iroh(format!("reading {}: {e}", vault_file.display())))?;
        let namespace = NamespaceId::from_str(raw.trim())
            .map_err(|e| Error::Corrupt(format!("invalid persisted vault id: {e}")))?;
        let node = self.spawn_node().await?;
        let doc = node
            .node
            .docs
            .open(namespace)
            .await
            .map_err(|e| iroh_err("open namespace", e))?
            .ok_or_else(|| Error::Corrupt(format!("vault {namespace} not found in docs store")))?;
        Ok(node.finish(doc))
    }

    /// Boots the endpoint, blob store, docs protocol, and router.
    async fn spawn_node(&self) -> Result<OwnedNode> {
        let secret_key = self.load_or_generate_key().await?;
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .bind()
            .await
            .map_err(|e| iroh_err("bind endpoint", e))?;

        let blobs = self.open_blobs().await?;
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let docs_builder = match &self.storage {
            Storage::Memory => Docs::memory(),
            Storage::Persistent(path) => {
                let docs_dir = path.join("docs");
                tokio::fs::create_dir_all(&docs_dir)
                    .await
                    .map_err(|e| Error::Iroh(format!("creating {}: {e}", docs_dir.display())))?;
                Docs::persistent(docs_dir)
            }
        };
        let docs = docs_builder
            .spawn(endpoint.clone(), blobs.clone(), gossip.clone())
            .await
            .map_err(|e| iroh_err("spawn docs", e))?;

        let router = Router::builder(endpoint.clone())
            .accept(
                iroh_blobs::ALPN,
                iroh_blobs::BlobsProtocol::new(&blobs, None),
            )
            .accept(iroh_docs::ALPN, docs.clone())
            .accept(iroh_gossip::ALPN, gossip.clone())
            .spawn();

        let author = docs
            .author_default()
            .await
            .map_err(|e| iroh_err("load default author", e))?;
        let downloader = blobs.downloader(&endpoint);
        let device_id = DeviceId::from_bytes(endpoint.id().as_bytes());

        let node = IrohNode {
            blobs,
            docs: docs.clone(),
            author,
            downloader,
            device_id,
            protocols: NodeProtocols {
                docs: docs.clone(),
                gossip: gossip.clone(),
            },
        };
        Ok(OwnedNode {
            router,
            node,
            storage: self.storage.clone(),
        })
    }

    async fn load_or_generate_key(&self) -> Result<SecretKey> {
        if let Some(key) = &self.secret_key {
            return Ok(key.clone());
        }
        let Storage::Persistent(path) = &self.storage else {
            return Ok(SecretKey::generate());
        };
        let key_path = path.join("device.key");
        if let Ok(bytes) = tokio::fs::read(&key_path).await {
            let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                Error::Corrupt(format!("{} is not a 32-byte key", key_path.display()))
            })?;
            return Ok(SecretKey::from_bytes(&bytes));
        }
        let key = SecretKey::generate();
        tokio::fs::create_dir_all(path)
            .await
            .map_err(|e| Error::Iroh(format!("creating {}: {e}", path.display())))?;
        tokio::fs::write(&key_path, key.to_bytes())
            .await
            .map_err(|e| Error::Iroh(format!("writing {}: {e}", key_path.display())))?;
        Ok(key)
    }

    async fn open_blobs(&self) -> Result<BlobsApi> {
        match &self.storage {
            Storage::Memory => Ok(MemStore::new().into()),
            Storage::Persistent(path) => {
                let db_path = path.join("blobs.db");
                let store = FsStore::load_with_opts(db_path, FsOptions::new(path))
                    .await
                    .map_err(|e| iroh_err("open blob store", e))?;
                Ok(store.into())
            }
        }
    }
}

/// Protocol handlers for an [`IrohNode`] that the host must dispatch to.
///
/// The node does not own the endpoint when it is shared; the host's accept
/// loop forwards connections for these ALPNs to the matching handler.
#[derive(Clone, Debug)]
pub struct NodeProtocols {
    docs: Docs,
    gossip: Gossip,
}

impl NodeProtocols {
    /// ALPNs served by this node.
    #[must_use]
    pub fn alpns() -> [&'static [u8]; 2] {
        [iroh_docs::ALPN, iroh_gossip::ALPN]
    }

    /// Serves an incoming connection on `iroh_docs::ALPN`.
    pub async fn accept_docs(&self, connection: Connection) -> Result<()> {
        self.docs
            .accept(connection)
            .await
            .map_err(|e| iroh_err("serve docs connection", e))
    }

    /// Serves an incoming connection on `iroh_gossip::ALPN`.
    pub async fn accept_gossip(&self, connection: Connection) -> Result<()> {
        self.gossip
            .handle_connection(connection)
            .await
            .map_err(|e| iroh_err("serve gossip connection", e))
    }

    /// Serves a connection according to its ALPN, if it belongs to this node.
    ///
    /// Returns `Ok(true)` when the connection was handled here and `Ok(false)`
    /// when the ALPN is not one of the node's protocols.
    pub async fn accept(&self, connection: Connection) -> Result<bool> {
        match connection.alpn() {
            a if a == iroh_docs::ALPN => {
                self.accept_docs(connection).await?;
                Ok(true)
            }
            a if a == iroh_gossip::ALPN => {
                self.accept_gossip(connection).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Shuts down the docs engine and gossip.
    pub async fn shutdown(&self) -> Result<()> {
        self.docs.shutdown().await;
        // The gossip actor may already be gone if the host's router shut down
        // first; treat that as an already-completed shutdown.
        if let Err(error) = self.gossip.shutdown().await {
            tracing::debug!("gossip shutdown: {error}");
        }
        Ok(())
    }
}

/// A shared node that hosts one or more replicated vaults on an endpoint the
/// host owns.
///
/// The node borrows the host's [`Endpoint`] and [`iroh_blobs::api::Store`]; it
/// never binds, closes, or owns them. The host must dispatch connections for
/// [`NodeProtocols::alpns`] to [`IrohNode::protocols`]. The blob protocol
/// (`iroh_blobs::ALPN`) remains the host's responsibility.
#[derive(Clone)]
pub struct IrohNode {
    blobs: BlobsApi,
    docs: Docs,
    author: AuthorId,
    downloader: Downloader,
    device_id: DeviceId,
    protocols: NodeProtocols,
}

impl std::fmt::Debug for IrohNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohNode")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl IrohNode {
    /// ALPNs served by this node.
    #[must_use]
    pub fn alpns() -> [&'static [u8]; 2] {
        NodeProtocols::alpns()
    }

    /// Creates a node over an existing endpoint and blob store.
    ///
    /// `docs_dir` selects persistent docs storage; `None` uses an in-memory
    /// docs store. The host keeps ownership of `endpoint` and `blobs`.
    pub async fn new(
        endpoint: Endpoint,
        blobs: BlobsApi,
        docs_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let docs_builder = match docs_dir {
            None => Docs::memory(),
            Some(dir) => {
                tokio::fs::create_dir_all(&dir)
                    .await
                    .map_err(|e| Error::Iroh(format!("creating {}: {e}", dir.display())))?;
                Docs::persistent(dir)
            }
        };
        let docs = docs_builder
            .spawn(endpoint.clone(), blobs.clone(), gossip.clone())
            .await
            .map_err(|e| iroh_err("spawn docs", e))?;
        let author = docs
            .author_default()
            .await
            .map_err(|e| iroh_err("load default author", e))?;
        let downloader = blobs.downloader(&endpoint);
        let device_id = DeviceId::from_bytes(endpoint.id().as_bytes());
        let protocols = NodeProtocols {
            docs: docs.clone(),
            gossip,
        };
        Ok(Self {
            blobs,
            docs,
            author,
            downloader,
            device_id,
            protocols,
        })
    }

    /// Returns the protocol handlers the host must dispatch to.
    #[must_use]
    pub fn protocols(&self) -> &NodeProtocols {
        &self.protocols
    }

    /// Returns the local device identity derived from the endpoint key.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.device_id.clone()
    }

    /// Returns the default author used to publish records.
    #[must_use]
    pub fn author_id(&self) -> AuthorId {
        self.author
    }

    /// Creates a new vault namespace and returns its handle.
    pub async fn create_vault(self: &Arc<Self>) -> Result<IrohReplica> {
        let doc = self
            .docs
            .create()
            .await
            .map_err(|e| iroh_err("create namespace", e))?;
        Ok(self.handle(doc, false))
    }

    /// Imports a vault from a ticket and returns its handle.
    ///
    /// Write tickets grant write access; read-only tickets yield a handle that
    /// cannot publish records.
    pub async fn join_vault(self: &Arc<Self>, ticket: &VaultTicket) -> Result<IrohReplica> {
        let ticket =
            DocTicket::from_str(ticket.as_str()).map_err(|e| Error::Ticket(format!("{e}")))?;
        let doc = self
            .docs
            .import(ticket)
            .await
            .map_err(|e| iroh_err("import vault ticket", e))?;
        Ok(self.handle(doc, false))
    }

    /// Opens an existing vault namespace on this node.
    pub async fn open_vault(self: &Arc<Self>, vault_id: &VaultId) -> Result<IrohReplica> {
        let namespace = NamespaceId::from_str(vault_id.as_str())
            .map_err(|e| Error::Corrupt(format!("invalid vault id: {e}")))?;
        let doc = self
            .docs
            .open(namespace)
            .await
            .map_err(|e| iroh_err("open namespace", e))?
            .ok_or_else(|| Error::Corrupt(format!("vault {namespace} not found in docs store")))?;
        Ok(self.handle(doc, false))
    }

    /// Lists all vault namespaces known to this node.
    pub async fn list_vaults(&self) -> Result<Vec<VaultId>> {
        let list = self
            .docs
            .list()
            .await
            .map_err(|e| iroh_err("list namespaces", e))?;
        tokio::pin!(list);
        let mut vaults = Vec::new();
        while let Some(item) = list.next().await {
            let (namespace, _) = item.map_err(|e| iroh_err("list namespaces", e))?;
            vaults.push(VaultId::new(namespace.to_string()));
        }
        Ok(vaults)
    }

    /// Shuts down the docs engine and gossip. Does not close the endpoint or
    /// blob store, which belong to the host.
    pub async fn shutdown(&self) -> Result<()> {
        self.protocols.shutdown().await
    }

    fn handle(self: &Arc<Self>, doc: Doc, owns_transport: bool) -> IrohReplica {
        IrohReplica {
            node: Arc::clone(self),
            doc,
            owns_transport,
            owned: None,
        }
    }

    /// Creates a ticket for `doc` with the requested share mode.
    pub(crate) async fn share(&self, doc: &Doc, mode: ShareMode) -> Result<VaultTicket> {
        let ticket = doc
            .share(mode, AddrInfoOptions::RelayAndAddresses)
            .await
            .map_err(|e| iroh_err("share vault", e))?;
        Ok(VaultTicket::new(ticket.to_string()))
    }

    /// Returns a blob from the shared store, downloading from sync peers when
    /// needed.
    pub(crate) async fn ensure_blob(&self, doc: &Doc, hash: iroh_blobs::Hash) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + DOWNLOAD_TIMEOUT;
        let mut last_error = None;
        loop {
            if self
                .blobs
                .has(hash)
                .await
                .map_err(|e| iroh_err("check blob", e))?
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(last_error.unwrap_or_else(|| {
                    Error::Iroh(format!(
                        "timed out downloading blob {hash}: no sync peers were known"
                    ))
                }));
            }
            let peers = doc
                .get_sync_peers()
                .await
                .map_err(|e| iroh_err("get sync peers", e))?
                .unwrap_or_default();
            let providers: Vec<EndpointId> = peers
                .iter()
                .filter_map(|bytes| PublicKey::from_bytes(bytes).ok())
                .collect();
            if providers.is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, self.downloader.download(hash, providers)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    last_error = Some(iroh_err("download blob", error));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(_) => {
                    last_error = Some(Error::Iroh(format!("timed out downloading blob {hash}")));
                }
            }
        }
        let bytes = self
            .blobs
            .get_bytes(hash)
            .await
            .map_err(|e| iroh_err("read blob", e))?;
        Ok(bytes.to_vec())
    }

    /// Stores a ciphertext blob under `id` and publishes the docs entry.
    pub(crate) async fn append_record(
        &self,
        doc: &Doc,
        id: &RecordId,
        ciphertext: &[u8],
    ) -> Result<()> {
        let key = id.as_str().as_bytes().to_vec();
        // Records are immutable: reject a different payload under an existing id.
        if let Some(entry) = doc
            .get_one(Query::key_exact(key.clone()))
            .await
            .map_err(|e| iroh_err("look up record", e))?
        {
            let existing_hash = entry.content_hash();
            let new_hash = iroh_blobs::Hash::new(ciphertext);
            if existing_hash == new_hash {
                return Ok(());
            }
            return Err(Error::Corrupt(format!(
                "record {id} already exists with different content"
            )));
        }

        let tag = format!("iroh-replica/record/{id}");
        let info = self
            .blobs
            .add_bytes(ciphertext.to_vec())
            .with_named_tag(tag)
            .await
            .map_err(|e| iroh_err("store blob", e))?;
        let size = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
        doc.set_hash(self.author, key, info.hash, size)
            .await
            .map_err(|e| iroh_err("publish record entry", e))?;
        Ok(())
    }

    pub(crate) async fn read_record(&self, doc: &Doc, id: &RecordId) -> Result<Option<Vec<u8>>> {
        let entry = doc
            .get_one(Query::key_exact(id.as_str().as_bytes()))
            .await
            .map_err(|e| iroh_err("look up record", e))?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        let bytes = self.ensure_blob(doc, entry.content_hash()).await?;
        Ok(Some(bytes))
    }

    pub(crate) async fn list_records(&self, doc: &Doc) -> Result<Vec<RecordId>> {
        let stream = doc
            .get_many(Query::all())
            .await
            .map_err(|e| iroh_err("list records", e))?;
        let mut ids = BTreeSet::new();
        tokio::pin!(stream);
        while let Some(entry) = stream.next().await {
            let entry = entry.map_err(|e| iroh_err("list records", e))?;
            let key = std::str::from_utf8(entry.key())
                .map_err(|_| Error::Corrupt("non-utf8 record key".into()))?;
            if let Ok(id) = RecordId::parse(key) {
                ids.insert(id);
            }
        }
        Ok(ids.into_iter().collect())
    }

    pub(crate) async fn watch_records(
        &self,
        doc: &Doc,
    ) -> Result<BoxStream<'static, Result<RecordId>>> {
        let stream = doc
            .subscribe()
            .await
            .map_err(|e| iroh_err("subscribe to doc", e))?;
        let mapped = stream.filter_map(|event| async move {
            match event {
                Ok(LiveEvent::InsertLocal { entry } | LiveEvent::InsertRemote { entry, .. }) => {
                    std::str::from_utf8(entry.key())
                        .ok()
                        .and_then(|key| RecordId::parse(key).ok())
                        .map(Ok)
                }
                Ok(_) => None,
                Err(e) => Some(Err(Error::Iroh(e.to_string()))),
            }
        });
        Ok(mapped.boxed())
    }
}

/// Spawned protocol pieces for an owned-endpoint node before a document is
/// attached.
struct OwnedNode {
    router: Router,
    node: IrohNode,
    storage: Storage,
}

impl OwnedNode {
    async fn persist_vault(&self, doc: &Doc) -> Result<()> {
        let Storage::Persistent(path) = &self.storage else {
            return Ok(());
        };
        let vault_file = path.join("vault");
        tokio::fs::write(&vault_file, doc.id().to_string())
            .await
            .map_err(|e| Error::Iroh(format!("writing {}: {e}", vault_file.display())))
    }

    fn finish(self, doc: Doc) -> IrohReplica {
        IrohReplica {
            node: Arc::new(self.node),
            doc,
            owns_transport: true,
            owned: Some(OwnedTransport {
                router: self.router,
            }),
        }
    }
}

impl ProtocolHandler for IrohNode {
    async fn accept(
        &self,
        connection: Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        self.protocols
            .accept(connection)
            .await
            .map_err(iroh::protocol::AcceptError::from_err)?;
        Ok(())
    }

    async fn shutdown(&self) {
        if let Err(error) = self.protocols.shutdown().await {
            tracing::warn!("node shutdown error: {error}");
        }
    }
}

/// An [`Replica`] backed by `iroh-docs` and `iroh-blobs`.
///
/// A handle created from an [`IrohNode`] shares the node's endpoint and blob
/// store; dropping or shutting it down does not close them. A handle created by
/// [`IrohReplicaBuilder`] owns its endpoint and router and closes them on
/// [`Replica::shutdown`].
pub struct IrohReplica {
    node: Arc<IrohNode>,
    doc: Doc,
    owns_transport: bool,
    owned: Option<OwnedTransport>,
}

struct OwnedTransport {
    router: Router,
}

impl std::fmt::Debug for IrohReplica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohReplica")
            .field("vault_id", &self.vault_id())
            .field("device_id", &self.device_id())
            .field("owns_transport", &self.owns_transport)
            .finish_non_exhaustive()
    }
}

impl IrohReplica {
    /// Returns the underlying `iroh-docs` document handle.
    ///
    /// Exposed for diagnostics and advanced integrations; normal use should go
    /// through [`Replica`] and [`Vault`](crate::Vault).
    #[must_use]
    pub fn doc(&self) -> &Doc {
        &self.doc
    }

    /// Returns the default author id used to publish records.
    #[must_use]
    pub fn author_id(&self) -> AuthorId {
        self.node.author_id()
    }

    /// Returns the node this handle is attached to.
    #[must_use]
    pub fn node(&self) -> &Arc<IrohNode> {
        &self.node
    }
}

#[async_trait]
impl Replica for IrohReplica {
    fn device_id(&self) -> DeviceId {
        self.node.device_id()
    }

    fn vault_id(&self) -> VaultId {
        VaultId::new(self.doc.id().to_string())
    }

    async fn append(&self, id: &RecordId, ciphertext: &[u8]) -> Result<()> {
        self.node.append_record(&self.doc, id, ciphertext).await
    }

    async fn get(&self, id: &RecordId) -> Result<Option<Vec<u8>>> {
        self.node.read_record(&self.doc, id).await
    }

    async fn list(&self) -> Result<Vec<RecordId>> {
        self.node.list_records(&self.doc).await
    }

    async fn watch(&self) -> Result<BoxStream<'static, Result<RecordId>>> {
        self.node.watch_records(&self.doc).await
    }

    async fn ticket(&self) -> Result<VaultTicket> {
        self.node.share(&self.doc, ShareMode::Write).await
    }

    async fn shutdown(&self) -> Result<()> {
        if self.owns_transport {
            self.doc
                .close()
                .await
                .map_err(|e| iroh_err("close doc", e))?;
            if let Some(owned) = &self.owned {
                owned
                    .router
                    .shutdown()
                    .await
                    .map_err(|e| Error::Iroh(format!("router shutdown: {e}")))?;
            }
        } else {
            self.doc
                .close()
                .await
                .map_err(|e| iroh_err("close doc", e))?;
        }
        Ok(())
    }
}

/// Maps any displayable transport error into [`Error::Iroh`] with context.
fn iroh_err(context: &'static str, e: impl std::fmt::Display) -> Error {
    Error::Iroh(format!("{context}: {e}"))
}
