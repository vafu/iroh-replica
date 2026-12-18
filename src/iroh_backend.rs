//! Iroh-backed implementation of [`Replica`].
//!
//! Records are stored as entries in an `iroh-docs` namespace keyed by the
//! record id, with the ciphertext stored in `iroh-blobs` and content-addressed
//! by its BLAKE3 hash. `iroh-docs` handles set reconciliation and metadata
//! replication; `iroh-blobs` handles content transfer. Both protocols are
//! served from the same Iroh endpoint.
//!
//! Layout of a persistent replica directory:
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
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::BoxStream;
use futures_util::StreamExt;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId, PublicKey, SecretKey};
use iroh_blobs::api::downloader::Downloader;
use iroh_blobs::api::Store as BlobsApi;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::fs::options::Options as FsOptions;
use iroh_blobs::store::mem::MemStore;
use iroh_docs::api::protocol::{AddrInfoOptions, ShareMode};
use iroh_docs::api::Doc;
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

/// Storage backend for an [`IrohReplica`].
#[derive(Clone, Debug)]
enum Storage {
    Memory,
    Persistent(PathBuf),
}

/// Builder for an [`IrohReplica`].
///
/// Use [`IrohReplicaBuilder::memory`] for ephemeral replicas (tests, throwaway
/// sessions) and [`IrohReplicaBuilder::persistent`] for replicas backed by a
/// directory. A builder can create a new vault, join an existing one from a
/// ticket, or reopen a previously persisted vault.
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
            .docs
            .create()
            .await
            .map_err(|e| iroh_err("create namespace", e))?;
        node.persist_vault(&doc).await?;
        Ok(node.finish(doc))
    }

    /// Joins an existing vault from a ticket with write access.
    pub async fn join_vault(self, ticket: &VaultTicket) -> Result<IrohReplica> {
        let ticket = DocTicket::from_str(ticket.as_str())
            .map_err(|e| Error::Ticket(format!("{e}")))?;
        let node = self.spawn_node().await?;
        let doc = node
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
            .docs
            .open(namespace)
            .await
            .map_err(|e| iroh_err("open namespace", e))?
            .ok_or_else(|| Error::Corrupt(format!("vault {namespace} not found in docs store")))?;
        Ok(node.finish(doc))
    }

    /// Boots the endpoint, blob store, docs protocol, and router.
    async fn spawn_node(&self) -> Result<NodeParts> {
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
            .accept(iroh_blobs::ALPN, iroh_blobs::BlobsProtocol::new(&blobs, None))
            .accept(iroh_docs::ALPN, docs.clone())
            .accept(iroh_gossip::ALPN, gossip)
            .spawn();

        let author = docs
            .author_default()
            .await
            .map_err(|e| iroh_err("load default author", e))?;
        let downloader = blobs.downloader(&endpoint);
        let device_id = DeviceId::from_bytes(endpoint.id().as_bytes());

        Ok(NodeParts {
            endpoint,
            router,
            blobs,
            docs,
            author,
            downloader,
            device_id,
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

/// Spawned protocol pieces before a document is attached.
struct NodeParts {
    endpoint: Endpoint,
    router: Router,
    blobs: BlobsApi,
    docs: Docs,
    author: AuthorId,
    downloader: Downloader,
    device_id: DeviceId,
    storage: Storage,
}

impl NodeParts {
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
        let vault_id = VaultId::new(doc.id().to_string());
        IrohReplica {
            _endpoint: self.endpoint,
            router: self.router,
            blobs: self.blobs,
            author: self.author,
            downloader: self.downloader,
            doc,
            device_id: self.device_id,
            vault_id,
        }
    }
}

/// An [`Replica`] backed by `iroh-docs` and `iroh-blobs`.
///
/// The replica owns an Iroh endpoint and router; dropping it without calling
/// [`Replica::shutdown`] leaves the endpoint task to be torn down on drop.
pub struct IrohReplica {
    _endpoint: Endpoint,
    router: Router,
    blobs: BlobsApi,
    author: AuthorId,
    downloader: Downloader,
    doc: Doc,
    device_id: DeviceId,
    vault_id: VaultId,
}

impl std::fmt::Debug for IrohReplica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohReplica")
            .field("vault_id", &self.vault_id)
            .field("device_id", &self.device_id)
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
        self.author
    }

    /// Downloads a blob from known sync peers if it is not present locally.
    ///
    /// An entry can be replicated through the docs set before any blob provider
    /// connection is established, so discovery of sync peers and the download
    /// itself are retried until [`DOWNLOAD_TIMEOUT`] elapses.
    async fn ensure_blob(&self, hash: iroh_blobs::Hash) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + DOWNLOAD_TIMEOUT;
        let mut last_error = None;
        loop {
            if self.blobs.has(hash).await.map_err(|e| iroh_err("check blob", e))? {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(last_error.unwrap_or_else(|| {
                    Error::Iroh(format!(
                        "timed out downloading blob {hash}: no sync peers were known"
                    ))
                }));
            }
            let peers = self
                .doc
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
}

#[async_trait]
impl Replica for IrohReplica {
    fn device_id(&self) -> DeviceId {
        self.device_id.clone()
    }

    fn vault_id(&self) -> VaultId {
        self.vault_id.clone()
    }

    async fn append(&self, id: &RecordId, ciphertext: &[u8]) -> Result<()> {
        let key = id.as_str().as_bytes().to_vec();
        // Records are immutable: reject a different payload under an existing id.
        if let Some(entry) = self
            .doc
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
        self.doc
            .set_hash(self.author, key, info.hash, size)
            .await
            .map_err(|e| iroh_err("publish record entry", e))?;
        Ok(())
    }

    async fn get(&self, id: &RecordId) -> Result<Option<Vec<u8>>> {
        let entry = self
            .doc
            .get_one(Query::key_exact(id.as_str().as_bytes()))
            .await
            .map_err(|e| iroh_err("look up record", e))?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        let bytes = self.ensure_blob(entry.content_hash()).await?;
        Ok(Some(bytes))
    }

    async fn list(&self) -> Result<Vec<RecordId>> {
        let stream = self
            .doc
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

    async fn watch(&self) -> Result<BoxStream<'static, Result<RecordId>>> {
        let stream = self
            .doc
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

    async fn ticket(&self) -> Result<VaultTicket> {
        let ticket = self
            .doc
            .share(ShareMode::Write, AddrInfoOptions::RelayAndAddresses)
            .await
            .map_err(|e| iroh_err("share vault", e))?;
        Ok(VaultTicket::new(ticket.to_string()))
    }

    async fn shutdown(&self) -> Result<()> {
        self.doc.close().await.map_err(|e| iroh_err("close doc", e))?;
        self.blobs
            .shutdown()
            .await
            .map_err(|e| iroh_err("blobs shutdown", e))?;
        self.router
            .shutdown()
            .await
            .map_err(|e| Error::Iroh(format!("router shutdown: {e}")))
    }
}

/// Maps any displayable transport error into [`Error::Iroh`] with context.
fn iroh_err(context: &'static str, e: impl std::fmt::Display) -> Error {
    Error::Iroh(format!("{context}: {e}"))
}
