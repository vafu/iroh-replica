//! Record identifiers and record metadata.
//!
//! A record is the unit of replication. Records are immutable and identified
//! by a globally unique [`RecordId`]. In this version every record is a
//! write-once note; the metadata carries fields reserved for a later mutable
//! document layer (causal parents and a monotonic per-device sequence) so the
//! wire format does not need to change when that layer arrives.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Globally unique identifier of an immutable record.
///
/// A `RecordId` is the hex-encoded 32-byte random identifier generated when the
/// record is created. It is the key under which the record's payload blob hash
/// is published in the replicated namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordId(String);

impl RecordId {
    /// Generates a new random record id.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("operating system RNG must be available");
        Self(hex::encode(bytes))
    }

    /// Parses a record id from its hex representation.
    pub fn parse(id: impl Into<String>) -> Result<Self> {
        let id = id.into();
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Corrupt(format!("invalid record id: {id}")));
        }
        Ok(Self(id.to_ascii_lowercase()))
    }

    /// Returns the record id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RecordId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifies the device that created a record.
///
/// This is the device's Iroh endpoint public key in hex, so provenance can be
/// checked against the transport identity that delivered the record.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(String);

impl DeviceId {
    /// Creates a device id from raw public key bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(hex::encode(bytes))
    }

    /// Returns the device id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier of a logical document: a causal graph of immutable records.
///
/// A document id is independent of any path, so renaming a file or changing its
/// location does not break its history. It is a random 32-byte identifier in
/// hex form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DocumentId(String);

impl DocumentId {
    /// Generates a new random document id.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("operating system RNG must be available");
        Self(hex::encode(bytes))
    }

    /// Parses a document id from its hex representation.
    pub fn parse(id: impl Into<String>) -> Result<Self> {
        let id = id.into();
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Corrupt(format!("invalid document id: {id}")));
        }
        Ok(Self(id.to_ascii_lowercase()))
    }

    /// Returns the document id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DocumentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Well-known record kinds.
///
/// The kind discriminator lets one namespace hold multiple record families.
/// Only [`RecordKind::Note`] is produced in this version; the remaining
/// variants exist so that consumers and stored data can already distinguish
/// them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// An immutable write-once note.
    Note,
    /// A mutable document revision (reserved for a later version).
    Revision,
    /// A conflict marker referencing two or more parents (reserved).
    Conflict,
    /// A resolution referencing the parents it replaces (reserved).
    Resolution,
}

/// The metadata of an immutable record.
///
/// This is the plaintext that is encrypted into the record payload alongside
/// its body. `sequence` and `parents` are currently trivial (`0` and empty) for
/// notes but are part of the format from the start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordMeta {
    /// The record's unique identifier.
    pub id: RecordId,
    /// The kind of record.
    pub kind: RecordKind,
    /// The device that created the record.
    pub device: DeviceId,
    /// Monotonic per-device counter of records created by that device.
    pub sequence: u64,
    /// Creation time in milliseconds since the Unix epoch (UTC).
    pub created_at_ms: u64,
    /// Local UTC offset in minutes at creation time, if known.
    pub local_offset_minutes: Option<i32>,
    /// Logical path the record applies to, if any.
    pub path: Option<String>,
    /// The document this record belongs to, if any.
    ///
    /// `None` for standalone immutable notes; `Some` for records in a document
    /// history (revisions, conflict markers, and resolutions).
    #[serde(default)]
    pub document: Option<DocumentId>,
    /// Ids of records this one causally follows. Empty for notes and document roots.
    pub parents: Vec<RecordId>,
}

impl RecordMeta {
    /// Creates metadata for a new record with the current wall-clock time.
    #[must_use]
    pub fn new(
        id: RecordId,
        kind: RecordKind,
        device: DeviceId,
        sequence: u64,
        path: Option<String>,
    ) -> Self {
        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Self {
            id,
            kind,
            device,
            sequence,
            created_at_ms,
            local_offset_minutes: None,
            path,
            document: None,
            parents: Vec::new(),
        }
    }
}

/// A fully decoded record: metadata plus its opaque body.
///
/// The body is application-defined bytes. For a [`RecordKind::Note`] it is the
/// note content (for example Markdown text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Record metadata.
    pub meta: RecordMeta,
    /// Application-defined record body.
    pub body: Vec<u8>,
}

/// Wire form of a record payload before encryption.
#[derive(Serialize, Deserialize)]
struct SealedRecord {
    meta: RecordMeta,
    body: Vec<u8>,
}

impl Record {
    /// Serializes the record payload to bytes suitable for encryption.
    pub(crate) fn to_plaintext(&self) -> Result<Vec<u8>> {
        let sealed = SealedRecord {
            meta: self.meta.clone(),
            body: self.body.clone(),
        };
        Ok(serde_json::to_vec(&sealed)?)
    }

    /// Parses a record payload from decrypted bytes.
    pub(crate) fn from_plaintext(bytes: &[u8]) -> Result<Self> {
        let sealed: SealedRecord = serde_json::from_slice(bytes)?;
        Ok(Self {
            meta: sealed.meta,
            body: sealed.body,
        })
    }
}

/// Additional authenticated data binding a ciphertext to its record id.
///
/// Using the record id as AAD prevents a ciphertext from being replayed under a
/// different key in the replicated namespace.
pub(crate) fn record_aad(id: &RecordId) -> Vec<u8> {
    let mut aad = b"iroh-replica/record/v1/".to_vec();
    aad.extend_from_slice(id.as_str().as_bytes());
    aad
}
