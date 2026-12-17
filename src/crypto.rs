//! Vault keys and authenticated encryption for record payloads.
//!
//! Encryption is applied before data reaches iroh-docs or iroh-blobs. The
//! replicated layer only ever sees an opaque key (the record id) and the hash of
//! a ciphertext blob. Key distribution and rotation are intentionally outside
//! this module's current scope; a [`VaultKey`] is a symmetric 256-bit secret
//! shared by every device authorized to read a vault.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};

/// Length in bytes of the symmetric vault key.
pub const KEY_LEN: usize = 32;

/// Length in bytes of the XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;

/// Length in bytes of the Poly1305 authentication tag.
pub const TAG_LEN: usize = 16;

/// Symmetric key protecting the contents and metadata of one vault.
///
/// The key is zeroized on drop. It must be distributed out-of-band from the
/// replicated namespace capability; possessing a vault ticket alone does not
/// grant the ability to decrypt records.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

impl VaultKey {
    /// Generates a new random vault key from the operating system RNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).expect("operating system RNG must be available");
        Self(bytes)
    }

    /// Constructs a key from raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw key bytes.
    ///
    /// Exposed for key provisioning and backup; handle with care.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0
    }

    /// Encrypts `plaintext`, authenticating `aad` alongside it.
    ///
    /// Returns `nonce || ciphertext || tag`. A fresh random nonce is generated
    /// for every call.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.0)
            .map_err(|_| Error::Crypto("invalid key length".into()))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).expect("operating system RNG must be available");
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|_| Error::Crypto("encryption failed".into()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts output produced by [`VaultKey::encrypt`], verifying `aad`.
    pub fn decrypt(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(Error::Crypto("ciphertext too short".into()));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&self.0)
            .map_err(|_| Error::Crypto("invalid key length".into()))?;
        let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
        let nonce = XNonce::from_slice(nonce_bytes);
        cipher
            .decrypt(nonce, Payload { msg: ciphertext, aad })
            .map_err(|_| Error::Crypto("decryption failed".into()))
    }
}
