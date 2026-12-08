use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const KEY_CHECK_PLAINTEXT: &[u8] = b"DEPLOYMENT_ASSISTANT_VAULT_V1";

#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Holds the in-memory vault encryption key. Zeroized automatically on drop or lock.
pub struct VaultCrypto {
    session_key: Option<Zeroizing<[u8; KEY_LEN]>>,
}

impl VaultCrypto {
    pub fn new() -> Self {
        Self { session_key: None }
    }

    #[allow(dead_code)]
    pub fn is_unlocked(&self) -> bool {
        self.session_key.is_some()
    }

    pub fn lock(&mut self) {
        if let Some(mut key) = self.session_key.take() {
            key.zeroize();
        }
    }

    pub fn set_session_key(&mut self, key: Zeroizing<[u8; KEY_LEN]>) {
        self.lock();
        self.session_key = Some(key);
    }

    pub fn generate_salt() -> [u8; SALT_LEN] {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        salt
    }

    /// Derive a 256-bit key from the master password using Argon2id (64 MiB, 3 iterations, 1 lane).
    pub fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
        let params = Params::new(65536, 3, 1, Some(KEY_LEN))
            .map_err(|e| format!("Argon2 params error: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), salt, key.as_mut())
            .map_err(|e| format!("Key derivation failed: {e}"))?;
        Ok(key)
    }

    /// Encrypt plaintext with AES-256-GCM, binding AAD so ciphertexts cannot be moved across rows.
    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedBlob, String> {
        let key = self
            .session_key
            .as_ref()
            .ok_or_else(|| "Vault is locked — enter master password first".to_string())?;

        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|e| format!("Cipher init error: {e}"))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|e| format!("Encryption failed: {e}"))?;

        Ok(EncryptedBlob {
            nonce: nonce_bytes.to_vec(),
            ciphertext,
        })
    }

    /// Decrypt AES-256-GCM ciphertext with AAD verification.
    pub fn decrypt_with_aad(&self, blob: &EncryptedBlob, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let key = self
            .session_key
            .as_ref()
            .ok_or_else(|| "Vault is locked — enter master password first".to_string())?;

        if blob.nonce.len() != NONCE_LEN {
            return Err("Invalid nonce length".to_string());
        }

        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|e| format!("Cipher init error: {e}"))?;
        let nonce = Nonce::from_slice(&blob.nonce);

        let plaintext = cipher
            .decrypt(nonce, Payload { msg: &blob.ciphertext, aad })
            .map_err(|_| "Decryption failed — invalid key or corrupted data".to_string())?;

        Ok(Zeroizing::new(plaintext))
    }

    pub fn encrypt_string(&self, plaintext: &str, aad: &[u8]) -> Result<EncryptedBlob, String> {
        self.encrypt_with_aad(plaintext.as_bytes(), aad)
    }

    pub fn decrypt_string(&self, blob: &EncryptedBlob, aad: &[u8]) -> Result<Zeroizing<String>, String> {
        let bytes = self.decrypt_with_aad(blob, aad)?;
        let s = String::from_utf8(bytes.to_vec())
            .map_err(|_| "Decrypted secret is not valid UTF-8".to_string())?;
        Ok(Zeroizing::new(s))
    }
}

impl Drop for VaultCrypto {
    fn drop(&mut self) {
        self.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encryption_and_aad_binding() {
        let salt = VaultCrypto::generate_salt();
        let key = VaultCrypto::derive_key("correct horse battery staple", &salt).unwrap();
        let mut vault = VaultCrypto::new();
        vault.set_session_key(key);

        let blob = vault.encrypt_string("super-secret-password", b"server:123").unwrap();
        let plain = vault.decrypt_string(&blob, b"server:123").unwrap();
        assert_eq!(plain.as_str(), "super-secret-password");

        // Wrong AAD must fail authentication
        assert!(vault.decrypt_string(&blob, b"server:999").is_err());

        // Lock must clear session key
        vault.lock();
        assert!(!vault.is_unlocked());
        assert!(vault.decrypt_string(&blob, b"server:123").is_err());
    }
}
