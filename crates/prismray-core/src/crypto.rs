// SPDX-License-Identifier: MPL-2.0

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const DEFAULT_KDF_MEMORY_KIB: u32 = 64 * 1024;
pub const DEFAULT_KDF_TIME: u32 = 3;
pub const DEFAULT_KDF_THREADS: u8 = 2;

pub const LOW_MEM_KDF_MEMORY_KIB: u32 = 16 * 1024;
pub const LOW_MEM_KDF_TIME: u32 = 4;
pub const LOW_MEM_KDF_THREADS: u8 = 1;

pub const ACCOUNT_RECORD_KEY: &str = "security.account";
const VERIFIER_SUFFIX: &[u8] = b"prismray-password-verifier-v1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("configuration is locked")]
    Locked,
    #[error("invalid key length: {0}")]
    InvalidKeyLength(usize),
    #[error("invalid nonce length: {0}")]
    InvalidNonceLength(usize),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("argon2 error: {0}")]
    Argon2(String),
    #[error("aead authentication failed")]
    Aead,
}

/// Wire-compatible AES-256-GCM sealed document matching Go `storage.sealedDocument`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedDocument {
    pub encrypted: bool,
    pub nonce: String,
    pub data: String,
}

/// Generates `n` cryptographically secure random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

/// Generates a URL-safe base64 (no-pad) random token from `n` random bytes.
pub fn random_url_token(n: usize) -> String {
    let bytes = random_bytes(n);
    general_purpose::URL_SAFE_NO_PAD.encode(&bytes)
}

/// Generates a lowercase hex secret from `n` random bytes (`2*n` hex chars).
pub fn random_hex(n: usize) -> String {
    hex::encode(random_bytes(n))
}

/// Derives a 32-byte master key using Argon2id with exact parameters matching Go `argon2.IDKey`.
pub fn derive_argon2id(
    password: &str,
    salt: &[u8],
    mem_kib: u32,
    time: u32,
    threads: u8,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mem = if mem_kib == 0 {
        DEFAULT_KDF_MEMORY_KIB
    } else {
        mem_kib
    };
    let iter = if time == 0 { DEFAULT_KDF_TIME } else { time };
    let par = if threads == 0 {
        DEFAULT_KDF_THREADS as u32
    } else {
        threads as u32
    };
    if !(8..=(256 * 1024)).contains(&mem) || !(1..=10).contains(&iter) || !(1..=8).contains(&par) {
        return Err(CryptoError::Argon2(
            "argon2id parameters out of safe bounds".into(),
        ));
    }
    let params =
        Params::new(mem, iter, par, Some(32)).map_err(|e| CryptoError::Argon2(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| CryptoError::Argon2(e.to_string()))?;
    Ok(out)
}

/// Computes `SHA-256(master || "prismray-password-verifier-v1")`.
pub fn password_verifier(master: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(VERIFIER_SUFFIX);
    hasher.finalize().into()
}

/// Seals `plaintext` with AES-256-GCM + AAD `purpose` into wire-compatible JSON bytes.
pub fn seal_document(key: &[u8], plaintext: &[u8], purpose: &str) -> Result<Vec<u8>, CryptoError> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength(key.len()));
    }
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: purpose.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    let doc = SealedDocument {
        encrypted: true,
        nonce: general_purpose::STANDARD_NO_PAD.encode(nonce_bytes),
        data: general_purpose::STANDARD_NO_PAD.encode(ciphertext),
    };
    Ok(serde_json::to_vec(&doc)?)
}

/// Opens a possibly sealed document. Returns `(plaintext, was_encrypted)`.
/// Matches Go `storage.openDocument`: if `body` is not a JSON `SealedDocument` with `encrypted: true`,
/// returns `(body, false)` unchanged.
pub fn open_document(
    key: Option<&[u8]>,
    body: &[u8],
    purpose: &str,
) -> Result<(Vec<u8>, bool), CryptoError> {
    let doc: SealedDocument = match serde_json::from_slice::<SealedDocument>(body) {
        Ok(d) if d.encrypted => d,
        _ => return Ok((body.to_vec(), false)),
    };
    let key = match key {
        Some(k) if k.len() == 32 => k,
        _ => return Err(CryptoError::Locked),
    };
    let nonce_bytes = general_purpose::STANDARD_NO_PAD.decode(&doc.nonce)?;
    if nonce_bytes.len() != 12 {
        return Err(CryptoError::InvalidNonceLength(nonce_bytes.len()));
    }
    let ciphertext = general_purpose::STANDARD_NO_PAD.decode(&doc.data)?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength(key.len()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: purpose.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok((plain, true))
}

/// Wraps a key using AES-256-GCM with AAD `"security.account"`, returning `(nonce_12, ciphertext)`.
pub fn wrap_key(master: &[u8], data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    if master.len() != 32 {
        return Err(CryptoError::InvalidKeyLength(master.len()));
    }
    let cipher = Aes256Gcm::new_from_slice(master)
        .map_err(|_| CryptoError::InvalidKeyLength(master.len()))?;
    let nonce = random_bytes(12);
    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: data,
                aad: ACCOUNT_RECORD_KEY.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok((nonce, wrapped))
}

/// Unwraps a key wrapped with `wrap_key` (AAD `"security.account"`).
pub fn unwrap_key(
    master: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if master.len() != 32 {
        return Err(CryptoError::InvalidKeyLength(master.len()));
    }
    if nonce.len() != 12 {
        return Err(CryptoError::InvalidNonceLength(nonce.len()));
    }
    let cipher = Aes256Gcm::new_from_slice(master)
        .map_err(|_| CryptoError::InvalidKeyLength(master.len()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: ACCOUNT_RECORD_KEY.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok(Zeroizing::new(plain))
}

/// Detects whether the Linux host has < 768 MiB total RAM (e.g. OpenWrt routers).
pub fn is_low_memory_host() -> bool {
    if std::env::var("PRISMRAY_LOW_MEMORY")
        .ok()
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            if kb > 0 {
                                return kb < 768 * 1024;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let key = random_bytes(32);
        let sealed = seal_document(&key, b"hello prismray", "node:n1").unwrap();
        let (plain, enc) = open_document(Some(&key), &sealed, "node:n1").unwrap();
        assert!(enc);
        assert_eq!(plain, b"hello prismray");

        // Wrong AAD must fail
        assert!(open_document(Some(&key), &sealed, "node:n2").is_err());
        // Locked (None key) must fail
        assert!(matches!(
            open_document(None, &sealed, "node:n1"),
            Err(CryptoError::Locked)
        ));
        // Plaintext passthrough
        let (p2, enc2) = open_document(None, b"{\"id\":\"n1\"}", "node:n1").unwrap();
        assert!(!enc2);
        assert_eq!(p2, b"{\"id\":\"n1\"}");
    }

    #[test]
    fn argon2id_and_wrap_roundtrip() {
        let salt = b"0123456789abcdef";
        let master = derive_argon2id(
            "secret-passphrase",
            salt,
            LOW_MEM_KDF_MEMORY_KIB,
            LOW_MEM_KDF_TIME,
            LOW_MEM_KDF_THREADS,
        )
        .unwrap();
        let v1 = password_verifier(&master[..]);
        let v2 = password_verifier(&master[..]);
        assert_eq!(v1, v2);

        let data_key = random_bytes(32);
        let (nonce, wrapped) = wrap_key(&master[..], &data_key).unwrap();
        let unwrapped = unwrap_key(&master[..], &nonce, &wrapped).unwrap();
        assert_eq!(&unwrapped[..], &data_key[..]);
    }
}
