//! Cryptographic primitives. Nothing here is home-made: Argon2id (RustCrypto `argon2`)
//! for key derivation and AES-256-GCM (RustCrypto `aes-gcm`) for authenticated encryption.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    /// memory cost in KiB
    pub m: u32,
    /// iterations
    pub t: u32,
    /// parallelism
    pub p: u32,
}

impl KdfParams {
    /// Production default: 64 MiB, 3 passes, 4 lanes (OWASP-recommended range for Argon2id).
    pub const DEFAULT: KdfParams = KdfParams { m: 64 * 1024, t: 3, p: 4 };
    /// Cheap parameters used only in unit tests.
    #[cfg(test)]
    pub const TEST: KdfParams = KdfParams { m: 1024, t: 1, p: 1 };
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("key derivation failed")]
    Kdf,
    #[error("decryption failed")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// The secret fed into Argon2: SHA-256(password) followed by SHA-256(key file contents)
/// when a key file is used. Both factors are therefore required to derive the key.
pub fn composite_secret(password: &str, keyfile: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    out.extend_from_slice(&sha256(password.as_bytes()));
    if let Some(k) = keyfile {
        out.extend_from_slice(&sha256(k));
    }
    out
}

pub fn derive_key(secret: &[u8], salt: &[u8], p: &KdfParams) -> Result<Key, CryptoError> {
    let params = Params::new(p.m, p.t, p.p, Some(32)).map_err(|_| CryptoError::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(secret, salt, out.as_mut())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

/// Encrypts with a fresh random 96-bit nonce. Returns (nonce, ciphertext+tag).
pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<([u8; 12], Vec<u8>), CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Encrypt)?;
    let nonce = random_bytes::<12>();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((nonce, ct))
}

pub fn open(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != 12 {
        return Err(CryptoError::Decrypt);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Decrypt)?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// Recovery key: 160 random bits shown as 8 groups of 4 base32 characters.
pub fn new_recovery_key() -> String {
    let raw = random_bytes::<20>();
    let s = data_encoding::BASE32_NOPAD.encode(&raw);
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

/// Accepts the recovery key in any case, with or without dashes/spaces.
pub fn normalize_recovery_key(input: &str) -> Zeroizing<String> {
    Zeroizing::new(
        input
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    )
}

/// PHC-format Argon2id hash used to verify the quick-unlock PIN while the app is running.
pub fn hash_pin(pin: &str) -> Result<String, CryptoError> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(19 * 1024, 2, 1, None).map_err(|_| CryptoError::Kdf)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(pin.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| CryptoError::Kdf)
}

pub fn verify_pin(pin: &str, phc: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    match PasswordHash::new(phc) {
        Ok(h) => Argon2::default().verify_password(pin.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = random_bytes::<32>();
        let (n, ct) = seal(&key, b"hello vault", b"aad").unwrap();
        assert_eq!(&open(&key, &n, &ct, b"aad").unwrap()[..], b"hello vault");
    }

    #[test]
    fn open_rejects_wrong_key_aad_and_tamper() {
        let key = random_bytes::<32>();
        let (n, mut ct) = seal(&key, b"secret", b"aad").unwrap();
        assert!(open(&random_bytes::<32>(), &n, &ct, b"aad").is_err());
        assert!(open(&key, &n, &ct, b"other").is_err());
        ct[0] ^= 1;
        assert!(open(&key, &n, &ct, b"aad").is_err());
    }

    #[test]
    fn nonces_are_unique() {
        let key = random_bytes::<32>();
        let (a, _) = seal(&key, b"x", b"").unwrap();
        let (b, _) = seal(&key, b"x", b"").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn derive_is_deterministic_and_salt_sensitive() {
        let s = composite_secret("pw", None);
        let a = derive_key(&s, b"saltsaltsaltsalt", &KdfParams::TEST).unwrap();
        let b = derive_key(&s, b"saltsaltsaltsalt", &KdfParams::TEST).unwrap();
        let c = derive_key(&s, b"SALTSALTSALTSALT", &KdfParams::TEST).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }

    #[test]
    fn keyfile_changes_secret() {
        assert_ne!(*composite_secret("pw", None), *composite_secret("pw", Some(b"file")));
        assert_ne!(*composite_secret("pw", Some(b"a")), *composite_secret("pw", Some(b"b")));
    }

    #[test]
    fn recovery_key_format_and_normalize() {
        let k = new_recovery_key();
        assert_eq!(k.len(), 32 + 7);
        assert_eq!(k.split('-').count(), 8);
        let messy = k.to_lowercase().replace('-', " ");
        assert_eq!(*normalize_recovery_key(&messy), k.replace('-', ""));
    }

    #[test]
    fn open_rejects_bad_nonce_len_and_short_ciphertext() {
        let key = random_bytes::<32>();
        let (n, ct) = seal(&key, b"x", b"").unwrap();
        assert!(open(&key, &n[..11], &ct, b"").is_err());
        assert!(open(&key, &[], &ct, b"").is_err());
        assert!(open(&key, &n, &ct[..15], b"").is_err());
        assert!(open(&key, &n, &[], b"").is_err());
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let key = random_bytes::<32>();
        let (n, ct) = seal(&key, b"", b"").unwrap();
        assert_eq!(ct.len(), 16);
        assert!(open(&key, &n, &ct, b"").unwrap().is_empty());
    }

    #[test]
    fn derive_rejects_bad_params_and_short_salt() {
        let s = composite_secret("pw", None);
        assert!(derive_key(&s, b"short", &KdfParams::TEST).is_err());
        assert!(derive_key(&s, b"saltsaltsalt", &KdfParams { m: 1024, t: 0, p: 1 }).is_err());
        assert!(derive_key(&s, b"saltsaltsalt", &KdfParams { m: 1024, t: 1, p: 0 }).is_err());
    }

    #[test]
    fn composite_secret_unicode_and_empty() {
        assert_eq!(composite_secret("", None).len(), 32);
        assert_eq!(composite_secret("", Some(b"")).len(), 64);
        assert_ne!(*composite_secret("caf\u{e9}", None), *composite_secret("cafe\u{301}", None));
    }

    #[test]
    fn normalize_recovery_ignores_non_ascii() {
        assert_eq!(*normalize_recovery_key("ab-cd ÄÖ 12"), "ABCD12");
        assert_eq!(*normalize_recovery_key(""), "");
    }

    #[test]
    fn pin_hashes_are_salted() {
        let a = hash_pin("1234").unwrap();
        let b = hash_pin("1234").unwrap();
        assert_ne!(a, b);
        assert!(verify_pin("1234", &a) && verify_pin("1234", &b));
        assert!(!verify_pin("", &a));
        assert!(!verify_pin("1234", ""));
    }

    #[test]
    fn pin_hash_verify() {
        let h = hash_pin("4821").unwrap();
        assert!(verify_pin("4821", &h));
        assert!(!verify_pin("4822", &h));
        assert!(!verify_pin("4821", "garbage"));
    }
}
