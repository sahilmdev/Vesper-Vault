//! Vault file format.
//!
//! ```text
//! "LVAULT01"            8-byte magic
//! u32 LE                header length
//! header (JSON)         KDF params, key slots, flags — not secret, but authenticated
//! nonce (12 bytes)
//! ciphertext + tag      AES-256-GCM(DEK, payload JSON, aad = magic || len || header)
//! ```
//!
//! A random 256-bit data key (DEK) encrypts the payload. The DEK is stored "wrapped"
//! (encrypted) in key slots: one slot keyed from the master password (+ optional key file),
//! one slot keyed from the recovery key. Changing the password only rewraps the DEK.
//! Any change to the header invalidates the payload tag, so the header cannot be edited.

use crate::crypto::{self, CryptoError, KdfParams, Key};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"LVAULT01";
const SLOT_PASSWORD: &str = "password";
const SLOT_RECOVERY: &str = "recovery";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("Wrong password or key file")]
    WrongCredentials,
    #[error("Wrong recovery key")]
    WrongRecoveryKey,
    #[error("This file is not a vault")]
    NotAVault,
    #[error("The vault file is damaged or has been modified")]
    Corrupt,
    #[error("File error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Encryption error")]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Slot {
    pub kind: String,
    pub salt: String,
    pub nonce: String,
    pub wrapped: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub format: u32,
    pub kdf: KdfParams,
    /// true when the password slot also requires a key file
    pub keyfile: bool,
    pub slots: Vec<Slot>,
    pub created: u64,
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn slot_aad(kind: &str) -> Vec<u8> {
    format!("lvault-slot:{kind}").into_bytes()
}

fn make_slot(kind: &str, secret: &[u8], dek: &[u8; 32], kdf: &KdfParams) -> Result<Slot, VaultError> {
    let salt = crypto::random_bytes::<32>();
    let kek = crypto::derive_key(secret, &salt, kdf)?;
    let (nonce, wrapped) = crypto::seal(&kek, dek, &slot_aad(kind))?;
    Ok(Slot { kind: kind.into(), salt: B64.encode(salt), nonce: B64.encode(nonce), wrapped: B64.encode(wrapped) })
}

fn unwrap_slot(slot: &Slot, secret: &[u8], kdf: &KdfParams) -> Option<Key> {
    let salt = B64.decode(&slot.salt).ok()?;
    let nonce = B64.decode(&slot.nonce).ok()?;
    let wrapped = B64.decode(&slot.wrapped).ok()?;
    let kek = crypto::derive_key(secret, &salt, kdf).ok()?;
    let dek = crypto::open(&kek, &nonce, &wrapped, &slot_aad(&slot.kind)).ok()?;
    if dek.len() != 32 {
        return None;
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&dek);
    Some(k)
}

impl Header {
    fn slot(&self, kind: &str) -> Option<&Slot> {
        self.slots.iter().find(|s| s.kind == kind)
    }
    fn set_slot(&mut self, slot: Slot) {
        self.slots.retain(|s| s.kind != slot.kind);
        self.slots.push(slot);
    }
}

/// A freshly created vault: header, data key and the one-time recovery key to show the user.
pub struct NewVault {
    pub header: Header,
    pub dek: Key,
    pub recovery_key: String,
}

pub fn create(password: &str, keyfile: Option<&[u8]>, kdf: KdfParams) -> Result<NewVault, VaultError> {
    let dek: Key = Zeroizing::new(crypto::random_bytes::<32>());
    let recovery_key = crypto::new_recovery_key();
    let pw = crypto::composite_secret(password, keyfile);
    let rk = crypto::normalize_recovery_key(&recovery_key);
    let header = Header {
        format: 1,
        kdf,
        keyfile: keyfile.is_some(),
        slots: vec![make_slot(SLOT_PASSWORD, &pw, &dek, &kdf)?, make_slot(SLOT_RECOVERY, rk.as_bytes(), &dek, &kdf)?],
        created: now_secs(),
    };
    Ok(NewVault { header, dek, recovery_key })
}

/// Serialises header + encrypted payload into the on-disk byte layout.
pub fn encode(header: &Header, dek: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, VaultError> {
    let hjson = serde_json::to_vec(header).map_err(|_| VaultError::Corrupt)?;
    let mut out = Vec::with_capacity(16 + hjson.len() + payload.len() + 28);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(hjson.len() as u32).to_le_bytes());
    out.extend_from_slice(&hjson);
    let (nonce, ct) = crypto::seal(dek, payload, &out)?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The header is only authenticated after the DEK is unwrapped, so its KDF parameters are
/// attacker-controlled when Argon2 runs. Bound them so a crafted file cannot make us allocate
/// gigabytes or spin for hours (DoS / abort on allocation failure).
/// Bounds for the key-derivation settings read from a file. They run before the file is
/// authenticated, so a crafted file must not be able to demand gigabytes of memory or minutes of
/// work: 256 MiB, 16 passes and 8 lanes are 4x the defaults and well above anything we write.
fn kdf_sane(k: &KdfParams) -> bool {
    (8..=256 * 1024).contains(&k.m) && (1..=16).contains(&k.t) && (1..=8).contains(&k.p)
}

/// (header, authenticated bytes, nonce, ciphertext)
pub type Parsed<'a> = (Header, &'a [u8], &'a [u8], &'a [u8]);

/// Splits the file into (header, aad, nonce, ciphertext) without decrypting.
pub fn parse(bytes: &[u8]) -> Result<Parsed<'_>, VaultError> {
    if bytes.len() < 12 || &bytes[..8] != MAGIC {
        return Err(VaultError::NotAVault);
    }
    let hlen = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let hend = 12usize.checked_add(hlen).ok_or(VaultError::Corrupt)?;
    if bytes.len() < hend.checked_add(12 + 16).ok_or(VaultError::Corrupt)? {
        return Err(VaultError::Corrupt);
    }
    let header: Header = serde_json::from_slice(&bytes[12..hend]).map_err(|_| VaultError::Corrupt)?;
    if header.format != 1 || !kdf_sane(&header.kdf) {
        return Err(VaultError::Corrupt);
    }
    Ok((header, &bytes[..hend], &bytes[hend..hend + 12], &bytes[hend + 12..]))
}

pub fn read_header(bytes: &[u8]) -> Result<Header, VaultError> {
    Ok(parse(bytes)?.0)
}

pub fn decrypt_with_dek(bytes: &[u8], dek: &[u8; 32]) -> Result<(Header, Zeroizing<Vec<u8>>), VaultError> {
    let (header, aad, nonce, ct) = parse(bytes)?;
    let pt = crypto::open(dek, nonce, ct, aad).map_err(|_| VaultError::Corrupt)?;
    Ok((header, pt))
}

pub fn open_with_password(bytes: &[u8], password: &str, keyfile: Option<&[u8]>) -> Result<(Header, Key, Zeroizing<Vec<u8>>), VaultError> {
    let header = read_header(bytes)?;
    let slot = header.slot(SLOT_PASSWORD).ok_or(VaultError::Corrupt)?;
    let secret = crypto::composite_secret(password, if header.keyfile { keyfile } else { None });
    if header.keyfile && keyfile.is_none() {
        return Err(VaultError::WrongCredentials);
    }
    let dek = unwrap_slot(slot, &secret, &header.kdf).ok_or(VaultError::WrongCredentials)?;
    let (header, pt) = decrypt_with_dek(bytes, &dek)?;
    Ok((header, dek, pt))
}

pub fn open_with_recovery(bytes: &[u8], recovery_key: &str) -> Result<(Header, Key, Zeroizing<Vec<u8>>), VaultError> {
    let header = read_header(bytes)?;
    let slot = header.slot(SLOT_RECOVERY).ok_or(VaultError::WrongRecoveryKey)?;
    let rk = crypto::normalize_recovery_key(recovery_key);
    let dek = unwrap_slot(slot, rk.as_bytes(), &header.kdf).ok_or(VaultError::WrongRecoveryKey)?;
    let (header, pt) = decrypt_with_dek(bytes, &dek)?;
    Ok((header, dek, pt))
}

/// Replaces the password slot (new password and/or key file). Recovery slot is untouched.
pub fn rewrap_password(header: &Header, dek: &[u8; 32], password: &str, keyfile: Option<&[u8]>) -> Result<Header, VaultError> {
    let mut h = header.clone();
    let secret = crypto::composite_secret(password, keyfile);
    h.set_slot(make_slot(SLOT_PASSWORD, &secret, dek, &h.kdf)?);
    h.keyfile = keyfile.is_some();
    Ok(h)
}

/// Makes `key` the recovery key, invalidating the old one.
pub fn rewrap_recovery(header: &Header, dek: &[u8; 32], key: &str) -> Result<Header, VaultError> {
    let mut h = header.clone();
    let rk = crypto::normalize_recovery_key(key);
    h.set_slot(make_slot(SLOT_RECOVERY, rk.as_bytes(), dek, &h.kdf)?);
    Ok(h)
}

/// True when `bytes` is an intact-looking vault that has nothing to do with the open one: our data
/// key does not open it and it shares no key slot with our header. A damaged or older copy of our
/// own vault is not "foreign".
pub fn is_foreign(bytes: &[u8], header: &Header, dek: &[u8; 32]) -> bool {
    match read_header(bytes) {
        Ok(h) => !h.slots.iter().any(|a| header.slots.iter().any(|b| a.salt == b.salt)) && decrypt_with_dek(bytes, dek).is_err(),
        Err(_) => false,
    }
}

/// Crash-safe write: write to a temp file in the same folder, flush to disk, read it back and
/// verify it decrypts, then atomically replace the old file. A crash at any point leaves
/// either the old or the new vault intact, never a half-written one.
pub fn write_atomic(path: &Path, header: &Header, dek: &[u8; 32], payload: &[u8]) -> Result<(), VaultError> {
    let bytes = encode(header, dek, payload)?;
    let dir = path.parent().ok_or(VaultError::Corrupt)?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("vault"),
        hex(&crypto::random_bytes::<4>())
    ));
    write_then_rename(&tmp, path, &bytes, || match decrypt_with_dek(&fs::read(&tmp)?, dek) {
        Ok((_, pt)) if pt.as_slice() == payload => Ok(()),
        _ => Err(VaultError::Corrupt),
    })
}

/// Writes `tmp`, flushes it, runs `check`, then renames it over `dest`. On any error (disk full,
/// unplugged drive, failed check) the temp file is removed and `dest` is untouched.
fn write_then_rename(tmp: &Path, dest: &Path, bytes: &[u8], check: impl FnOnce() -> Result<(), VaultError>) -> Result<(), VaultError> {
    let write = || -> Result<(), VaultError> {
        let mut f = fs::File::create(tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    };
    let r = write().and_then(|_| check()).and_then(|_| fs::rename(tmp, dest).map_err(Into::into));
    if r.is_err() {
        let _ = fs::remove_file(tmp);
    }
    r
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Folder holding rotating backups for a vault: `<dir>/<stem>-backups/`.
pub fn backup_dir(vault: &Path) -> PathBuf {
    let stem = vault.file_stem().and_then(|s| s.to_str()).unwrap_or("vault");
    vault.with_file_name(format!("{stem}-backups"))
}

fn stamp() -> String {
    // UTC timestamp plus the fraction of the second in 1/65536 steps, so names sort in the order
    // they were made even when several saves land in the same second.
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let s = t.as_secs();
    let frac = (t.subsec_nanos() as u64 * 65536 / 1_000_000_000) as u16;
    let (d, rem) = (s / 86400, s % 86400);
    let (y, m, dd) = civil_from_days(d as i64);
    format!(
        "{y:04}{m:02}{dd:02}-{:02}{:02}{:02}-{}",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60,
        hex(&frac.to_be_bytes())
    )
}

/// Howard Hinnant's days→civil date algorithm (UTC).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

/// Reads just the header, without the (possibly large) contents. None if it cannot be read.
fn header_of(mut src: impl Read) -> Option<Header> {
    let mut head = [0u8; 12];
    src.read_exact(&mut head).ok()?;
    let hlen = u32::from_le_bytes(head[8..12].try_into().unwrap());
    if &head[..8] != MAGIC || hlen > 64 * 1024 {
        return None;
    }
    let mut json = vec![0u8; hlen as usize];
    src.read_exact(&mut json).ok()?;
    serde_json::from_slice(&json).ok()
}

/// Header of the vault file at `p`, None if it cannot be read.
pub fn header_at(p: &Path) -> Option<Header> {
    fs::File::open(p).ok().and_then(header_of)
}

/// Creation time from a vault's header. Stable across password and recovery-key changes, so it
/// tells apart two vaults with the same file name.
fn created_of(src: impl Read) -> Option<u64> {
    header_of(src).map(|h| h.created)
}

/// The "YYYYMMDD-HHMMSS-xxxx" part of a backup's file name, None for any other file. Strict, so that
/// "personal-work" is not taken for "personal", nor a copy the user named "personal-20260101-trip".
/// Upper and lower case are the same, as they are to Windows.
fn stamp_of(p: &Path, stem: &str) -> Option<String> {
    let name = p.file_name()?.to_str()?.to_lowercase();
    let t = name.strip_suffix(".vault")?.strip_prefix(&stem.to_lowercase())?.strip_prefix('-')?;
    let ok = t.len() == 20
        && t.bytes().enumerate().all(|(i, c)| match i {
            8 | 15 => c == b'-',
            16.. => c.is_ascii_hexdigit(),
            _ => c.is_ascii_digit(),
        });
    ok.then(|| t.to_string())
}

/// Our own "<stem>-<stamp>.vault" copies in `dir`.
fn list_backups(dir: &Path, stem: &str) -> Result<Vec<PathBuf>, VaultError> {
    Ok(fs::read_dir(dir)?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| stamp_of(p, stem).is_some()).collect())
}

/// Temp files older than this are left over from a crash (a write takes seconds at most).
const STALE_TEMP_SECS: u64 = 60 * 60;

/// Removes temp files a crash left behind: ".<vault>.tmp-xxxx" next to the vault and
/// "<stem>-<stamp>.tmp" in its backup folders. Only names this app makes, only old ones.
pub fn clean_stale_temps(vault: &Path, extra: Option<&Path>) {
    let old = |p: &Path| {
        fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age.as_secs() > STALE_TEMP_SECS)
    };
    let sweep = |dir: &Path, hit: &dyn Fn(&str) -> bool| {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let (name, p) = (e.file_name().to_string_lossy().to_string(), e.path());
            if hit(&name) && e.file_type().is_ok_and(|t| t.is_file()) && old(&p) {
                let _ = fs::remove_file(&p);
            }
        }
    };
    let (Some(dir), Some(file)) = (vault.parent(), vault.file_name().and_then(|n| n.to_str())) else { return };
    let prefix = format!(".{file}.tmp-");
    sweep(dir, &|n| n.starts_with(&prefix));
    let stem = stem_of(vault);
    // exactly "<stem>-<stamp>.tmp": a user's "<stem>-notes.tmp" in a chosen backup folder stays
    let backup = |n: &str| {
        let l = n.to_ascii_lowercase();
        l.strip_suffix(".tmp").is_some_and(|b| stamp_of(Path::new(&format!("{b}.vault")), stem).is_some())
    };
    sweep(&backup_dir(vault), &backup);
    if let Some(x) = extra {
        sweep(x, &backup);
    }
}

fn stem_of(file: &Path) -> &str {
    file.file_stem().and_then(|s| s.to_str()).unwrap_or("vault")
}

/// Two versions of a vault already differ in the nonce right after the header, so the start of the
/// file settles it without reading every old backup in full on each save. Unreadable = not the same.
fn same_contents(p: &Path, want: &[u8]) -> bool {
    let start = &want[..want.len().min(8 * 1024)];
    let mut head = vec![0u8; start.len()];
    fs::File::open(p).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head == start && fs::read(p).is_ok_and(|b| b == want)
}

/// Backup taken before the vault file is replaced. Does nothing when this exact file is already
/// backed up, so saves that keep failing do not push the older versions out.
pub fn backup_before_write(file: &Path, dir: &Path, keep: usize) -> Result<(), VaultError> {
    if keep > 0 && dir.exists() && file.exists() {
        let len = fs::metadata(file)?.len();
        let now = fs::read(file)?;
        for b in list_backups(dir, stem_of(file))? {
            if fs::metadata(&b).map(|m| m.len() == len).unwrap_or(false) && same_contents(&b, &now) {
                return Ok(());
            }
        }
    }
    rotate_backup(file, dir, keep)
}

/// Gives every backup of this vault in `dir` the current password and recovery key, so a replaced
/// password no longer opens old copies. Their contents stay as they were. Only headers are read
/// for backups that are already up to date or come from another vault. Files our data key does not open belong to another
/// vault (or are damaged) and are left alone. Returns how many could not be updated.
///
/// A backup that was opened and saved to (it has a backups folder of its own) is a vault in use. It
/// is updated only while it still has the password `prev` (the vault's header before this write)
/// had: one given a master password of its own keeps it.
pub fn rekey_backups(file: &Path, dir: &Path, header: &Header, dek: &[u8; 32], prev: Option<&Header>) -> usize {
    let pw = |h: &Header| h.slot(SLOT_PASSWORD).map(|s| s.salt.clone());
    let want = serde_json::to_vec(header).ok();
    let rekey = |p: &Path| -> Result<(), VaultError> {
        match fs::File::open(p).map(header_of)? {
            Some(h) if h.created == header.created && serde_json::to_vec(&h).ok() != want => {
                if backup_dir(p).exists() && prev.is_none_or(|w| pw(w) != pw(&h)) {
                    return Ok(());
                }
            }
            _ => return Ok(()),
        }
        let bytes = fs::read(p)?;
        match decrypt_with_dek(&bytes, dek) {
            Ok((_, pt)) => write_atomic(p, header, dek, &pt),
            Err(_) => Ok(()),
        }
    };
    list_backups(dir, stem_of(file)).map(|l| l.iter().filter(|p| rekey(p).is_err()).count()).unwrap_or(0)
}

/// Copies `file` into `dir` with a timestamp and keeps only the newest `keep` copies.
pub fn rotate_backup(file: &Path, dir: &Path, keep: usize) -> Result<(), VaultError> {
    if !file.exists() || keep == 0 {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let stem = stem_of(file);
    let bytes = fs::read(file)?;
    let new = loop {
        let p = dir.join(format!("{stem}-{}.vault", stamp()));
        if !p.exists() {
            break p;
        }
    };
    // temp + rename: a full disk or an unplugged drive must not leave half a backup that later
    // counts as a good one
    write_then_rename(&new.with_extension("tmp"), &new, &bytes, || Ok(()))?;
    // Prune only copies of this very vault: one with the same file name from another folder may
    // share `dir`.
    let id = created_of(bytes.as_slice());
    let mut list = list_backups(dir, stem)?;
    // A backup with a backups folder of its own was opened and saved to: it is a vault in use now.
    list.retain(|p| *p == new || (!backup_dir(p).exists() && fs::File::open(p).map(|f| created_of(f) == id).unwrap_or(false)));
    // Oldest first. Copies dated after the one just made come from a wrong clock and go first;
    // otherwise they would make every new backup look like the oldest one.
    let newest = stamp_of(&new, stem);
    list.sort_by_cached_key(|p| {
        let t = stamp_of(p, stem);
        (t <= newest, t)
    });
    while list.len() > keep {
        let _ = fs::remove_file(list.remove(0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: KdfParams = KdfParams::TEST;

    #[test]
    fn kdf_bounds_refuse_costly_crafted_settings() {
        assert!(kdf_sane(&KdfParams::DEFAULT));
        assert!(!kdf_sane(&KdfParams { m: 1024 * 1024, t: 3, p: 4 }), "1 GiB");
        assert!(!kdf_sane(&KdfParams { m: 64 * 1024, t: 64, p: 4 }));
        assert!(!kdf_sane(&KdfParams { m: 64 * 1024, t: 3, p: 16 }));
        assert!(kdf_sane(&KdfParams { m: 256 * 1024, t: 16, p: 8 }));
    }

    fn new_vault(pw: &str, kf: Option<&[u8]>) -> NewVault {
        create(pw, kf, K).unwrap()
    }

    #[test]
    fn create_encode_open_roundtrip() {
        let v = new_vault("correct horse", None);
        let bytes = encode(&v.header, &v.dek, br#"{"entries":[]}"#).unwrap();
        let (_, dek, pt) = open_with_password(&bytes, "correct horse", None).unwrap();
        assert_eq!(*dek, *v.dek);
        assert_eq!(pt.as_slice(), br#"{"entries":[]}"#);
    }

    #[test]
    fn wrong_password_rejected() {
        let v = new_vault("right", None);
        let bytes = encode(&v.header, &v.dek, b"{}").unwrap();
        assert!(matches!(open_with_password(&bytes, "wrong", None), Err(VaultError::WrongCredentials)));
        assert!(matches!(open_with_password(&bytes, "", None), Err(VaultError::WrongCredentials)));
    }

    #[test]
    fn plaintext_not_in_file() {
        let v = new_vault("pw", None);
        let bytes = encode(&v.header, &v.dek, b"SUPER-SECRET-MARKER-12345").unwrap();
        assert!(!bytes.windows(25).any(|w| w == b"SUPER-SECRET-MARKER-12345"));
    }

    #[test]
    fn keyfile_required_when_set() {
        let v = new_vault("pw", Some(b"keyfile-bytes"));
        let bytes = encode(&v.header, &v.dek, b"{}").unwrap();
        assert!(open_with_password(&bytes, "pw", Some(b"keyfile-bytes")).is_ok());
        assert!(matches!(open_with_password(&bytes, "pw", None), Err(VaultError::WrongCredentials)));
        assert!(matches!(open_with_password(&bytes, "pw", Some(b"other")), Err(VaultError::WrongCredentials)));
        assert!(matches!(open_with_password(&bytes, "bad", Some(b"keyfile-bytes")), Err(VaultError::WrongCredentials)));
    }

    #[test]
    fn keyfile_ignored_when_not_set() {
        let v = new_vault("pw", None);
        let bytes = encode(&v.header, &v.dek, b"{}").unwrap();
        assert!(open_with_password(&bytes, "pw", Some(b"anything")).is_ok());
    }

    #[test]
    fn recovery_key_opens_and_wrong_key_fails() {
        let v = new_vault("pw", Some(b"kf"));
        let bytes = encode(&v.header, &v.dek, b"data").unwrap();
        let messy = v.recovery_key.to_lowercase().replace('-', " ");
        let (_, _, pt) = open_with_recovery(&bytes, &messy).unwrap();
        assert_eq!(pt.as_slice(), b"data");
        assert!(matches!(open_with_recovery(&bytes, "AAAA-BBBB"), Err(VaultError::WrongRecoveryKey)));
    }

    #[test]
    fn tampered_payload_or_header_detected() {
        let v = new_vault("pw", None);
        let bytes = encode(&v.header, &v.dek, b"payload").unwrap();
        let mut a = bytes.clone();
        let last = a.len() - 1;
        a[last] ^= 0x01;
        assert!(matches!(open_with_password(&a, "pw", None), Err(VaultError::Corrupt)));
        // flip keyfile flag inside header JSON: must not be accepted silently
        let s = String::from_utf8_lossy(&bytes).replace("\"keyfile\":false", "\"keyfile\":true ");
        let b = s.into_bytes();
        assert!(open_with_password(&b, "pw", Some(b"x")).is_err());
    }

    #[test]
    fn garbage_and_truncated_files_rejected() {
        assert!(matches!(read_header(b"hello"), Err(VaultError::NotAVault)));
        assert!(matches!(read_header(b"NOTVAULT00000000000000000"), Err(VaultError::NotAVault)));
        let v = new_vault("pw", None);
        let bytes = encode(&v.header, &v.dek, b"payload").unwrap();
        assert!(open_with_password(&bytes[..bytes.len() / 2], "pw", None).is_err());
        let mut huge = bytes.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_header(&huge).is_err());
    }

    #[test]
    fn change_password_keeps_data_and_recovery() {
        let v = new_vault("old", None);
        let h2 = rewrap_password(&v.header, &v.dek, "new", Some(b"kf2")).unwrap();
        let bytes = encode(&h2, &v.dek, b"keep me").unwrap();
        assert!(open_with_password(&bytes, "old", None).is_err());
        assert!(open_with_password(&bytes, "new", None).is_err());
        assert_eq!(open_with_password(&bytes, "new", Some(b"kf2")).unwrap().2.as_slice(), b"keep me");
        assert!(open_with_recovery(&bytes, &v.recovery_key).is_ok());
    }

    #[test]
    fn regenerated_recovery_invalidates_old() {
        let v = new_vault("pw", None);
        let newk = crypto::new_recovery_key();
        let h2 = rewrap_recovery(&v.header, &v.dek, &newk).unwrap();
        let bytes = encode(&h2, &v.dek, b"x").unwrap();
        assert!(open_with_recovery(&bytes, &v.recovery_key).is_err());
        assert!(open_with_recovery(&bytes, &newk).is_ok());
        assert!(open_with_password(&bytes, "pw", None).is_ok());
    }

    #[test]
    fn atomic_write_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("personal.vault");
        let v = new_vault("pw", None);
        write_atomic(&p, &v.header, &v.dek, b"one").unwrap();
        write_atomic(&p, &v.header, &v.dek, b"two").unwrap();
        let bytes = fs::read(&p).unwrap();
        assert_eq!(open_with_password(&bytes, "pw", None).unwrap().2.as_slice(), b"two");
        let leftovers: Vec<_> = fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn backups_rotate_and_cap() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("personal.vault");
        fs::write(&p, b"v").unwrap();
        let bdir = backup_dir(&p);
        for _ in 0..7 {
            rotate_backup(&p, &bdir, 3).unwrap();
        }
        assert_eq!(fs::read_dir(&bdir).unwrap().count(), 3);
        assert!(bdir.ends_with("personal-backups"));
    }

    /// Full production settings (64 MiB Argon2id): a real create + unlock round trip,
    /// and a check that one unlock stays fast enough to feel instant-ish.
    #[test]
    fn production_params_roundtrip_and_speed() {
        let v = create("real master password", None, KdfParams::DEFAULT).unwrap();
        let bytes = encode(&v.header, &v.dek, b"{\"entries\":[]}").unwrap();
        let t = std::time::Instant::now();
        assert!(open_with_password(&bytes, "real master password", None).is_ok());
        let ms = t.elapsed().as_millis();
        eprintln!("unlock with production Argon2id params took {ms} ms");
        assert!(ms < 5000, "unlock too slow: {ms} ms");
        assert!(open_with_password(&bytes, "wrong", None).is_err());
    }

    #[test]
    fn empty_and_unicode_passwords_roundtrip() {
        for pw in ["", "pässwörd-日本語-🔐", "\u{0000}nul", " leading and trailing "] {
            let v = new_vault(pw, None);
            let bytes = encode(&v.header, &v.dek, b"x").unwrap();
            assert!(open_with_password(&bytes, pw, None).is_ok(), "pw {pw:?}");
            assert!(open_with_password(&bytes, &format!("{pw}x"), None).is_err());
        }
        // NFC vs NFD forms are different byte strings: not silently equal
        let v = new_vault("caf\u{e9}", None);
        let bytes = encode(&v.header, &v.dek, b"x").unwrap();
        assert!(open_with_password(&bytes, "cafe\u{301}", None).is_err());
    }

    #[test]
    fn empty_keyfile_differs_from_no_keyfile() {
        let v = new_vault("pw", Some(b""));
        let bytes = encode(&v.header, &v.dek, b"x").unwrap();
        assert!(open_with_password(&bytes, "pw", Some(b"")).is_ok());
        assert!(open_with_password(&bytes, "pw", None).is_err());
    }

    #[test]
    fn every_truncation_rejected_without_panic() {
        let v = new_vault("pw", None);
        let bytes = encode(&v.header, &v.dek, b"payload").unwrap();
        for n in 0..bytes.len() {
            assert!(open_with_password(&bytes[..n], "pw", None).is_err(), "len {n}");
            assert!(decrypt_with_dek(&bytes[..n], &v.dek).is_err());
        }
        // trailing junk also breaks the tag
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decrypt_with_dek(&extra, &v.dek).is_err());
    }

    #[test]
    fn header_length_edge_cases() {
        let v = new_vault("pw", None);
        let bytes = encode(&v.header, &v.dek, b"payload").unwrap();
        for len in [0u32, 1, u32::MAX, u32::MAX - 11, (bytes.len() - 12) as u32] {
            let mut b = bytes.clone();
            b[8..12].copy_from_slice(&len.to_le_bytes());
            assert!(read_header(&b).is_err(), "len {len}");
        }
        assert!(matches!(read_header(b"LVAULT01"), Err(VaultError::NotAVault)));
        assert!(matches!(read_header(b""), Err(VaultError::NotAVault)));
        assert!(matches!(read_header(b"LVAULT02\0\0\0\0"), Err(VaultError::NotAVault)));
    }

    fn with_header(h: &Header, dek: &[u8; 32]) -> Vec<u8> {
        encode(h, dek, b"x").unwrap()
    }

    #[test]
    fn hostile_kdf_params_rejected_before_argon() {
        let v = new_vault("pw", None);
        for kdf in [
            KdfParams { m: u32::MAX, t: 3, p: 4 },
            KdfParams { m: 65536, t: u32::MAX, p: 4 },
            KdfParams { m: 65536, t: 3, p: 0 },
            KdfParams { m: 0, t: 0, p: 0 },
        ] {
            let mut h = v.header.clone();
            h.kdf = kdf;
            let b = with_header(&h, &v.dek);
            assert!(matches!(open_with_password(&b, "pw", None), Err(VaultError::Corrupt)));
        }
    }

    #[test]
    fn malformed_slots_fail_cleanly() {
        let v = new_vault("pw", None);
        let mut h = v.header.clone();
        h.slots.clear();
        assert!(matches!(open_with_password(&with_header(&h, &v.dek), "pw", None), Err(VaultError::Corrupt)));
        assert!(matches!(open_with_recovery(&with_header(&h, &v.dek), &v.recovery_key), Err(VaultError::WrongRecoveryKey)));
        let mut h = v.header.clone();
        for s in h.slots.iter_mut() {
            s.salt = "!!not base64!!".into();
            s.nonce = "AAAA".into();
        }
        assert!(open_with_password(&with_header(&h, &v.dek), "pw", None).is_err());
        // a slot moved to the other kind is rejected via the slot AAD
        let mut h = v.header.clone();
        for s in h.slots.iter_mut() {
            s.kind = if s.kind == SLOT_PASSWORD { SLOT_RECOVERY.into() } else { SLOT_PASSWORD.into() };
        }
        assert!(open_with_password(&with_header(&h, &v.dek), "pw", None).is_err());
    }

    #[test]
    fn wrong_format_and_non_json_header_rejected() {
        let v = new_vault("pw", None);
        let mut h = v.header.clone();
        h.format = 2;
        assert!(matches!(read_header(&with_header(&h, &v.dek)), Err(VaultError::Corrupt)));
        let mut b = Vec::from(&MAGIC[..]);
        b.extend_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(b"\xff\xfe{}");
        b.extend_from_slice(&[0u8; 40]);
        assert!(matches!(read_header(&b), Err(VaultError::Corrupt)));
    }

    #[test]
    fn decrypt_with_wrong_dek_is_corrupt() {
        let v = new_vault("pw", None);
        let b = encode(&v.header, &v.dek, b"x").unwrap();
        assert!(matches!(decrypt_with_dek(&b, &[7u8; 32]), Err(VaultError::Corrupt)));
    }

    #[test]
    fn large_payload_roundtrip() {
        let v = new_vault("pw", None);
        let big = vec![b'a'; 8 * 1024 * 1024];
        let b = encode(&v.header, &v.dek, &big).unwrap();
        assert_eq!(decrypt_with_dek(&b, &v.dek).unwrap().1.len(), big.len());
    }

    #[test]
    fn atomic_write_path_with_spaces_unicode_and_missing_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("my vaults").join("ünïcødé dir").join("my vault.vault");
        let v = new_vault("pw", None);
        write_atomic(&p, &v.header, &v.dek, b"one").unwrap();
        assert_eq!(open_with_password(&fs::read(&p).unwrap(), "pw", None).unwrap().2.as_slice(), b"one");
        rotate_backup(&p, &backup_dir(&p), 2).unwrap();
        assert!(backup_dir(&p).ends_with("my vault-backups"));
        assert_eq!(fs::read_dir(backup_dir(&p)).unwrap().count(), 1);
    }

    #[test]
    fn atomic_write_failure_keeps_old_file_and_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.vault");
        let v = new_vault("pw", None);
        write_atomic(&p, &v.header, &v.dek, b"old").unwrap();
        // destination is a directory: rename must fail
        let d = dir.path().join("isdir.vault");
        fs::create_dir(&d).unwrap();
        fs::write(d.join("f"), b"x").unwrap();
        assert!(write_atomic(&d, &v.header, &v.dek, b"new").is_err());
        let leftovers = fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).count();
        assert_eq!(leftovers, 0);
        assert_eq!(open_with_password(&fs::read(&p).unwrap(), "pw", None).unwrap().2.as_slice(), b"old");
    }

    #[cfg(windows)]
    #[test]
    fn atomic_write_read_only_target_errors_and_keeps_old() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ro.vault");
        let v = new_vault("pw", None);
        write_atomic(&p, &v.header, &v.dek, b"old").unwrap();
        let mut perm = fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&p, perm.clone()).unwrap();
        let r = write_atomic(&p, &v.header, &v.dek, b"new");
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        fs::set_permissions(&p, perm).unwrap();
        assert!(r.is_err());
        assert_eq!(open_with_password(&fs::read(&p).unwrap(), "pw", None).unwrap().2.as_slice(), b"old");
    }

    #[test]
    fn rotate_backup_missing_file_and_zero_keep_are_noops() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("none.vault");
        rotate_backup(&p, &backup_dir(&p), 5).unwrap();
        assert!(!backup_dir(&p).exists());
        fs::write(&p, b"v").unwrap();
        rotate_backup(&p, &backup_dir(&p), 0).unwrap();
        assert!(!backup_dir(&p).exists());
    }

    #[test]
    fn rotate_backup_does_not_delete_other_vaults_in_shared_folder() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("usb");
        let a = dir.path().join("personal.vault");
        let b = dir.path().join("personal-work.vault");
        fs::write(&a, b"a").unwrap();
        fs::write(&b, b"b").unwrap();
        for _ in 0..3 {
            rotate_backup(&b, &shared, 3).unwrap();
        }
        for _ in 0..4 {
            rotate_backup(&a, &shared, 1).unwrap();
        }
        let names: Vec<String> = fs::read_dir(&shared).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into()).collect();
        assert_eq!(names.iter().filter(|n| n.starts_with("personal-work-")).count(), 3);
        assert_eq!(names.len(), 4);
    }

    #[test]
    fn civil_date_known_values() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20797), (2026, 12, 10));
    }
}
