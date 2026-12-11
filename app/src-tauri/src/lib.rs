mod crypto;
mod platform;
mod security;
mod vault;

use crypto::{KdfParams, Key};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use vault::{now_secs, Header, VaultError};

const MAX_KEYFILE: u64 = 64 * 1024 * 1024;
const MAX_ATTACHMENT: u64 = 25 * 1024 * 1024;
const MAX_IMPORT: u64 = 20 * 1024 * 1024;

type R<T> = Result<T, String>;

/// Locks a mutex, recovering from poisoning: a panic in one command must not turn every later
/// command (including lock/quit, which wipe the key) into a panic as well.
fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Everything secret lives here, in Rust memory. The decrypted vault JSON is not kept:
/// only the data key, so the file is re-decrypted on demand.
#[derive(Default)]
struct Session {
    path: Option<PathBuf>,
    header: Option<Header>,
    dek: Option<Key>,
    unlocked: bool,
    /// set when the user locked manually and a PIN or Windows Hello is configured
    quick_allowed: bool,
    pin_hash: Option<String>,
    hello_enabled: bool,
}

impl Session {
    fn clear(&mut self) {
        // Key is Zeroizing: dropping it wipes the bytes
        *self = Session::default();
    }
    fn absorb_settings(&mut self, payload: &[u8]) {
        let v: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
        let s = &v["settings"];
        self.pin_hash = s["pinHash"].as_str().filter(|x| !x.is_empty()).map(String::from);
        self.hello_enabled = s["helloEnabled"].as_bool().unwrap_or(false);
    }
}

struct AppState {
    session: Mutex<Session>,
    config: Mutex<Value>,
    data_dir: PathBuf,
    /// Lock order: `io` before `tracker` before `session`, never the other way round.
    tracker: Mutex<security::Tracker>,
    /// Serialises every write of the vault file (save, change password, new recovery key,
    /// recovery unlock) so a save holding a stale header cannot undo a password change.
    io: Mutex<()>,
}

impl AppState {
    fn cfg_bool(&self, key: &str, default: bool) -> bool {
        lk(&self.config)[key].as_bool().unwrap_or(default)
    }
    fn save_config(&self) {
        let c = lk(&self.config).clone();
        let _ = std::fs::create_dir_all(&self.data_dir);
        let _ = std::fs::write(self.data_dir.join("config.json"), serde_json::to_vec_pretty(&c).unwrap_or_default());
    }
    fn remember_vault(&self, path: &Path) {
        let p = path.to_string_lossy().to_string();
        {
            let mut c = lk(&self.config);
            if !c.is_object() {
                *c = json!({});
            }
            let mut recent: Vec<String> = c["recentVaults"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            recent.retain(|x| x != &p);
            recent.insert(0, p.clone());
            recent.truncate(8);
            c["recentVaults"] = json!(recent);
            c["lastVault"] = json!(p);
        }
        self.save_config();
    }
    fn lockout(&self) -> security::Lockout {
        lk(&self.tracker).current(now_secs(), Instant::now())
    }
    /// Paths the frontend's generic file-write commands must never touch: the app data folder
    /// (security.json lockout state, config.json), the open vault and its backups.
    fn protected_paths(&self) -> Vec<PathBuf> {
        let mut v = vec![self.data_dir.clone()];
        if let Some(p) = lk(&self.session).path.clone() {
            v.push(vault::backup_dir(&p));
            v.push(p);
        }
        v
    }
}

/// Resolves a write target and refuses it if it is, or is inside, a protected path.
/// The parent folder must exist; `..` segments and symlinks are resolved by canonicalize.
fn checked_write_target(path: &str, protected: &[PathBuf]) -> R<PathBuf> {
    let p = Path::new(path);
    let name = p.file_name().ok_or("Invalid file name")?;
    let ns = name.to_string_lossy();
    // Windows strips trailing dots/spaces and treats "file:stream" as an alternate data stream
    // of "file": either could alias a protected file under a different spelling.
    if ns.contains(':') || ns.ends_with('.') || ns.ends_with(' ') {
        return Err("Invalid file name".into());
    }
    let parent = match p.parent() {
        Some(x) if !x.as_os_str().is_empty() => x.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let full = parent.canonicalize().map_err(|_| "The destination folder does not exist".to_string())?.join(name);
    let full = full.canonicalize().unwrap_or(full);
    let fold = |p: &Path| PathBuf::from(if cfg!(windows) { p.to_string_lossy().to_lowercase() } else { p.to_string_lossy().into_owned() });
    let full_f = fold(&full);
    for prot in protected {
        // a protected path that does not exist yet (e.g. the backups folder) is resolved like
        // the target, canonical parent + name, so both use the same \\?\ prefix and casing
        let prot = prot.canonicalize().unwrap_or_else(|_| match (prot.parent().and_then(|x| x.canonicalize().ok()), prot.file_name()) {
            (Some(par), Some(n)) => par.join(n),
            _ => prot.clone(),
        });
        let prot = fold(&prot);
        if full_f == prot || full_f.starts_with(&prot) {
            return Err("That location is reserved for the vault and cannot be written to".into());
        }
    }
    Ok(full)
}

fn require_password(pw: &str) -> R<()> {
    if pw.is_empty() {
        return Err("The master password cannot be empty".into());
    }
    Ok(())
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn read_capped(path: &str, cap: u64, what: &str) -> R<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|_| format!("Could not open the {what}"))?;
    if meta.len() > cap {
        return Err(format!("The {what} is too large (max {} MB)", cap / 1024 / 1024));
    }
    std::fs::read(path).map_err(|_| format!("Could not read the {what}"))
}

fn read_keyfile(p: &Option<String>) -> R<Option<Vec<u8>>> {
    match p {
        Some(p) if !p.is_empty() => read_capped(p, MAX_KEYFILE, "key file").map(Some),
        _ => Ok(None),
    }
}

/// Runs an unlock attempt under the lockout rules. A wrong-credential error counts as a failure.
/// The tracker mutex is held for the whole attempt, so parallel attempts are serialised and
/// every failure is counted (previously concurrent calls could overwrite each other's count).
fn guarded<T>(st: &AppState, attempt: impl FnOnce() -> Result<T, VaultError>) -> R<T> {
    let mut t = lk(&st.tracker);
    let now = now_secs();
    let l = t.current(now, Instant::now());
    if l.is_locked(now) {
        return Err(format!("LOCKED:{}", l.status(now).seconds_left));
    }
    match attempt() {
        Ok(v) => {
            t.succeed();
            Ok(v)
        }
        Err(e @ (VaultError::WrongCredentials | VaultError::WrongRecoveryKey)) => Err(record_failure(st, &mut t, &e.to_string())),
        Err(e) => Err(e.to_string()),
    }
}

/// Counts one wrong attempt (any method). On lockout the whole session, including a key kept
/// for PIN/Hello re-unlock, is wiped: the next unlock needs the full password.
fn record_failure(st: &AppState, t: &mut security::Tracker, msg: &str) -> String {
    let now = now_secs();
    if t.fail(now, Instant::now()) {
        let mut s = lk(&st.session);
        let path = s.path.clone();
        s.clear();
        s.path = path;
        return format!("LOCKED:{}", security::LOCKOUT_SECS);
    }
    format!("{msg}|{}", t.current(now, Instant::now()).status(now).attempts_left)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    config: Value,
    default_vault_path: String,
    vault_exists: bool,
    lockout: security::LockoutStatus,
    hello_available: bool,
    unlocked: bool,
    quick_pin: bool,
    quick_hello: bool,
    vault_path: Option<String>,
}

#[tauri::command]
async fn app_info(st: State<'_, AppState>) -> R<AppInfo> {
    let hello_available = tauri::async_runtime::spawn_blocking(platform::hello_available).await.unwrap_or(false);
    let config = lk(&st.config).clone();
    let default_path = st.data_dir.join("vaults").join("personal.vault");
    let target = config["lastVault"].as_str().map(PathBuf::from).unwrap_or_else(|| default_path.clone());
    let l = st.lockout(); // before taking the session lock (lock order)
    let s = lk(&st.session);
    Ok(AppInfo {
        default_vault_path: default_path.to_string_lossy().into(),
        vault_exists: target.exists(),
        lockout: l.status(now_secs()),
        hello_available,
        unlocked: s.unlocked,
        quick_pin: s.quick_allowed && s.dek.is_some() && s.pin_hash.is_some(),
        quick_hello: s.quick_allowed && s.dek.is_some() && s.hello_enabled,
        vault_path: s.path.as_ref().map(|p| p.to_string_lossy().into()).or_else(|| Some(target.to_string_lossy().into())),
        config,
    })
}

#[tauri::command]
fn set_config(app: AppHandle, st: State<AppState>, config: Value) -> R<()> {
    let protect = config["captureProtection"].as_bool().unwrap_or(true);
    *lk(&st.config) = config;
    st.save_config();
    apply_capture(&app, protect);
    Ok(())
}

#[tauri::command]
fn vault_exists(path: String) -> bool {
    Path::new(&path).is_file()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Unlocked {
    data: String,
    failed_since_success: u32,
    path: String,
}

fn payload_string(pt: &[u8]) -> R<String> {
    String::from_utf8(pt.to_vec()).map_err(|_| "Vault contents are not valid".to_string())
}

#[tauri::command]
async fn create_vault(st: State<'_, AppState>, path: String, password: String, keyfile: Option<String>, initial: String) -> R<Value> {
    let p = PathBuf::from(&path);
    if p.exists() {
        return Err("A file already exists at that location".into());
    }
    require_password(&password)?;
    if serde_json::from_str::<Value>(&initial).is_err() {
        return Err("Invalid initial data".into());
    }
    let kf = read_keyfile(&keyfile)?;
    let nv = vault::create(&password, kf.as_deref(), KdfParams::DEFAULT).map_err(err)?;
    vault::write_atomic(&p, &nv.header, &nv.dek, initial.as_bytes()).map_err(err)?;
    {
        let mut s = lk(&st.session);
        s.clear();
        s.path = Some(p.clone());
        s.header = Some(nv.header);
        s.dek = Some(nv.dek);
        s.unlocked = true;
        s.absorb_settings(initial.as_bytes());
    }
    st.remember_vault(&p);
    Ok(json!({ "recoveryKey": nv.recovery_key, "path": path }))
}

#[tauri::command]
async fn unlock(st: State<'_, AppState>, path: String, password: String, keyfile: Option<String>) -> R<Unlocked> {
    let p = PathBuf::from(&path);
    let bytes = std::fs::read(&p).map_err(|_| "Vault file not found".to_string())?;
    vault::read_header(&bytes).map_err(err)?;
    let kf = read_keyfile(&keyfile)?;
    let before = st.lockout().failed_since_success;
    let (header, dek, pt) = guarded(&st, || vault::open_with_password(&bytes, &password, kf.as_deref()))?;
    let data = payload_string(&pt)?;
    {
        let mut s = lk(&st.session);
        s.clear();
        s.path = Some(p.clone());
        s.header = Some(header);
        s.dek = Some(dek);
        s.unlocked = true;
        s.absorb_settings(&pt);
    }
    st.remember_vault(&p);
    Ok(Unlocked { data, failed_since_success: before, path })
}

/// Opens the vault with the recovery key and immediately sets a new master password.
#[tauri::command]
async fn unlock_recovery(st: State<'_, AppState>, path: String, recovery_key: String, new_password: String, new_keyfile: Option<String>) -> R<Unlocked> {
    require_password(&new_password)?;
    let p = PathBuf::from(&path);
    let bytes = std::fs::read(&p).map_err(|_| "Vault file not found".to_string())?;
    vault::read_header(&bytes).map_err(err)?;
    let kf = read_keyfile(&new_keyfile)?;
    let _io = lk(&st.io);
    let (header, dek, pt) = guarded(&st, || vault::open_with_recovery(&bytes, &recovery_key))?;
    let h2 = vault::rewrap_password(&header, &dek, &new_password, kf.as_deref()).map_err(err)?;
    let keep = lk(&st.config)["backupCount"].as_u64().unwrap_or(10) as usize;
    let _ = vault::rotate_backup(&p, &vault::backup_dir(&p), keep);
    vault::write_atomic(&p, &h2, &dek, &pt).map_err(err)?;
    let data = payload_string(&pt)?;
    {
        let mut s = lk(&st.session);
        s.clear();
        s.path = Some(p.clone());
        s.header = Some(h2);
        s.dek = Some(dek);
        s.unlocked = true;
        s.absorb_settings(&pt);
    }
    st.remember_vault(&p);
    Ok(Unlocked { data, failed_since_success: 0, path })
}

fn reread(st: &AppState) -> R<Unlocked> {
    let mut s = lk(&st.session);
    let path = s.path.clone().ok_or("No vault open")?;
    let dek = s.dek.as_ref().ok_or("No vault open")?;
    let bytes = std::fs::read(&path).map_err(err)?;
    let (header, pt) = vault::decrypt_with_dek(&bytes, dek).map_err(err)?;
    s.header = Some(header);
    s.unlocked = true;
    s.quick_allowed = false;
    s.absorb_settings(&pt);
    Ok(Unlocked { data: payload_string(&pt)?, failed_since_success: 0, path: path.to_string_lossy().into() })
}

fn quick_ready(st: &AppState, t: &mut security::Tracker) -> R<()> {
    let now = now_secs();
    let l = t.current(now, Instant::now());
    if l.is_locked(now) {
        return Err(format!("LOCKED:{}", l.status(now).seconds_left));
    }
    let s = lk(&st.session);
    if !s.quick_allowed || s.unlocked || s.dek.is_none() {
        return Err("Quick unlock is not available. Use your master password.".into());
    }
    Ok(())
}

#[tauri::command]
async fn quick_unlock_pin(st: State<'_, AppState>, pin: String) -> R<Unlocked> {
    // tracker held across the check so parallel PIN guesses are serialised and all counted
    let mut t = lk(&st.tracker);
    quick_ready(&st, &mut t)?;
    let hash = lk(&st.session).pin_hash.clone().ok_or("No PIN is set")?;
    if !crypto::verify_pin(&pin, &hash) {
        return Err(record_failure(&st, &mut t, "Wrong PIN"));
    }
    t.succeed();
    drop(t);
    reread(&st)
}

#[tauri::command]
async fn quick_unlock_hello(app: AppHandle, st: State<'_, AppState>) -> R<Unlocked> {
    quick_ready(&st, &mut lk(&st.tracker))?;
    if !lk(&st.session).hello_enabled {
        return Err("Windows Hello is not enabled for this vault".into());
    }
    let hwnd = main_hwnd(&app).ok_or("Window not available")?;
    // Anything other than a clean "verified" counts as a wrong attempt: a failed check, a
    // cancelled or dismissed prompt, and a prompt that errored out. Otherwise cancelling would
    // be a free retry that never touches the lockout counter.
    let outcome = tauri::async_runtime::spawn_blocking(move || platform::hello_verify(hwnd, "Unlock your vault")).await;
    let mut t = lk(&st.tracker);
    if !matches!(outcome, Ok(Ok(true))) {
        return Err(record_failure(&st, &mut t, "Windows Hello did not verify you"));
    }
    // re-check: a lockout or full lock may have happened while the prompt was open
    quick_ready(&st, &mut t)?;
    t.succeed();
    drop(t);
    reread(&st)
}

#[tauri::command]
async fn hello_check(app: AppHandle) -> R<bool> {
    // used when enabling Hello in settings: proves the user can pass the prompt
    let hwnd = main_hwnd(&app).ok_or("Window not available")?;
    tauri::async_runtime::spawn_blocking(move || platform::hello_verify(hwnd, "Confirm it's you to enable Windows Hello"))
        .await
        .map_err(err)?
}

/// full=true wipes the key (auto-lock, lockout, quit). full=false keeps it for PIN/Hello re-unlock.
#[tauri::command]
fn lock(st: State<AppState>, full: bool) {
    let mut s = lk(&st.session);
    // quick unlock only from a live unlocked session (never resurrected from a locked one)
    if full || !s.unlocked || (s.pin_hash.is_none() && !s.hello_enabled) {
        let path = s.path.clone();
        s.clear();
        s.path = path;
    } else {
        s.unlocked = false;
        s.quick_allowed = true;
    }
}

#[tauri::command]
async fn save(st: State<'_, AppState>, data: String) -> R<()> {
    save_impl(&st, data)
}

fn save_impl(st: &AppState, data: String) -> R<()> {
    if serde_json::from_str::<Value>(&data).is_err() {
        return Err("Refusing to save invalid data".into());
    }
    let _io = lk(&st.io);
    let (path, header, dek) = {
        let s = lk(&st.session);
        if !s.unlocked {
            return Err("Vault is locked".into());
        }
        (s.path.clone().ok_or("No vault open")?, s.header.clone().ok_or("No vault open")?, s.dek.clone().ok_or("No vault open")?)
    };
    let (keep, extra) = {
        let c = lk(&st.config);
        (c["backupCount"].as_u64().unwrap_or(10) as usize, c["backupFolder"].as_str().filter(|s| !s.is_empty()).map(PathBuf::from))
    };
    let _ = vault::rotate_backup(&path, &vault::backup_dir(&path), keep);
    vault::write_atomic(&path, &header, &dek, data.as_bytes()).map_err(err)?;
    if let Some(dir) = extra {
        // second copy (e.g. a USB drive). Failure here must not fail the save.
        let _ = vault::rotate_backup(&path, &dir, keep);
    }
    lk(&st.session).absorb_settings(data.as_bytes());
    Ok(())
}

fn current(st: &AppState) -> R<(PathBuf, Vec<u8>)> {
    let s = lk(&st.session);
    if !s.unlocked {
        return Err("Vault is locked".into());
    }
    let p = s.path.clone().ok_or("No vault open")?;
    drop(s);
    let b = std::fs::read(&p).map_err(err)?;
    Ok((p, b))
}

#[tauri::command]
async fn verify_master(st: State<'_, AppState>, password: String, keyfile: Option<String>) -> R<bool> {
    let (_, bytes) = current(&st)?;
    let kf = read_keyfile(&keyfile)?;
    guarded(&st, || vault::open_with_password(&bytes, &password, kf.as_deref()).map(|_| ()))?;
    Ok(true)
}

#[tauri::command]
async fn change_password(st: State<'_, AppState>, current_password: String, current_keyfile: Option<String>, new_password: String, new_keyfile: Option<String>) -> R<()> {
    change_password_impl(&st, current_password, current_keyfile, new_password, new_keyfile)
}

fn change_password_impl(st: &AppState, current_password: String, current_keyfile: Option<String>, new_password: String, new_keyfile: Option<String>) -> R<()> {
    require_password(&new_password)?;
    let _io = lk(&st.io);
    let (path, bytes) = current(st)?;
    let ckf = read_keyfile(&current_keyfile)?;
    let nkf = read_keyfile(&new_keyfile)?;
    let (header, dek, pt) = guarded(st, || vault::open_with_password(&bytes, &current_password, ckf.as_deref()))?;
    let h2 = vault::rewrap_password(&header, &dek, &new_password, nkf.as_deref()).map_err(err)?;
    let keep = lk(&st.config)["backupCount"].as_u64().unwrap_or(10) as usize;
    let _ = vault::rotate_backup(&path, &vault::backup_dir(&path), keep);
    vault::write_atomic(&path, &h2, &dek, &pt).map_err(err)?;
    lk(&st.session).header = Some(h2);
    Ok(())
}

#[tauri::command]
async fn regenerate_recovery(st: State<'_, AppState>, password: String, keyfile: Option<String>) -> R<String> {
    let _io = lk(&st.io);
    let (path, bytes) = current(&st)?;
    let kf = read_keyfile(&keyfile)?;
    let (header, dek, pt) = guarded(&st, || vault::open_with_password(&bytes, &password, kf.as_deref()))?;
    let (h2, key) = vault::rewrap_recovery(&header, &dek).map_err(err)?;
    let keep = lk(&st.config)["backupCount"].as_u64().unwrap_or(10) as usize;
    let _ = vault::rotate_backup(&path, &vault::backup_dir(&path), keep);
    vault::write_atomic(&path, &h2, &dek, &pt).map_err(err)?;
    lk(&st.session).header = Some(h2);
    Ok(key)
}

#[tauri::command]
fn vault_meta(st: State<AppState>) -> R<Value> {
    let s = lk(&st.session);
    let h = s.header.as_ref().ok_or("No vault open")?;
    let p = s.path.clone().ok_or("No vault open")?;
    let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
    Ok(json!({ "path": p, "keyfile": h.keyfile, "created": h.created, "kdf": h.kdf, "size": size, "backupDir": vault::backup_dir(&p) }))
}

#[tauri::command]
async fn hash_pin(pin: String) -> R<String> {
    if pin.len() < 4 || pin.len() > 12 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("PIN must be 4 to 12 digits".into());
    }
    crypto::hash_pin(&pin).map_err(err)
}

#[tauri::command]
fn generate_keyfile(st: State<AppState>, path: String) -> R<()> {
    let target = checked_write_target(&path, &st.protected_paths())?;
    let mut data = b"LVAULT-KEYFILE-v1\n".to_vec();
    data.extend_from_slice(&crypto::random_bytes::<64>());
    // create_new: never overwrite an existing file (no check-then-write race)
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists { "A file already exists there".to_string() } else { e.to_string() }
    })?;
    use std::io::Write;
    f.write_all(&data).and_then(|_| f.sync_all()).map_err(err)
}

#[tauri::command]
fn copy_secret(text: String, clear_after: u64) -> R<()> {
    let seq = platform::copy_secret(&text)?;
    if clear_after > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(clear_after));
            platform::clear_if_unchanged(seq);
        });
    }
    Ok(())
}

#[tauri::command]
fn clear_clipboard() {
    platform::clear_clipboard_now();
}

#[tauri::command]
fn export_encrypted(st: State<AppState>, dest: String) -> R<()> {
    let (p, _) = current(&st)?;
    let dest = checked_write_target(&dest, &st.protected_paths())?;
    std::fs::copy(p, dest).map(|_| ()).map_err(err)
}

#[tauri::command]
fn write_text_file(st: State<AppState>, path: String, contents: String) -> R<()> {
    let target = checked_write_target(&path, &st.protected_paths())?;
    std::fs::write(target, contents).map_err(err)
}

#[tauri::command]
fn read_text_file(path: String) -> R<String> {
    decode_text(read_capped(&path, MAX_IMPORT, "file")?)
}

/// UTF-8 (BOM stripped) or UTF-16 LE/BE with a BOM, as written by some Windows exporters.
fn decode_text(b: Vec<u8>) -> R<String> {
    let utf16 = |rest: &[u8], le: bool| -> R<String> {
        let (pairs, tail) = rest.as_chunks::<2>();
        if !tail.is_empty() {
            return Err("The file is not valid UTF-16 text".into());
        }
        let units: Vec<u16> = pairs.iter().map(|&c| if le { u16::from_le_bytes(c) } else { u16::from_be_bytes(c) }).collect();
        String::from_utf16(&units).map_err(|_| "The file is not valid UTF-16 text".into())
    };
    match b.as_slice() {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8(rest.to_vec()).map_err(|_| "The file is not UTF-8 text".into()),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        _ => String::from_utf8(b).map_err(|_| "The file is not UTF-8 text".into()),
    }
}

#[tauri::command]
fn read_file_base64(path: String) -> R<Value> {
    use base64::Engine;
    let b = read_capped(&path, MAX_ATTACHMENT, "attachment")?;
    let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    Ok(json!({ "name": name, "size": b.len(), "data": base64::engine::general_purpose::STANDARD.encode(&b) }))
}

#[tauri::command]
fn write_file_base64(st: State<AppState>, path: String, data: String) -> R<()> {
    use base64::Engine;
    let target = checked_write_target(&path, &st.protected_paths())?;
    let b = base64::engine::general_purpose::STANDARD.decode(data).map_err(err)?;
    std::fs::write(target, b).map_err(err)
}

#[tauri::command]
fn backups_info(st: State<AppState>) -> R<Value> {
    let p = lk(&st.session).path.clone().ok_or("No vault open")?;
    let dir = vault::backup_dir(&p);
    let mut files: Vec<Value> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().map(|x| x == "vault").unwrap_or(false))
                .map(|e| json!({ "name": e.file_name().to_string_lossy(), "path": e.path(), "size": e.metadata().map(|m| m.len()).unwrap_or(0) }))
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
    Ok(json!({ "dir": dir, "files": files }))
}

#[tauri::command]
fn quit_app(app: AppHandle, st: State<AppState>) {
    lk(&st.session).clear();
    app.exit(0);
}

fn main_hwnd(app: &AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        app.get_webview_window("main").and_then(|w| w.hwnd().ok()).map(|h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

fn apply_capture(app: &AppHandle, on: bool) {
    if let Some(h) = main_hwnd(app) {
        platform::set_capture_protection(h, on);
    }
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Watches for the Windows lock screen and for sleep/resume (a jump in wall-clock time)
/// and tells the UI to lock.
fn spawn_system_watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut was_locked = false;
        let mut last = now_secs();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let now = now_secs();
            let resumed = now.saturating_sub(last) > 30;
            last = now;
            let locked = platform::workstation_locked();
            if (locked && !was_locked) || resumed {
                let _ = app.emit("system-lock", if resumed { "sleep" } else { "screen" });
            }
            was_locked = locked;
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec!["--minimized"])))
        .setup(|app| {
            let data_dir = app.path().app_data_dir().expect("no app data dir");
            std::fs::create_dir_all(data_dir.join("vaults"))?;
            let config: Value = std::fs::read(data_dir.join("config.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_else(|| json!({}));
            let protect = config["captureProtection"].as_bool().unwrap_or(true);
            let start_min = config["startMinimized"].as_bool().unwrap_or(false);
            let tracker = Mutex::new(security::Tracker::new(&data_dir));
            app.manage(AppState { session: Mutex::new(Session::default()), config: Mutex::new(config), data_dir, tracker, io: Mutex::new(()) });

            let handle = app.handle().clone();
            apply_capture(&handle, protect);
            if start_min && std::env::args().any(|a| a == "--minimized") {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }

            let show = MenuItem::with_id(app, "show", "Open Vault", true, None::<&str>)?;
            let lock_i = MenuItem::with_id(app, "lock", "Lock now", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &lock_i, &quit])?;
            TrayIconBuilder::with_id("tray")
                .icon(app.default_window_icon().cloned().expect("icon"))
                .tooltip("Vault")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "show" => show_main(app),
                    "lock" => {
                        let _ = app.emit("tray-lock", ());
                    }
                    "quit" => {
                        if let Some(st) = app.try_state::<AppState>() {
                            lk(&st.session).clear();
                        }
                        platform::clear_clipboard_now();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;

            spawn_system_watch(handle);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                if let Some(st) = app.try_state::<AppState>() {
                    if st.cfg_bool("closeToTray", true) {
                        api.prevent_close();
                        let _ = window.hide();
                        let _ = app.emit("window-hidden", ());
                        return;
                    }
                    lk(&st.session).clear();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            set_config,
            vault_exists,
            create_vault,
            unlock,
            unlock_recovery,
            quick_unlock_pin,
            quick_unlock_hello,
            hello_check,
            lock,
            save,
            verify_master,
            change_password,
            regenerate_recovery,
            vault_meta,
            hash_pin,
            generate_keyfile,
            copy_secret,
            clear_clipboard,
            export_encrypted,
            write_text_file,
            read_text_file,
            read_file_base64,
            write_file_base64,
            backups_info,
            quit_app
        ])
        .run(tauri::generate_context!())
        .expect("error while running Vault");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_target_blocks_data_dir_vault_and_backups() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("app data");
        let vdir = d.path().join("my vaults");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&vdir).unwrap();
        let vault = vdir.join("personal.vault");
        std::fs::write(&vault, b"v").unwrap();
        std::fs::create_dir_all(vault::backup_dir(&vault)).unwrap();
        let prot = vec![data.clone(), vault::backup_dir(&vault), vault.clone()];
        let s = |p: &Path| p.to_string_lossy().to_string();
        assert!(checked_write_target(&s(&data.join("security.json")), &prot).is_err());
        assert!(checked_write_target(&s(&data.join("SECURITY.JSON")), &prot).is_err());
        assert!(checked_write_target(&s(&vault), &prot).is_err());
        assert!(checked_write_target(&s(&vault::backup_dir(&vault).join("x.vault")), &prot).is_err());
        // traversal through ".." still resolves into the protected folder
        let sneaky = vdir.join("..").join("app data").join("config.json");
        assert!(checked_write_target(&s(&sneaky), &prot).is_err());
        // ordinary export next to the vault is fine, spaces included
        assert!(checked_write_target(&s(&vdir.join("export file.csv")), &prot).is_ok());
        // missing folder / empty path
        assert!(checked_write_target(&s(&d.path().join("nope").join("x.txt")), &prot).is_err());
        assert!(checked_write_target("", &prot).is_err());
    }

    #[test]
    fn empty_password_refused() {
        assert!(require_password("").is_err());
        assert!(require_password(" ").is_ok());
        assert!(require_password("日本").is_ok());
    }

    #[test]
    fn lock_without_unlocked_session_never_enables_quick() {
        let mut s = Session { pin_hash: Some("h".into()), dek: Some(zeroize::Zeroizing::new([1u8; 32])), ..Default::default() };
        // emulate lock(full=false) logic on a session that is not unlocked
        let full = false;
        if full || !s.unlocked || (s.pin_hash.is_none() && !s.hello_enabled) {
            s.clear();
        }
        assert!(s.dek.is_none() && !s.quick_allowed);
    }

    #[test]
    fn absorb_settings_handles_garbage() {
        let mut s = Session::default();
        s.absorb_settings(b"not json");
        assert!(s.pin_hash.is_none() && !s.hello_enabled);
        s.absorb_settings(br#"{"settings":{"pinHash":"","helloEnabled":"yes"}}"#);
        assert!(s.pin_hash.is_none() && !s.hello_enabled);
        s.absorb_settings(br#"{"settings":{"pinHash":"$argon2id$x","helloEnabled":true}}"#);
        assert!(s.pin_hash.is_some() && s.hello_enabled);
    }

    #[test]
    fn concurrent_failures_are_all_counted() {
        let d = tempfile::tempdir().unwrap();
        let st = std::sync::Arc::new(AppState {
            session: Mutex::new(Session::default()),
            config: Mutex::new(json!({})),
            data_dir: d.path().to_path_buf(),
            tracker: Mutex::new(security::Tracker::new(d.path())),
            io: Mutex::new(()),
        });
        let hs: Vec<_> = (0..10)
            .map(|_| {
                let st = st.clone();
                std::thread::spawn(move || guarded::<()>(&st, || Err(VaultError::WrongCredentials)))
            })
            .collect();
        for h in hs {
            assert!(h.join().unwrap().is_err());
        }
        assert_eq!(st.lockout().failures, 10);
        for _ in 0..5 {
            let _ = guarded::<()>(&st, || Err(VaultError::WrongRecoveryKey));
        }
        // locked: even a "correct" attempt is refused without running
        let mut ran = false;
        let r = guarded(&st, || {
            ran = true;
            Ok(())
        });
        assert!(r.unwrap_err().starts_with("LOCKED:"));
        assert!(!ran);
        // non-credential errors (corrupt file) are not counted
        let d2 = tempfile::tempdir().unwrap();
        let st2 = AppState { session: Mutex::new(Session::default()), config: Mutex::new(json!({})), data_dir: d2.path().into(), tracker: Mutex::new(security::Tracker::new(d2.path())), io: Mutex::new(()) };
        let _ = guarded::<()>(&st2, || Err(VaultError::Corrupt));
        assert_eq!(st2.lockout().failures, 0);
    }

    #[test]
    fn lockout_wipes_quick_unlock_key() {
        let d = tempfile::tempdir().unwrap();
        let st = AppState { session: Mutex::new(Session::default()), config: Mutex::new(json!({})), data_dir: d.path().into(), tracker: Mutex::new(security::Tracker::new(d.path())), io: Mutex::new(()) };
        {
            let mut s = lk(&st.session);
            s.dek = Some(zeroize::Zeroizing::new([9u8; 32]));
            s.quick_allowed = true;
            s.path = Some(PathBuf::from("v.vault"));
        }
        for _ in 0..security::MAX_FAILURES {
            let mut t = lk(&st.tracker);
            let _ = record_failure(&st, &mut t, "Wrong PIN");
        }
        let s = lk(&st.session);
        assert!(s.dek.is_none() && !s.quick_allowed);
        assert!(s.path.is_some());
        drop(s);
        let mut t = lk(&st.tracker);
        assert!(quick_ready(&st, &mut t).unwrap_err().starts_with("LOCKED:"));
    }

    /// Real threads: saves keep landing while the master password is being changed. Afterwards
    /// the file must open with the NEW password only, and a later save must not bring the old
    /// password back (it would if a save used a header read before the change).
    #[test]
    fn saves_racing_a_password_change_never_revert_it() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("race.vault");
        let nv = vault::create("old-test-pass", None, KdfParams::TEST).unwrap();
        vault::write_atomic(&path, &nv.header, &nv.dek, br#"{"n":0}"#).unwrap();
        let st = std::sync::Arc::new(AppState {
            session: Mutex::new(Session::default()),
            config: Mutex::new(json!({ "backupCount": 2 })),
            data_dir: d.path().join("data"),
            tracker: Mutex::new(security::Tracker::new(d.path())),
            io: Mutex::new(()),
        });
        {
            let mut s = lk(&st.session);
            s.unlocked = true;
            s.path = Some(path.clone());
            s.header = Some(nv.header.clone());
            s.dek = Some(nv.dek.clone());
        }
        let savers: Vec<_> = (1..=4)
            .map(|t| {
                let st = st.clone();
                std::thread::spawn(move || {
                    for i in 0..15 {
                        save_impl(&st, format!(r#"{{"n":{}}}"#, t * 100 + i)).unwrap();
                    }
                })
            })
            .collect();
        let changer = {
            let st = st.clone();
            std::thread::spawn(move || change_password_impl(&st, "old-test-pass".into(), None, "new-test-pass".into(), None))
        };
        changer.join().unwrap().unwrap();
        for h in savers {
            h.join().unwrap();
        }
        save_impl(&st, r#"{"n":"final"}"#.into()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(vault::open_with_password(&bytes, "old-test-pass", None).is_err(), "old password must not come back");
        let (_, _, pt) = vault::open_with_password(&bytes, "new-test-pass", None).unwrap();
        assert_eq!(&pt[..], br#"{"n":"final"}"#, "latest save must not be lost");
    }

    #[test]
    fn write_target_rejects_aliasing_spellings() {
        let d = tempfile::tempdir().unwrap();
        let vdir = d.path().join("vaults");
        std::fs::create_dir_all(&vdir).unwrap();
        let vault = vdir.join("personal.vault");
        std::fs::write(&vault, b"v").unwrap();
        // backups folder does not exist yet: must still be protected
        let prot = vec![d.path().join("data"), vault::backup_dir(&vault), vault.clone()];
        let s = |p: PathBuf| p.to_string_lossy().to_string();
        assert!(checked_write_target(&s(vdir.join("personal.vault:evil")), &prot).is_err(), "ADS");
        assert!(checked_write_target(&s(vdir.join("personal.vault.")), &prot).is_err(), "trailing dot");
        assert!(checked_write_target(&s(vdir.join("personal.vault ")), &prot).is_err(), "trailing space");
        assert!(checked_write_target(&s(vdir.join("PERSONAL.VAULT")), &prot).is_err(), "case");
        assert!(checked_write_target(&s(vault::backup_dir(&vault)), &prot).is_err(), "missing backup dir");
        let fwd = vault.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/");
        assert!(checked_write_target(&fwd, &prot).is_err(), "forward slashes");
        let unc = format!("{}{}", r"\\?\", vault.canonicalize().unwrap().to_string_lossy().trim_start_matches(r"\\?\"));
        assert!(unc.starts_with(r"\\?\"));
        assert!(checked_write_target(&unc, &prot).is_err(), "verbatim prefix");
        assert!(checked_write_target(&s(vdir.join("ünï €xport.csv")), &prot).is_ok());
    }

    #[test]
    fn decode_text_handles_boms() {
        let txt = "name,pass\nü,日本🔐";
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(txt.encode_utf16().flat_map(|u| u.to_le_bytes())).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(txt.encode_utf16().flat_map(|u| u.to_be_bytes())).collect();
        let u8b: Vec<u8> = [0xEF, 0xBB, 0xBF].into_iter().chain(txt.bytes()).collect();
        assert_eq!(decode_text(le.clone()).unwrap(), txt);
        assert_eq!(decode_text(be).unwrap(), txt);
        assert_eq!(decode_text(u8b).unwrap(), txt);
        assert_eq!(decode_text(txt.as_bytes().to_vec()).unwrap(), txt);
        assert_eq!(decode_text(vec![]).unwrap(), "");
        assert!(decode_text(le[..le.len() - 1].to_vec()).is_err(), "odd length");
        assert!(decode_text(vec![0xFF, 0xFE, 0x00, 0xD8]).is_err(), "lone surrogate");
        assert!(decode_text(vec![0xC3]).is_err());
    }

    #[test]
    fn poisoned_mutex_does_not_panic_later_commands() {
        let m = std::sync::Arc::new(Mutex::new(Session::default()));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("boom");
        })
        .join();
        assert!(m.is_poisoned());
        lk(&m).clear();
        assert!(lk(&m).dek.is_none());
    }

    #[test]
    fn config_garbage_does_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let st = AppState { session: Mutex::new(Session::default()), config: Mutex::new(json!([1, 2])), data_dir: d.path().join("fresh"), tracker: Mutex::new(security::Tracker::new(d.path())), io: Mutex::new(()) };
        assert!(st.cfg_bool("closeToTray", true));
        st.remember_vault(Path::new("C:/ünï/v.vault"));
        assert_eq!(lk(&st.config)["recentVaults"][0], "C:/ünï/v.vault");
        assert!(d.path().join("fresh").join("config.json").exists());
    }
}
