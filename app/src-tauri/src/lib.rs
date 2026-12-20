mod crypto;
mod platform;
mod security;
mod vault;

use crypto::{KdfParams, Key};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use vault::{now_secs, Header, VaultError};
use zeroize::Zeroizing;

const MAX_KEYFILE: u64 = 64 * 1024 * 1024;
const MAX_ATTACHMENT: u64 = 25 * 1024 * 1024;
const MAX_IMPORT: u64 = 20 * 1024 * 1024;
/// Largest file unlock will read: a vault with many attachments stays far below this, while picking
/// a huge unrelated file no longer pulls all of it into memory.
const MAX_VAULT: u64 = 512 * 1024 * 1024;
/// Longest the key is kept for PIN / Windows Hello after a quick lock, whatever the settings.
const QUICK_MAX_SECS: u64 = 4 * 60 * 60;
/// The window locks itself at the auto-lock time; Rust locks this much later as a backstop, for a
/// window that has frozen or stopped running its timers.
const BACKSTOP_GRACE_SECS: u64 = 60;
/// Settings a locked window may not change: they weaken protection or send the vault elsewhere.
const GUARDED_SETTINGS: [&str; 8] = ["backupFolder", "backupCount", "captureProtection", "autoLockMinutes", "lockOnSystemLock", "lockOnMinimize", "clipboardClearSeconds", "closeToTray"];

type R<T> = Result<T, String>;

/// What a file dialog was opened for. A file picked to read may not be written and the reverse,
/// so picking a key file or an import cannot let the window overwrite it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pick {
    Open,
    Save,
    Folder,
}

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
    /// new recovery key shown to the user but not in force until they say they saved it
    pending_recovery: Option<Zeroizing<String>>,
    /// last sign of the user (unlock or activity reported by the window), for the backstop auto-lock
    last_active: Option<Instant>,
    /// when the quick lock started (key kept for PIN / Hello)
    quick_since: Option<Instant>,
}

impl Session {
    fn clear(&mut self) {
        // Key is Zeroizing: dropping it wipes the bytes
        *self = Session::default();
    }
    /// Wipes the key but remembers which vault was open (for the lock screen).
    fn lock_fully(&mut self) {
        let path = self.path.take();
        self.clear();
        self.path = path;
    }
    fn mark_unlocked(&mut self) {
        self.unlocked = true;
        self.quick_allowed = false;
        self.quick_since = None;
        self.last_active = Some(Instant::now());
    }
    /// Backstop locking done by Rust itself, so it works even if the window has frozen or been
    /// tampered with. Returns true if the key was wiped.
    /// - after sleep: when "lock when Windows locks or sleeps" is on, and always for a quick-locked
    ///   vault (a laptop stolen while asleep must not be one PIN away from open)
    /// - unlocked and idle past the auto-lock time plus a grace period
    /// - quick-locked for longer than the auto-lock time, and never longer than QUICK_MAX_SECS
    fn expire(&mut self, now: Instant, auto_lock_min: u64, resumed: bool, lock_on_sleep: bool) -> bool {
        if self.dek.is_none() {
            return false;
        }
        let since = |t: Option<Instant>| t.map(|t| now.saturating_duration_since(t)).unwrap_or(Duration::MAX);
        let auto = Duration::from_secs(auto_lock_min.saturating_mul(60));
        let quick_cap = Duration::from_secs(QUICK_MAX_SECS);
        let quick = !self.unlocked;
        let expired = (resumed && (lock_on_sleep || quick))
            || (!quick && auto_lock_min > 0 && since(self.last_active) > auto.saturating_add(Duration::from_secs(BACKSTOP_GRACE_SECS)))
            || (quick && since(self.quick_since) > if auto_lock_min > 0 { auto.min(quick_cap) } else { quick_cap });
        if expired {
            self.lock_fully();
        }
        expired
    }
    fn absorb_settings(&mut self, payload: &[u8]) {
        // only "settings" is parsed; the entries are skipped, not copied around in memory
        #[derive(serde::Deserialize, Default)]
        struct Payload {
            #[serde(default)]
            settings: Value,
        }
        let s = serde_json::from_slice::<Payload>(payload).unwrap_or_default().settings;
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
    /// the window has changes that are not in the vault file (failed save or an open, edited entry)
    unsaved: AtomicBool,
    /// a quit was turned into a question to the window; a second quit then exits regardless
    exit_asked: AtomicBool,
    /// Paths the user chose in a file dialog opened by Rust. The generic file commands accept only
    /// these, so script running in the window cannot read or write files the user never picked.
    picked: Mutex<Vec<(PathBuf, Pick)>>,
}

impl AppState {
    fn new(config: Value, data_dir: PathBuf, tracker: Mutex<security::Tracker>) -> Self {
        AppState {
            session: Mutex::new(Session::default()),
            config: Mutex::new(config),
            data_dir,
            tracker,
            io: Mutex::new(()),
            unsaved: AtomicBool::new(false),
            exit_asked: AtomicBool::new(false),
            picked: Mutex::new(Vec::new()),
        }
    }
    fn cfg_bool(&self, key: &str, default: bool) -> bool {
        lk(&self.config)[key].as_bool().unwrap_or(default)
    }
    /// Changes the config and writes it to disk. The lock is held for the write, so parallel
    /// changes cannot interleave in the file or leave an older version there; temp + rename so a
    /// crash cannot leave half a file (= all settings and the vault location forgotten).
    fn update_config(&self, change: impl FnOnce(&mut Value)) -> std::io::Result<()> {
        let mut c = lk(&self.config);
        change(&mut c);
        let b = serde_json::to_vec_pretty(&*c)?;
        std::fs::create_dir_all(&self.data_dir)?;
        let (file, tmp) = (self.data_dir.join("config.json"), self.data_dir.join("config.json.tmp"));
        std::fs::write(&tmp, &b).and_then(|_| std::fs::rename(&tmp, &file)).or_else(|_| {
            let _ = std::fs::remove_file(&tmp);
            std::fs::write(&file, &b)
        })
    }
    /// Wipes the session for exit, after letting a vault write that is under way finish.
    fn wipe_for_exit(&self) {
        let _io = lk(&self.io);
        lk(&self.session).clear();
    }
    /// Runs `f` on the session if it still holds the key for `path` (it may have been fully
    /// locked while the vault file was being written).
    fn if_still_open(&self, path: &Path, f: impl FnOnce(&mut Session)) {
        let mut s = lk(&self.session);
        if s.dek.is_some() && s.path.as_deref() == Some(path) {
            f(&mut s);
        }
    }
    fn remember_vault(&self, path: &Path) {
        let p = path.to_string_lossy().to_string();
        let _ = self.update_config(|c| {
            if !c.is_object() {
                *c = json!({});
            }
            let mut recent: Vec<String> = c["recentVaults"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            recent.retain(|x| x != &p);
            recent.insert(0, p.clone());
            recent.truncate(8);
            c["recentVaults"] = json!(recent);
            c["lastVault"] = json!(p);
        });
    }
    fn remember_pick(&self, p: &Path, kind: Pick) {
        let mut v = lk(&self.picked);
        v.retain(|x| x.0 != p || x.1 != kind);
        v.push((p.to_path_buf(), kind));
        let n = v.len();
        if n > 16 {
            v.drain(..n - 16);
        }
    }
    /// The path must have come from a file dialog; it is used up, so one pick allows one read/write.
    fn take_pick(&self, path: &str, kind: Pick) -> R<PathBuf> {
        let p = PathBuf::from(path);
        let mut v = lk(&self.picked);
        let i = v.iter().position(|x| x.0 == p && x.1 == kind).ok_or("Choose the file again")?;
        Ok(v.remove(i).0)
    }
    fn was_picked(&self, path: &str, kind: Pick) -> bool {
        let p = PathBuf::from(path);
        lk(&self.picked).contains(&(p, kind))
    }
    fn require_unlocked(&self) -> R<()> {
        if lk(&self.session).unlocked {
            Ok(())
        } else {
            Err("Vault is locked".into())
        }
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
    // canonicalize returns a \\?\ path, where "NUL.txt" would become a real file that Explorer
    // and most programs cannot open or delete
    let base = ns.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let port = base.strip_prefix("COM").or_else(|| base.strip_prefix("LPT"));
    if cfg!(windows) && (["CON", "PRN", "AUX", "NUL"].contains(&base.as_str()) || port.is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())) {
        return Err("That file name is reserved by Windows".into());
    }
    let parent = match p.parent() {
        Some(x) if !x.as_os_str().is_empty() => x.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let full = parent.canonicalize().map_err(|_| "The destination folder does not exist".to_string())?.join(name);
    let full = full.canonicalize().unwrap_or(full);
    let fold = |p: &Path| PathBuf::from(if cfg!(windows) { p.to_string_lossy().to_lowercase() } else { p.to_string_lossy().into_owned() });
    let full_f = fold(&full);
    // Names alone are not enough: \\localhost\C$\... and hard links reach the same file under an
    // unrelated path, so the file and every folder above it are also compared by identity.
    let ids: Vec<_> = full.ancestors().filter_map(platform::file_id).collect();
    for prot in protected {
        // a protected path that does not exist yet (e.g. the backups folder) is resolved like
        // the target, canonical parent + name, so both use the same \\?\ prefix and casing
        let prot = prot.canonicalize().unwrap_or_else(|_| match (prot.parent().and_then(|x| x.canonicalize().ok()), prot.file_name()) {
            (Some(par), Some(n)) => par.join(n),
            _ => prot.clone(),
        });
        let same_file = platform::file_id(&prot).is_some_and(|id| ids.contains(&id));
        let prot = fold(&prot);
        if same_file || full_f == prot || full_f.starts_with(&prot) {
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
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| format!("Could not open the {what}"))?;
    // the cap applies to what is actually read: pipes, devices and growing files report any size
    let mut b = Vec::with_capacity(f.metadata().map(|m| m.len().min(cap) as usize).unwrap_or(0));
    f.take(cap + 1).read_to_end(&mut b).map_err(|_| format!("Could not read the {what}"))?;
    if b.len() as u64 > cap {
        return Err(format!("The {what} is too large (max {} MB)", cap / 1024 / 1024));
    }
    Ok(b)
}

fn read_keyfile(p: &Option<String>) -> R<Option<Vec<u8>>> {
    match p {
        Some(p) if !p.is_empty() => refuse_remote(p).and_then(|_| read_capped(p, MAX_KEYFILE, "key file")).map(Some),
        _ => Ok(None),
    }
}

/// Runs an unlock attempt under the lockout rules. A wrong-credential error counts as a failure.
/// The tracker mutex is held for the whole attempt, so parallel attempts are serialised and
/// every failure is counted (previously concurrent calls could overwrite each other's count).
fn guarded<T>(st: &AppState, vault: &Path, attempt: impl FnOnce() -> Result<T, VaultError>) -> R<T> {
    let mut t = lk(&st.tracker);
    let now = now_secs();
    let l = t.current(now, Instant::now());
    if l.is_locked(now) {
        return Err(format!("LOCKED:{}", l.status(now).seconds_left));
    }
    let target = security::target_key(vault);
    match attempt() {
        Ok(v) => {
            t.succeed_for(&target);
            Ok(v)
        }
        Err(e @ (VaultError::WrongCredentials | VaultError::WrongRecoveryKey)) => Err(record_failure_for(st, &mut t, &target, &e.to_string())),
        Err(e) => Err(e.to_string()),
    }
}

/// Lockout id of the open vault (PIN and Windows Hello attempts are against that one).
fn session_target(st: &AppState) -> String {
    let path = lk(&st.session).path.clone();
    security::target_key(&path.unwrap_or_default())
}

fn record_failure(st: &AppState, t: &mut security::Tracker, msg: &str) -> String {
    record_failure_for(st, t, &session_target(st), msg)
}

/// Counts one wrong attempt (any method). On lockout the whole session, including a key kept
/// for PIN/Hello re-unlock, is wiped: the next unlock needs the full password.
fn record_failure_for(st: &AppState, t: &mut security::Tracker, target: &str, msg: &str) -> String {
    let now = now_secs();
    if t.fail_for(now, Instant::now(), target) {
        lk(&st.session).lock_fully();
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
    set_config_impl(&st, config)?;
    apply_capture(&app, st.cfg_bool("captureProtection", true));
    Ok(())
}

/// Network and device paths (\\server\share, \\?\..., \\.\...): a backup there would send the
/// vault, and for a server the Windows login hash, to another machine on every save.
fn is_remote_or_device(p: &str) -> bool {
    p.replace('/', "\\").starts_with("\\\\")
}

fn set_config_impl(st: &AppState, config: Value) -> R<()> {
    if !config.is_object() {
        return Err("Invalid settings".into());
    }
    let unlocked = lk(&st.session).unlocked;
    let old_folder = lk(&st.config)["backupFolder"].as_str().unwrap_or("").to_string();
    let new_folder = config["backupFolder"].as_str().unwrap_or("").to_string();
    if unlocked && new_folder != old_folder && !new_folder.is_empty() {
        if is_remote_or_device(&new_folder) {
            return Err("Choose a folder on this PC or a USB drive, not a network location".into());
        }
        if !st.was_picked(&new_folder, Pick::Folder) {
            return Err("Choose the backup folder with the Choose button".into());
        }
    }
    st.update_config(|c| {
        let old = std::mem::replace(c, config);
        if c["lastVault"].as_str().is_some_and(is_remote_or_device) {
            c["lastVault"] = old.get("lastVault").filter(|v| !v.as_str().is_some_and(is_remote_or_device)).cloned().unwrap_or(Value::Null);
        }
        if let Some(a) = c["recentVaults"].as_array_mut() {
            a.retain(|v| !v.as_str().is_some_and(is_remote_or_device));
        }
        if !unlocked {
            for k in GUARDED_SETTINGS {
                match old.get(k) {
                    Some(v) => c[k] = v.clone(),
                    None => {
                        if let Some(o) = c.as_object_mut() {
                            o.remove(k);
                        }
                    }
                }
            }
        }
    })
    .map_err(|e| format!("Could not save settings: {e}"))
}

#[tauri::command]
fn vault_exists(path: String) -> bool {
    !is_remote_or_device(&path) && Path::new(&path).is_file()
}

/// Vault and key files must be on this PC or a drive attached to it. Touching \\server\... makes
/// Windows send the user's login hash to that server.
fn refuse_remote(path: &str) -> R<()> {
    if is_remote_or_device(path) {
        return Err("Vault and key files must be on this PC or a USB drive, not a network location".into());
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Unlocked {
    data: String,
    failed_since_success: u32,
    path: String,
}

/// The vault contents must be one JSON object. Checked without building a copy of every password
/// in memory, and without rejecting text JavaScript can produce (half an emoji is written as a
/// lone "\ud83d", which a full parse refuses: that would make every later save fail).
fn check_payload(data: &str) -> Result<(), ()> {
    if !data.trim_start().starts_with('{') {
        return Err(());
    }
    serde_json::from_str::<serde::de::IgnoredAny>(data).map(|_| ()).map_err(|_| ())
}

/// Backs up the current vault file and replaces it, then makes a second copy if a folder is set.
/// The caller holds `io`. Backup trouble never fails the write; it is returned as a message for
/// the user.
fn write_vault(st: &AppState, path: &Path, header: &Header, dek: &[u8; 32], payload: &[u8]) -> R<Option<String>> {
    let (dir, keep) = (vault::backup_dir(path), backup_count(st));
    let extra = lk(&st.config)["backupFolder"].as_str().filter(|s| !s.is_empty() && !is_remote_or_device(s)).map(PathBuf::from);
    let mut trouble = Vec::new();
    let prev = vault::header_at(path);
    if let Err(e) = vault::backup_before_write(path, &dir, keep) {
        trouble.push(format!("The automatic backup could not be made ({e})."));
    }
    vault::write_atomic(path, header, dek, payload).map_err(err)?;
    if let Some(x) = &extra {
        if vault::rotate_backup(path, x, keep).is_err() {
            trouble.push(format!("The second backup could not be saved to {}. Check that the drive is connected and has free space.", x.display()));
        }
    }
    // After every write, not only a password change: a USB drive that was unplugged then is
    // brought up to date as soon as it is back.
    let stale: usize = std::iter::once(&dir).chain(&extra).map(|d| vault::rekey_backups(path, d, header, dek, prev.as_ref())).sum();
    if stale > 0 {
        trouble.push(format!("{stale} older backup(s) could not be updated and may still open with a previous password."));
    }
    Ok((!trouble.is_empty()).then(|| trouble.join(" ")))
}

fn backup_count(st: &AppState) -> usize {
    lk(&st.config)["backupCount"].as_u64().unwrap_or(10) as usize
}

/// The file at the open path may have been replaced by a different vault that opens with the same
/// password. Its key slots must never be combined with the data key we hold: the result could not
/// be opened by anyone.
fn require_session_key(st: &AppState, dek: &Key) -> R<()> {
    match &lk(&st.session).dek {
        Some(d) if **d == **dek => Ok(()),
        Some(_) => Err(FOREIGN.into()),
        None => Err("Vault is locked".into()),
    }
}

const FOREIGN: &str = "The file at this location is now a different vault, so it was not changed. Move that file elsewhere, then try again.";

fn payload_string(pt: &[u8]) -> R<String> {
    String::from_utf8(pt.to_vec()).map_err(|_| "Vault contents are not valid".to_string())
}

#[tauri::command]
async fn create_vault(st: State<'_, AppState>, path: String, password: String, keyfile: Option<String>, initial: String) -> R<Value> {
    create_vault_impl(&st, path, password, keyfile, initial)
}

fn create_vault_impl(st: &AppState, path: String, password: String, keyfile: Option<String>, initial: String) -> R<Value> {
    let password = Zeroizing::new(password);
    refuse_remote(&path)?;
    let p = PathBuf::from(&path);
    // held from the exists check to the session change: a second create or a running save waits
    let _io = lk(&st.io);
    if p.exists() {
        return Err("A file already exists at that location".into());
    }
    require_password(&password)?;
    if check_payload(&initial).is_err() {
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
        s.mark_unlocked();
        s.absorb_settings(initial.as_bytes());
    }
    st.remember_vault(&p);
    Ok(json!({ "recoveryKey": nv.recovery_key, "path": path }))
}

#[tauri::command]
async fn unlock(st: State<'_, AppState>, path: String, password: String, keyfile: Option<String>) -> R<Unlocked> {
    unlock_impl(&st, path, password, keyfile)
}

fn unlock_impl(st: &AppState, path: String, password: String, keyfile: Option<String>) -> R<Unlocked> {
    let password = Zeroizing::new(password);
    refuse_remote(&path)?;
    let p = PathBuf::from(&path);
    // wait for a running save or password change: it must not finish into our new session
    let _io = lk(&st.io);
    let bytes = read_vault_file(&p)?;
    vault::read_header(&bytes).map_err(err)?;
    let kf = read_keyfile(&keyfile)?;
    let before = st.lockout().failed_for(&security::target_key(&p));
    let (header, dek, pt) = guarded(st, &p, || vault::open_with_password(&bytes, &password, kf.as_deref()))?;
    let data = payload_string(&pt)?;
    {
        let mut s = lk(&st.session);
        s.clear();
        s.path = Some(p.clone());
        s.header = Some(header);
        s.dek = Some(dek);
        s.mark_unlocked();
        s.absorb_settings(&pt);
    }
    // copied out: the config lock is not held through the disk sweep
    let extra = lk(&st.config)["backupFolder"].as_str().filter(|x| !x.is_empty() && !is_remote_or_device(x)).map(PathBuf::from);
    vault::clean_stale_temps(&p, extra.as_deref());
    st.remember_vault(&p);
    Ok(Unlocked { data, failed_since_success: before, path })
}

/// Opens the vault with the recovery key and immediately sets a new master password.
#[tauri::command]
async fn unlock_recovery(st: State<'_, AppState>, path: String, recovery_key: String, new_password: String, new_keyfile: Option<String>) -> R<Unlocked> {
    unlock_recovery_impl(&st, path, recovery_key, new_password, new_keyfile)
}

fn unlock_recovery_impl(st: &AppState, path: String, recovery_key: String, new_password: String, new_keyfile: Option<String>) -> R<Unlocked> {
    let (recovery_key, new_password) = (Zeroizing::new(recovery_key), Zeroizing::new(new_password));
    require_password(&new_password)?;
    refuse_remote(&path)?;
    let p = PathBuf::from(&path);
    let _io = lk(&st.io);
    let bytes = read_vault_file(&p)?;
    vault::read_header(&bytes).map_err(err)?;
    let kf = read_keyfile(&new_keyfile)?;
    let (header, dek, pt) = guarded(st, &p, || vault::open_with_recovery(&bytes, &recovery_key))?;
    let h2 = vault::rewrap_password(&header, &dek, &new_password, kf.as_deref()).map_err(err)?;
    write_vault(st, &p, &h2, &dek, &pt)?;
    let data = payload_string(&pt)?;
    {
        let mut s = lk(&st.session);
        s.clear();
        s.path = Some(p.clone());
        s.header = Some(h2);
        s.dek = Some(dek);
        s.mark_unlocked();
        s.absorb_settings(&pt);
    }
    st.remember_vault(&p);
    Ok(Unlocked { data, failed_since_success: 0, path })
}

fn read_vault_file(p: &Path) -> R<Vec<u8>> {
    if !p.is_file() {
        return Err("Vault file not found".into());
    }
    read_capped(&p.to_string_lossy(), MAX_VAULT, "vault file")
}

fn reread(st: &AppState, failed_since_success: u32) -> R<Unlocked> {
    // wait for a running save: the file from before it would undo the last change
    let _io = lk(&st.io);
    let mut s = lk(&st.session);
    let path = s.path.clone().ok_or("No vault open")?;
    let dek = s.dek.as_ref().ok_or("No vault open")?;
    let bytes = std::fs::read(&path).map_err(err)?;
    let (header, pt) = vault::decrypt_with_dek(&bytes, dek).map_err(err)?;
    s.header = Some(header);
    s.mark_unlocked();
    s.absorb_settings(&pt);
    Ok(Unlocked { data: payload_string(&pt)?, failed_since_success, path: path.to_string_lossy().into() })
}

fn quick_ready(st: &AppState, t: &mut security::Tracker) -> R<()> {
    let now = now_secs();
    let l = t.current(now, Instant::now());
    if l.is_locked(now) {
        return Err(format!("LOCKED:{}", l.status(now).seconds_left));
    }
    let auto = lk(&st.config)["autoLockMinutes"].as_u64().unwrap_or(30);
    let mut s = lk(&st.session);
    if !s.unlocked {
        s.expire(Instant::now(), auto, false, false);
    }
    if !s.quick_allowed || s.unlocked || s.dek.is_none() {
        return Err("Quick unlock is not available. Use your master password.".into());
    }
    Ok(())
}

#[tauri::command]
async fn quick_unlock_pin(st: State<'_, AppState>, pin: String) -> R<Unlocked> {
    quick_unlock_pin_impl(&st, pin)
}

fn quick_unlock_pin_impl(st: &AppState, pin: String) -> R<Unlocked> {
    let pin = Zeroizing::new(pin);
    // tracker held across the check so parallel PIN guesses are serialised and all counted
    let mut t = lk(&st.tracker);
    quick_ready(st, &mut t)?;
    let hash = lk(&st.session).pin_hash.clone().ok_or("No PIN is set")?;
    if !crypto::verify_pin(&pin, &hash) {
        return Err(record_failure(st, &mut t, "Wrong PIN"));
    }
    let target = session_target(st);
    let before = t.current(now_secs(), Instant::now()).failed_for(&target);
    t.succeed_for(&target);
    drop(t);
    reread(st, before)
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
    if !lk(&st.session).hello_enabled {
        return Err("Windows Hello is not enabled for this vault".into());
    }
    let target = session_target(&st);
    let before = t.current(now_secs(), Instant::now()).failed_for(&target);
    t.succeed_for(&target);
    drop(t);
    reread(&st, before)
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
    lock_impl(&st, full)
}

fn lock_impl(st: &AppState, full: bool) {
    // a file chosen before the lock must not become readable or writable after the next unlock
    lk(&st.picked).clear();
    let mut s = lk(&st.session);
    // quick unlock only from a live unlocked session (never resurrected from a locked one)
    if full || !s.unlocked || (s.pin_hash.is_none() && !s.hello_enabled) {
        s.lock_fully();
    } else {
        s.unlocked = false;
        s.quick_allowed = true;
        s.quick_since = Some(Instant::now());
    }
}

/// The window reports user activity (throttled), which resets the backstop auto-lock.
#[tauri::command]
fn touch(st: State<AppState>) {
    touch_impl(&st)
}

fn touch_impl(st: &AppState) {
    let mut s = lk(&st.session);
    if s.unlocked {
        s.last_active = Some(Instant::now());
    }
}

/// The window reports whether it holds changes that are not in the vault file, so quitting from
/// the tray or closing the window can ask first.
#[tauri::command]
fn set_unsaved(st: State<AppState>, unsaved: bool) {
    st.unsaved.store(unsaved, Ordering::SeqCst);
    st.exit_asked.store(false, Ordering::SeqCst);
}

/// True if this quit should go to the window as a question instead of exiting now. A second quit
/// while the question is pending exits anyway, so a frozen window can never block quitting.
fn should_ask_before_exit(st: &AppState) -> bool {
    st.unsaved.load(Ordering::SeqCst) && !st.exit_asked.swap(true, Ordering::SeqCst)
}

#[tauri::command]
async fn save(st: State<'_, AppState>, data: String) -> R<Option<String>> {
    save_impl(&st, data)
}

/// Ok(Some(message)) = saved, but something is wrong with the backups.
fn save_impl(st: &AppState, data: String) -> R<Option<String>> {
    let data = Zeroizing::new(data);
    if check_payload(&data).is_err() {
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
    // a missing, damaged or older file is saved over; somebody else's vault is not
    if std::fs::read(&path).is_ok_and(|b| vault::is_foreign(&b, &header, &dek)) {
        return Err(FOREIGN.into());
    }
    let backup_trouble = write_vault(st, &path, &header, &dek, data.as_bytes())?;
    st.if_still_open(&path, |s| s.absorb_settings(data.as_bytes()));
    Ok(backup_trouble)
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
    verify_master_impl(&st, password, keyfile)
}

fn verify_master_impl(st: &AppState, password: String, keyfile: Option<String>) -> R<bool> {
    let password = Zeroizing::new(password);
    let (path, bytes) = current(st)?;
    let kf = read_keyfile(&keyfile)?;
    let (_, dek, _) = guarded(st, &path, || vault::open_with_password(&bytes, &password, kf.as_deref()))?;
    require_session_key(st, &dek)?;
    Ok(true)
}

#[tauri::command]
async fn change_password(st: State<'_, AppState>, current_password: String, current_keyfile: Option<String>, new_password: String, new_keyfile: Option<String>) -> R<()> {
    change_password_impl(&st, current_password, current_keyfile, new_password, new_keyfile)
}

fn change_password_impl(st: &AppState, current_password: String, current_keyfile: Option<String>, new_password: String, new_keyfile: Option<String>) -> R<()> {
    let (current_password, new_password) = (Zeroizing::new(current_password), Zeroizing::new(new_password));
    require_password(&new_password)?;
    let _io = lk(&st.io);
    let (path, bytes) = current(st)?;
    let ckf = read_keyfile(&current_keyfile)?;
    let nkf = read_keyfile(&new_keyfile)?;
    let (header, dek, pt) = guarded(st, &path, || vault::open_with_password(&bytes, &current_password, ckf.as_deref()))?;
    require_session_key(st, &dek)?;
    let h2 = vault::rewrap_password(&header, &dek, &new_password, nkf.as_deref()).map_err(err)?;
    write_vault(st, &path, &h2, &dek, &pt)?;
    st.if_still_open(&path, |s| s.header = Some(h2));
    Ok(())
}

/// Checks the password and returns a new recovery key to show. The old key keeps working until
/// confirm_recovery, so a key the user never got to see cannot replace one they have.
#[tauri::command]
async fn regenerate_recovery(st: State<'_, AppState>, password: String, keyfile: Option<String>) -> R<String> {
    regenerate_recovery_impl(&st, password, keyfile)
}

fn regenerate_recovery_impl(st: &AppState, password: String, keyfile: Option<String>) -> R<String> {
    let password = Zeroizing::new(password);
    let _io = lk(&st.io);
    let (path, bytes) = current(st)?;
    let kf = read_keyfile(&keyfile)?;
    let (_, dek, _) = guarded(st, &path, || vault::open_with_password(&bytes, &password, kf.as_deref()))?;
    require_session_key(st, &dek)?;
    let key = crypto::new_recovery_key();
    st.if_still_open(&path, |s| s.pending_recovery = Some(Zeroizing::new(key.clone())));
    Ok(key)
}

/// The user has saved the new recovery key: put it in force and retire the old one.
#[tauri::command]
async fn confirm_recovery(st: State<'_, AppState>, key: String) -> R<()> {
    confirm_recovery_impl(&st, key)
}

fn confirm_recovery_impl(st: &AppState, key: String) -> R<()> {
    let key = Zeroizing::new(key);
    let _io = lk(&st.io);
    let (path, bytes) = current(st)?;
    // Our own header, as in save: the file may be an older copy with a replaced password, put back
    // by a sync client since the password was checked.
    let (header, dek) = {
        let s = lk(&st.session);
        if s.pending_recovery.as_ref().is_none_or(|p| **p != *key) {
            return Err("This recovery key is no longer valid. Create a new one.".into());
        }
        (s.header.clone().ok_or("Vault is locked")?, s.dek.clone().ok_or("Vault is locked")?)
    };
    // fails for a different vault at this path
    let (_, pt) = vault::decrypt_with_dek(&bytes, &dek).map_err(err)?;
    let h2 = vault::rewrap_recovery(&header, &dek, &key).map_err(err)?;
    write_vault(st, &path, &h2, &dek, &pt)?;
    st.if_still_open(&path, |s| {
        s.header = Some(h2);
        s.pending_recovery = None;
    });
    Ok(())
}

#[tauri::command]
fn vault_meta(st: State<AppState>) -> R<Value> {
    let s = lk(&st.session);
    let h = s.header.as_ref().ok_or("No vault open")?;
    let p = s.path.clone().ok_or("No vault open")?;
    let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
    Ok(json!({ "path": p, "keyfile": h.keyfile, "created": h.created, "kdf": h.kdf, "size": size, "backupDir": vault::backup_dir(&p) }))
}

/// New PINs need 6 digits: with 15 tries a 4-digit PIN is guessed 1 time in 667, a 6-digit one
/// 1 time in 66,667. PINs set earlier keep working; this applies when one is set.
fn check_new_pin(pin: &str) -> R<()> {
    if pin.len() < 6 || pin.len() > 12 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("PIN must be 6 to 12 digits".into());
    }
    Ok(())
}

#[tauri::command]
async fn hash_pin(pin: String) -> R<String> {
    check_new_pin(&pin)?;
    crypto::hash_pin(&pin).map_err(err)
}

#[tauri::command]
fn generate_keyfile(st: State<AppState>, path: String) -> R<()> {
    st.take_pick(&path, Pick::Save)?;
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
fn copy_secret(st: State<AppState>, text: String, clear_after: u64) -> R<()> {
    // a locked window has nothing to copy; refusing stops script from swapping the clipboard
    st.require_unlocked()?;
    let seq = platform::copy_secret(&Zeroizing::new(text))?;
    if clear_after > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(clear_after));
            // another program may be holding the clipboard open: keep trying for a minute
            for _ in 0..60 {
                if platform::clear_if_unchanged(seq) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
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
    st.take_pick(&dest, Pick::Save)?;
    let dest = checked_write_target(&dest, &st.protected_paths())?;
    std::fs::copy(p, dest).map(|_| ()).map_err(err)
}

#[tauri::command]
fn write_text_file(st: State<AppState>, path: String, contents: String) -> R<()> {
    st.require_unlocked()?;
    st.take_pick(&path, Pick::Save)?;
    let target = checked_write_target(&path, &st.protected_paths())?;
    std::fs::write(target, contents).map_err(err)
}

#[tauri::command]
fn read_text_file(st: State<AppState>, path: String) -> R<String> {
    st.require_unlocked()?;
    st.take_pick(&path, Pick::Open)?;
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
fn read_file_base64(st: State<AppState>, path: String) -> R<Value> {
    use base64::Engine;
    st.require_unlocked()?;
    st.take_pick(&path, Pick::Open)?;
    let b = read_capped(&path, MAX_ATTACHMENT, "attachment")?;
    let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    Ok(json!({ "name": name, "size": b.len(), "data": base64::engine::general_purpose::STANDARD.encode(&b) }))
}

#[tauri::command]
fn write_file_base64(st: State<AppState>, path: String, data: String) -> R<()> {
    use base64::Engine;
    st.require_unlocked()?;
    st.take_pick(&path, Pick::Save)?;
    let target = checked_write_target(&path, &st.protected_paths())?;
    let b = base64::engine::general_purpose::STANDARD.decode(data).map_err(err)?;
    std::fs::write(target, b).map_err(err)
}

#[tauri::command]
fn backups_info(st: State<AppState>) -> R<Value> {
    st.require_unlocked()?;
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

#[derive(serde::Deserialize)]
struct DialogFilter {
    name: String,
    extensions: Vec<String>,
}

/// Extensions Windows runs or follows when opened. A save pick never allows them, so hostile script
/// cannot get a program, script or shortcut written to, say, the Startup folder.
const RUNNABLE: [&str; 30] = [
    "exe", "com", "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "scr", "msi", "msp", "lnk", "url", "pif", "cpl", "reg", "inf", "jar", "dll", "sys", "scf", "application", "appref-ms", "library-ms",
];

fn runnable(p: &Path) -> bool {
    // Windows ignores trailing dots and spaces ("x.cmd." runs as x.cmd)
    let name = p.file_name().map(|n| n.to_string_lossy().trim_end_matches(['.', ' ']).to_ascii_lowercase()).unwrap_or_default();
    name.rsplit_once('.').is_some_and(|(_, ext)| RUNNABLE.contains(&ext))
}

/// File dialogs run by Rust, so it knows which paths the user really chose (see AppState::picked).
/// kind: "open", "save" or "folder".
#[tauri::command]
async fn pick_path(app: AppHandle, kind: String, title: String, default_path: Option<String>, filters: Option<Vec<DialogFilter>>) -> R<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let mut d = app.dialog().file().set_title(&title);
    if let Some(w) = app.get_webview_window("main") {
        d = d.set_parent(&w);
    }
    for f in filters.unwrap_or_default() {
        let ext: Vec<&str> = f.extensions.iter().map(String::as_str).collect();
        d = d.add_filter(&f.name, &ext);
    }
    let pick = match kind.as_str() {
        "save" => Pick::Save,
        "folder" => Pick::Folder,
        _ => Pick::Open,
    };
    if let Some(dp) = default_path.filter(|s| !s.is_empty() && !is_remote_or_device(s)) {
        let dp = PathBuf::from(dp);
        // Only a save dialog takes a suggested folder (the vault location in setup). An open
        // dialog pre-pointed at, say, ~/.ssh by hostile script would be one Enter from a leak.
        if pick == Pick::Save {
            if let Some(dir) = dp.parent().filter(|x| !x.as_os_str().is_empty()) {
                d = d.set_directory(dir);
            }
            if let Some(name) = dp.file_name() {
                d = d.set_file_name(name.to_string_lossy());
            }
        }
    }
    let chosen = tauri::async_runtime::spawn_blocking(move || match pick {
        Pick::Save => d.blocking_save_file(),
        Pick::Folder => d.blocking_pick_folder(),
        Pick::Open => d.blocking_pick_file(),
    })
    .await
    .map_err(err)?;
    let Some(p) = chosen.and_then(|f| f.into_path().ok()) else {
        return Ok(None);
    };
    if pick == Pick::Save && runnable(&p) {
        return Err("Vesper Vault does not save files of that type (programs, scripts and shortcuts)".into());
    }
    if is_remote_or_device(&p.to_string_lossy()) {
        return Err("Choose a location on this PC or a USB drive, not a network location".into());
    }
    if let Some(st) = app.try_state::<AppState>() {
        st.remember_pick(&p, pick);
    }
    Ok(Some(p.to_string_lossy().into_owned()))
}

/// True if `url` is a web address stored in the open vault. Checked against the decrypted
/// file so script in the window cannot use the browser to send data to an address of its choosing.
fn link_in_vault(pt: &[u8], url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) || url.chars().any(char::is_control) {
        return false;
    }
    // Only values of web address fields ({"kind":"url","value":...}): any other stored string
    // (a password) with https:// in front would let the window leak it as a host name.
    fn walk(v: &Value, url: &str, bare: Option<&str>) -> bool {
        match v {
            Value::Object(o) => {
                if o.get("kind").and_then(Value::as_str) == Some("url") {
                    if let Some(s) = o.get("value").and_then(Value::as_str) {
                        if s == url || Some(s) == bare {
                            return true;
                        }
                    }
                }
                o.values().any(|x| walk(x, url, bare))
            }
            Value::Array(a) => a.iter().any(|x| walk(x, url, bare)),
            _ => false,
        }
    }
    // the window adds https:// to addresses saved without a scheme ("example.com")
    let bare = (lower.starts_with("https://") && url.len() > 8).then(|| &url[8..]).filter(|b| !b.contains("://"));
    serde_json::from_slice::<Value>(pt).is_ok_and(|v| walk(&v, url, bare))
}

fn check_link(st: &AppState, url: &str) -> R<()> {
    let (_, bytes) = current(st)?;
    let dek = lk(&st.session).dek.clone().ok_or("Vault is locked")?;
    let (_, pt) = vault::decrypt_with_dek(&bytes, &dek).map_err(err)?;
    if link_in_vault(&pt, url) {
        Ok(())
    } else {
        Err("That link is not saved in this vault".into())
    }
}

#[tauri::command]
fn open_link(app: AppHandle, st: State<AppState>, url: String) -> R<()> {
    use tauri_plugin_opener::OpenerExt;
    check_link(&st, &url)?;
    app.opener().open_url(url, None::<&str>).map_err(err)
}

#[tauri::command]
fn quit_app(app: AppHandle, st: State<AppState>) {
    prepare_exit(&st);
    app.exit(0);
}

/// Every way out of the app: the clear-clipboard timer dies with the process, so a copied
/// password has to be removed now or it would stay on the clipboard for good.
fn prepare_exit(st: &AppState) {
    st.wipe_for_exit();
    platform::clear_clipboard_now();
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
            if let Some(st) = app.try_state::<AppState>() {
                let (auto, on_sleep) = {
                    let c = lk(&st.config);
                    (c["autoLockMinutes"].as_u64().unwrap_or(30), c["lockOnSystemLock"].as_bool().unwrap_or(true))
                };
                if lk(&st.session).expire(Instant::now(), auto, resumed, on_sleep) {
                    let _ = app.emit("backend-lock", ());
                }
            }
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
            app.manage(AppState::new(config, data_dir, tracker));

            let handle = app.handle().clone();
            apply_capture(&handle, protect);
            if start_min && std::env::args().any(|a| a == "--minimized") {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }

            let show = MenuItem::with_id(app, "show", "Open Vesper Vault", true, None::<&str>)?;
            let lock_i = MenuItem::with_id(app, "lock", "Lock now", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &lock_i, &quit])?;
            TrayIconBuilder::with_id("tray")
                .icon(app.default_window_icon().cloned().expect("icon"))
                .tooltip("Vesper Vault")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "show" => show_main(app),
                    "lock" => {
                        let _ = app.emit("tray-lock", ());
                    }
                    "quit" => {
                        if let Some(st) = app.try_state::<AppState>() {
                            if should_ask_before_exit(&st) {
                                show_main(app);
                                let _ = app.emit("exit-requested", ());
                                return;
                            }
                            prepare_exit(&st);
                        }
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
                    if should_ask_before_exit(&st) {
                        api.prevent_close();
                        let _ = app.emit("exit-requested", ());
                        return;
                    }
                    prepare_exit(&st);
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
            confirm_recovery,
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
            touch,
            set_unsaved,
            pick_path,
            open_link,
            quit_app
        ])
        .run(tauri::generate_context!())
        .expect("error while running Vault");
}

#[cfg(test)]
mod hard_tests;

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
        unsaved: Default::default(),
        exit_asked: Default::default(),
        picked: Default::default(),
        });
        let hs: Vec<_> = (0..10)
            .map(|_| {
                let st = st.clone();
                std::thread::spawn(move || guarded::<()>(&st, Path::new("v"), || Err(VaultError::WrongCredentials)))
            })
            .collect();
        for h in hs {
            assert!(h.join().unwrap().is_err());
        }
        assert_eq!(st.lockout().failures, 10);
        for _ in 0..5 {
            let _ = guarded::<()>(&st, Path::new("v"), || Err(VaultError::WrongRecoveryKey));
        }
        // locked: even a "correct" attempt is refused without running
        let mut ran = false;
        let r = guarded(&st, Path::new("v"), || {
            ran = true;
            Ok(())
        });
        assert!(r.unwrap_err().starts_with("LOCKED:"));
        assert!(!ran);
        // non-credential errors (corrupt file) are not counted
        let d2 = tempfile::tempdir().unwrap();
        let st2 = AppState { session: Mutex::new(Session::default()), config: Mutex::new(json!({})), data_dir: d2.path().into(), tracker: Mutex::new(security::Tracker::new(d2.path())), io: Mutex::new(()), unsaved: Default::default(), exit_asked: Default::default(), picked: Default::default(), };
        let _ = guarded::<()>(&st2, Path::new("v"), || Err(VaultError::Corrupt));
        assert_eq!(st2.lockout().failures, 0);
    }

    #[test]
    fn lockout_wipes_quick_unlock_key() {
        let d = tempfile::tempdir().unwrap();
        let st = AppState { session: Mutex::new(Session::default()), config: Mutex::new(json!({})), data_dir: d.path().into(), tracker: Mutex::new(security::Tracker::new(d.path())), io: Mutex::new(()), unsaved: Default::default(), exit_asked: Default::default(), picked: Default::default(), };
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
        unsaved: Default::default(),
        exit_asked: Default::default(),
        picked: Default::default(),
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
        let st = AppState { session: Mutex::new(Session::default()), config: Mutex::new(json!([1, 2])), data_dir: d.path().join("fresh"), tracker: Mutex::new(security::Tracker::new(d.path())), io: Mutex::new(()), unsaved: Default::default(), exit_asked: Default::default(), picked: Default::default(), };
        assert!(st.cfg_bool("closeToTray", true));
        st.remember_vault(Path::new("C:/ünï/v.vault"));
        assert_eq!(lk(&st.config)["recentVaults"][0], "C:/ünï/v.vault");
        assert!(d.path().join("fresh").join("config.json").exists());
    }
}
