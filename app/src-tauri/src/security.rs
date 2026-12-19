//! Failed-attempt lockout: after 15 wrong attempts (password, PIN, Windows Hello or recovery
//! key all count) every unlock method is blocked for 30 minutes. When the block ends the app
//! behaves like a fresh start: quick unlock is gone and the master password is required.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MAX_FAILURES: u32 = 15;
pub const LOCKOUT_SECS: u64 = 30 * 60;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Lockout {
    pub failures: u32,
    pub locked_until: Option<u64>,
    /// wrong attempts since the last successful unlock (shown to the user after unlocking)
    pub failed_since_success: u32,
    /// Which vault the failures were against (`target_key` -> count), so that opening one vault
    /// does not hand out fresh guesses against another. Absent in files from older versions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_target: BTreeMap<String, u32>,
}

/// Short id for a vault path (hashed, so security.json does not list vault locations).
pub fn target_key(vault: &Path) -> String {
    let p = vault.canonicalize().unwrap_or_else(|_| vault.to_path_buf());
    mirror_name(&p)[..16].to_string()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockoutStatus {
    pub locked: bool,
    pub seconds_left: u64,
    pub attempts_left: u32,
    pub failed_since_success: u32,
}

impl Lockout {
    /// Clears an expired lockout. Returns true if one just expired.
    pub fn refresh(&mut self, now: u64) -> bool {
        if let Some(t) = self.locked_until {
            if now >= t {
                self.locked_until = None;
                self.failures = 0;
                self.by_target.clear();
                return true;
            }
        }
        false
    }

    pub fn status(&self, now: u64) -> LockoutStatus {
        let left = self.locked_until.map(|t| t.saturating_sub(now)).unwrap_or(0);
        LockoutStatus {
            locked: left > 0,
            seconds_left: left,
            attempts_left: MAX_FAILURES.saturating_sub(self.failures),
            failed_since_success: self.failed_since_success,
        }
    }

    pub fn is_locked(&self, now: u64) -> bool {
        self.locked_until.map(|t| now < t).unwrap_or(false)
    }

    /// Records a wrong attempt. Returns true when this attempt triggered the lockout.
    pub fn fail(&mut self, now: u64) -> bool {
        self.failures = self.failures.saturating_add(1);
        self.failed_since_success = self.failed_since_success.saturating_add(1);
        if self.failures >= MAX_FAILURES {
            self.locked_until = Some(now.saturating_add(LOCKOUT_SECS));
            return true;
        }
        false
    }

    pub fn succeed(&mut self) {
        *self = Lockout::default();
    }

    fn fail_for(&mut self, now: u64, target: &str) -> bool {
        let n = self.by_target.entry(target.into()).or_default();
        *n = n.saturating_add(1);
        self.fail(now)
    }

    fn others(&self, target: &str) -> u32 {
        self.by_target.iter().filter(|(k, _)| *k != target).fold(0, |a, (_, n)| a.saturating_add(*n))
    }

    /// Wrong attempts to report after opening `target`: everything not known to be against
    /// another vault.
    pub fn failed_for(&self, target: &str) -> u32 {
        self.failed_since_success.saturating_sub(self.others(target))
    }

    /// Clears the failures against `target` (and unattributed ones); those against other vaults
    /// keep counting.
    fn succeed_for(&mut self, target: &str) {
        let others = self.others(target).min(self.failures);
        let mut by_target = std::mem::take(&mut self.by_target);
        by_target.remove(target);
        self.succeed();
        if others > 0 {
            self.failures = others;
            self.failed_since_success = others;
            self.by_target = by_target;
        }
    }
}

pub fn file(dir: &Path) -> PathBuf {
    dir.join("security.json")
}

pub fn load(dir: &Path) -> Lockout {
    std::fs::read(file(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save(dir: &Path, l: &Lockout) {
    let _ = std::fs::create_dir_all(dir);
    if let Ok(b) = serde_json::to_vec(l) {
        // temp + rename so a crash never leaves a half-written (= reset) lockout file
        let tmp = dir.join("security.json.tmp");
        if std::fs::write(&tmp, &b).is_err() || std::fs::rename(&tmp, file(dir)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::write(file(dir), b);
        }
    }
}

/// Process-wide lockout state. Keeps an in-memory copy so deleting or editing `security.json`
/// while the app runs cannot reset the counter, clamps lockouts pushed into the far future by
/// a clock rollback, and uses a monotonic clock so moving the wall clock forward cannot end a
/// lockout early while the app is running. All attempts go through one `Tracker` behind a
/// mutex, which also serialises concurrent attempts (no lost failure counts).
pub struct Tracker {
    dir: PathBuf,
    mem: Lockout,
    mono_until: Option<Instant>,
    /// Name of the second copy kept in the Windows registry (HKCU). The two copies are merged
    /// taking the worse value, so deleting either one alone resets nothing.
    mirror: Option<String>,
}

/// Registry value name for a data folder (a hash, so the path itself is not stored).
pub fn mirror_name(dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(dir.to_string_lossy().to_lowercase().as_bytes());
    h[..12].iter().map(|b| format!("{b:02x}")).collect()
}

fn merge(a: &mut Lockout, b: &Lockout) {
    a.failures = a.failures.max(b.failures);
    a.failed_since_success = a.failed_since_success.max(b.failed_since_success);
    a.locked_until = a.locked_until.max(b.locked_until);
    for (k, n) in &b.by_target {
        let e = a.by_target.entry(k.clone()).or_default();
        *e = (*e).max(*n);
    }
}

impl Tracker {
    #[cfg(not(test))]
    pub fn new(dir: &Path) -> Self {
        Self::with_mirror(dir, Some(mirror_name(dir)))
    }

    /// Tests use no registry copy unless they ask for one, so they leave nothing behind.
    #[cfg(test)]
    pub fn new(dir: &Path) -> Self {
        Self::with_mirror(dir, None)
    }

    pub fn with_mirror(dir: &Path, mirror: Option<String>) -> Self {
        // the copies on disk are read by `sync`, before every check and every change
        Tracker { dir: dir.to_path_buf(), mem: Lockout::default(), mono_until: None, mirror }
    }

    fn load_mirror(&self) -> Lockout {
        self.mirror
            .as_deref()
            .and_then(crate::platform::mirror_read)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn persist(&self) {
        save(&self.dir, &self.mem);
        if let (Some(name), Ok(b)) = (self.mirror.as_deref(), serde_json::to_vec(&self.mem)) {
            crate::platform::mirror_write(name, &b);
        }
    }

    fn sync(&mut self, now: u64, inst: Instant) {
        let disk = load(&self.dir);
        let reg = self.load_mirror();
        for copy in [&reg, &disk] {
            // an expired lockout ends only the copy it is in: merged first, a forged one would
            // clear the failures counted in the others
            let mut c = copy.clone();
            c.refresh(now);
            merge(&mut self.mem, &c);
        }
        if let Some(t) = self.mem.locked_until {
            if t > now.saturating_add(LOCKOUT_SECS) {
                self.mem.locked_until = Some(now.saturating_add(LOCKOUT_SECS));
            }
        }
        if let Some(m) = self.mono_until {
            if inst < m {
                if !self.mem.is_locked(now) {
                    let left = (m - inst).as_secs().max(1);
                    self.mem.locked_until = Some(now.saturating_add(left));
                    self.mem.failures = self.mem.failures.max(MAX_FAILURES);
                }
            } else {
                self.mono_until = None;
            }
        }
        self.mem.refresh(now);
        if self.mem != disk || (self.mirror.is_some() && self.mem != reg) {
            self.persist();
        }
    }

    pub fn current(&mut self, now: u64, inst: Instant) -> Lockout {
        self.sync(now, inst);
        self.mem.clone()
    }

    /// Records a wrong attempt against a vault. Returns true when it triggered the lockout.
    pub fn fail_for(&mut self, now: u64, inst: Instant, target: &str) -> bool {
        self.sync(now, inst);
        let locked = self.mem.fail_for(now, target);
        if locked {
            self.mono_until = Some(inst + Duration::from_secs(LOCKOUT_SECS));
        }
        self.persist();
        locked
    }

    pub fn succeed_for(&mut self, target: &str) {
        self.mem.succeed_for(target);
        self.mono_until = None;
        self.persist();
    }

    #[cfg(test)]
    pub fn fail(&mut self, now: u64, inst: Instant) -> bool {
        self.fail_for(now, inst, "test")
    }

    #[cfg(test)]
    pub fn succeed(&mut self) {
        self.succeed_for("test");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_after_15_and_unlocks_after_30_min() {
        let mut l = Lockout::default();
        for i in 1..MAX_FAILURES {
            assert!(!l.fail(1000), "attempt {i} must not lock");
            assert!(!l.is_locked(1000));
        }
        assert_eq!(l.status(1000).attempts_left, 1);
        assert!(l.fail(1000));
        assert!(l.is_locked(1000));
        assert!(l.is_locked(1000 + LOCKOUT_SECS - 1));
        assert_eq!(l.status(1000 + 60).seconds_left, LOCKOUT_SECS - 60);
        assert!(!l.refresh(1000 + LOCKOUT_SECS - 1));
        assert!(l.refresh(1000 + LOCKOUT_SECS));
        assert!(!l.is_locked(1000 + LOCKOUT_SECS));
        assert_eq!(l.status(1000 + LOCKOUT_SECS).attempts_left, MAX_FAILURES);
    }

    #[test]
    fn success_resets_counters() {
        let mut l = Lockout::default();
        l.fail(1);
        l.fail(1);
        assert_eq!(l.failed_since_success, 2);
        l.succeed();
        assert_eq!(l, Lockout::default());
    }

    #[test]
    fn persists_to_disk() {
        let d = tempfile::tempdir().unwrap();
        let mut l = Lockout::default();
        l.fail(5);
        save(d.path(), &l);
        assert_eq!(load(d.path()), l);
        assert_eq!(load(&d.path().join("missing")), Lockout::default());
    }

    #[test]
    fn corrupt_file_loads_default_without_panic() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(file(d.path()), b"{not json").unwrap();
        assert_eq!(load(d.path()), Lockout::default());
        std::fs::write(file(d.path()), b"").unwrap();
        assert_eq!(load(d.path()), Lockout::default());
    }

    #[test]
    fn fail_saturates_and_never_overflows() {
        let mut l = Lockout { failures: u32::MAX, failed_since_success: u32::MAX, ..Default::default() };
        assert!(l.fail(u64::MAX));
        assert_eq!(l.failures, u32::MAX);
        assert_eq!(l.locked_until, Some(u64::MAX));
    }

    #[test]
    #[cfg(windows)]
    fn registry_copy_survives_file_deletion_across_restarts() {
        let d = tempfile::tempdir().unwrap();
        let name = format!("test-{}", mirror_name(d.path()));
        let now = 1_000_000;
        {
            let mut t = Tracker::with_mirror(d.path(), Some(name.clone()));
            for _ in 0..MAX_FAILURES {
                t.fail(now, Instant::now());
            }
        } // "app closed"
        std::fs::remove_file(file(d.path())).unwrap();
        let mut t = Tracker::with_mirror(d.path(), Some(name.clone()));
        assert!(t.current(now + 5, Instant::now()).is_locked(now + 5), "lockout must survive security.json deletion");
        // file was restored from the registry copy
        assert!(load(d.path()).is_locked(now + 5));
        // and deleting the registry copy alone resets nothing either
        crate::platform::mirror_delete(&name);
        let mut t2 = Tracker::with_mirror(d.path(), Some(name.clone()));
        assert!(t2.current(now + 5, Instant::now()).is_locked(now + 5));
        t2.succeed();
        assert_eq!(Tracker::with_mirror(d.path(), Some(name.clone())).current(now + 6, Instant::now()).failures, 0);
        crate::platform::mirror_delete(&name);
        drop(t);
    }

    #[test]
    fn tracker_survives_file_deletion_and_tampering() {
        let d = tempfile::tempdir().unwrap();
        let mut t = Tracker::new(d.path());
        let i = Instant::now();
        for _ in 0..5 {
            assert!(!t.fail(1000, i));
        }
        std::fs::remove_file(file(d.path())).unwrap();
        assert_eq!(t.current(1000, i).failures, 5);
        assert_eq!(load(d.path()).failures, 5, "file rewritten from memory");
        std::fs::write(file(d.path()), b"{}").unwrap();
        assert_eq!(t.current(1000, i).failures, 5);
    }

    #[test]
    fn tracker_cold_start_respects_and_expires_lockout() {
        let d = tempfile::tempdir().unwrap();
        let mut l = Lockout::default();
        for _ in 0..MAX_FAILURES {
            l.fail(1000);
        }
        save(d.path(), &l);
        let mut t = Tracker::new(d.path());
        assert!(t.current(1010, Instant::now()).is_locked(1010));
        let after = t.current(1000 + LOCKOUT_SECS, Instant::now());
        assert!(!after.is_locked(1000 + LOCKOUT_SECS));
        assert_eq!(after.failures, 0);
    }

    #[test]
    fn tracker_clock_forward_does_not_end_lockout_early() {
        let d = tempfile::tempdir().unwrap();
        let mut t = Tracker::new(d.path());
        let i = Instant::now();
        let mut locked = false;
        for _ in 0..MAX_FAILURES {
            locked = t.fail(1000, i);
        }
        assert!(locked);
        let jumped = 1000 + 86_400;
        assert!(t.current(jumped, i).is_locked(jumped));
    }

    #[test]
    fn tracker_clock_rollback_is_clamped() {
        let d = tempfile::tempdir().unwrap();
        let mut l = Lockout::default();
        for _ in 0..MAX_FAILURES {
            l.fail(1_000_000);
        }
        save(d.path(), &l);
        let mut t = Tracker::new(d.path());
        let st = t.current(10, Instant::now()).status(10);
        assert!(st.locked);
        assert!(st.seconds_left <= LOCKOUT_SECS);
    }

    #[test]
    fn tracker_success_resets_everything() {
        let d = tempfile::tempdir().unwrap();
        let mut t = Tracker::new(d.path());
        let i = Instant::now();
        t.fail(1, i);
        t.succeed();
        assert_eq!(t.current(1, i), Lockout::default());
        assert_eq!(load(d.path()), Lockout::default());
    }
}
