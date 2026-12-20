//! Adversarial tests: hostile files, swapped vaults, races, lockout bypasses, path aliases.

use super::*;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const PIN: &str = "4821";

fn state(dir: &Path) -> AppState {
    AppState {
        session: Mutex::new(Session::default()),
        config: Mutex::new(json!({ "backupCount": 3 })),
        data_dir: dir.join("data"),
        tracker: Mutex::new(security::Tracker::new(&dir.join("data"))),
        io: Mutex::new(()),
    unsaved: Default::default(),
    exit_asked: Default::default(),
    picked: Default::default(),
    }
}

fn st(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

/// Writes a vault with cheap KDF parameters and returns its path and recovery key.
fn make_vault(dir: &Path, name: &str, pw: &str, payload: &str) -> (PathBuf, String) {
    let p = dir.join(name);
    let nv = vault::create(pw, None, KdfParams::TEST).unwrap();
    vault::write_atomic(&p, &nv.header, &nv.dek, payload.as_bytes()).unwrap();
    (p, nv.recovery_key)
}

fn setup() -> (TempDir, AppState, PathBuf, String) {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    let (p, rk) = make_vault(d.path(), "a.vault", "pw-a", r#"{"who":"a"}"#);
    (d, s, p, rk)
}

fn contents(p: &Path, pw: &str) -> String {
    let b = std::fs::read(p).unwrap();
    String::from_utf8(vault::open_with_password(&b, pw, None).unwrap().2.to_vec()).unwrap()
}

// ---------- vault file swapped underneath an unlocked session ----------

/// The file at the open path is replaced by another vault that happens to use the same
/// password. Changing the password must not mix that file's key slots with our data key.
#[test]
fn swapped_file_change_password_then_save_never_bricks_the_vault() {
    let (d, s, a, _) = setup();
    let (b, _) = make_vault(d.path(), "b.vault", "pw-a", r#"{"who":"b"}"#);
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    std::fs::copy(&b, &a).unwrap();
    let changed = change_password_impl(&s, "pw-a".into(), None, "pw-new".into(), None);
    let _ = save_impl(&s, r#"{"who":"a2"}"#.into());
    let bytes = std::fs::read(&a).unwrap();
    let pw = if changed.is_ok() { "pw-new" } else { "pw-a" };
    let r = vault::open_with_password(&bytes, pw, None);
    assert!(r.is_ok(), "vault file can no longer be opened by any password: {:?}", r.err());
}

#[test]
fn swapped_file_regenerate_recovery_then_save_never_bricks_the_vault() {
    let (d, s, a, _) = setup();
    let (b, _) = make_vault(d.path(), "b.vault", "pw-a", r#"{"who":"b"}"#);
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    std::fs::copy(&b, &a).unwrap();
    let _ = regenerate_recovery_impl(&s, "pw-a".into(), None).and_then(|k| confirm_recovery_impl(&s, k));
    let _ = save_impl(&s, r#"{"who":"a2"}"#.into());
    let bytes = std::fs::read(&a).unwrap();
    assert!(vault::open_with_password(&bytes, "pw-a", None).is_ok(), "vault bricked");
}

/// A save must not silently destroy a different vault that now lives at the open path.
#[test]
fn save_refuses_to_overwrite_a_different_vault() {
    let (d, s, a, _) = setup();
    let (b, _) = make_vault(d.path(), "b.vault", "pw-b", r#"{"who":"b"}"#);
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    std::fs::copy(&b, &a).unwrap();
    assert!(save_impl(&s, r#"{"who":"a2"}"#.into()).is_err());
    assert_eq!(contents(&a, "pw-b"), r#"{"who":"b"}"#);
}

/// ...but a missing, damaged or older copy of our own vault is simply saved over.
#[test]
fn save_heals_missing_damaged_and_older_files() {
    let (_d, s, a, _) = setup();
    let old = std::fs::read(&a).unwrap();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    let mut flipped = old.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for bad in [None, Some(&b"garbage"[..]), Some(&old[..40]), Some(&flipped[..]), Some(&b""[..]), Some(&old[..])] {
        match bad {
            None => std::fs::remove_file(&a).unwrap(),
            Some(x) => std::fs::write(&a, x).unwrap(),
        }
        save_impl(&s, r#"{"who":"healed"}"#.into()).unwrap();
        assert_eq!(contents(&a, "pw-2"), r#"{"who":"healed"}"#);
        assert!(vault::open_with_password(&std::fs::read(&a).unwrap(), "pw-a", None).is_err());
    }
}

// ---------- saving ----------

/// JSON.stringify writes an emoji cut in half (e.g. by a length limit) as "\ud83d". One such
/// character anywhere must not make every later save fail, nor drop the PIN.
#[test]
fn lone_surrogate_in_an_entry_does_not_block_saving() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    let hash = crypto::hash_pin(PIN).unwrap();
    let data = format!(r#"{{"entries":[{{"title":"cut \ud83d"}}],"settings":{{"pinHash":"{hash}"}}}}"#);
    save_impl(&s, data.clone()).unwrap();
    assert_eq!(contents(&a, "pw-a"), data);
    lock_impl(&s, false);
    assert_eq!(quick_unlock_pin_impl(&s, PIN.into()).unwrap().data, data);
}

#[test]
fn save_refuses_anything_but_a_json_object() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for bad in ["", "null", "[]", "1", "\"x\"", "{", "{} {}", "{\"a\":1,}"] {
        assert!(save_impl(&s, bad.into()).is_err(), "{bad:?} accepted");
    }
    assert_eq!(contents(&a, "pw-a"), r#"{"who":"a"}"#);
}

/// Saves that keep failing (read-only file) must not push the good history out of the backups.
#[cfg(windows)]
#[test]
fn failed_saves_do_not_evict_backups() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 0..4 {
        save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap();
    }
    let mut perm = std::fs::metadata(&a).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&a, perm.clone()).unwrap();
    for _ in 0..6 {
        assert!(save_impl(&s, r#"{"n":"fail"}"#.into()).is_err());
    }
    let mut distinct: Vec<String> = std::fs::read_dir(vault::backup_dir(&a)).unwrap().map(|e| contents(&e.unwrap().path(), "pw-a")).collect();
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    for e in std::fs::read_dir(vault::backup_dir(&a)).unwrap() {
        let _ = std::fs::set_permissions(e.unwrap().path(), perm.clone());
    }
    std::fs::set_permissions(&a, perm).unwrap();
    distinct.sort();
    distinct.dedup();
    assert!(distinct.len() >= 3, "history lost, only {distinct:?} left");
}

#[test]
fn backups_made_within_one_second_keep_the_newest() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("v.vault");
    let dir = vault::backup_dir(&p);
    for i in 0..40 {
        std::fs::write(&p, format!("{i}")).unwrap();
        vault::rotate_backup(&p, &dir, 3).unwrap();
        let mut have: Vec<i32> = std::fs::read_dir(&dir).unwrap().map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap().parse().unwrap()).collect();
        have.sort();
        let want: Vec<i32> = ((i - 2).max(0)..=i).collect();
        assert_eq!(have, want);
    }
}

/// The PC clock was once wrong (far future) and has been corrected: new backups must not be
/// treated as the oldest and deleted the moment they are made.
#[test]
fn backups_survive_a_clock_that_was_set_back() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("v.vault");
    let dir = vault::backup_dir(&p);
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..3 {
        std::fs::write(dir.join(format!("v-20990101-00000{i}-aaaa.vault")), "future").unwrap();
    }
    for i in 0..3 {
        std::fs::write(&p, format!("{i}")).unwrap();
        vault::rotate_backup(&p, &dir, 3).unwrap();
    }
    let mut have: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap()).collect();
    have.sort();
    assert_eq!(have, ["0", "1", "2"]);
}

/// Two vaults with the same file name in different folders share the one configured
/// second-copy folder: saving one must not delete the other's copies.
#[test]
fn same_named_vaults_do_not_evict_each_others_shared_backups() {
    let d = tempfile::tempdir().unwrap();
    let usb = d.path().join("usb");
    let mk = |sub: &str, created: u64| {
        let nv = vault::create(sub, None, KdfParams::TEST).unwrap();
        let mut h = nv.header.clone();
        h.created = created;
        let p = d.path().join(sub).join("personal.vault");
        vault::write_atomic(&p, &h, &nv.dek, b"{}").unwrap();
        p
    };
    let (home, work) = (mk("home", 1000), mk("work", 2000));
    vault::rotate_backup(&home, &usb, 2).unwrap();
    for _ in 0..5 {
        vault::rotate_backup(&work, &usb, 2).unwrap();
    }
    let opens = |pw: &str| std::fs::read_dir(&usb).unwrap().filter(|e| vault::open_with_password(&std::fs::read(e.as_ref().unwrap().path()).unwrap(), pw, None).is_ok()).count();
    assert_eq!(opens("home"), 1, "other vault's only second copy was deleted");
    assert_eq!(opens("work"), 2);
}

// ---------- session races ----------

/// While one vault is still being written, unlocking another must wait: otherwise the tail of
/// the first operation (PIN hash, rewrapped header) lands in the second vault's session.
#[test]
fn unlock_and_create_wait_for_a_running_vault_write() {
    let (d, s, _a, _) = setup();
    let (b, _) = make_vault(d.path(), "b.vault", "pw-b", "{}");
    let s = Arc::new(s);
    let io = lk(&s.io);
    let h = {
        let (s, b) = (s.clone(), st(&b));
        std::thread::spawn(move || unlock_impl(&s, b, "pw-b".into(), None).map(|_| ()))
    };
    std::thread::sleep(Duration::from_millis(400));
    let early = lk(&s.session).unlocked;
    drop(io);
    h.join().unwrap().unwrap();
    assert!(!early, "unlock replaced the session in the middle of a vault write");
}

#[test]
fn double_clicked_create_never_replaces_the_first_vault() {
    let (d, s, _, _) = setup();
    let s = Arc::new(s);
    let p = st(&d.path().join("new.vault"));
    let hs: Vec<_> = (0..3)
        .map(|_| {
            let (s, p) = (s.clone(), p.clone());
            std::thread::spawn(move || create_vault_impl(&s, p, "pw".into(), None, "{}".into()))
        })
        .collect();
    let ok: Vec<Value> = hs.into_iter().filter_map(|h| h.join().unwrap().ok()).collect();
    assert_eq!(ok.len(), 1, "several creates reported success for one file");
    let bytes = std::fs::read(&p).unwrap();
    assert!(vault::open_with_recovery(&bytes, ok[0]["recoveryKey"].as_str().unwrap()).is_ok());
}

/// Lock races saves: whatever the interleaving, a locked session holds no key, refuses
/// saves, and the file on disk is always a complete vault.
#[test]
fn full_lock_racing_saves_leaves_nothing_behind() {
    let (_d, s, a, _) = setup();
    let s = Arc::new(s);
    for _ in 0..10 {
        unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
        let h = {
            let s = s.clone();
            std::thread::spawn(move || (0..5).map(|i| save_impl(&s, format!(r#"{{"n":{i},"settings":{{"pinHash":"x","helloEnabled":true}}}}"#)).is_ok()).filter(|x| *x).count())
        };
        std::thread::sleep(Duration::from_millis(3));
        lock_impl(&s, true);
        h.join().unwrap();
        {
            let g = lk(&s.session);
            assert!(!g.unlocked && g.dek.is_none() && !g.quick_allowed);
            assert!(g.pin_hash.is_none() && !g.hello_enabled, "late save put settings into a wiped session");
        }
        assert!(save_impl(&s, "{}".into()).is_err());
        contents(&a, "pw-a");
    }
}

#[test]
fn quick_unlock_survives_password_change_but_not_recovery_or_full_lock() {
    let (_d, s, a, rk) = setup();
    let hash = crypto::hash_pin(PIN).unwrap();
    let data = format!(r#"{{"settings":{{"pinHash":"{hash}"}}}}"#);
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, data.clone()).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    assert!(quick_unlock_pin_impl(&s, PIN.into()).is_err(), "not locked");
    lock_impl(&s, false);
    assert!(save_impl(&s, "{}".into()).is_err());
    quick_unlock_pin_impl(&s, PIN.into()).unwrap();
    // the header picked up by quick unlock is the new one: saving keeps the new password
    save_impl(&s, data.clone()).unwrap();
    contents(&a, "pw-2");
    // new PIN replaces the old one at once
    let h2 = crypto::hash_pin("999999").unwrap();
    save_impl(&s, data.replace(&hash, &h2)).unwrap();
    lock_impl(&s, false);
    assert!(quick_unlock_pin_impl(&s, PIN.into()).is_err());
    quick_unlock_pin_impl(&s, "999999".into()).unwrap();
    // removing it disables quick unlock
    save_impl(&s, "{}".into()).unwrap();
    lock_impl(&s, false);
    assert!(lk(&s.session).dek.is_none());
    unlock_recovery_impl(&s, st(&a), rk, "pw-3".into(), None).unwrap();
    contents(&a, "pw-3");
    lock_impl(&s, true);
    assert!(quick_unlock_pin_impl(&s, "999999".into()).is_err());
}

// ---------- lockout ----------

#[test]
fn every_secret_check_counts_and_is_blocked_when_locked() {
    let (_d, s, a, rk) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    assert!(unlock_impl(&s, st(&a), "bad".into(), None).is_err());
    assert!(unlock_recovery_impl(&s, st(&a), "BAD".into(), "x".into(), None).is_err());
    assert!(verify_master_impl(&s, "bad".into(), None).is_err());
    assert!(change_password_impl(&s, "bad".into(), None, "x".into(), None).is_err());
    assert!(regenerate_recovery_impl(&s, "bad".into(), None).is_err());
    assert_eq!(s.lockout().failures, 5);
    for _ in 5..security::MAX_FAILURES {
        assert!(verify_master_impl(&s, "bad".into(), None).is_err());
    }
    // lockout wiped the session; put a live one back to prove each path checks the lockout itself
    let b = std::fs::read(&a).unwrap();
    let (h, dek, _) = vault::open_with_password(&b, "pw-a", None).unwrap();
    assert!(lk(&s.session).dek.is_none());
    {
        let mut g = lk(&s.session);
        (g.header, g.dek, g.unlocked) = (Some(h), Some(dek), true);
    }
    let locked = |r: R<()>| assert!(r.unwrap_err().starts_with("LOCKED:"));
    locked(unlock_impl(&s, st(&a), "pw-a".into(), None).map(|_| ()));
    locked(unlock_recovery_impl(&s, st(&a), rk, "x".into(), None).map(|_| ()));
    locked(verify_master_impl(&s, "pw-a".into(), None).map(|_| ()));
    locked(change_password_impl(&s, "pw-a".into(), None, "x".into(), None));
    locked(regenerate_recovery_impl(&s, "pw-a".into(), None).map(|_| ()));
    locked(quick_unlock_pin_impl(&s, PIN.into()).map(|_| ()));
    assert_eq!(std::fs::read(&a).unwrap(), b);
}

/// Opening a vault of your own must not hand out fresh guesses against somebody else's.
#[test]
fn unlocking_another_vault_does_not_reset_the_lockout_counter() {
    let (d, s, a, _) = setup();
    let (mine, _) = make_vault(d.path(), "mine.vault", "mine", "{}");
    let mut guesses = 0;
    'out: for _ in 0..4 {
        for _ in 0..10 {
            match unlock_impl(&s, st(&a), "guess".into(), None) {
                Err(e) if e.starts_with("LOCKED:") => break 'out,
                _ => guesses += 1,
            }
        }
        let _ = unlock_impl(&s, st(&mine), "typo".into(), None);
        if unlock_impl(&s, st(&mine), "mine".into(), None).is_err() {
            break;
        }
    }
    assert!(guesses < security::MAX_FAILURES, "{guesses} free guesses");
}

#[test]
fn parallel_pin_guesses_stop_at_the_limit() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, format!(r#"{{"settings":{{"pinHash":"{}"}}}}"#, crypto::hash_pin(PIN).unwrap())).unwrap();
    lock_impl(&s, false);
    let s = Arc::new(s);
    let hs: Vec<_> = (0..40)
        .map(|i| {
            let s = s.clone();
            std::thread::spawn(move || quick_unlock_pin_impl(&s, format!("{i:04}")).err().unwrap())
        })
        .collect();
    let errs: Vec<String> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(errs.iter().filter(|e| e.starts_with("Wrong PIN")).count() as u32, security::MAX_FAILURES - 1);
    assert!(quick_unlock_pin_impl(&s, PIN.into()).err().unwrap().starts_with("LOCKED:"));
    assert!(lk(&s.session).dek.is_none());
}

// ---------- path guards ----------

#[cfg(windows)]
#[test]
fn write_target_refuses_every_alias_of_a_protected_path() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap().to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let data = d.path().join("app data long name");
    std::fs::create_dir_all(&data).unwrap();
    let v = d.path().join("personal long name.vault");
    std::fs::write(&v, b"v").unwrap();
    let prot = vec![data.clone(), vault::backup_dir(&v), v.clone()];
    let junction = d.path().join("jump");
    assert!(std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&junction).arg(&data).output().unwrap().status.success());
    let link = d.path().join("hard.txt");
    std::fs::hard_link(&v, &link).unwrap();
    let mut bad = vec![
        format!(r"{root}\app data long name::$INDEX_ALLOCATION\security.json"),
        format!(r"{root}\app data long name:$I30:$INDEX_ALLOCATION\security.json"),
        format!(r"{root}\app data long name.\security.json"),
        format!(r"{root}\app data long name \security.json"),
        format!(r"\\?\{root}\app data long name\security.json"),
        format!(r"\\.\{root}\app data long name\security.json"),
        format!(r"{root}\personal long name.vault::$DATA"),
        st(&junction.join("security.json")),
        st(&link),
    ];
    for short in [r"APPDAT~1\security.json", "PERSON~1.VAU"] {
        bad.push(format!(r"{root}\{short}"));
    }
    let (drive, rest) = root.split_at(1);
    let unc = format!(r"\\localhost\{drive}${}", &rest[1..]);
    if Path::new(&unc).exists() {
        bad.push(format!(r"{unc}\app data long name\security.json"));
        bad.push(format!(r"{unc}\personal long name.vault"));
    } else {
        eprintln!("admin share not reachable, UNC alias not exercised");
    }
    let mut leaked = vec![];
    for b in &bad {
        // an 8.3 spelling that does not resolve on this volume names an unrelated new file
        if b.contains('~') && !Path::new(b).exists() && !Path::new(b).parent().unwrap().to_string_lossy().contains('~') {
            continue;
        }
        if let Ok(t) = checked_write_target(b, &prot) {
            leaked.push(format!("{b} -> {}", t.display()));
        }
    }
    assert!(leaked.is_empty(), "aliases accepted: {leaked:#?}");
}

#[cfg(windows)]
#[test]
fn write_target_refuses_device_names() {
    let d = tempfile::tempdir().unwrap();
    for n in ["NUL", "nul.txt", "CON.csv", "aux", "COM1.json", "lpt9", "PRN .txt"] {
        assert!(checked_write_target(&st(&d.path().join(n)), &[]).is_err(), "{n}");
    }
    for n in ["console.txt", "com.csv", "nullable", "COM10.txt"] {
        assert!(checked_write_target(&st(&d.path().join(n)), &[]).is_ok(), "{n}");
    }
}

// ---------- config ----------

#[test]
fn config_file_always_matches_memory_after_parallel_updates() {
    let d = tempfile::tempdir().unwrap();
    let s = Arc::new(state(d.path()));
    for round in 0..20 {
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let s = s.clone();
                std::thread::spawn(move || s.remember_vault(Path::new(&format!("C:/v/{round}-{i}{}.vault", "x".repeat(i * 300)))))
            })
            .collect();
        hs.into_iter().for_each(|h| h.join().unwrap());
        let disk: Value = serde_json::from_slice(&std::fs::read(s.data_dir.join("config.json")).unwrap()).expect("config.json is damaged");
        assert_eq!(disk, *lk(&s.config), "stale config on disk");
    }
}

// ---------- hostile vault files ----------

/// Seeded mutations of a real vault (bit flips, splices, deletes, duplicated ranges, length
/// edits). Nothing may panic, and anything that still opens must return the exact original.
#[test]
fn mutated_vaults_never_panic_or_return_wrong_data() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let kdf = KdfParams { m: 8, t: 1, p: 1 };
    let nv = vault::create("pw", None, kdf).unwrap();
    let good = vault::encode(&nv.header, &nv.dek, b"original payload").unwrap();
    let mut rng = StdRng::seed_from_u64(0xBAD5EED);
    for _ in 0..6000 {
        let mut b = good.clone();
        for _ in 0..rng.gen_range(1..4) {
            let (i, n) = (rng.gen_range(0..b.len()), rng.gen_range(1..24));
            let j = (i + n).min(b.len());
            match rng.gen_range(0..6) {
                0 => b[i] ^= 1 << rng.gen_range(0..8),
                1 => b[i] = rng.gen(),
                2 => drop(b.drain(i..j)),
                3 => {
                    let part = b[i..j].to_vec();
                    b.splice(i..i, part);
                }
                4 if b.len() > 12 => b[8..12].copy_from_slice(&rng.gen_range(0u32..2000).to_le_bytes()),
                _ => b[i] = b"0123456789{}[]\",:"[rng.gen_range(0..17)],
            }
            if b.is_empty() {
                break;
            }
        }
        // a digit typed into "m" could ask for a huge (but allowed) memory cost: skip the slow ones
        if vault::read_header(&b).map(|h| h.kdf.m > 4096 || h.kdf.t > 8).unwrap_or(false) {
            assert!(vault::decrypt_with_dek(&b, &nv.dek).is_err());
            continue;
        }
        for pt in [
            vault::open_with_password(&b, "pw", None).map(|x| x.2),
            vault::open_with_recovery(&b, &nv.recovery_key).map(|x| x.2),
            vault::decrypt_with_dek(&b, &nv.dek).map(|x| x.1),
        ]
        .into_iter()
        .flatten()
        {
            assert_eq!(b, good);
            assert_eq!(&pt[..], b"original payload");
        }
    }
}

/// An attacker who can write the file but knows no secret cannot weaken it: reordering,
/// duplicating or adding slots, or lowering the KDF cost, always stops the file opening.
#[test]
fn slot_and_kdf_tampering_is_always_rejected() {
    let nv = vault::create("pw", None, KdfParams::TEST).unwrap();
    let evil = vault::create("evil", None, KdfParams::TEST).unwrap();
    let good = vault::encode(&nv.header, &nv.dek, b"data").unwrap();
    let (_, aad, _, _) = vault::parse(&good).unwrap();
    let body = good[aad.len()..].to_vec();
    let h = &nv.header;
    let slots = [
        vec![h.slots[1].clone(), h.slots[0].clone()],
        vec![h.slots[0].clone(), h.slots[0].clone(), h.slots[1].clone()],
        vec![evil.header.slots[0].clone(), h.slots[0].clone(), h.slots[1].clone()],
        vec![h.slots[0].clone(), h.slots[1].clone(), evil.header.slots[0].clone()],
        vec![h.slots[0].clone()],
        vec![],
    ];
    let mut headers: Vec<Header> = slots.into_iter().map(|s| Header { slots: s, ..h.clone() }).collect();
    headers.push(Header { kdf: KdfParams { m: 8, t: 1, p: 1 }, ..h.clone() });
    headers.push(Header { created: h.created + 1, ..h.clone() });
    headers.push(Header { keyfile: true, ..h.clone() });
    for h in headers {
        let j = serde_json::to_vec(&h).unwrap();
        let mut b = vault::MAGIC.to_vec();
        b.extend_from_slice(&(j.len() as u32).to_le_bytes());
        b.extend_from_slice(&j);
        b.extend_from_slice(&body);
        for pw in ["pw", "evil"] {
            assert!(vault::open_with_password(&b, pw, Some(b"k")).is_err());
        }
        assert!(vault::open_with_recovery(&b, &nv.recovery_key).is_err());
        assert!(vault::open_with_recovery(&b, &evil.recovery_key).is_err());
        assert!(vault::decrypt_with_dek(&b, &nv.dek).is_err());
    }
}

// ---------- second round ----------

/// Backups are best effort: a blocked backup folder or a missing second-copy drive must not
/// stop the vault itself from being saved.
#[test]
fn save_works_when_both_backup_folders_are_unusable() {
    let (d, s, a, _) = setup();
    std::fs::write(vault::backup_dir(&a), b"a file where the folder should be").unwrap();
    let blocked = d.path().join("blocked");
    std::fs::write(&blocked, b"").unwrap();
    lk(&s.config)["backupFolder"] = json!(st(&blocked));
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    let warning = save_impl(&s, r#"{"n":1}"#.into()).unwrap().expect("the user must be told");
    assert!(warning.contains("automatic backup") && warning.contains("blocked"), "{warning}");
    assert_eq!(contents(&a, "pw-a"), r#"{"n":1}"#);
    // both folders usable again: the warning goes away by itself
    std::fs::remove_file(vault::backup_dir(&a)).unwrap();
    std::fs::remove_file(&blocked).unwrap();
    assert_eq!(save_impl(&s, r#"{"n":2}"#.into()).unwrap(), None);
}

fn vaults_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    v.sort();
    v
}

/// After a password change every backup opens with the new password only, with its own old
/// contents, including copies on a drive that was unplugged during the change.
#[test]
fn old_backups_follow_a_password_change() {
    let (d, s, a, rk) = setup();
    let (usb, away) = (d.path().join("usb"), d.path().join("usb-away"));
    lk(&s.config)["backupFolder"] = json!(st(&usb));
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 0..3 {
        assert_eq!(save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap(), None);
    }
    std::thread::sleep(Duration::from_millis(1100)); // vaults are told apart by creation second
    // a different vault with the same name shares the USB folder and must not be touched
    std::fs::create_dir(d.path().join("other")).unwrap();
    let (b, _) = make_vault(&d.path().join("other"), "a.vault", "pw-b", r#"{"who":"b"}"#);
    let foreign = usb.join("a-20200101-000000-0000.vault");
    std::fs::copy(&b, &foreign).unwrap();
    let foreign_bytes = std::fs::read(&foreign).unwrap();

    std::fs::rename(&usb, &away).unwrap();
    std::fs::write(&usb, b"").unwrap(); // unplugged: the folder cannot be created
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    let opens = |p: &Path, pw: &str| vault::open_with_password(&std::fs::read(p).unwrap(), pw, None).is_ok();
    let local = vaults_in(&vault::backup_dir(&a));
    assert_eq!(local.len(), 3);
    assert!(local.iter().all(|p| opens(p, "pw-2") && !opens(p, "pw-a")));
    assert_eq!(local.iter().map(|p| contents(p, "pw-2")).collect::<Vec<_>>(), [r#"{"n":0}"#, r#"{"n":1}"#, r#"{"n":2}"#]);
    assert!(save_impl(&s, r#"{"n":3}"#.into()).unwrap().is_some());

    std::fs::remove_file(&usb).unwrap();
    std::fs::rename(&away, &usb).unwrap();
    assert_eq!(save_impl(&s, r#"{"n":4}"#.into()).unwrap(), None);
    let ours: Vec<_> = vaults_in(&usb).into_iter().filter(|p| *p != foreign).collect();
    assert_eq!(ours.len(), 3);
    assert!(ours.iter().all(|p| opens(p, "pw-2") && !opens(p, "pw-a")));
    assert_eq!(std::fs::read(&foreign).unwrap(), foreign_bytes);
    // the recovery key still opens them
    assert!(vault::open_with_recovery(&std::fs::read(&ours[0]).unwrap(), &rk).is_ok());
}

#[cfg(windows)]
#[test]
fn a_backup_that_cannot_be_rekeyed_is_reported() {
    use std::os::windows::fs::OpenOptionsExt;
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 0..2 {
        save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap();
    }
    let old = vaults_in(&vault::backup_dir(&a))[0].clone();
    let hold = std::fs::OpenOptions::new().read(true).share_mode(1).open(&old).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    let (h, dek) = {
        let g = lk(&s.session);
        (g.header.clone().unwrap(), g.dek.clone().unwrap())
    };
    assert_eq!(vault::rekey_backups(&a, &vault::backup_dir(&a), &h, &dek, None), 1);
    drop(hold);
    assert_eq!(save_impl(&s, r#"{"n":9}"#.into()).unwrap(), None);
    assert!(vaults_in(&vault::backup_dir(&a)).iter().all(|p| vault::open_with_password(&std::fs::read(p).unwrap(), "pw-2", None).is_ok()));
}

/// A new recovery key counts only once the user confirms having saved it.
#[test]
fn new_recovery_key_takes_effect_only_when_confirmed() {
    let (_d, s, a, rk) = setup();
    let opens = |k: &str| vault::open_with_recovery(&std::fs::read(&a).unwrap(), k).is_ok();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    let unseen = regenerate_recovery_impl(&s, "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":1}"#.into()).unwrap();
    assert!(opens(&rk) && !opens(&unseen));
    let k = regenerate_recovery_impl(&s, "pw-a".into(), None).unwrap();
    assert!(confirm_recovery_impl(&s, unseen.clone()).is_err(), "superseded key");
    confirm_recovery_impl(&s, k.clone()).unwrap();
    assert!(opens(&k) && !opens(&rk) && !opens(&unseen));
    assert_eq!(contents(&a, "pw-a"), r#"{"n":1}"#);
    assert!(confirm_recovery_impl(&s, k.clone()).is_err(), "only once");
    // locking forgets an unconfirmed key
    let late = regenerate_recovery_impl(&s, "pw-a".into(), None).unwrap();
    lock_impl(&s, true);
    assert!(confirm_recovery_impl(&s, late.clone()).is_err());
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    assert!(confirm_recovery_impl(&s, late).is_err());
    assert!(opens(&k));
}

/// A sync client or virus scanner holds the vault open: the save fails, nothing is lost or left
/// behind, and the next save works.
#[cfg(windows)]
#[test]
fn save_while_the_file_is_held_open_fails_cleanly_then_recovers() {
    use std::os::windows::fs::OpenOptionsExt;
    let (d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(&a).unwrap();
    assert!(save_impl(&s, r#"{"n":1}"#.into()).is_err());
    assert!(unlock_impl(&s, st(&a), "pw-a".into(), None).is_err());
    drop(hold);
    assert_eq!(contents(&a, "pw-a"), r#"{"who":"a"}"#);
    save_impl(&s, r#"{"n":2}"#.into()).unwrap();
    assert_eq!(contents(&a, "pw-a"), r#"{"n":2}"#);
    assert!(!std::fs::read_dir(d.path()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains(".tmp")));
}

#[test]
fn read_cap_is_exact() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("f");
    for (n, ok) in [(0, true), (99, true), (100, true), (101, false), (5000, false)] {
        std::fs::write(&p, vec![b'x'; n]).unwrap();
        assert_eq!(read_capped(&st(&p), 100, "file").map(|b| b.len()).ok(), ok.then_some(n));
    }
    assert!(read_capped(&st(d.path()), 100, "file").is_err());
    assert!(read_capped("", 100, "file").is_err());
}

/// Lockout files written by earlier versions have no per-vault counts and must keep working.
#[test]
fn lockout_file_from_an_older_version_is_honoured() {
    let (d, s, a, _) = setup();
    std::fs::create_dir_all(d.path().join("data")).unwrap();
    std::fs::write(security::file(&s.data_dir), br#"{"failures":14,"lockedUntil":null,"failedSinceSuccess":14}"#).unwrap();
    let u = unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    assert_eq!(u.failed_since_success, 14);
    assert_eq!(s.lockout(), security::Lockout::default());
    std::fs::write(security::file(&s.data_dir), br#"{"failures":14,"lockedUntil":null,"failedSinceSuccess":14}"#).unwrap();
    assert!(unlock_impl(&s, st(&a), "bad".into(), None).err().unwrap().starts_with("LOCKED:"));
}

/// Failures spread over many vaults: each success forgives only its own, the count reported to
/// the user is per vault, and the state still fits in the registry copy.
#[cfg(windows)]
#[test]
fn failures_are_attributed_per_vault_and_survive_in_the_registry() {
    let d = tempfile::tempdir().unwrap();
    let name = format!("test-{}", security::mirror_name(d.path()));
    let new = || security::Tracker::with_mirror(d.path(), Some(name.clone()));
    let (now, i) = (1000, Instant::now());
    let mut t = new();
    for k in 0..14 {
        assert!(!t.fail_for(now, i, &security::target_key(&d.path().join(format!("{k}.vault")))));
    }
    let key = |k: i32| security::target_key(&d.path().join(format!("{k}.vault")));
    std::fs::remove_file(security::file(d.path())).unwrap();
    let mut t = new(); // restart with only the registry copy left
    let l = t.current(now, i);
    let (n, own) = (l.failures, l.failed_for(&key(3)));
    t.succeed_for(&key(3));
    let after = new().current(now, i);
    platform::mirror_delete(&name);
    assert_eq!((n, own), (14, 1));
    assert_eq!((after.failures, after.failed_since_success, after.failed_for(&key(3))), (13, 13, 0));
}

/// Pins the on-disk layout: changing any of this would lock people out of existing vaults.
#[test]
fn format_v1_layout_is_unchanged() {
    let nv = vault::create("pw", None, KdfParams::TEST).unwrap();
    let b = vault::encode(&nv.header, &nv.dek, b"{}").unwrap();
    assert_eq!(&b[..8], b"LVAULT01");
    let n = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    let h: Value = serde_json::from_slice(&b[12..12 + n]).unwrap();
    let mut keys: Vec<_> = h.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["created", "format", "kdf", "keyfile", "slots"]);
    assert_eq!(h["slots"][0]["kind"], "password");
    assert_eq!(h["slots"][1]["kind"], "recovery");
    assert_eq!(b.len(), 12 + n + 12 + 2 + 16);
}

// ---------- third round ----------

/// Settings tells the user to restore a backup by opening it where it is. From then on it is a
/// vault in use: saving the original vault must not rotate it away together with the new entries.
#[test]
fn a_backup_opened_as_a_vault_is_never_rotated_away() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":0}"#.into()).unwrap();
    let restored = vaults_in(&vault::backup_dir(&a))[0].clone();
    unlock_impl(&s, st(&restored), "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":"new entries"}"#.into()).unwrap();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 1..8 {
        save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap();
    }
    assert!(restored.exists(), "the restored vault was deleted");
    assert_eq!(contents(&restored, "pw-a"), r#"{"n":"new entries"}"#);
    let plain = vaults_in(&vault::backup_dir(&a)).into_iter().filter(|p| p.is_file() && *p != restored).count();
    assert_eq!(plain, 3, "ordinary rotation goes on");
}

/// The second folder may be one where the user keeps copies of their own ("a-20200101-x.vault").
#[test]
fn copies_named_by_the_user_are_not_rotated_away() {
    let (d, s, a, _) = setup();
    let mine = d.path().join("a-20200101-before the trip.vault");
    std::fs::copy(&a, &mine).unwrap();
    lk(&s.config)["backupFolder"] = json!(st(d.path()));
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 0..6 {
        assert_eq!(save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap(), None);
    }
    assert!(mine.exists(), "the user's own copy was deleted");
}

/// One old backup held open by a virus scanner must not stop the new backup from being made.
#[cfg(windows)]
#[test]
fn one_unreadable_old_backup_does_not_block_new_ones() {
    use std::os::windows::fs::OpenOptionsExt;
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":1}"#.into()).unwrap();
    save_impl(&s, r#"{"n":2}"#.into()).unwrap();
    let dir = vault::backup_dir(&a);
    let old = vaults_in(&dir)[1].clone();
    let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(&old).unwrap();
    vault::backup_before_write(&a, &dir, 5).unwrap();
    drop(hold);
    assert_eq!(vaults_in(&dir).len(), 3);
}

/// The vault file vanished: saving brings it back, and there is nothing to warn about.
#[test]
fn a_missing_vault_file_is_not_reported_as_a_backup_problem() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":1}"#.into()).unwrap();
    std::fs::remove_file(&a).unwrap();
    assert_eq!(save_impl(&s, r#"{"n":2}"#.into()).unwrap(), None);
}

/// Windows ignores case in names, so a vault renamed "a" -> "A" keeps its backups folder.
#[cfg(windows)]
#[test]
fn backups_follow_a_change_of_case_in_the_file_name() {
    let (d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 0..3 {
        save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap();
    }
    let up = d.path().join("A.vault");
    std::fs::rename(&a, &up).unwrap();
    unlock_impl(&s, st(&up), "pw-a".into(), None).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    save_impl(&s, r#"{"n":"last"}"#.into()).unwrap();
    let all = vaults_in(&vault::backup_dir(&up));
    assert_eq!(all.len(), 3);
    let mut have: Vec<_> = all.iter().map(|p| vault::open_with_password(&std::fs::read(p).unwrap(), "pw-2", None).map(|x| String::from_utf8(x.2.to_vec()).unwrap()).unwrap_or("old password".into())).collect();
    have.sort();
    assert_eq!(have, [r#"{"n":1}"#, r#"{"n":2}"#, r#"{"n":2}"#]);
}

/// Another vault's backups in a shared folder are recognised from the header alone; reading all
/// of them in full on every save would be very slow on a USB drive.
#[test]
fn rekey_skips_other_vaults_by_header() {
    let d = tempfile::tempdir().unwrap();
    let nv = vault::create("pw", None, KdfParams::TEST).unwrap();
    let other = Header { created: nv.header.created + 1, ..nv.header.clone() };
    let p = d.path().join("a-20200101-000000-0000.vault");
    // sealed with our key only so that being read in full shows up as a rewrite
    vault::write_atomic(&p, &other, &nv.dek, b"{}").unwrap();
    let before = std::fs::read(&p).unwrap();
    assert_eq!(vault::rekey_backups(&d.path().join("a.vault"), d.path(), &nv.header, &nv.dek, None), 0);
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

/// A sync client puts an older copy of the file back while the new recovery key is being written
/// down. Confirming the key must not bring the replaced password back.
#[test]
fn confirming_a_recovery_key_never_revives_an_old_password() {
    let (_d, s, a, _) = setup();
    let old = std::fs::read(&a).unwrap();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    let k = regenerate_recovery_impl(&s, "pw-2".into(), None).unwrap();
    std::fs::write(&a, &old).unwrap();
    confirm_recovery_impl(&s, k.clone()).unwrap();
    save_impl(&s, r#"{"n":1}"#.into()).unwrap();
    let b = std::fs::read(&a).unwrap();
    assert!(vault::open_with_password(&b, "pw-a", None).is_err(), "old password is back");
    assert!(vault::open_with_password(&b, "pw-2", None).is_ok());
    assert!(vault::open_with_recovery(&b, &k).is_ok());
}

/// Locking with a PIN while a slow save runs and unlocking again at once must show what that save
/// wrote, not the file from before it: the next save would silently undo the last change.
#[test]
fn quick_unlock_waits_for_a_running_save() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    let hash = crypto::hash_pin(PIN).unwrap();
    let data = |n: u32| format!(r#"{{"n":{n},"settings":{{"pinHash":"{hash}"}}}}"#);
    save_impl(&s, data(1)).unwrap();
    let (h, dek) = {
        let g = lk(&s.session);
        (g.header.clone().unwrap(), g.dek.clone().unwrap())
    };
    lock_impl(&s, false);
    let s = Arc::new(s);
    let io = lk(&s.io); // the save under way
    let t = {
        let s = s.clone();
        std::thread::spawn(move || quick_unlock_pin_impl(&s, PIN.into()).map(|u| u.data))
    };
    std::thread::sleep(Duration::from_millis(1500));
    write_vault(&s, &a, &h, &dek, data(2).as_bytes()).unwrap();
    drop(io);
    assert_eq!(t.join().unwrap().unwrap(), data(2));
}

/// A lockout file claiming "a lockout that ended long ago" must not wipe the counter kept in
/// memory and in the registry copy.
#[test]
fn a_forged_expired_lockout_does_not_reset_the_counter() {
    let (_d, s, a, _) = setup();
    let mut guesses = 0;
    for _ in 0..40 {
        match unlock_impl(&s, st(&a), "guess".into(), None) {
            Err(e) if e.starts_with("LOCKED:") => break,
            _ => guesses += 1,
        }
        std::fs::write(security::file(&s.data_dir), br#"{"failures":0,"lockedUntil":1,"failedSinceSuccess":0}"#).unwrap();
    }
    assert!(guesses < security::MAX_FAILURES, "{guesses} free guesses");
}

#[cfg(windows)]
#[test]
fn a_forged_expired_lockout_does_not_reset_the_registry_copy() {
    let d = tempfile::tempdir().unwrap();
    let name = format!("test-{}", security::mirror_name(d.path()));
    let new = || security::Tracker::with_mirror(d.path(), Some(name.clone()));
    let (now, i) = (1_000_000, Instant::now());
    let mut t = new();
    for _ in 0..10 {
        t.fail_for(now, i, "v");
    }
    std::fs::write(security::file(d.path()), br#"{"failures":0,"lockedUntil":1,"failedSinceSuccess":0}"#).unwrap();
    let left = new().current(now, i).failures; // restarted
    platform::mirror_delete(&name);
    assert_eq!(left, 10);
}

/// A restored backup with a master password of its own keeps it when the original vault is opened
/// and saved again; one that was only looked at still follows a password change like any backup.
#[test]
fn a_restored_backup_keeps_the_password_it_was_given() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    for i in 0..2 {
        save_impl(&s, format!(r#"{{"n":{i}}}"#)).unwrap();
    }
    let b = vaults_in(&vault::backup_dir(&a));
    let (restored, looked_at) = (b[0].clone(), b[1].clone());
    unlock_impl(&s, st(&looked_at), "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":"looked at"}"#.into()).unwrap();
    unlock_impl(&s, st(&restored), "pw-a".into(), None).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-own".into(), None).unwrap();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, r#"{"n":3}"#.into()).unwrap();
    change_password_impl(&s, "pw-a".into(), None, "pw-2".into(), None).unwrap();
    let opens = |p: &Path, pw: &str| vault::open_with_password(&std::fs::read(p).unwrap(), pw, None).is_ok();
    assert!(opens(&restored, "pw-own"), "its password was replaced");
    assert!(opens(&looked_at, "pw-2") && !opens(&looked_at, "pw-a"));
}

/// Wrong PINs before a quick unlock are reported like wrong passwords before an unlock.
#[test]
fn quick_unlock_reports_the_wrong_attempts_before_it() {
    let (_d, s, a, _) = setup();
    unlock_impl(&s, st(&a), "pw-a".into(), None).unwrap();
    save_impl(&s, format!(r#"{{"settings":{{"pinHash":"{}"}}}}"#, crypto::hash_pin(PIN).unwrap())).unwrap();
    lock_impl(&s, false);
    for _ in 0..2 {
        assert!(quick_unlock_pin_impl(&s, "0000".into()).is_err());
    }
    assert_eq!(quick_unlock_pin_impl(&s, PIN.into()).unwrap().failed_since_success, 2);
    lock_impl(&s, false);
    assert_eq!(quick_unlock_pin_impl(&s, PIN.into()).unwrap().failed_since_success, 0);
}

// ---------- round 4: backstop locking, exit, IPC limits, PIN, KDF, temp files ----------

fn unlocked(dir: &Path) -> (AppState, PathBuf) {
    let s = state(dir);
    let (p, _) = make_vault(dir, "v.vault", "pw-v", r#"{"settings":{"pinHash":"x"}}"#);
    unlock_impl(&s, st(&p), "pw-v".into(), None).unwrap();
    (s, p)
}

#[test]
fn backstop_locks_an_idle_unlocked_vault_only_after_the_grace_period() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    let t0 = lk(&s.session).last_active.unwrap();
    let mut ss = lk(&s.session);
    assert!(!ss.expire(t0 + Duration::from_secs(5 * 60 + BACKSTOP_GRACE_SECS - 1), 5, false, true));
    assert!(!ss.expire(t0 + Duration::from_secs(10 * 60 * 60), 0, false, true), "auto-lock off: no idle lock");
    assert!(ss.expire(t0 + Duration::from_secs(5 * 60 + BACKSTOP_GRACE_SECS + 1), 5, false, true));
    assert!(ss.dek.is_none() && !ss.unlocked && ss.path.is_some());
}

#[test]
fn touch_resets_the_backstop_timer_but_not_while_locked() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    let before = lk(&s.session).last_active.unwrap();
    std::thread::sleep(Duration::from_millis(20));
    touch_impl(&s);
    assert!(lk(&s.session).last_active.unwrap() > before);
    lock_impl(&s, false);
    let q = lk(&s.session).last_active;
    touch_impl(&s);
    assert_eq!(lk(&s.session).last_active, q, "a quick-locked vault must not be kept alive by the window");
}

#[test]
fn quick_lock_expires_after_auto_lock_time_and_never_lasts_past_the_cap() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    lock_impl(&s, false);
    let mut ss = lk(&s.session);
    assert!(ss.quick_allowed && ss.dek.is_some());
    let q = ss.quick_since.unwrap();
    assert!(!ss.expire(q + Duration::from_secs(4 * 60), 5, false, true));
    assert!(!ss.expire(q + Duration::from_secs(QUICK_MAX_SECS - 1), 0, false, true));
    assert!(ss.expire(q + Duration::from_secs(QUICK_MAX_SECS + 1), 0, false, true), "auto-lock off still has the cap");
    let (s2, _) = unlocked(&d.path().join("b").tap_mkdir());
    lock_impl(&s2, false);
    let mut s2s = lk(&s2.session);
    let q2 = s2s.quick_since.unwrap();
    assert!(s2s.expire(q2 + Duration::from_secs(5 * 60 + 1), 5, false, true));
    assert!(!s2s.quick_allowed || s2s.dek.is_none());
}

trait TapMkdir {
    fn tap_mkdir(self) -> Self;
}
impl TapMkdir for PathBuf {
    fn tap_mkdir(self) -> Self {
        std::fs::create_dir_all(&self).unwrap();
        self
    }
}

#[test]
fn resume_from_sleep_wipes_a_quick_locked_key_even_with_lock_on_sleep_off() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    lock_impl(&s, false);
    let now = Instant::now();
    assert!(lk(&s.session).expire(now, 0, true, false));
    // an unlocked vault with "lock on sleep" off is the user's choice and stays open
    let (s2, _) = unlocked(&d.path().join("b").tap_mkdir());
    assert!(!lk(&s2.session).expire(now, 0, true, false));
    assert!(lk(&s2.session).expire(now, 0, true, true));
}

#[test]
fn quit_asks_once_when_unsaved_then_exits_on_the_second_try() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    assert!(!should_ask_before_exit(&s), "nothing unsaved: quit at once");
    s.unsaved.store(true, Ordering::SeqCst);
    assert!(should_ask_before_exit(&s));
    assert!(!should_ask_before_exit(&s), "a frozen window must not block a second quit");
    // the window answered (kept editing): the next quit asks again
    s.exit_asked.store(false, Ordering::SeqCst);
    assert!(should_ask_before_exit(&s));
}

#[test]
fn file_commands_need_a_path_picked_in_a_dialog_and_use_it_once() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    let f = d.path().join("x.txt");
    assert!(s.take_pick(&st(&f), Pick::Save).is_err());
    s.remember_pick(&f, Pick::Save);
    assert!(s.was_picked(&st(&f), Pick::Save));
    assert!(s.take_pick(&st(&f), Pick::Save).is_ok());
    assert!(s.take_pick(&st(&f), Pick::Save).is_err(), "one pick, one use");
    for i in 0..40 {
        s.remember_pick(&d.path().join(format!("{i}")), Pick::Save);
    }
    assert!(lk(&s.picked).len() <= 16);
}

#[test]
fn reading_and_writing_files_is_refused_while_locked() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    assert!(s.require_unlocked().is_err());
    let (s2, _) = unlocked(&d.path().join("b").tap_mkdir());
    assert!(s2.require_unlocked().is_ok());
    lock_impl(&s2, false);
    assert!(s2.require_unlocked().is_err(), "quick-locked counts as locked");
}

#[test]
fn locked_window_cannot_change_protective_settings() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    *lk(&s.config) = json!({ "captureProtection": true, "autoLockMinutes": 5, "theme": "dark" });
    set_config_impl(&s, json!({ "captureProtection": false, "autoLockMinutes": 0, "backupFolder": "\\\\evil\\share", "theme": "light", "keyfiles": {} })).unwrap();
    let c = lk(&s.config).clone();
    assert_eq!(c["captureProtection"], json!(true));
    assert_eq!(c["autoLockMinutes"], json!(5));
    assert!(c.get("backupFolder").is_none());
    assert_eq!(c["theme"], json!("light"), "harmless settings still save on the lock screen");
}

#[test]
fn backup_folder_must_be_local_and_chosen_in_the_dialog() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    for bad in ["\\\\attacker\\share", "//attacker/share", "\\\\?\\UNC\\x\\y", "\\\\.\\pipe\\x"] {
        assert!(set_config_impl(&s, json!({ "backupFolder": bad })).is_err(), "{bad}");
    }
    let folder = d.path().join("usb");
    assert!(set_config_impl(&s, json!({ "backupFolder": st(&folder) })).is_err(), "not picked");
    s.remember_pick(&folder, Pick::Folder);
    set_config_impl(&s, json!({ "backupFolder": st(&folder) })).unwrap();
    // unchanged or cleared is always fine
    set_config_impl(&s, json!({ "backupFolder": st(&folder), "theme": "x" })).unwrap();
    set_config_impl(&s, json!({ "backupFolder": "" })).unwrap();
}

#[test]
fn only_links_saved_in_the_vault_can_be_opened() {
    let pt = br#"{"entries":[{"fields":[{"kind":"url","value":"https://bank.example/login"},{"kind":"url","value":"shop.example"},{"kind":"url","value":"http://old.example"}]}]}"#;
    assert!(link_in_vault(pt, "https://bank.example/login"));
    assert!(link_in_vault(pt, "https://shop.example"), "scheme added by the window");
    assert!(link_in_vault(pt, "http://old.example"));
    assert!(!link_in_vault(pt, "https://evil.example/?d=secret"));
    assert!(!link_in_vault(pt, "https://bank.example"), "only whole saved values");
    assert!(!link_in_vault(pt, "file:///C:/Windows/system32/calc.exe"));
    assert!(!link_in_vault(br#"{"v":"javascript:alert(1)"}"#, "javascript:alert(1)"));
}

#[test]
fn open_link_refuses_when_locked() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    assert!(check_link(&s, "https://x.example").is_err());
}

#[test]
fn new_pins_need_six_digits() {
    for bad in ["1234", "12345", "abcdef", "1234567890123", ""] {
        assert!(check_new_pin(bad).is_err(), "{bad}");
    }
    assert!(check_new_pin("482193").is_ok());
    // a 4-digit PIN set before this rule still unlocks (verify is unchanged)
    let h = crypto::hash_pin(PIN).unwrap();
    assert!(crypto::verify_pin(PIN, &h));
}

#[test]
fn unlock_refuses_a_missing_vault_without_reading() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    assert!(unlock_impl(&s, st(&d.path().join("none.vault")), "x".into(), None).is_err());
    assert!(unlock_impl(&s, st(d.path()), "x".into(), None).is_err(), "a folder is not a vault");
}

#[test]
fn stale_temp_files_are_removed_on_unlock_fresh_and_foreign_ones_kept() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    let (p, _) = make_vault(d.path(), "v.vault", "pw-v", "{}");
    let bdir = vault::backup_dir(&p);
    std::fs::create_dir_all(&bdir).unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(3 * 60 * 60);
    let mk = |path: PathBuf, aged: bool| {
        std::fs::write(&path, b"x").unwrap();
        if aged {
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
        }
        path
    };
    let stale_main = mk(d.path().join(".v.vault.tmp-abcd1234"), true);
    let stale_backup = mk(bdir.join("v-20250101-000000-abcd.tmp"), true);
    let fresh = mk(d.path().join(".v.vault.tmp-ffff0000"), false);
    let other = mk(d.path().join("notes.tmp"), true);
    let other_vault = mk(bdir.join("w-20250101-000000-abcd.tmp"), true);
    unlock_impl(&s, st(&p), "pw-v".into(), None).unwrap();
    assert!(!stale_main.exists() && !stale_backup.exists());
    assert!(fresh.exists(), "a write may be under way");
    assert!(other.exists() && other_vault.exists(), "never files this vault did not make");
}

#[test]
fn stale_temp_sweep_spares_user_files_in_backup_folder() {
    // backup folder may be any folder (Documents); only "<stem>-<stamp>.tmp" is ours
    let d = tempfile::tempdir().unwrap();
    let extra = d.path().join("docs");
    std::fs::create_dir_all(&extra).unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(3 * 60 * 60);
    let mk = |path: PathBuf| {
        std::fs::write(&path, b"x").unwrap();
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
        path
    };
    let mine = mk(extra.join("my-report.tmp"));
    let ours = mk(extra.join("my-20250101-000000-abcd.tmp"));
    vault::clean_stale_temps(&d.path().join("my.vault"), Some(&extra));
    assert!(mine.exists(), "user's own file deleted");
    assert!(!ours.exists(), "our stale temp kept");
}

#[test]
fn open_link_cannot_leak_a_password_as_a_host_name() {
    // "https://" + any stored string used to pass, so a hostile window could send a password
    // out as a DNS lookup by opening https://<password>
    let pt = br#"{"entries":[{"fields":[{"kind":"password","value":"hunter2.example"},{"kind":"text","value":"https://user-notes.example"},{"kind":"url","value":"shop.example"}],"notes":"x","history":[{"fields":[{"kind":"url","value":"old.example"}]}]}]}"#;
    assert!(!link_in_vault(pt, "https://hunter2.example"));
    assert!(!link_in_vault(pt, "https://user-notes.example"), "only web address fields");
    assert!(link_in_vault(pt, "https://shop.example"));
    assert!(link_in_vault(pt, "https://old.example"));
    assert!(!link_in_vault(br#"{"kind":"url","value":"https://a.example"}"#.as_slice(), "https://a.example/"));
}

#[test]
fn a_file_picked_to_read_cannot_be_written_and_the_reverse() {
    // e.g. the key file picked on the lock screen must not become writable after unlock
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    let kf = d.path().join("my.key");
    s.remember_pick(&kf, Pick::Open);
    assert!(s.take_pick(&st(&kf), Pick::Save).is_err());
    assert!(!s.was_picked(&st(&kf), Pick::Folder));
    let out = d.path().join("out.csv");
    s.remember_pick(&out, Pick::Save);
    assert!(s.take_pick(&st(&out), Pick::Open).is_err());
    assert!(s.take_pick(&st(&kf), Pick::Open).is_ok());
}

#[test]
fn backstop_survives_a_huge_auto_lock_setting() {
    // a panic here would kill the watcher thread and with it every later backstop lock
    let mut s = Session { dek: Some(zeroize::Zeroizing::new([1u8; 32])), unlocked: true, last_active: Some(Instant::now()), ..Default::default() };
    assert!(!s.expire(Instant::now(), u64::MAX / 60, false, false));
    assert!(!s.expire(Instant::now(), u64::MAX, false, false));
}

// ---------- round 4b: fixes from the second security review ----------

#[test]
fn save_picks_refuse_programs_scripts_and_shortcuts() {
    for bad in ["a.exe", "update.CMD", "x.bat", "run.ps1", "s.vbs", "l.lnk", "w.url", "h.hta", "x.cmd.", "x.cmd  ", "m.msi", "r.reg"] {
        assert!(runnable(Path::new(bad)), "{bad}");
    }
    for ok in ["export.csv", "vault.json", "backup.vault", "vault.key", "photo.png", "notes", "x.cmd.txt"] {
        assert!(!runnable(Path::new(ok)), "{ok}");
    }
}

#[test]
fn locking_forgets_every_pick() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    let f = d.path().join("in.csv");
    s.remember_pick(&f, Pick::Open);
    lock_impl(&s, false);
    unlock_impl(&s, st(&d.path().join("v.vault")), "pw-v".into(), None).unwrap();
    assert!(s.take_pick(&st(&f), Pick::Open).is_err());
}

#[test]
fn network_and_device_paths_are_refused_for_vaults_and_key_files() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    for p in ["\\\\attacker\\s\\x.vault", "//attacker/s/x.vault", "\\\\?\\UNC\\a\\b.vault", "\\\\.\\pipe\\x"] {
        assert!(!vault_exists(p.into()), "{p}");
        assert!(unlock_impl(&s, p.into(), "x".into(), None).err().unwrap().contains("network"), "{p}");
        assert!(create_vault_impl(&s, p.into(), "x".into(), None, "{}".into()).unwrap_err().contains("network"), "{p}");
        assert!(unlock_recovery_impl(&s, p.into(), "k".into(), "n".into(), None).err().unwrap().contains("network"), "{p}");
        assert!(read_keyfile(&Some(p.into())).is_err(), "{p}");
    }
}

#[test]
fn network_vault_paths_never_enter_the_config() {
    let d = tempfile::tempdir().unwrap();
    let s = state(d.path());
    *lk(&s.config) = json!({ "lastVault": "C:\\v\\a.vault" });
    set_config_impl(&s, json!({ "lastVault": "\\\\evil\\s\\a.vault", "recentVaults": ["C:\\v\\a.vault", "\\\\evil\\s\\b.vault", "//evil/c"] })).unwrap();
    let c = lk(&s.config).clone();
    assert_eq!(c["lastVault"], json!("C:\\v\\a.vault"));
    assert_eq!(c["recentVaults"], json!(["C:\\v\\a.vault"]));
}

#[test]
fn an_old_network_backup_folder_receives_nothing() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    lk(&s.config)["backupFolder"] = json!("\\\\127.0.0.1\\nonexistent-share-for-test");
    // must not try the share at all (no warning about it either)
    assert_eq!(save_impl(&s, r#"{"n":1}"#.into()).unwrap(), None);
}

#[test]
fn quick_unlock_refuses_an_expired_key_even_without_the_watcher() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = unlocked(d.path());
    lock_impl(&s, false);
    lk(&s.session).quick_since = Some(Instant::now() - Duration::from_secs(QUICK_MAX_SECS + 5));
    let mut t = lk(&s.tracker);
    assert!(quick_ready(&s, &mut t).is_err());
    drop(t);
    assert!(lk(&s.session).dek.is_none(), "the key is wiped, not just refused");
}
