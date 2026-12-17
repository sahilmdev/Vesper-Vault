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
    let _ = regenerate_recovery_impl(&s, "pw-a".into(), None);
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
    save_impl(&s, r#"{"n":1}"#.into()).unwrap();
    assert_eq!(contents(&a, "pw-a"), r#"{"n":1}"#);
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
