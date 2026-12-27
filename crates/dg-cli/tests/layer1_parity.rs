//! End-to-end Layer 1 parity & Schema v1 compatibility / restore-mode tests.
//!
//! Zero `tempfile` crate and zero `std::fs::remove_*` — all test fixtures live in an isolated
//! temp dir that is trashed via the binary under test using an isolated `SAFE_TRASH_STATE_DIR`.

#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs as unix_fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;

use sha2::{Digest, Sha256};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_delete-guard")
}

fn make_temp_root(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dg-rs-l1-{label}-{}-{}",
        std::process::id(),
        dg_macos_fs::random_hex(4)
    ));
    fs::create_dir_all(&dir).expect("mkdir temp root");
    dir
}

fn run_bin(args: &[&str], state_dir: &Path, cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).env("SAFE_TRASH_STATE_DIR", state_dir);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    cmd.output().expect("spawn delete-guard")
}

fn trash_temp(root: &Path) {
    let clean_state = std::env::temp_dir().join(format!(
        "dg-rs-clean-{}-{}",
        std::process::id(),
        dg_macos_fs::random_hex(3)
    ));
    let _ = fs::create_dir_all(&clean_state);
    let _ = Command::new(bin())
        .args(["trash", "--", &root.to_string_lossy()])
        .env("SAFE_TRASH_STATE_DIR", &clean_state)
        .output();
}

#[test]
fn argv0_multicall_and_flags() {
    let root = make_temp_root("argv0");
    let st_link = root.join("safe-trash");
    let sr_link = root.join("safe-restore");
    unix_fs::symlink(bin(), &st_link).unwrap();
    unix_fs::symlink(bin(), &sr_link).unwrap();

    let o1 = Command::new(&st_link).arg("--version").output().unwrap();
    assert!(o1.status.success());
    assert!(String::from_utf8_lossy(&o1.stdout).contains("safe-trash 2.1.0"));

    let o2 = Command::new(&sr_link).arg("--version").output().unwrap();
    assert!(o2.status.success());
    assert!(String::from_utf8_lossy(&o2.stdout).contains("safe-restore 2.1.0"));

    let o3 = Command::new(&st_link)
        .args(["-rf", "foo"])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&o3.stderr).contains("without -r/-f"));

    let o4 = Command::new(bin()).args(["hook", "cmd"]).output().unwrap();
    assert!(o4.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o4.stdout).unwrap();
    assert_eq!(v["decision"], "force_ask");

    trash_temp(&root);
}

#[test]
fn concurrent_collision_and_batch_roundtrip() {
    let root = make_temp_root("conc");
    let state = root.join("state");
    let work = root.join("work");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&work).unwrap();

    // 10 concurrent trash of same basename dup.txt
    let mut paths = Vec::new();
    for i in 0..10 {
        let sub = work.join(format!("c_{i}"));
        fs::create_dir_all(&sub).unwrap();
        let fp = sub.join("dup.txt");
        fs::write(&fp, format!("payload-{i}")).unwrap();
        paths.push((fp, format!("payload-{i}")));
    }

    let handles: Vec<_> = paths
        .iter()
        .map(|(fp, _)| {
            let fp = fp.clone();
            let state = state.clone();
            thread::spawn(move || {
                let out = run_bin(&["trash", "--", &fp.to_string_lossy()], &state, fp.parent());
                assert!(
                    out.status.success(),
                    "stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                );
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let journal = fs::read_to_string(state.join("journal.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = journal
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 10);
    let mut tps = std::collections::BTreeSet::new();
    for entry in &lines {
        tps.insert(entry["trash_path"].as_str().unwrap().to_string());
    }
    assert_eq!(tps.len(), 10, "expected 10 unique trash paths");

    for entry in &lines {
        let tid = entry["tx_id"].as_str().unwrap();
        let o = run_bin(&["restore", tid], &state, None);
        assert!(
            o.status.success(),
            "restore failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    for (fp, exp) in &paths {
        assert_eq!(fs::read_to_string(fp).unwrap(), *exp);
    }

    // Overlapping batch refusal moves nothing
    let parent = work.join("ov_parent");
    let child = parent.join("child.txt");
    fs::create_dir_all(&parent).unwrap();
    fs::write(&child, "keep").unwrap();
    let ov = run_bin(
        &[
            "trash",
            "--",
            &parent.to_string_lossy(),
            &child.to_string_lossy(),
        ],
        &state,
        Some(&work),
    );
    assert_eq!(ov.status.code(), Some(1));
    assert!(child.exists());

    // Batch roundtrip
    let f1 = work.join("b1.txt");
    let f2 = work.join("b2.txt");
    fs::write(&f1, "one").unwrap();
    fs::write(&f2, "two").unwrap();
    let bt = run_bin(
        &[
            "trash",
            "--json",
            "--",
            &f1.to_string_lossy(),
            &f2.to_string_lossy(),
        ],
        &state,
        Some(&work),
    );
    assert!(bt.status.success());
    let bval: serde_json::Value = serde_json::from_slice(&bt.stdout).unwrap();
    let bid = bval["batch_id"].as_str().unwrap();
    assert!(!f1.exists() && !f2.exists());
    let br = run_bin(&["restore", bid], &state, None);
    assert!(br.status.success());
    assert_eq!(fs::read_to_string(&f1).unwrap(), "one");
    assert_eq!(fs::read_to_string(&f2).unwrap(), "two");

    trash_temp(&root);
}

#[test]
fn floor_symlink_backup_tamper_prune_and_inaccessible() {
    let root = make_temp_root("sec");
    let state = root.join("state");
    let work = root.join("work");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&work).unwrap();

    // Protected floor refusals
    for p in ["/", "/etc", "/etc/hosts", "/tmp", "/private/tmp", "."] {
        let o = run_bin(&["trash", "--", p], &state, Some(&work));
        assert_eq!(o.status.code(), Some(1), "expected refusal for {p}");
    }

    // Symlink to /etc/hosts: only symlink is trashed & restored
    let sym = work.join("sym_hosts");
    unix_fs::symlink("/etc/hosts", &sym).unwrap();
    let o_tr = run_bin(
        &["trash", "--", &sym.to_string_lossy()],
        &state,
        Some(&work),
    );
    assert!(o_tr.status.success());
    assert!(Path::new("/etc/hosts").exists());
    assert!(dg_macos_fs::lstat_meta(&sym).is_err());
    let o_re = run_bin(&["restore", "--last"], &state, None);
    assert!(o_re.status.success());
    assert_eq!(fs::read_link(&sym).unwrap(), PathBuf::from("/etc/hosts"));

    // --to /tmp allowed, --to /etc and ~/.Trash refused, --backup-existing works
    let f = work.join("ow.txt");
    fs::write(&f, "orig-v1").unwrap();
    let tr = run_bin(
        &["trash", "--json", "--", &f.to_string_lossy()],
        &state,
        Some(&work),
    );
    assert!(tr.status.success());
    let tv: serde_json::Value = serde_json::from_slice(&tr.stdout).unwrap();
    let tid = tv["items"][0]["tx_id"].as_str().unwrap();

    let to_etc = run_bin(&["restore", "--to", "/etc", tid], &state, None);
    assert_eq!(to_etc.status.code(), Some(1));
    let trash_dir = dg_paths::get_trash_dir();
    let to_trash = run_bin(
        &["restore", "--to", &trash_dir.to_string_lossy(), tid],
        &state,
        None,
    );
    assert_eq!(to_trash.status.code(), Some(1));

    fs::write(&f, "new-v2").unwrap();
    let ow_ref = run_bin(&["restore", tid], &state, None);
    assert_eq!(ow_ref.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&f).unwrap(), "new-v2");
    let ow_bak = run_bin(&["restore", "--backup-existing", tid], &state, None);
    assert!(ow_bak.status.success());
    assert_eq!(fs::read_to_string(&f).unwrap(), "orig-v1");

    // SHA-256 tamper refusal + --ignore-checksum
    let tf = work.join("tamp.txt");
    fs::write(&tf, "authentic").unwrap();
    let t_tr = run_bin(
        &["trash", "--json", "--", &tf.to_string_lossy()],
        &state,
        Some(&work),
    );
    let t_val: serde_json::Value = serde_json::from_slice(&t_tr.stdout).unwrap();
    let t_tid = t_val["items"][0]["tx_id"].as_str().unwrap();
    let t_tp = t_val["items"][0]["trash_path"].as_str().unwrap();
    fs::write(t_tp, "TAMPERED").unwrap();
    let bad_re = run_bin(&["restore", t_tid], &state, None);
    assert_eq!(bad_re.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_re.stderr).contains("sha256 mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&bad_re.stderr)
    );
    let ok_ign = run_bin(&["restore", "--ignore-checksum", t_tid], &state, None);
    assert!(ok_ign.status.success());
    assert_eq!(fs::read_to_string(&tf).unwrap(), "TAMPERED");

    // Corrupt journal line skipped + --prune-missing zero-unlink + staging symlink rejected
    let jpath = state.join("journal.jsonl");
    let fake_trash_path = dg_paths::get_trash_dir()
        .join("definitely-gone-xyz-12345")
        .to_string_lossy()
        .into_owned();
    let fake = serde_json::json!({
        "v": 1,
        "event": "trash",
        "tx_id": "t-deadbeef",
        "batch_id": "b-fake",
        "ts": 1,
        "ts_iso": "2026-01-01T00:00:00+0800",
        "orig_path": "/tmp/gone.txt",
        "trash_path": fake_trash_path,
        "kind": "file"
    });
    let mut jcontent = fs::read_to_string(&jpath).unwrap();
    jcontent.push_str("{corrupt json line\n");
    jcontent.push_str(&fake.to_string());
    jcontent.push('\n');
    fs::write(&jpath, jcontent).unwrap();

    // Pre-plant symlink at .journal.prune.staging in an isolated sub-state dir -> must be rejected (O_NOFOLLOW)
    let hijack_state = root.join("hijack_state");
    fs::create_dir_all(&hijack_state).unwrap();
    let hijack_target = work.join("must_not_truncate.txt");
    fs::write(&hijack_target, "SAFE").unwrap();
    let h_jpath = hijack_state.join("journal.jsonl");
    fs::write(&h_jpath, format!("{fake}\n")).unwrap();
    unix_fs::symlink(&hijack_target, hijack_state.join(".journal.prune.staging")).unwrap();
    let prune_fail = run_bin(&["restore", "--prune-missing"], &hijack_state, None);
    assert_eq!(prune_fail.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&hijack_target).unwrap(), "SAFE");

    // Verify prune succeeds on clean state dir and creates .pre-prune.bak
    let prune_ok = run_bin(&["restore", "--prune-missing", "--json"], &state, None);
    assert!(
        prune_ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&prune_ok.stderr)
    );
    let pv: serde_json::Value = serde_json::from_slice(&prune_ok.stdout).unwrap();
    assert!(pv["pruned"].as_u64().unwrap() >= 1);
    assert!(state.join("journal.jsonl.pre-prune.bak").exists());

    // Inaccessible state dir (file instead of dir) returns exit 2 naming path
    let bad_state = root.join("not_a_dir");
    fs::write(&bad_state, "file").unwrap();
    let o_inacc = run_bin(
        &["trash", "--", &f.to_string_lossy()],
        &bad_state,
        Some(&work),
    );
    assert_eq!(o_inacc.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&o_inacc.stderr).contains(&bad_state.to_string_lossy().to_string())
    );

    // Atomic deploy_binary_atomic smoke (two consecutive deploys to same dst)
    let dst_bin = work.join("deployed_bin");
    dg_trash::deploy_binary_atomic(Path::new(bin()), &dst_bin).unwrap();
    dg_trash::deploy_binary_atomic(Path::new(bin()), &dst_bin).unwrap();
    let dv = Command::new(&dst_bin).arg("--version").output().unwrap();
    assert!(dv.status.success());

    trash_temp(&root);
}

#[test]
fn schema_v1_golden_compat_and_restore_modes() {
    let root = make_temp_root("schema-v1");
    let state = root.join("state");
    let work = root.join("work");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&work).unwrap();

    // Direction 1: Golden v3.0.0 Schema v1 17-field trash entry -> Rust restore
    let f1 = work.join("v3_compat.txt");
    let body1 = b"hello-from-v3-schema";
    fs::write(&f1, body1).unwrap();
    let st1 = dg_macos_fs::lstat_meta(&f1).unwrap();
    let sha1 = format!("{:x}", Sha256::digest(body1));
    let trash_name = format!(
        "v3-compat-{}-{}.txt",
        std::process::id(),
        dg_macos_fs::random_hex(4)
    );
    let trash_path1 = dg_paths::get_trash_dir().join(&trash_name);
    dg_macos_fs::rename_excl(&f1, &trash_path1).unwrap();
    let golden = serde_json::json!({
        "v": 1,
        "event": "trash",
        "tx_id": "t-v3golden01",
        "batch_id": "b-20261225-000000-v3gold",
        "ts": 1_798_156_800,
        "ts_iso": "2026-12-25T08:00:00+0800",
        "orig_path": f1.to_string_lossy(),
        "trash_path": trash_path1.to_string_lossy(),
        "kind": "file",
        "st_dev": st1.dev,
        "st_ino": st1.ino,
        "size": st1.size,
        "mtime_ns": st1.mtime_ns,
        "mode": st1.perm_mode(),
        "sha256": sha1,
        "link_target": serde_json::Value::Null,
        "cwd": work.to_string_lossy(),
    });
    fs::write(state.join("journal.jsonl"), format!("{golden}\n")).unwrap();

    let r1 = run_bin(&["restore", "--last"], &state, None);
    assert!(
        r1.status.success(),
        "restore golden stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    assert_eq!(fs::read(&f1).unwrap(), body1);

    // Verify appended restore event has all 9 Schema v1 fields
    let jlines: Vec<serde_json::Value> = fs::read_to_string(state.join("journal.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let re_entry = jlines.last().unwrap();
    for key in [
        "v",
        "event",
        "tx_id",
        "batch_id",
        "ts",
        "ts_iso",
        "trash_path",
        "restored_to",
        "backup_path",
    ] {
        assert!(
            re_entry.get(key).is_some(),
            "missing restore field '{key}': {re_entry}"
        );
    }
    assert_eq!(re_entry["v"], 1);
    assert_eq!(re_entry["event"], "restore");
    assert_eq!(re_entry["tx_id"], "t-v3golden01");

    // Idempotent double-restore refusal
    let dup = run_bin(&["restore", "t-v3golden01"], &state, None);
    assert_eq!(dup.status.code(), Some(1));

    // Direction 2: Rust trash -> verify exact 17 Schema v1 fields + --list/--last-file/--path/--to /tmp
    let fa = work.join("rs_a.txt");
    let fb = work.join("rs_b.txt");
    fs::write(&fa, "alpha").unwrap();
    fs::write(&fb, "beta").unwrap();
    assert!(
        run_bin(&["trash", "--", &fa.to_string_lossy()], &state, Some(&work))
            .status
            .success()
    );
    assert!(
        run_bin(&["trash", "--", &fb.to_string_lossy()], &state, Some(&work))
            .status
            .success()
    );

    let jlines2: Vec<serde_json::Value> = fs::read_to_string(state.join("journal.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let tr_entry = jlines2.last().unwrap();
    for key in [
        "v",
        "event",
        "tx_id",
        "batch_id",
        "ts",
        "ts_iso",
        "orig_path",
        "trash_path",
        "kind",
        "st_dev",
        "st_ino",
        "size",
        "mtime_ns",
        "mode",
        "sha256",
        "link_target",
        "cwd",
    ] {
        assert!(
            tr_entry.get(key).is_some(),
            "missing trash field '{key}': {tr_entry}"
        );
    }
    assert_eq!(tr_entry.as_object().unwrap().len(), 17);
    assert_eq!(tr_entry["v"], 1);
    assert_eq!(tr_entry["event"], "trash");
    assert_eq!(tr_entry["sha256"].as_str().unwrap().len(), 64);

    // --list --json
    let list_out = run_bin(&["restore", "--list", "--json"], &state, None);
    assert!(list_out.status.success());
    let list_val: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(list_val["items"].as_array().unwrap().len() >= 2);

    // --last-file restores only rs_b.txt
    let lf = run_bin(&["restore", "--last-file"], &state, None);
    assert!(lf.status.success());
    assert_eq!(fs::read_to_string(&fb).unwrap(), "beta");
    assert!(!fa.exists());

    // --path restores rs_a.txt
    let rp = run_bin(&["restore", "--path", &fa.to_string_lossy()], &state, None);
    assert!(rp.status.success());
    assert_eq!(fs::read_to_string(&fa).unwrap(), "alpha");

    // --to /tmp succeeds with a unique filename, then cleans up via safe-trash
    let tmp_name = format!(
        "dg-to-tmp-{}-{}.txt",
        std::process::id(),
        dg_macos_fs::random_hex(4)
    );
    let fc = work.join(&tmp_name);
    fs::write(&fc, "tmp-restore-ok").unwrap();
    assert!(
        run_bin(&["trash", "--", &fc.to_string_lossy()], &state, Some(&work))
            .status
            .success()
    );
    let rt = run_bin(&["restore", "--last", "--to", "/tmp"], &state, None);
    assert!(
        rt.status.success(),
        "restore --to /tmp stderr={}",
        String::from_utf8_lossy(&rt.stderr)
    );
    let restored_tmp = PathBuf::from("/tmp").join(&tmp_name);
    assert_eq!(fs::read_to_string(&restored_tmp).unwrap(), "tmp-restore-ok");
    trash_temp(&restored_tmp);

    trash_temp(&root);
}
