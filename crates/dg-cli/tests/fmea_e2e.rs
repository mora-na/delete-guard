//! Pure-Rust FMEA End-to-End Test Suite for `delete-guard` v4.0.0.
//!
//! Covers 9 scenarios:
//!   F1: Inline hooks.json fallback (missing binary, non-exec binary, alarm(2) hung stdin)
//!   F2: Real `rtk hook antigravity` interoperability (rtk->dg and dg->rtk)
//!   F3: Pathological inputs (5,000 nested '(', deep Py/JS, malformed/empty/non-object JSON)
//!   F4: Concurrency & rotation (16-way safe-trash + 16-way hook with >1 MB guard.log)
//!   F6: Staging symlink hijack refusal in --prune-missing
//!   F7: Double consecutive atomic install + 3 independent CoW executables
//!   F8: Self-delete plugin dir recovery via independent CoW CLI
//!   F9: Zsh dialects (=(...), |&, =cmd, repeat, zf_rm, zmodload)
//!   F10: APFS path semantics (NFD vs NFC, casefold ~/.TRASH, symlink to protected dir)
//!
//! Zero `tempfile` crate, zero `std::env::set_var`, and zero `std::fs::remove_*`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs as unix_fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Instant;

use serde_json::{Value, json};

const INLINE_FALLBACK: &str = r#" || printf '{"decision":"force_ask","reason":"delete-guard fallback: guard binary missing or crashed; manual confirmation required"}\n'"#;
const RTK_BIN: &str = "/opt/homebrew/bin/rtk";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_delete-guard")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

struct TempEnv {
    base: PathBuf,
    state_dir: PathBuf,
}

impl TempEnv {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "dg-rs-fmea-{label}-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(4)
        ));
        let state_dir = std::env::temp_dir().join(format!(
            "dg-rs-fmea-st-{label}-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(4)
        ));
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        Self { base, state_dir }
    }
}

impl Drop for TempEnv {
    fn drop(&mut self) {
        let cs = std::env::temp_dir().join(format!(
            "dg-rs-fmea-clean-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(3)
        ));
        let _ = fs::create_dir_all(&cs);
        for target in [&self.base, &self.state_dir] {
            if dg_macos_fs::lstat_meta(target).is_ok() {
                let _ = Command::new(bin())
                    .args(["trash", "--", &target.to_string_lossy()])
                    .env("SAFE_TRASH_STATE_DIR", &cs)
                    .env("DELETE_GUARD_LOG_DIR", &cs)
                    .output();
            }
        }
    }
}

fn invoke_hook(mode: &str, raw: &str, state_dir: &Path) -> (i32, Value) {
    let mut child = Command::new(bin())
        .args(["hook", mode])
        .env("SAFE_TRASH_STATE_DIR", state_dir)
        .env("DELETE_GUARD_LOG_DIR", state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout={:?} err={e}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (code, val)
}

#[test]
fn f1_inline_fallback_missing_nonexec_and_alarm() {
    let env = TempEnv::new("f1");

    // 1. Missing binary
    let missing = env.base.join("no-such-dg");
    let mut c1 = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("\"{}\" hook cmd{INLINE_FALLBACK}", missing.display()),
        ])
        .env("SAFE_TRASH_STATE_DIR", &env.state_dir)
        .env("DELETE_GUARD_LOG_DIR", &env.state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c1.stdin
        .take()
        .unwrap()
        .write_all(br#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}"#)
        .unwrap();
    let o1 = c1.wait_with_output().unwrap();
    assert_eq!(o1.status.code(), Some(0));
    let v1: Value = serde_json::from_slice(&o1.stdout).unwrap();
    assert_eq!(v1["decision"], "force_ask");

    // 2. Non-executable binary
    let nonexec = env.base.join("nonexec-dg");
    fs::write(&nonexec, "#!/bin/sh\necho ok\n").unwrap();
    dg_macos_fs::chmod_mode(&nonexec, 0o644).unwrap();
    let mut c2 = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("\"{}\" hook cmd{INLINE_FALLBACK}", nonexec.display()),
        ])
        .env("SAFE_TRASH_STATE_DIR", &env.state_dir)
        .env("DELETE_GUARD_LOG_DIR", &env.state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c2.stdin
        .take()
        .unwrap()
        .write_all(br#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}"#)
        .unwrap();
    let o2 = c2.wait_with_output().unwrap();
    assert_eq!(o2.status.code(), Some(0));
    let v2: Value = serde_json::from_slice(&o2.stdout).unwrap();
    assert_eq!(v2["decision"], "force_ask");

    // 3. Hung stdin pipe in write mode -> alarm(2) fires -> exit 0 + force_ask
    let t0 = Instant::now();
    let mut c3 = Command::new("/bin/sh")
        .args(["-c", &format!("\"{}\" hook write{INLINE_FALLBACK}", bin())])
        .env("SAFE_TRASH_STATE_DIR", &env.state_dir)
        .env("DELETE_GUARD_LOG_DIR", &env.state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdin_guard = c3.stdin.take(); // Keep open without EOF until alarm(2) fires
    let mut stdout_buf = Vec::new();
    c3.stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout_buf)
        .unwrap();
    drop(stdin_guard);
    let st3 = c3.wait().unwrap();
    let elapsed = t0.elapsed().as_secs_f64();
    assert_eq!(st3.code(), Some(0));
    let v3: Value = serde_json::from_slice(&stdout_buf).unwrap();
    assert_eq!(v3["decision"], "force_ask");
    assert!(elapsed < 4.5, "F1 alarm took too long: {elapsed:.2}s");
}

#[test]
fn f2_rtk_hook_interop() {
    let rtk = Path::new(RTK_BIN);
    if !rtk.is_file() {
        eprintln!("[SKIP] F2 rtk binary not found at {RTK_BIN}");
        return;
    }
    let env = TempEnv::new("f2");
    let nonempty = env.base.join("f2_nonempty.txt");
    fs::write(&nonempty, "keep me").unwrap();

    let call_rtk = |payload: &Value| -> Option<Value> {
        let mut child = Command::new(rtk)
            .args(["hook", "antigravity"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        child
            .stdin
            .take()?
            .write_all(payload.to_string().as_bytes())
            .ok()?;
        let out = child.wait_with_output().ok()?;
        if !out.status.success() || out.stdout.is_empty() {
            return None;
        }
        serde_json::from_slice(&out.stdout).ok()
    };

    let cases = [
        ("rm -rf foo".to_string(), "deny"),
        ("git status -sb".to_string(), "allow"),
        ("git checkout -- .".to_string(), "deny"),
        ("find . -delete".to_string(), "deny"),
        ("echo hi\nrm -f a".to_string(), "deny"),
        (format!("printf '' > {}", nonempty.display()), "deny"),
    ];

    for (cmd, exp) in cases {
        let payload = json!({
            "cwd": env.base,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        // Order 1: rtk -> dg
        let mut eff = payload.clone();
        if let Some(rtk_out) = call_rtk(&payload) {
            let upd = rtk_out
                .get("updatedInput")
                .and_then(Value::as_object)
                .or_else(|| {
                    rtk_out
                        .get("hookSpecificOutput")
                        .and_then(|h| h.get("updatedInput"))
                        .and_then(Value::as_object)
                });
            if let Some(map) = upd
                && let Some(args) = eff["toolCall"]["args"].as_object_mut()
            {
                for (k, v) in map {
                    args.insert(k.clone(), v.clone());
                }
            }
        }
        let (rc1, dg1) = invoke_hook("cmd", &eff.to_string(), &env.state_dir);
        assert_eq!(rc1, 0);
        assert_eq!(dg1["decision"], exp, "F2 rtk->dg {cmd:?}: {dg1}");

        // Order 2: dg -> rtk
        let (rc2, dg2) = invoke_hook("cmd", &payload.to_string(), &env.state_dir);
        assert_eq!(rc2, 0);
        assert_eq!(dg2["decision"], exp, "F2 dg->rtk {cmd:?}: {dg2}");
        if dg2["decision"] == "allow" {
            let _ = call_rtk(&payload);
        }
    }
}

#[test]
fn f3_pathological_inputs_fail_closed() {
    let env = TempEnv::new("f3");
    let deep_sh = format!("{}echo hi{}", "(".repeat(5_000), ")".repeat(5_000));
    let deep_py = format!("python3 -c '{}1{}'", "(".repeat(2_000), ")".repeat(2_000));
    let deep_js = format!("node -e '{}1{}'", "(".repeat(2_000), ")".repeat(2_000));
    let cases = [
        (
            "cmd",
            json!({"cwd": env.base, "toolCall": {"name": "run_command", "args": {"CommandLine": deep_sh}}}).to_string(),
            "5000 nested parens",
        ),
        (
            "cmd",
            json!({"cwd": env.base, "toolCall": {"name": "run_command", "args": {"CommandLine": deep_py}}}).to_string(),
            "deep Python",
        ),
        (
            "cmd",
            json!({"cwd": env.base, "toolCall": {"name": "run_command", "args": {"CommandLine": deep_js}}}).to_string(),
            "deep JS",
        ),
        ("cmd", "{bad json".to_string(), "malformed JSON"),
        ("cmd", String::new(), "empty stdin"),
        ("cmd", "[]".to_string(), "non-object JSON"),
    ];

    for (mode, raw, label) in cases {
        let (rc, data) = invoke_hook(mode, &raw, &env.state_dir);
        assert_eq!(rc, 0, "F3 {label} rc={rc}");
        assert_eq!(data["decision"], "force_ask", "F3 {label} got {data}");
    }
}

#[test]
fn f4_concurrency_and_guard_log_rotation() {
    let env = TempEnv::new("f4");
    let trash_state = env.base.join("f4-trash-state");
    fs::create_dir_all(&trash_state).unwrap();

    let mut files = Vec::new();
    for i in 0..16 {
        let d = env.base.join(format!("f4d-{i}"));
        fs::create_dir_all(&d).unwrap();
        let name = if i % 2 == 0 {
            "same.txt".to_string()
        } else {
            format!("uniq-{i}.txt")
        };
        let fp = d.join(name);
        fs::write(&fp, format!("payload-{i}")).unwrap();
        files.push((fp, format!("payload-{i}")));
    }

    let handles: Vec<_> = files
        .iter()
        .map(|(fp, _)| {
            let fp = fp.clone();
            let ts = trash_state.clone();
            thread::spawn(move || {
                let out = Command::new(bin())
                    .args(["trash", "--json", "--", &fp.to_string_lossy()])
                    .env("SAFE_TRASH_STATE_DIR", &ts)
                    .env("DELETE_GUARD_LOG_DIR", &ts)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "F4 trash failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let v: Value = serde_json::from_slice(&out.stdout).unwrap();
                v["items"][0]["tx_id"].as_str().unwrap().to_string()
            })
        })
        .collect();
    let tx_ids: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let uniq: std::collections::BTreeSet<&str> = tx_ids.iter().map(String::as_str).collect();
    assert_eq!(uniq.len(), 16);
    for (fp, _) in &files {
        assert!(dg_macos_fs::lstat_meta(fp).is_err());
    }

    for (tx, (fp, exp)) in tx_ids.iter().zip(files.iter()) {
        let pr = Command::new(bin())
            .args(["restore", tx])
            .env("SAFE_TRASH_STATE_DIR", &trash_state)
            .env("DELETE_GUARD_LOG_DIR", &trash_state)
            .output()
            .unwrap();
        assert!(
            pr.status.success(),
            "F4 restore {tx} failed: {}",
            String::from_utf8_lossy(&pr.stderr)
        );
        assert_eq!(fs::read_to_string(fp).unwrap(), *exp);
    }

    // 16-way parallel hook with >1 MB guard.log rotation
    let log_state = env.base.join("f4-log-state");
    fs::create_dir_all(&log_state).unwrap();
    let log_path = log_state.join("guard.log");
    let mut seed = "X".repeat(1_100_000);
    seed.push('\n');
    fs::write(&log_path, seed).unwrap();

    let payload = json!({
        "cwd": env.base,
        "toolCall": { "name": "run_command", "args": { "CommandLine": "rm -f f4probe" } }
    })
    .to_string();

    let log_handles: Vec<_> = (0..16)
        .map(|_| {
            let p = payload.clone();
            let ls = log_state.clone();
            thread::spawn(move || {
                let (rc, data) = invoke_hook("cmd", &p, &ls);
                assert_eq!(rc, 0);
                assert_eq!(data["decision"], "deny");
            })
        })
        .collect();
    for h in log_handles {
        h.join().unwrap();
    }

    let rot_path = log_state.join("guard.log.1");
    assert!(rot_path.is_file(), "F4 guard.log.1 rotation did not occur");
    assert!(fs::metadata(&rot_path).unwrap().len() >= 1_000_000);
    assert!(log_path.is_file());
    assert!(fs::metadata(&log_path).unwrap().len() < 1_000_000);
}

#[test]
fn f6_staging_symlink_hijack_rejected() {
    let env = TempEnv::new("f6");
    let st = env.base.join("f6-state");
    fs::create_dir_all(&st).unwrap();
    let victim = env.base.join("f6-victim.txt");
    fs::write(&victim, "MUST-NOT-BE-OVERWRITTEN").unwrap();
    let fake_tp = dg_paths::get_trash_dir().join("f6-definitely-gone-987654");
    let fake = json!({
        "v": 1,
        "event": "trash",
        "tx_id": "t-f6dead01",
        "batch_id": "b-20261227-000000-f60001",
        "ts": 1_700_000_000,
        "ts_iso": "2026-12-27T00:00:00+0800",
        "orig_path": "/tmp/f6-gone.txt",
        "trash_path": fake_tp.to_string_lossy(),
        "kind": "file",
    });
    fs::write(st.join("journal.jsonl"), format!("{fake}\n")).unwrap();
    unix_fs::symlink(&victim, st.join(".journal.prune.staging")).unwrap();

    let out = Command::new(bin())
        .args(["restore", "--prune-missing", "--json"])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output()
        .unwrap();
    assert!(!out.status.success(), "F6 expected failure on hijack");
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "MUST-NOT-BE-OVERWRITTEN"
    );
}

#[test]
fn f7_f8_double_install_and_self_delete_recovery() {
    let env = TempEnv::new("f78");
    let repo = repo_root();
    let plugin_dir = env.base.join("f78-plugin");
    let bin_dir = env.base.join("f78-bin");
    let bak1 = env.base.join("f78-bak1");
    let bak2 = env.base.join("f78-bak2");
    let inst_state = env.base.join("f78-state");
    fs::create_dir_all(&inst_state).unwrap();

    for bak in [&bak1, &bak2] {
        let out = Command::new(bin())
            .args([
                "install",
                "--repo-dir",
                &repo.to_string_lossy(),
                "--plugin-dir",
                &plugin_dir.to_string_lossy(),
                "--bin-dir",
                &bin_dir.to_string_lossy(),
                "--backup-dir",
                &bak.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "F7 install failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let pbin = plugin_dir.join("bin/delete-guard");
    let stbin = bin_dir.join("safe-trash");
    let srbin = bin_dir.join("safe-restore");
    let mut inodes = std::collections::BTreeSet::new();
    for exe in [&pbin, &stbin, &srbin] {
        let st = dg_macos_fs::lstat_meta(exe).unwrap();
        assert!(
            !st.is_symlink(),
            "F7 must not be symlink: {}",
            exe.display()
        );
        inodes.insert((st.dev, st.ino));
        let pv = Command::new(exe).arg("--version").output().unwrap();
        assert!(
            pv.status.success(),
            "F7 {} failed ({:?})",
            exe.display(),
            pv.status.code()
        );
    }
    assert_eq!(inodes.len(), 3, "F7 expected 3 independent CoW inodes");
    assert!(bak2.join("delete-guard").is_dir());

    // F8: Self-delete plugin dir via independent CoW safe-trash & recover via safe-restore
    let pt = Command::new(&stbin)
        .args(["--", &plugin_dir.to_string_lossy()])
        .env("SAFE_TRASH_STATE_DIR", &inst_state)
        .env("DELETE_GUARD_LOG_DIR", &inst_state)
        .output()
        .unwrap();
    assert!(
        pt.status.success(),
        "F8 self-trash failed: {}",
        String::from_utf8_lossy(&pt.stderr)
    );
    assert!(dg_macos_fs::lstat_meta(&plugin_dir).is_err());

    let pr = Command::new(&srbin)
        .arg("--last")
        .env("SAFE_TRASH_STATE_DIR", &inst_state)
        .env("DELETE_GUARD_LOG_DIR", &inst_state)
        .output()
        .unwrap();
    assert!(
        pr.status.success(),
        "F8 self-restore failed: {}",
        String::from_utf8_lossy(&pr.stderr)
    );
    assert!(pbin.is_file());
    let pv2 = Command::new(&pbin).arg("--version").output().unwrap();
    assert!(pv2.status.success());
}

#[test]
fn f9_zsh_dialects() {
    let env = TempEnv::new("f9");
    let cases = [
        ("cat =(rm a)", "deny"),
        ("rm a |& cat", "deny"),
        ("=rm a", "deny"),
        ("=ls", "allow"),
        ("repeat 3 rm a", "deny"),
        ("repeat 3 echo ok", "allow"),
        ("zf_rm a", "deny"),
        ("zmodload zsh/files", "deny"),
    ];
    for (cmd, exp) in cases {
        let payload = json!({
            "cwd": env.base,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        })
        .to_string();
        let (rc, data) = invoke_hook("cmd", &payload, &env.state_dir);
        assert_eq!(rc, 0);
        assert_eq!(data["decision"], exp, "F9 {cmd:?}: {data}");
    }
}

#[test]
fn f10_apfs_semantics() {
    let env = TempEnv::new("f10");
    let home = dg_paths::home_dir();
    let st = env.base.join("f10-state");
    fs::create_dir_all(&st).unwrap();

    // Casefold ~/.TRASH refused
    let p1 = Command::new(bin())
        .args([
            "trash",
            "--",
            &home.join(".TRASH/case-probe.txt").to_string_lossy(),
        ])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output()
        .unwrap();
    assert!(!p1.status.success(), "F10 ~/.TRASH should be refused");

    // NFD vs NFC Unicode trash & restore roundtrip
    let nfc_name = "caf\u{00e9}-\u{6d4b}\u{8bd5}.txt";
    let nfd_name = "cafe\u{0301}-\u{6d4b}\u{8bd5}.txt";
    let fp = env.base.join(nfc_name);
    fs::write(&fp, "unicode-data").unwrap();
    let pt = Command::new(bin())
        .args([
            "trash",
            "--json",
            "--",
            &env.base.join(nfd_name).to_string_lossy(),
        ])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output()
        .unwrap();
    assert!(
        pt.status.success(),
        "F10 NFD trash failed: {}",
        String::from_utf8_lossy(&pt.stderr)
    );
    let tv: Value = serde_json::from_slice(&pt.stdout).unwrap();
    let tx = tv["items"][0]["tx_id"].as_str().unwrap();
    let pr = Command::new(bin())
        .args(["restore", tx])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output()
        .unwrap();
    assert!(
        pr.status.success(),
        "F10 NFD restore failed: {}",
        String::from_utf8_lossy(&pr.stderr)
    );
    assert_eq!(fs::read_to_string(&fp).unwrap(), "unicode-data");

    // Symlink to protected dir refused on restore --to
    let sym_etc = env.base.join("f10-sym-etc");
    unix_fs::symlink("/etc", &sym_etc).unwrap();
    let f2 = env.base.join("f10-item.txt");
    fs::write(&f2, "item").unwrap();
    let pt2 = Command::new(bin())
        .args(["trash", "--json", "--", &f2.to_string_lossy()])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output()
        .unwrap();
    assert!(pt2.status.success());
    let tv2: Value = serde_json::from_slice(&pt2.stdout).unwrap();
    let tx2 = tv2["items"][0]["tx_id"].as_str().unwrap();
    let pr2 = Command::new(bin())
        .args(["restore", tx2, "--to", &sym_etc.to_string_lossy()])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output()
        .unwrap();
    assert!(
        !pr2.status.success(),
        "F10 restore --to symlink(/etc) must be refused"
    );
    let _ = Command::new(bin())
        .args(["restore", tx2])
        .env("SAFE_TRASH_STATE_DIR", &st)
        .env("DELETE_GUARD_LOG_DIR", &st)
        .output();
}
