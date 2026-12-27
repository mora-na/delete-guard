//! End-to-end hook subprocess, signal/stack safety, atomic 3-copy install, doctor,
//! and self-delete plugin recovery tests (zero `tempfile`, zero `std::fs::remove_*`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_delete-guard")
}

fn make_temp_root(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dg-rs-hk-{label}-{}-{}",
        std::process::id(),
        dg_macos_fs::random_hex(4)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn trash_temp(root: &Path) {
    let cs = std::env::temp_dir().join(format!(
        "dg-rs-hk-clean-{}-{}",
        std::process::id(),
        dg_macos_fs::random_hex(3)
    ));
    let _ = fs::create_dir_all(&cs);
    let _ = Command::new(bin())
        .args(["trash", "--", &root.to_string_lossy()])
        .env("SAFE_TRASH_STATE_DIR", &cs)
        .output();
}

fn invoke_hook(mode: &str, raw_stdin: &str, log_dir: &Path) -> (i32, serde_json::Value) {
    let mut child = Command::new(bin())
        .args(["hook", mode])
        .env("DELETE_GUARD_LOG_DIR", log_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw_stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout={:?} err={e}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (code, val)
}

#[test]
fn hook_all_modes_and_stack_overflow_fail_closed() {
    let root = make_temp_root("modes");
    let log_dir = root.join("logs");
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    let f = work.join("ne.txt");
    fs::write(&f, "data").unwrap();

    // 1. cmd allow & deny & reason contract
    let (rc, v) = invoke_hook(
        "cmd",
        &serde_json::json!({"cwd": work, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status -sb"}}}).to_string(),
        &log_dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["decision"], "allow");
    assert!(v.get("reason").is_none(), "allow must omit reason");

    let (rc, v) = invoke_hook(
        "cmd",
        &serde_json::json!({"cwd": work, "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf foo"}}}).to_string(),
        &log_dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["decision"], "deny");
    assert!(
        v["reason"]
            .as_str()
            .unwrap()
            .contains(" | Safe alternative: ")
    );

    // 2. write mode
    let (rc, v) = invoke_hook(
        "write",
        &serde_json::json!({"cwd": work, "toolCall": {"name": "write_file", "args": {"Path": f, "Content": ""}}}).to_string(),
        &log_dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["decision"], "deny");

    // 3. send_input & send-input alias
    let (rc, v) = invoke_hook(
        "send-input",
        &serde_json::json!({"cwd": work, "toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "const fs=require('fs'); fs.unlinkSync('a')"}}}).to_string(),
        &log_dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["decision"], "deny");

    // 4. workflow mode
    let (rc, v) = invoke_hook(
        "workflow",
        &serde_json::json!({"cwd": work, "toolCall": {"name": "run_workflow", "args": {"Script": "import shutil\nshutil.rmtree('d')"}}}).to_string(),
        &log_dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["decision"], "deny");

    // 5. 5,000 nested parens stack-overflow defense -> exit 0 force_ask
    let deep = "(".repeat(5_000);
    let (rc, v) = invoke_hook(
        "cmd",
        &serde_json::json!({"cwd": work, "toolCall": {"name": "run_command", "args": {"CommandLine": deep}}}).to_string(),
        &log_dir,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["decision"], "force_ask");

    // 6. Malformed JSON, empty stdin, missing CommandLine, unknown mode -> exit 0 force_ask
    for (mode, raw) in [
        ("cmd", ""),
        ("cmd", "{bad"),
        ("cmd", r#"{"toolCall":{"name":"run_command","args":{}}}"#),
        ("bogus", "{}"),
    ] {
        let (rc, v) = invoke_hook(mode, raw, &log_dir);
        assert_eq!(rc, 0);
        assert_eq!(v["decision"], "force_ask", "case mode={mode} raw={raw}");
    }

    trash_temp(&root);
}

#[test]
fn install_double_upgrade_doctor_and_self_delete_recovery() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = make_temp_root("inst");
    let plugin_dir = root.join("plugin/delete-guard");
    let bin_dir = root.join("local-bin");
    let bak1 = root.join("bak1");
    let bak2 = root.join("bak2");
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Dry-run creates nothing
    let dry = Command::new(bin())
        .args([
            "install",
            "--repo-dir",
            &repo_root.to_string_lossy(),
            "--plugin-dir",
            &plugin_dir.to_string_lossy(),
            "--bin-dir",
            &bin_dir.to_string_lossy(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    assert!(!plugin_dir.exists());

    // First install
    let i1 = Command::new(bin())
        .args([
            "install",
            "--repo-dir",
            &repo_root.to_string_lossy(),
            "--plugin-dir",
            &plugin_dir.to_string_lossy(),
            "--bin-dir",
            &bin_dir.to_string_lossy(),
            "--backup-dir",
            &bak1.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        i1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&i1.stderr)
    );

    // Second consecutive install (Apple Silicon AMFI new-inode check + backup creation)
    let i2 = Command::new(bin())
        .args([
            "install",
            "--repo-dir",
            &repo_root.to_string_lossy(),
            "--plugin-dir",
            &plugin_dir.to_string_lossy(),
            "--bin-dir",
            &bin_dir.to_string_lossy(),
            "--backup-dir",
            &bak2.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        i2.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&i2.stderr)
    );
    assert!(bak2.join("delete-guard/plugin.json").exists());

    // Doctor passes
    let doc = Command::new(bin())
        .args([
            "doctor",
            "--plugin-dir",
            &plugin_dir.to_string_lossy(),
            "--bin-dir",
            &bin_dir.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        doc.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc.stdout),
        String::from_utf8_lossy(&doc.stderr)
    );

    // Self-delete plugin dir via independent safe-trash, then restore via independent safe-restore!
    let st = bin_dir.join("safe-trash");
    let sr = bin_dir.join("safe-restore");
    assert!(
        !dg_macos_fs::lstat_meta(&st).unwrap().is_symlink(),
        "must be independent CoW copy"
    );
    let tr = Command::new(&st)
        .args(["--", &plugin_dir.to_string_lossy()])
        .env("SAFE_TRASH_STATE_DIR", &state_dir)
        .output()
        .unwrap();
    assert!(
        tr.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&tr.stderr)
    );
    assert!(!plugin_dir.exists());
    let re = Command::new(&sr)
        .arg("--last")
        .env("SAFE_TRASH_STATE_DIR", &state_dir)
        .output()
        .unwrap();
    assert!(
        re.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&re.stderr)
    );
    assert!(plugin_dir.join("bin/delete-guard").exists());

    trash_temp(&root);
}
