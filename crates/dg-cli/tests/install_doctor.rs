//! Pure-Rust integration tests for `scripts/install.sh` and `scripts/doctor.sh`.
//!
//! Zero `tempfile` crate, zero `std::env::set_var`, and zero `std::fs::remove_*`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn release_bin_if_present() -> Option<PathBuf> {
    let p = repo_root().join("target/release/delete-guard");
    if p.is_file() { Some(p) } else { None }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "dg-rs-inst-{label}-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(4)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let cs = std::env::temp_dir().join(format!(
            "dg-rs-inst-clean-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(3)
        ));
        let _ = fs::create_dir_all(&cs);
        let _ = Command::new(bin())
            .args(["trash", "--", &self.0.to_string_lossy()])
            .env("SAFE_TRASH_STATE_DIR", &cs)
            .env("DELETE_GUARD_LOG_DIR", &cs)
            .output();
    }
}

fn contains_forbidden_delete_cmd(line: &str) -> bool {
    let forbidden = ["rm", "rmdir", "unlink", "shred", "srm"];
    let bytes = line.as_bytes();
    let is_ws = |b: u8| matches!(b, b' ' | b'\t');
    let is_boundary = |i: usize| -> bool {
        if i == 0 {
            return true;
        }
        let mut j = i;
        while j > 0 && is_ws(bytes[j - 1]) {
            j -= 1;
        }
        if j == 0 {
            return true;
        }
        let prev = bytes[j - 1];
        if matches!(prev, b';' | b'&' | b'|') {
            return true;
        }
        j >= 2 && bytes[j - 2] == b'$' && bytes[j - 1] == b'('
    };
    for cmd in forbidden {
        let cb = cmd.as_bytes();
        let mut pos = 0usize;
        while let Some(rel) = line[pos..].find(cmd) {
            let idx = pos + rel;
            let end = idx + cb.len();
            let end_ok = end == bytes.len() || is_ws(bytes[end]);
            if is_boundary(idx) && end_ok {
                return true;
            }
            pos = idx + 1;
        }
    }
    false
}

#[test]
fn scripts_contain_no_irreversible_delete_commands() {
    let repo = repo_root();
    for rel in ["scripts/install.sh", "scripts/doctor.sh"] {
        let path = repo.join(rel);
        let text = fs::read_to_string(&path).unwrap();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(
                !contains_forbidden_delete_cmd(line),
                "{}:{}: contains forbidden delete command: {line:?}",
                path.display(),
                i + 1
            );
        }
    }
}

#[test]
fn install_sh_dry_run_creates_nothing() {
    let base = TempDirGuard::new("dry");
    let repo = repo_root();
    let plugin_dir = base.0.join("plugin");
    let bin_dir = base.0.join("bin");
    let install_sh = repo.join("scripts/install.sh");

    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        &install_sh.to_string_lossy(),
        "--dry-run",
        "--plugin-dir",
        &plugin_dir.to_string_lossy(),
        "--bin-dir",
        &bin_dir.to_string_lossy(),
    ]);
    if release_bin_if_present().is_none() {
        cmd.env("DELETE_GUARD_BIN", bin());
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("[dry-run]"));
    assert!(!plugin_dir.exists());
    assert!(!bin_dir.exists());
}

#[test]
fn install_sh_backup_doctor_and_drift_detection() {
    let base = TempDirGuard::new("flow");
    let repo = repo_root();
    let plugin_dir = base.0.join("plugin");
    let bin_dir = base.0.join("bin");
    let bak1 = base.0.join("bak1");
    let bak2 = base.0.join("bak2");
    let install_sh = repo.join("scripts/install.sh");
    let doctor_sh = repo.join("scripts/doctor.sh");
    let has_release = release_bin_if_present().is_some();

    // First install (no pre-existing targets)
    let mut c1 = Command::new("/bin/sh");
    c1.args([
        &install_sh.to_string_lossy(),
        "--plugin-dir",
        &plugin_dir.to_string_lossy(),
        "--bin-dir",
        &bin_dir.to_string_lossy(),
        "--backup-dir",
        &bak1.to_string_lossy(),
    ]);
    if !has_release {
        c1.env("DELETE_GUARD_BIN", bin());
    }
    let r1 = c1.output().unwrap();
    assert!(
        r1.status.success(),
        "install 1 stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );

    let pbin = plugin_dir.join("bin/delete-guard");
    let stbin = bin_dir.join("safe-trash");
    let srbin = bin_dir.join("safe-restore");
    let mut inodes = BTreeSet::new();
    for exe in [&pbin, &stbin, &srbin] {
        let st = dg_macos_fs::lstat_meta(exe).unwrap();
        assert!(st.is_reg(), "missing {}", exe.display());
        assert!(!st.is_symlink(), "must not be symlink {}", exe.display());
        assert!(st.perm_mode() & 0o111 != 0, "not exec {}", exe.display());
        inodes.insert((st.dev, st.ino));
    }
    assert_eq!(inodes.len(), 3, "expected 3 independent APFS CoW binaries");
    assert!(plugin_dir.join("MANIFEST.sha256").is_file());

    // Doctor passes against freshly installed target
    let rd_ok = if has_release {
        Command::new("/bin/sh")
            .args([
                &doctor_sh.to_string_lossy(),
                "--plugin-dir",
                &plugin_dir.to_string_lossy(),
                "--bin-dir",
                &bin_dir.to_string_lossy(),
            ])
            .output()
            .unwrap()
    } else {
        Command::new(&pbin)
            .args([
                "doctor",
                "--plugin-dir",
                &plugin_dir.to_string_lossy(),
                "--bin-dir",
                &bin_dir.to_string_lossy(),
            ])
            .output()
            .unwrap()
    };
    assert!(
        rd_ok.status.success(),
        "doctor stdout={}\nstderr={}",
        String::from_utf8_lossy(&rd_ok.stdout),
        String::from_utf8_lossy(&rd_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&rd_ok.stdout).contains("all checks passed"));

    // Second install using --flag=value syntax creates backup directory with previous files
    let mut c2 = Command::new("/bin/sh");
    c2.args([
        install_sh.to_string_lossy().into_owned(),
        format!("--plugin-dir={}", plugin_dir.display()),
        format!("--bin-dir={}", bin_dir.display()),
        format!("--backup-dir={}", bak2.display()),
    ]);
    if !has_release {
        c2.env("DELETE_GUARD_BIN", bin());
    }
    let r2 = c2.output().unwrap();
    assert!(
        r2.status.success(),
        "install 2 stderr={}",
        String::from_utf8_lossy(&r2.stderr)
    );
    assert!(bak2.join("delete-guard/plugin.json").is_file());
    assert!(bak2.join("safe-trash").is_file());
    assert!(bak2.join("safe-restore").is_file());

    // Introduce drift and confirm doctor detects it against MANIFEST.sha256
    let pj = plugin_dir.join("plugin.json");
    let mut content = fs::read_to_string(&pj).unwrap();
    content.push('\n');
    fs::write(&pj, content).unwrap();
    let rd_drift = if has_release {
        Command::new("/bin/sh")
            .args([
                &doctor_sh.to_string_lossy(),
                "--plugin-dir",
                &plugin_dir.to_string_lossy(),
                "--bin-dir",
                &bin_dir.to_string_lossy(),
            ])
            .output()
            .unwrap()
    } else {
        Command::new(&pbin)
            .args([
                "doctor",
                "--plugin-dir",
                &plugin_dir.to_string_lossy(),
                "--bin-dir",
                &bin_dir.to_string_lossy(),
            ])
            .output()
            .unwrap()
    };
    assert!(!rd_drift.status.success());
    assert!(String::from_utf8_lossy(&rd_drift.stdout).contains("DRIFT plugin.json"));
}

#[test]
fn doctor_sh_repo_only() {
    let repo = repo_root();
    // Always verify plugin.json & hooks.json are valid JSON
    for rel in ["plugin.json", "hooks.json"] {
        let raw = fs::read_to_string(repo.join(rel)).unwrap();
        let _: serde_json::Value = serde_json::from_str(&raw).unwrap();
    }
    if release_bin_if_present().is_some() {
        let out = Command::new("/bin/sh")
            .args([
                &repo.join("scripts/doctor.sh").to_string_lossy(),
                "--repo-only",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "doctor --repo-only stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("all checks passed"));
    }
}
