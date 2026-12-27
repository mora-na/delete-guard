//! Single-binary multicall entrypoint for `delete-guard` v4.0.0.
//!
//! Dispatches by `argv[0]` basename:
//! - `safe-trash`   -> Layer 1 atomic trash CLI
//! - `safe-restore` -> Layer 1 reversible restore CLI
//! - otherwise      -> subcommands: `hook | trash | restore | install | doctor | version`

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use dg_core::Decision;
use sha2::{Digest, Sha256};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_STDIN_BYTES: u64 = 2 * 1024 * 1024;

fn usage() -> &'static str {
    "Usage: delete-guard <subcommand> [args...]\n\
     Subcommands:\n  \
       hook <mode>         Run PreToolUse hook (cmd | write | send_input | workflow)\n  \
       trash [args...]     Run safe-trash CLI\n  \
       restore [args...]   Run safe-restore CLI\n  \
       install [opts...]   Atomically install 3-copy APFS binary & plugin files\n  \
       doctor [opts...]    Verify SHA256 manifest, live hook smoke, & Trash access\n  \
       version             Print version\n"
}

fn main() -> std::process::ExitCode {
    let raw_args: Vec<String> = env::args().collect();
    let prog_name = raw_args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let rc = match prog_name.as_str() {
        "safe-trash" => dg_trash::run_trash(&raw_args[1..]),
        "safe-restore" => dg_trash::run_restore(&raw_args[1..]),
        _ => dispatch_subcommand(&raw_args[1..]),
    };

    std::process::ExitCode::from(rc.clamp(0, 255) as u8)
}

fn dispatch_subcommand(args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        eprint!("{}", usage());
        return 64;
    };
    match first.as_str() {
        "trash" => dg_trash::run_trash(&args[1..]),
        "restore" => dg_trash::run_restore(&args[1..]),
        "hook" => run_hook(&args[1..]),
        "install" => run_install(&args[1..]),
        "doctor" => run_doctor(&args[1..]),
        "version" | "--version" | "-V" => {
            println!(
                "delete-guard {VERSION} (safe-trash/safe-restore {})",
                dg_trash::VERSION
            );
            0
        }
        "-h" | "--help" => {
            print!("{}", usage());
            0
        }
        other => {
            eprintln!(
                "delete-guard: unknown subcommand '{other}'\n{}",
                usage().trim_end()
            );
            64
        }
    }
}

/// Fail-closed single-thread hook runner:
/// Invariant A: single atomic `emit_hook_stdout_once` exit; never exit 0 without emitting.
/// Invariant B: `install_hook_signal_shell` (sigaltstack + SA_ONSTACK + alarm) armed BEFORE stdin read.
fn run_hook(args: &[String]) -> i32 {
    let mode = args.first().map(String::as_str).unwrap_or("cmd");
    let timeout_secs: u32 = if mode == "cmd" { 3 } else { 2 };
    dg_macos_fs::install_hook_signal_shell(timeout_secs);

    let result = std::panic::catch_unwind(|| {
        let mut buf = Vec::new();
        let read_res = io::stdin()
            .lock()
            .take(MAX_STDIN_BYTES + 1)
            .read_to_end(&mut buf);
        match read_res {
            Err(err) => Decision::ForceAsk(format!(
                "delete-guard fallback (stdin error: {err}): manual confirmation required"
            )),
            Ok(_) if buf.len() as u64 > MAX_STDIN_BYTES => Decision::ForceAsk(
                "delete-guard fallback (payload > 2 MiB): manual confirmation required".into(),
            ),
            Ok(_) => {
                let raw = String::from_utf8_lossy(&buf);
                dg_hook::handle_hook(mode, &raw)
            }
        }
    });

    dg_macos_fs::cancel_hook_alarm();
    let dec = match result {
        Ok(d) => d,
        Err(_) => {
            Decision::ForceAsk("delete-guard fallback (panic): manual confirmation required".into())
        }
    };
    let json = dec.to_hook_json();
    dg_macos_fs::emit_hook_stdout_once(&json);
    if dg_macos_fs::hook_was_emitted() {
        0
    } else {
        1
    }
}

fn sha256_path(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn copy_file_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".dg-cfg-tmp-{}-{}",
        std::process::id(),
        dg_macos_fs::random_hex(3)
    ));
    let mut in_f = File::open(src)?;
    let mut out_f = dg_macos_fs::open_staging_nofollow_0600(&tmp)?;
    io::copy(&mut in_f, &mut out_f)?;
    out_f.sync_all()?;
    dg_macos_fs::fchmod_mode(&out_f, 0o644)?;
    drop(out_f);
    dg_macos_fs::rename_atomic(&tmp, dst)?;
    let _ = dg_macos_fs::fsync_dir(parent);
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let st = dg_macos_fs::lstat_meta(&sp)?;
        if st.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else if st.is_symlink() {
            let tgt = fs::read_link(&sp)?;
            let _ = std::os::unix::fs::symlink(tgt, &dp);
        } else {
            let mut inf = File::open(&sp)?;
            let mut outf = File::create(&dp)?;
            io::copy(&mut inf, &mut outf)?;
            let _ = dg_macos_fs::fchmod_mode(&outf, st.perm_mode());
        }
    }
    Ok(())
}

fn backup_target_file(src: &Path, dst: &Path) -> io::Result<()> {
    let st = dg_macos_fs::lstat_meta(src)?;
    if st.is_symlink() {
        let tgt = fs::read_link(src)?;
        let _ = std::os::unix::fs::symlink(tgt, dst);
    } else {
        let mut inf = File::open(src)?;
        let mut outf = File::create(dst)?;
        io::copy(&mut inf, &mut outf)?;
        let _ = dg_macos_fs::fchmod_mode(&outf, st.perm_mode());
    }
    Ok(())
}

fn run_install(args: &[String]) -> i32 {
    let home = dg_paths::home_dir();
    let mut plugin_dir = home.join(".gemini/config/plugins/delete-guard");
    let mut bin_dir = home.join(".local/bin");
    let ts = dg_macos_fs::format_local_compact(dg_macos_fs::now_epoch_secs());
    let mut backup_dir = home.join(format!(".gemini/config-backups/delete-guard-install-{ts}"));
    let mut repo_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut dry_run = false;
    let mut do_backup = true;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--plugin-dir" if i + 1 < args.len() => {
                plugin_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bin-dir" if i + 1 < args.len() => {
                bin_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--backup-dir" if i + 1 < args.len() => {
                backup_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--repo-dir" if i + 1 < args.len() => {
                repo_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--no-backup" => {
                do_backup = false;
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: delete-guard install [--repo-dir <d>] [--plugin-dir <d>] [--bin-dir <d>] [--backup-dir <d>] [--dry-run] [--no-backup]"
                );
                return 0;
            }
            other => {
                eprintln!("delete-guard install: unknown option '{other}'");
                return 64;
            }
        }
    }

    let Ok(self_exe) = env::current_exe() else {
        eprintln!("delete-guard install: cannot determine current executable path");
        return 1;
    };

    let meta_files = ["plugin.json", "hooks.json", "rules/AGENTS.md"];
    for rel in meta_files {
        if !repo_dir.join(rel).is_file() {
            eprintln!(
                "delete-guard install: missing repo file: {}",
                repo_dir.join(rel).display()
            );
            return 1;
        }
    }

    if dry_run {
        println!("[dry-run] exe:        {}", self_exe.display());
        println!("[dry-run] repo-dir:   {}", repo_dir.display());
        println!("[dry-run] plugin-dir: {}", plugin_dir.display());
        println!("[dry-run] bin-dir:    {}", bin_dir.display());
        println!(
            "[dry-run] backup:     {}",
            if do_backup {
                backup_dir.to_string_lossy().into_owned()
            } else {
                "skipped".into()
            }
        );
        return 0;
    }

    let needs_bak = plugin_dir.exists()
        || dg_macos_fs::lstat_meta(&bin_dir.join("safe-trash")).is_ok()
        || dg_macos_fs::lstat_meta(&bin_dir.join("safe-restore")).is_ok();
    if do_backup && needs_bak {
        if let Err(err) = fs::create_dir_all(&backup_dir) {
            eprintln!(
                "delete-guard install: failed to create backup dir {}: {err}",
                backup_dir.display()
            );
            return 1;
        }
        if plugin_dir.is_dir()
            && let Err(err) = copy_dir_recursive(&plugin_dir, &backup_dir.join("delete-guard"))
        {
            eprintln!("delete-guard install: backup plugin dir failed: {err}");
            return 1;
        }
        for cli in ["safe-trash", "safe-restore"] {
            let p = bin_dir.join(cli);
            if dg_macos_fs::lstat_meta(&p).is_ok()
                && let Err(err) = backup_target_file(&p, &backup_dir.join(cli))
            {
                eprintln!("delete-guard install: backup {cli} failed: {err}");
                return 1;
            }
        }
        println!("Backup created at: {}", backup_dir.display());
    }

    // 1. Deploy plugin metadata atomically
    for rel in meta_files {
        let src = repo_dir.join(rel);
        let dst = plugin_dir.join(rel);
        if let Err(err) = copy_file_atomic(&src, &dst) {
            eprintln!("delete-guard install: failed copying {rel}: {err}");
            return 1;
        }
    }

    // 2. Deploy 3 independent APFS CoW binary copies (Apple Silicon AMFI-safe, avoids self-delete deadlock)
    let plugin_bin = plugin_dir.join("bin/delete-guard");
    let st_bin = bin_dir.join("safe-trash");
    let sr_bin = bin_dir.join("safe-restore");
    for dst in [&plugin_bin, &st_bin, &sr_bin] {
        if let Err(err) = dg_trash::deploy_binary_atomic(&self_exe, dst) {
            eprintln!(
                "delete-guard install: atomic deploy failed for {}: {err}",
                dst.display()
            );
            return 1;
        }
    }

    // 3. Write MANIFEST.sha256
    let mut manifest = String::new();
    for rel in [
        "plugin.json",
        "hooks.json",
        "rules/AGENTS.md",
        "bin/delete-guard",
    ] {
        match sha256_path(&plugin_dir.join(rel)) {
            Ok(sum) => manifest.push_str(&format!("{sum}  {rel}\n")),
            Err(err) => {
                eprintln!("delete-guard install: sha256 failed for {rel}: {err}");
                return 1;
            }
        }
    }
    let mpath = plugin_dir.join("MANIFEST.sha256");
    if let Err(err) = fs::write(&mpath, manifest) {
        eprintln!("delete-guard install: failed writing MANIFEST.sha256: {err}");
        return 1;
    }

    println!(
        "Installed delete-guard v{VERSION} to: {}",
        plugin_dir.display()
    );
    println!(
        "Installed independent CoW CLIs to: {} (safe-trash, safe-restore)",
        bin_dir.display()
    );
    0
}

fn run_doctor(args: &[String]) -> i32 {
    let home = dg_paths::home_dir();
    let mut plugin_dir = home.join(".gemini/config/plugins/delete-guard");
    let mut bin_dir = home.join(".local/bin");
    let mut failures = 0usize;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--plugin-dir" if i + 1 < args.len() => {
                plugin_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bin-dir" if i + 1 < args.len() => {
                bin_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "-h" | "--help" => {
                println!("Usage: delete-guard doctor [--plugin-dir <d>] [--bin-dir <d>]");
                return 0;
            }
            other => {
                eprintln!("delete-guard doctor: unknown option '{other}'");
                return 64;
            }
        }
    }

    let ok = |msg: &str| println!("[PASS] {msg}");
    let mut fail = |msg: &str| {
        println!("[FAIL] {msg}");
        failures += 1;
    };

    // 1. Verify MANIFEST.sha256
    let manifest_path = plugin_dir.join("MANIFEST.sha256");
    if let Ok(content) = fs::read_to_string(&manifest_path) {
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let (Some(exp_sum), Some(rel)) = (parts.next(), parts.next()) else {
                continue;
            };
            let target = plugin_dir.join(rel);
            match sha256_path(&target) {
                Ok(act) if act == exp_sum => ok(&format!("MATCH {rel}")),
                Ok(act) => fail(&format!(
                    "DRIFT {rel} (manifest={} actual={})",
                    &exp_sum[..exp_sum.len().min(12)],
                    &act[..act.len().min(12)]
                )),
                Err(e) => fail(&format!("MISSING {rel} ({e})")),
            }
        }
    } else {
        fail(&format!("missing manifest: {}", manifest_path.display()));
    }

    // 2. Verify installed executables & versions
    let plugin_bin = plugin_dir.join("bin/delete-guard");
    let st_bin = bin_dir.join("safe-trash");
    let sr_bin = bin_dir.join("safe-restore");
    for (label, p) in [
        ("plugin bin", &plugin_bin),
        ("safe-trash", &st_bin),
        ("safe-restore", &sr_bin),
    ] {
        match Command::new(p).arg("--version").output() {
            Ok(out) if out.status.success() => {
                let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
                ok(&format!("{label}: {ver}"));
            }
            Ok(out) => fail(&format!("{label} --version exited {:?}", out.status.code())),
            Err(e) => fail(&format!("{label} failed to run ({e})")),
        }
    }

    // 3. Live hook smoke tests with isolated audit log dir
    let audit_dir = env::temp_dir().join(format!("dg-doctor-audit-{}", std::process::id()));
    let smoke_cases = [
        (
            "cmd",
            serde_json::json!({"cwd": home, "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf foo"}}}),
            "deny",
        ),
        (
            "cmd",
            serde_json::json!({"cwd": home, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status -sb"}}}),
            "allow",
        ),
        (
            "write",
            serde_json::json!({"cwd": home, "toolCall": {"name": "write_file", "args": {"Path": home.join(".gemini/config/AGENTS.md"), "Content": "ok"}}}),
            "allow",
        ),
    ];
    let mut smoke_ok = true;
    for (mode, payload, exp) in smoke_cases {
        let mut child = match Command::new(&plugin_bin)
            .args(["hook", mode])
            .env("DELETE_GUARD_LOG_DIR", &audit_dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                fail(&format!("hook smoke spawn failed ({e})"));
                smoke_ok = false;
                break;
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.to_string().as_bytes());
        }
        match child.wait_with_output() {
            Ok(out) if out.status.success() => {
                let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout);
                if parsed
                    .ok()
                    .and_then(|v| v["decision"].as_str().map(String::from))
                    .as_deref()
                    != Some(exp)
                {
                    fail(&format!(
                        "hook smoke mismatch for {mode}: expected {exp}, got {}",
                        String::from_utf8_lossy(&out.stdout).trim()
                    ));
                    smoke_ok = false;
                }
            }
            _ => {
                fail(&format!("hook smoke failed for {mode}"));
                smoke_ok = false;
            }
        }
    }
    if smoke_ok {
        ok("live hook smoke tests passed (rm->deny, git status->allow, config write->allow)");
    }

    // 4. Trash directory access
    let trash_dir = dg_paths::get_trash_dir();
    if dg_macos_fs::lstat_meta(&trash_dir)
        .map(|s| s.is_dir())
        .unwrap_or(false)
        && dg_macos_fs::access_wx(&trash_dir)
    {
        ok(&format!("Trash dir accessible: {}", trash_dir.display()));
    } else {
        fail(&format!(
            "Trash dir not accessible: {}",
            trash_dir.display()
        ));
    }

    if failures > 0 {
        eprintln!("delete-guard doctor: {failures} check(s) failed");
        1
    } else {
        println!("delete-guard doctor: all checks passed");
        0
    }
}
