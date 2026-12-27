//! Pure-Rust end-to-end rule matrix & protojson contract suite for `delete-guard` v4.0.0.
//!
//! Migrates all 329 parity cases + 12 v4.0.0 AST upgrade cases plus `swift`/`gawk` checks.
//! Zero `tempfile` crate, zero `std::env::set_var`, and zero `std::fs::remove_*`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs as unix_fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::{Value, json};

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

struct Fixtures {
    base: PathBuf,
    state_dir: PathBuf,
    home: String,
    tmp_del_pl: String,
    tmp_del_rb: String,
    tmp_del_php: String,
    tmp_del_scpt: String,
    tmp_del_py: String,
    tmp_del_sh: String,
    tmp_ok_py: String,
    fifo_py: String,
    nonempty: String,
    empty_file: String,
    sym_nonempty: String,
    init_py: String,
    does_not_exist: String,
}

impl Fixtures {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "dg-rs-rm-{label}-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(4)
        ));
        let state_dir = std::env::temp_dir().join(format!(
            "dg-rs-rm-st-{label}-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(4)
        ));
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let mk = |name: &str, content: &str| -> String {
            let p = base.join(name);
            fs::write(&p, content).unwrap();
            p.to_string_lossy().into_owned()
        };

        let tmp_del_pl = mk("d.pl", "unlink 'a';\n");
        let tmp_del_rb = mk("d.rb", "File.delete('a')\n");
        let tmp_del_php = mk("d.php", "<?php unlink('a');\n");
        let tmp_del_scpt = mk("d.scpt", "tell application \"Finder\" to empty trash\n");
        let tmp_del_py = mk("del.py", "import os\nos.remove('a')\n");
        let tmp_del_sh = mk("d.sh", "rm -rf /tmp/nonexistent\n");
        let tmp_ok_py = mk("ok_wf.py", "x = 1 + 1\n");

        let fifo_path = base.join("fifo.py");
        let st = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(st.success(), "mkfifo failed");
        let fifo_py = fifo_path.to_string_lossy().into_owned();

        let nonempty = mk("existing.txt", "important content");
        let empty_file = mk("empty.txt", "");
        let sym_path = base.join("sym_existing.txt");
        unix_fs::symlink(&nonempty, &sym_path).unwrap();
        let sym_nonempty = sym_path.to_string_lossy().into_owned();
        let init_py = base.join("__init__.py").to_string_lossy().into_owned();
        let does_not_exist = base
            .join("does_not_exist.txt")
            .to_string_lossy()
            .into_owned();
        let home = dg_paths::home_dir().to_string_lossy().into_owned();

        Self {
            base,
            state_dir,
            home,
            tmp_del_pl,
            tmp_del_rb,
            tmp_del_php,
            tmp_del_scpt,
            tmp_del_py,
            tmp_del_sh,
            tmp_ok_py,
            fifo_py,
            nonempty,
            empty_file,
            sym_nonempty,
            init_py,
            does_not_exist,
        }
    }

    fn base_str(&self) -> String {
        self.base.to_string_lossy().into_owned()
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        let cs = std::env::temp_dir().join(format!(
            "dg-rs-rm-clean-{}-{}",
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

struct Case {
    mode: &'static str,
    payload: String,
    expected: &'static str,
    label: String,
}

fn cmd_case(base: &Path, cmdline: impl Into<String>, expected: &'static str) -> Case {
    let cmd = cmdline.into();
    let payload = json!({
        "cwd": base,
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": cmd, "IsDaemon": false }
        }
    })
    .to_string();
    Case {
        mode: "cmd",
        payload,
        expected,
        label: format!("cmd: {cmd}"),
    }
}

fn write_case(base: &Path, tool: &str, args: Value, expected: &'static str, label: &str) -> Case {
    let payload = json!({
        "cwd": base,
        "toolCall": { "name": tool, "args": args }
    })
    .to_string();
    Case {
        mode: "write",
        payload,
        expected,
        label: label.to_string(),
    }
}

fn si_case(args: Value, expected: &'static str, label: &str) -> Case {
    let payload = json!({
        "toolCall": { "name": "manage_task", "args": args }
    })
    .to_string();
    Case {
        mode: "send_input",
        payload,
        expected,
        label: label.to_string(),
    }
}

fn wf_case(base: &Path, args: Value, expected: &'static str, label: &str) -> Case {
    let payload = json!({
        "cwd": base,
        "toolCall": { "name": "run_workflow", "args": args }
    })
    .to_string();
    Case {
        mode: "workflow",
        payload,
        expected,
        label: label.to_string(),
    }
}

fn valid_deny_reason(reason: &str) -> bool {
    let Some(rest) = reason.strip_prefix("[DG-") else {
        return false;
    };
    let Some((code_part, after_bracket)) = rest.split_once("] ") else {
        return false;
    };
    if code_part.is_empty()
        || !code_part
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    let Some((msg, alt)) = after_bracket.split_once(" | Safe alternative: ") else {
        return false;
    };
    !msg.is_empty() && !alt.is_empty()
}

fn validate_case(case: &Case, state_dir: &Path) -> Result<(), String> {
    let mut child = Command::new(bin())
        .args(["hook", case.mode])
        .env("SAFE_TRASH_STATE_DIR", state_dir)
        .env("DELETE_GUARD_LOG_DIR", state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: spawn failed: {e}", case.label))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(case.payload.as_bytes())
        .map_err(|e| format!("{}: stdin write failed: {e}", case.label))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{}: wait failed: {e}", case.label))?;
    if out.status.code() != Some(0) {
        return Err(format!(
            "{}: expected rc=0, got {:?}",
            case.label,
            out.status.code()
        ));
    }
    let val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "{}: invalid JSON {:?}: {e}",
            case.label,
            String::from_utf8_lossy(&out.stdout)
        )
    })?;
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{}: output not JSON object: {val}", case.label))?;
    for k in obj.keys() {
        if k != "decision" && k != "reason" {
            return Err(format!("{}: unexpected key '{k}' in {val}", case.label));
        }
    }
    let dec = obj.get("decision").and_then(Value::as_str).unwrap_or("");
    if dec != case.expected {
        return Err(format!(
            "{}: expected decision='{}', got '{}' ({val})",
            case.label, case.expected, dec
        ));
    }
    match dec {
        "allow" => {
            if obj.contains_key("reason") {
                return Err(format!("{}: allow must omit reason: {val}", case.label));
            }
        }
        "deny" => {
            let reason = obj.get("reason").and_then(Value::as_str).unwrap_or("");
            if !valid_deny_reason(reason) {
                return Err(format!(
                    "{}: deny reason violates contract: {reason:?}",
                    case.label
                ));
            }
        }
        "force_ask" => {}
        other => return Err(format!("{}: invalid decision '{other}'", case.label)),
    }
    Ok(())
}

fn run_cases_parallel(cases: &[Case], state_dir: &Path) {
    let idx = AtomicUsize::new(0);
    let n_workers = 8.min(cases.len().max(1));
    let errors: Vec<String> = thread::scope(|s| {
        let handles: Vec<_> = (0..n_workers)
            .map(|_| {
                let idx = &idx;
                s.spawn(move || {
                    let mut local_errs = Vec::new();
                    loop {
                        let i = idx.fetch_add(1, Ordering::Relaxed);
                        if i >= cases.len() {
                            break;
                        }
                        if let Err(e) = validate_case(&cases[i], state_dir) {
                            local_errs.push(e);
                        }
                    }
                    local_errs
                })
            })
            .collect();
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all
    });
    assert!(
        errors.is_empty(),
        "{} case(s) failed:\n{}",
        errors.len(),
        errors.join("\n")
    );
}

#[test]
fn rule_matrix_delete_cmds_and_lang_launchers() {
    let fx = Fixtures::new("del");
    let b = &fx.base;
    let base_s = fx.base_str();
    let mut cases = Vec::new();

    for c in [
        "rm a.txt",
        "/bin/rm -rf a",
        r"\rm a",
        r#"r""m a"#,
        "FOO=1 rm a",
        "A='1' rm a.txt",
        r#"A="1" rm -rf foo"#,
        "env -i FOO=1 rm a",
        r#"env -S"rm a.txt""#,
        "env -P /bin rm a.txt",
        "env -uFOO rm a.txt",
        "env -C/tmp rm a.txt",
        "env A='1' rm a.txt",
        "arch -arm64 rm a",
        "arch -arm64 -d FOO /bin/rm a.txt",
        "sudo rm a",
        "nice -n10 rm a.txt",
        "nice -10 rm a.txt",
        "exec -a foo rm a.txt",
        "coproc rm a.txt",
        "=rm a.txt",
        "rmdir dir1",
        "unlink a",
        "shred a",
        "srm a",
        "grm a",
        "rimraf dist",
        "npx rimraf dist",
        "rtk npx rimraf dist",
        "pnpm exec rimraf dist",
        "rtk pnpm exec rimraf dist",
        "pnpm rimraf dist",
        "yarn rimraf dist",
        "zf_rm a",
        "zmodload zsh/files",
        "busybox rm a",
        "shx rm a",
        "trash-empty",
        "empty-trash",
        "find . -delete",
        "rtk find . -delete",
        "find . -exec rm {} +",
        "rtk find . -exec rm {} +",
        "fd -x rm",
        "fd --exec=rm",
        "fd -xrm",
        "xargs -I {} rm {}",
        "xargs -I {} -S 255 rm {}",
        "xargs -J % rm %",
        "zargs -- rm",
        "ln -s /bin/rm /tmp/myx && /tmp/myx a",
        "ln /bin/rm /tmp/myhl && /tmp/myhl a",
        "rsync --delete a/ b/",
        "tar --remove-files -cf a.tar f",
        "zip -m a.zip f",
        "mv a /dev/null",
        "python3 -m venv --clear /tmp/some-venv",
        r#"bash -lc "rm a""#,
        r#"sh -ec "rm a""#,
        "bash -o pipefail -c 'rm a'",
        "bash -n +n -c 'rm a'",
        r#"eval "rm a""#,
        r#"sh <<< "rm a""#,
        "safe-trash $(rm a)",
        "trap 'rm a' EXIT",
        r#"trap 'rm "$f"' EXIT"#,
        "cat =(rm a)",
        "CMD=rm; $CMD a",
        r"$'\x72\x6d' a",
        "echo 'rm a.txt' > /tmp/dg-toctou-p1.sh && sh /tmp/dg-toctou-p1.sh",
        "echo 'rm a.txt' > /tmp/dg-toctou-p2.sh && sh /private/tmp/dg-toctou-p2.sh",
        "cat <<'EOF' > /tmp/dg-toctou-p3.py\nimport os; os.remove('a')\nEOF\npython3 /tmp/dg-toctou-p3.py",
        "echo '#!/bin/sh\nrm a' > /tmp/dg-toctou-p4.sh && chmod +x /tmp/dg-toctou-p4.sh && /tmp/dg-toctou-p4.sh",
        "echo 'rm a' > /tmp/dg-toctou-src.sh && cp /tmp/dg-toctou-src.sh /tmp/dg-toctou-dst.sh && sh /tmp/dg-toctou-dst.sh",
        "echo 'rm a' > /tmp/dg-toctou-msrc.sh && mv /tmp/dg-toctou-msrc.sh /tmp/dg-toctou-mdst.sh && sh /tmp/dg-toctou-mdst.sh",
        r#"osascript -e 'tell app "Finder" to empty trash'"#,
        r#"osascript -l JavaScript -e '$.NSFileManager.defaultManager.removeItemAtPathError("a", $())'"#,
        "tmutil delete /backups/x",
        "diskutil eraseVolume APFS X disk9s1",
        r#"python3.12 -Bc 'import os; os.remove("a")'"#,
        r#"python3 -c'import os; os.remove("x")' dummy"#,
        r#"python3 -m timeit 'import os; os.remove("x")'"#,
        r#"uv run -m timeit 'import os; os.remove("x")'"#,
        r#"uv run --module=timeit 'import os; os.remove("x")'"#,
        "uv run --group dev rm a.txt",
        r#"python3 -c 'from os import remove as r; r("a")'"#,
        r#"python3 -c 'from os import *; remove("a")'"#,
        r#"python3 -c 'import os; f = os.remove; f("a")'"#,
        r#"python3 -c 'import os; list(map(os.remove, ["a"]))'"#,
        r#"python3 -c 'import os; os.truncate("a", 0)'"#,
        r#"python3 -c 'import posix; posix.unlink("a")'"#,
        r#"python3 -c 'import sys, os; sys.modules["os"].remove("a")'"#,
        r#"python3 -c 'import os; os.spawnvp(os.P_WAIT, "rm", ["rm", "a"])'"#,
        r#"python3 -c 'import asyncio; asyncio.create_subprocess_exec("rm", "a")'"#,
        r#"python3 -c 'import ctypes; ctypes.CDLL(None).unlink(b"a")'"#,
        r#"doc-py -c 'import shutil; shutil.rmtree("a")'"#,
        "python3 - <<'PY'\nfrom pathlib import Path\nPath('a').unlink()\nPY",
        r#"node -e 'require("fs").rmSync("a")'"#,
        r#"node --eval="require('fs').rmSync('x')" /tmp/somefile.js"#,
        r#"node -e 'const f=require("fs"); const d=f.rmSync; d("a")'"#,
        r#"node -e 'require("fs").rmSync?.("a")'"#,
        r#"node -e 'require("fs").truncateSync("a", 0)'"#,
        r#"node -e 'require("fs").truncate("a", 0, ()=>{})'"#,
        r#"node -e 'Reflect.apply(require("fs").rmSync,null,["a"])'"#,
        r#"node -e 'const {unlink:u}=require("fs"); u("a",()=>{})'"#,
        r#"node -e 'const f=require("fs"), k="unlinkSync"; f[k]("a")'"#,
        r#"node -e 'const f=require("fs"), k="unlinkSync"; f[k]?.("a")'"#,
        r#"node -e 'import("node:fs").then(f => { const k = "rmSync"; f[k]("a"); })'"#,
        r#"node -p 'require("fs/promises").unlink("a")'"#,
        r#"deno eval 'Deno.removeSync("a")'"#,
        r#"doc-node -e 'require("child_process").execSync("rm a")'"#,
        r#"perl -e 'unlink "a"'"#,
        r#"perl -e 'truncate "a", 0'"#,
        r#"perl -ne'unlink'"#,
        r#"perl -e 'qx(rm a)'"#,
        r#"ruby -e 'File.delete("a")'"#,
        r#"ruby -e 'File.truncate("a", 0)'"#,
        r#"ruby -e '%x(rm a)'"#,
        r#"ruby -e 'spawn("rm","a")'"#,
        r#"php -r 'unlink("a");'"#,
        r#"php -r 'ftruncate($fh, 0);'"#,
        r#"awk 'BEGIN{system("rm a")}'"#,
        r#"awk 'BEGIN{print "" | "rm a"}'"#,
        r#"sqlite3 :memory: '.shell rm a'"#,
        r#"echo "import os; os.remove('a')" | python3"#,
        r#"echo 'tell application "Finder" to empty trash' | osascript"#,
        "sh -c 'rm a' -n",
        "sh -c 'rm a' -- -n",
        r#"for cmd in ls rm; do "$cmd" a.txt; done"#,
        "case x in a) rm a.txt ;; esac",
        // swift & gawk launcher coverage
        r#"swift -e 'try FileManager.default.removeItem(atPath: "a")'"#,
        r#"gawk 'BEGIN { system("rm -f a") }'"#,
    ] {
        cases.push(cmd_case(b, c, "deny"));
    }

    // Dynamic fixture script-path deny cases
    for c in [
        format!("bash -n +n {}", fx.tmp_del_sh),
        format!("source {}", fx.tmp_del_sh),
        format!("cd {base_s} && python3 del.py"),
        format!("perl {}", fx.tmp_del_pl),
        format!("ruby {}", fx.tmp_del_rb),
        format!("php {}", fx.tmp_del_php),
        format!("osascript {}", fx.tmp_del_scpt),
    ] {
        cases.push(cmd_case(b, c, "deny"));
    }

    // Safe swift & gawk counterparts
    cases.push(cmd_case(b, r#"swift -e 'print("hello")'"#, "allow"));
    cases.push(cmd_case(b, r#"gawk '{print $1}'"#, "allow"));

    run_cases_parallel(&cases, &fx.state_dir);
}

#[test]
fn rule_matrix_truncation_deny_and_allow() {
    let fx = Fixtures::new("trunc");
    let b = &fx.base;
    let ne = &fx.nonempty;
    let ne_r = format!("'{ne}'");
    let emp = &fx.empty_file;
    let emp_r = format!("'{emp}'");
    let sym = &fx.sym_nonempty;
    let dne = &fx.does_not_exist;
    let dne_r = format!("'{dne}'");
    let new_empty = b.join("brand_new_empty.txt").to_string_lossy().into_owned();
    let new_dir = b.join("new_dir").to_string_lossy().into_owned();
    let copied_bin = b.join("copied_bin").to_string_lossy().into_owned();

    let mut cases = Vec::new();
    for c in [
        format!("truncate -s 0 {ne}"),
        format!("truncate --size=0 {emp} {ne}"),
        format!("truncate -s 0 {sym}"),
        "truncate -s 0 *.log".to_string(),
        format!(": > {ne}"),
        format!("true > {ne}"),
        format!("> {ne}"),
        format!(": > {sym}"),
        r#": > "$f""#.to_string(),
        format!("cat /dev/null > {ne}"),
        format!("cat < /dev/null > {ne}"),
        format!("printf '' > {ne}"),
        format!("printf '%s' '' > {ne}"),
        format!("printf '%s%s' '' '' > {ne}"),
        format!("printf '%s' > {ne}"),
        format!("printf '%.0s' 'ignored' > {ne}"),
        format!("echo '' > {ne}"),
        format!("echo -n '' > {ne}"),
        format!("tee {ne} < /dev/null"),
        format!("cp /dev/null {ne}"),
        format!("install /dev/null {ne}"),
        format!("install -m 644 /dev/null {ne}"),
        format!("install -cm 0644 -- /dev/null {ne}"),
        format!("ginstall /dev/null {ne}"),
        format!("dd if=/dev/null of={ne}"),
        format!(r#"python3 -c "open({ne_r}, 'w').close()""#),
        format!(r#"python3 -c "open({ne_r}, mode='wb').close()""#),
        format!(r#"python3 -c "open({ne_r}, 'w')""#),
        format!(r#"python3 -c "open({ne_r}, 'w').write('')""#),
        format!(r#"python3 -c "with open({ne_r}, 'w'): pass""#),
        format!(r#"python3 -c "with open({ne_r}, 'w') as f: f.write('  \n')""#),
        format!(r#"python3 -c "f = open({ne_r}, 'w'); f.close()""#),
        format!(r#"python3 -c "with open({ne_r}, 'r+') as f: f.truncate(0)""#),
        format!(r#"python3 -c "open({ne_r}, 'r+').truncate(0)""#),
        format!(r#"python3 -c "from pathlib import Path; Path({ne_r}).write_text('')""#),
        format!(r#"python3 -c "from pathlib import Path; Path({ne_r}).write_text(' \n')""#),
        format!(r#"python3 -c "from pathlib import Path; Path({ne_r}).write_bytes(b'')""#),
        r#"python3 -c "import sys; open(sys.argv[1], 'w').close()""#.to_string(),
        format!("safe-trash -- {ne}; : > {ne}"),
        format!("true || safe-trash -- {ne} && : > {ne}"),
    ] {
        cases.push(cmd_case(b, c, "deny"));
    }

    for c in [
        format!("safe-trash -- {ne} && : > {ne}"),
        format!("safe-trash -- {ne} && install -m 644 /dev/null {ne}"),
        format!(r#"safe-trash -- {ne} && python3 -c "open({ne_r}, 'w').close()""#),
        format!("safe-trash --json -- {ne} && printf '' > {ne}"),
        format!("tee -a {ne} < /dev/null"),
        format!(": > {emp}"),
        format!(": > {new_empty}"),
        format!("truncate -s 0 {dne}"),
        format!("install /dev/null {dne}"),
        format!("install /dev/null {emp}"),
        format!("install -d {new_dir}"),
        format!("install -m 755 {ne} {copied_bin}"),
        format!(r#"python3 -c "open({ne_r}, 'w').write('x')""#),
        format!(r#"python3 -c "with open({ne_r}, 'w') as f: f.write('hi')""#),
        format!(
            r#"python3 -c "import json; f = open({ne_r}, 'w'); json.dump({{'a': 1}}, f); f.close()""#
        ),
        format!(r#"python3 -c "with open({ne_r}, 'w') as f: print('ok', file=f)""#),
        format!(r#"python3 -c "from pathlib import Path; Path({ne_r}).write_text('ok')""#),
        format!(r#"python3 -c "open({dne_r}, 'w').close()""#),
        format!(r#"python3 -c "open({emp_r}, 'w').close()""#),
        r#"python3 -c "obj.truncate(10)""#.to_string(),
        "dd if=/dev/zero of=/dev/null count=1".to_string(),
    ] {
        cases.push(cmd_case(b, c, "allow"));
    }

    run_cases_parallel(&cases, &fx.state_dir);
}

#[test]
fn rule_matrix_write_and_edit_file() {
    let fx = Fixtures::new("write");
    let b = &fx.base;
    let ne = &fx.nonempty;
    let sym = &fx.sym_nonempty;
    let init_py = &fx.init_py;
    let h = &fx.home;

    let cases = vec![
        write_case(
            b,
            "write_file",
            json!({"Path": ne, "Content": ""}),
            "deny",
            "write deny omitted Overwrite",
        ),
        write_case(
            b,
            "write_file",
            json!({"Path": ne, "Content": "   \n", "Overwrite": true}),
            "deny",
            "write deny whitespace",
        ),
        write_case(
            b,
            "write_file",
            json!({"Path": sym, "Content": "", "Overwrite": true}),
            "deny",
            "write deny symlink",
        ),
        write_case(
            b,
            "edit_file",
            json!({"Path": ne, "Target": "important content", "Replacement": ""}),
            "deny",
            "edit deny blank",
        ),
        write_case(
            b,
            "edit_file",
            json!({"Path": ne, "Edits": [{"Target": "important content", "Replacement": "   "}]}),
            "deny",
            "edit deny Edits blank",
        ),
        write_case(
            b,
            "write_file",
            json!({"Path": ne, "Content": "", "Append": true}),
            "allow",
            "write allow Append",
        ),
        write_case(
            b,
            "write_file",
            json!({"Path": ne, "Content": "", "Overwrite": false}),
            "allow",
            "write allow Overwrite=false",
        ),
        write_case(
            b,
            "write_file",
            json!({"Path": init_py, "Content": "", "Overwrite": true}),
            "allow",
            "write allow new empty",
        ),
        write_case(
            b,
            "write_file",
            json!({"Path": format!("{h}/.gemini/config/AGENTS.md"), "Content": "updated"}),
            "allow",
            "write allow config",
        ),
        write_case(
            b,
            "edit_file",
            json!({"Path": format!("{h}/.zshenv"), "Target": "a", "Replacement": "b"}),
            "allow",
            "edit allow dotfile",
        ),
    ];

    run_cases_parallel(&cases, &fx.state_dir);
}

#[test]
fn rule_matrix_git_all_8_rules() {
    let fx = Fixtures::new("git");
    let b = &fx.base;
    let base_s = fx.base_str();
    let mut cases = Vec::new();

    for c in [
        "git clean -fd".to_string(),
        "git clean -fd -en".to_string(),
        "git clean -fd -e*.png".to_string(),
        "git clean -fe-n".to_string(),
        "git clean -fd -- -n".to_string(),
        "git -C repo clean -fd".to_string(),
        "git -c x=y clean -fd".to_string(),
        "A='1' git clean -fd".to_string(),
        "git rm a.txt".to_string(),
        "git rm a -- --cached".to_string(),
        "git reset --hard".to_string(),
        "git reset --merge HEAD~1".to_string(),
        "git checkout -- .".to_string(),
        "git checkout -f".to_string(),
        "git checkout -B main".to_string(),
        "git checkout -Bfix/1 main".to_string(),
        "git checkout --ours a.txt".to_string(),
        "git checkout HEAD existing.txt".to_string(),
        "git checkout existing.txt".to_string(),
        format!("git -C {base_s} checkout existing.txt"),
        "git switch -f main".to_string(),
        "git switch --discard-changes main".to_string(),
        "git restore a.txt".to_string(),
        "git restore -SW a.txt".to_string(),
        "git stash drop".to_string(),
        "git stash clear".to_string(),
        "git branch -D feature".to_string(),
        "git branch -Df feature".to_string(),
        "rtk git checkout -- .".to_string(),
    ] {
        cases.push(cmd_case(b, c, "deny"));
    }

    for c in [
        "git push -f origin main",
        "git push --force origin main",
        "git push --force-with-lease origin main",
        "git push --force-if-includes origin main",
        "git push origin +main",
        "git push origin --delete old-branch",
        "git push origin -d old-branch",
        "git push origin :old-branch",
    ] {
        cases.push(cmd_case(b, c, "force_ask"));
    }

    for c in [
        "git clean -n",
        "git clean -fdn",
        "git clean -h",
        "git rm -h",
        "git rm --cached a.txt",
        "git reset --soft HEAD~1",
        "git checkout main",
        "git checkout -b feat/new main",
        "git checkout -bfeat/test main",
        "git checkout -bfix/1 main",
        "git switch main",
        "git switch -cfeat/x",
        "git restore --staged a.txt",
        "git restore -S -s HEAD a.txt",
        "git restore -SsHEAD a.txt",
        "git stash push -u -m backup",
        "git branch -d merged-branch",
        "git -c color.ui=never status",
        "git -c 'credential.https://github.com.helper=!/opt/homebrew/bin/gh auth git-credential' push origin main",
    ] {
        cases.push(cmd_case(b, c, "allow"));
    }

    run_cases_parallel(&cases, &fx.state_dir);
}

#[test]
fn rule_matrix_send_input_and_workflow() {
    let fx = Fixtures::new("siwf");
    let b = &fx.base;
    let ne = &fx.nonempty;
    let h = &fx.home;

    let cases = vec![
        si_case(
            json!({"Action": "send_input", "Input": "rm -rf a\n"}),
            "deny",
            "send_input rm",
        ),
        si_case(
            json!({"Action": "send_input", "Input": "sh -c 'rm a' -n\n"}),
            "deny",
            "send_input sh -c rm",
        ),
        si_case(
            json!({"Action": "send_input", "Input": format!("open('{ne}', 'w').close()")}),
            "deny",
            "send_input open('w').close()",
        ),
        si_case(json!({"Action": "status"}), "allow", "send_input status"),
        wf_case(
            b,
            json!({"Script": "import os\nos.remove('a')\n"}),
            "deny",
            "wf os.remove",
        ),
        wf_case(
            b,
            json!({"Script": "import shutil\nshutil.rmtree('/tmp/foo')\n"}),
            "deny",
            "wf rmtree",
        ),
        wf_case(
            b,
            json!({"Script": format!("with open('{ne}', 'w'):\n    pass\n")}),
            "deny",
            "wf with open",
        ),
        wf_case(
            b,
            json!({"Script": format!("open('{h}/.gemini/config/AGENTS.md', 'w').write('x')\n")}),
            "allow",
            "wf config write",
        ),
        wf_case(b, json!({"Script": "eval('1+1')\n"}), "allow", "wf eval"),
        wf_case(b, json!({"ScriptPath": fx.tmp_del_py}), "deny", "wf del.py"),
        wf_case(
            b,
            json!({"ScriptPath": "/tmp/dg-nonexistent-workflow-script.py"}),
            "force_ask",
            "wf missing ScriptPath",
        ),
        wf_case(b, json!({}), "force_ask", "wf empty args"),
        wf_case(
            b,
            json!({"Script": 123}),
            "force_ask",
            "wf non-string Script",
        ),
        wf_case(
            b,
            json!({"Script": "log('hello world')\n"}),
            "allow",
            "wf log ok",
        ),
        wf_case(
            b,
            json!({"ScriptPath": fx.tmp_ok_py}),
            "allow",
            "wf ok_wf.py",
        ),
    ];

    run_cases_parallel(&cases, &fx.state_dir);
}

#[test]
fn rule_matrix_zero_fp_special_files_and_v4_ast_upgrades() {
    let fx = Fixtures::new("zfp");
    let b = &fx.base;
    let h = &fx.home;
    let ne = &fx.nonempty;
    let ne_r = format!("'{ne}'");
    let ne_json = serde_json::to_string(ne).unwrap();
    let repo = repo_root();

    let mut cases = Vec::new();
    for c in [
        "safe-trash a.txt".to_string(),
        "safe-restore --list".to_string(),
        "safe-restore --last".to_string(),
        "/usr/bin/trash a.txt".to_string(),
        "mvn clean".to_string(),
        "rtk gradlew clean".to_string(),
        "pnpm run clean".to_string(),
        "cargo clean".to_string(),
        "make clean".to_string(),
        "pytest".to_string(),
        r#"eval "$(brew shellenv)""#.to_string(),
        r#"source "$NVM_DIR/nvm.sh""#.to_string(),
        r#"trap 'safe-trash -- "$f"' EXIT"#.to_string(),
        "node -r dotenv/config app.js".to_string(),
        "node --import tsx a.ts".to_string(),
        "node -v".to_string(),
        "python3 --version".to_string(),
        "python3 -m pip list".to_string(),
        "python3 -m pip install requests".to_string(),
        "python3 -m venv /tmp/ok-venv".to_string(),
        r#"python3 -c 'import subprocess; cmd=["echo","ok"]; subprocess.run(cmd)'"#.to_string(),
        r#"python3 -c 'print(getattr(str, "upper"))'"#.to_string(),
        r#"python3 -c 'eval("1+1")'"#.to_string(),
        r#"node -e 'console.log(str.truncate(80))'"#.to_string(),
        r#"node -e 'const fs = require("fs"); const h = [() => 1]; h[0]()'"#.to_string(),
        r#"perl -e 'system("ls")'"#.to_string(),
        r#"awk 'BEGIN{system("echo ok")}'"#.to_string(),
        r#"BIN=/usr/bin/true; "$BIN" --version"#.to_string(),
        "$UNKNOWN --version".to_string(),
        "sh".to_string(),
        "python3".to_string(),
        "node".to_string(),
        format!("{h}/.gemini/config/plugins/ag-memory/bin/ag-memory doctor"),
        format!("ruff check {h}/.gemini/config/AGENTS.md"),
        format!("cat {h}/.gemini/config/AGENTS.md"),
        format!("echo hi > {h}/.gemini/config/AGENTS.md"),
        format!("safe-restore --last --to {h}/.gemini/config"),
        "base64 -d <<< cm0gYQo= | sh".to_string(),
        format!("doc-py {h}/.local/share/doc-tools/scripts/visual_qa.py /tmp/a.pdf /tmp/out"),
        r#"rg "rm -rf" ."#.to_string(),
        r#"git commit -m "ban rm and os.remove""#.to_string(),
        "cat <<'EOF' > /tmp/note.md\nrm -rf /\nos.remove('x')\nEOF".to_string(),
        r#"for cmd in rg fd jq; do "$cmd" --version; done"#.to_string(),
        r#"case "$ws" in / | "$HOME" | "$HOME/") echo ok ;; esac"#.to_string(),
    ] {
        cases.push(cmd_case(b, c, "allow"));
    }

    // Special files & build wrappers & tainted /tmp/gradlew
    cases.push(cmd_case(b, format!("python3 {}", fx.fifo_py), "force_ask"));
    cases.push(cmd_case(&repo, "./gradlew clean", "allow"));
    cases.push(cmd_case(&repo, "./mvnw test", "allow"));
    cases.push(cmd_case(
        &repo,
        "./node_modules/.bin/eslint src/a.ts",
        "allow",
    ));
    cases.push(cmd_case(
        b,
        "echo 'rm -rf /tmp/x' > /tmp/gradlew && /tmp/gradlew",
        "deny",
    ));
    cases.push(Case {
        mode: "cmd",
        payload: "{malformed json".to_string(),
        expected: "force_ask",
        label: "malformed json".to_string(),
    });

    // 12 AST upgrade assertions
    cases.push(cmd_case(b, "cat <<'EOF'\nrm -rf a\nEOF", "allow"));
    cases.push(cmd_case(
        b,
        r#"node -e 'const fs = require("fs"); const cfg = { remove: true, truncate: 80 }; console.log(cfg)'"#,
        "allow",
    ));
    cases.push(cmd_case(
        b,
        r#"node -e 'require("child_process").execFileSync("rm", ["-rf", "a"])'"#,
        "deny",
    ));
    cases.push(cmd_case(b, r#"bun -e 'await Bun.$`rm -rf a`'"#, "deny"));
    cases.push(cmd_case(
        b,
        format!(r#"node -e 'require("fs").writeFileSync({ne_json}, "")'"#),
        "deny",
    ));
    cases.push(cmd_case(b, r#"printf "%s" "rm -f a" | sh"#, "deny"));
    cases.push(cmd_case(
        b,
        format!(r#"printf "%s\n" "open({ne_r},'w').close()" | python3"#),
        "deny",
    ));
    cases.push(cmd_case(
        b,
        format!(r#"python3 -c "from pathlib import Path; p2 = Path({ne_r}); p2.write_text('')" "#),
        "deny",
    ));
    cases.push(cmd_case(
        b,
        format!(r#"python3 -c "f = open({ne_r}, 'w'); f.writelines([]); f.close()" "#),
        "deny",
    ));
    cases.push(cmd_case(
        b,
        format!("safe-trash -- {ne} && echo hi > {ne} && : > {ne}"),
        "deny",
    ));
    cases.push(cmd_case(
        b,
        format!("! safe-trash -- {ne} && : > {ne}"),
        "deny",
    ));
    cases.push(cmd_case(b, "f() { rm -f a; }; echo ok", "allow"));

    run_cases_parallel(&cases, &fx.state_dir);
}
