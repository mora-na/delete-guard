//! Antigravity `PreToolUse` hook engine supporting all 4 modes:
//! `cmd`, `write`, `send_input` (and `send-input`), and `workflow`.
//! Writes audit logs to `get_hook_log_dir()/guard.log` with independent non-blocking `.guard.log.lock`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use dg_core::{Decision, MAX_EDIT_BYTES, RuleCode, ShellChecker, TruncationOracle};
use dg_lang_js::{JsInspectOpts, inspect_js};
use dg_lang_py::{PyInspectOpts, inspect_python};
use dg_shell::{Analyzer, analyze_command};
use serde_json::Value;

const LOG_MAX_BYTES: u64 = 1024 * 1024;

fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'.' | b'-' | b':' | b'@')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

fn get_cwd(payload: &Value) -> Option<PathBuf> {
    if let Some(s) = payload.get("cwd").and_then(Value::as_str) {
        let t = s.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t));
        }
    }
    if let Some(arr) = payload.get("workspacePaths").and_then(Value::as_array)
        && let Some(s) = arr.first().and_then(Value::as_str)
    {
        let t = s.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t));
        }
    }
    None
}

fn static_trunc_risk(raw_target: &str, cwd: Option<&Path>) -> Option<String> {
    if raw_target.is_empty() || raw_target == "/dev/null" {
        return None;
    }
    let (canon, _) = dg_paths::resolve_canonical_target(raw_target, cwd);
    match dg_macos_fs::stat_meta(&canon) {
        Ok(st) => {
            if st.is_reg() && st.size == 0 {
                None
            } else {
                Some(format!(
                    "existing non-empty file '{raw_target}' ({} bytes)",
                    st.size
                ))
            }
        }
        Err(err) if matches!(err.raw_os_error(), Some(2) | Some(20)) => None,
        Err(_) => Some(format!("inaccessible existing target '{raw_target}'")),
    }
}

struct HookOracle;
impl TruncationOracle for HookOracle {
    fn truncation_risk(&self, raw_target: &str, cwd: Option<&Path>) -> Option<String> {
        static_trunc_risk(raw_target, cwd)
    }
}

struct HookShellChecker;
impl ShellChecker for HookShellChecker {
    fn check_shell(&mut self, cmd: &str, cwd: Option<&Path>, _depth: usize) -> Decision {
        analyze_command(cmd, cwd)
    }
}

fn handle_cmd(payload: &Value) -> (Decision, String) {
    let args = payload
        .get("toolCall")
        .and_then(|tc| tc.get("args"))
        .and_then(Value::as_object);
    let Some(cmd_val) = args.and_then(|a| a.get("CommandLine")) else {
        return (
            Decision::ForceAsk("delete-guard: missing CommandLine argument".into()),
            String::new(),
        );
    };
    let Some(cmd) = cmd_val.as_str() else {
        return (
            Decision::ForceAsk("delete-guard: non-string CommandLine argument".into()),
            String::new(),
        );
    };
    let cwd = get_cwd(payload);
    let dec = analyze_command(cmd, cwd.as_deref());
    let summary: String = cmd.chars().take(160).collect();
    (dec, summary)
}

fn edit_would_blank_file(canon: &Path, args: &serde_json::Map<String, Value>) -> Option<u64> {
    let st = dg_macos_fs::stat_meta(canon).ok()?;
    if !st.is_reg() || st.size == 0 || st.size > MAX_EDIT_BYTES as u64 {
        return None;
    }
    let mut ops: Vec<(&str, &str)> = Vec::new();
    if let Some(arr) = args.get("Edits").and_then(Value::as_array)
        && !arr.is_empty()
    {
        for item in arr {
            if let (Some(t), Some(r)) = (
                item.get("Target").and_then(Value::as_str),
                item.get("Replacement").and_then(Value::as_str),
            ) {
                ops.push((t, r));
            }
        }
    } else if let (Some(t), Some(r)) = (
        args.get("Target").and_then(Value::as_str),
        args.get("Replacement").and_then(Value::as_str),
    ) {
        ops.push((t, r));
    }
    if ops.is_empty() {
        return None;
    }
    let bytes = dg_macos_fs::read_regular_file_bounded(canon, MAX_EDIT_BYTES)
        .ok()
        .flatten()?;
    let text = String::from_utf8(bytes).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    let mut updated = text;
    let mut changed = false;
    for (tgt, rep) in ops {
        if !tgt.is_empty() && updated.contains(tgt) {
            updated = updated.replace(tgt, rep);
            changed = true;
        }
    }
    if changed && updated.trim().is_empty() {
        Some(st.size)
    } else {
        None
    }
}

fn handle_write(payload: &Value) -> (Decision, String) {
    let tc = payload.get("toolCall").and_then(Value::as_object);
    let tname = tc
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let args = tc.and_then(|t| t.get("args")).and_then(Value::as_object);
    let cwd = get_cwd(payload);

    let target = args.and_then(|a| {
        ["Path", "path"].into_iter().find_map(|k| {
            a.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    });
    let Some(target) = target else {
        return (
            Decision::ForceAsk(
                "delete-guard: write tool missing target path argument; manual confirmation required".into(),
            ),
            tname.to_string(),
        );
    };

    let (canon, _) = dg_paths::resolve_canonical_target(target, cwd.as_deref());
    let qt = sh_quote(target);

    if tname == "write_file"
        && let Some(a) = args
    {
        let content = a.get("Content").and_then(Value::as_str);
        let overwrite = a.get("Overwrite").and_then(Value::as_bool);
        let is_append = a.get("Append").and_then(Value::as_bool).unwrap_or(false);
        let is_overwrite = !is_append && overwrite != Some(false);
        if is_overwrite
            && let Some(c) = content
            && c.trim().is_empty()
            && let Ok(st) = dg_macos_fs::stat_meta(&canon)
            && st.is_reg()
            && st.size > 0
        {
            return (
                Decision::Deny {
                    code: RuleCode::TruncWrite,
                    message: format!(
                        "write_file blanks existing non-empty file '{target}' ({} bytes)",
                        st.size
                    ),
                    safe_alt: format!("safe-trash -- {qt} && recreate empty file"),
                },
                target.to_string(),
            );
        }
    } else if tname == "edit_file"
        && let Some(a) = args
        && let Some(sz) = edit_would_blank_file(&canon, a)
    {
        return (
            Decision::Deny {
                code: RuleCode::TruncWrite,
                message: format!(
                    "edit_file wipes existing non-empty file '{target}' ({sz} bytes) to empty/whitespace"
                ),
                safe_alt: format!("safe-trash -- {qt} && recreate file, or keep content"),
            },
            target.to_string(),
        );
    }

    (Decision::Allow, target.to_string())
}

fn handle_send_input(payload: &Value) -> (Decision, String) {
    let tc = payload.get("toolCall").and_then(Value::as_object);
    let tname = tc
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let args = tc.and_then(|t| t.get("args")).and_then(Value::as_object);
    let cwd = get_cwd(payload);

    let action = args
        .and_then(|a| a.get("Action").or_else(|| a.get("action")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if tname == "manage_task" && action != "send_input" {
        return (Decision::Allow, action);
    }

    let raw_input = args
        .and_then(|a| a.get("Input").or_else(|| a.get("input")))
        .and_then(Value::as_str)
        .unwrap_or("");
    if raw_input.trim().is_empty() {
        return (Decision::Allow, String::new());
    }

    // Run all 3 engines (shell, Python, JS/TS) on raw interactive input
    let mut dec = analyze_command(raw_input, cwd.as_deref());
    let oracle = HookOracle;
    let mut sc = HookShellChecker;
    dec = dec.stricter(inspect_python(
        raw_input,
        &mut sc,
        Some(&oracle),
        cwd.as_deref(),
        "send_input(py)",
        PyInspectOpts {
            allow_syntax_fallback: false,
            allow_dynamic_open_trunc: true,
        },
    ));
    let first_tok = raw_input.split_whitespace().next().unwrap_or("");
    if !matches!(first_tok, "echo" | "printf" | "rg" | "grep") {
        dec = dec.stricter(inspect_js(
            raw_input,
            &mut sc,
            Some(&oracle),
            cwd.as_deref(),
            "send_input(js)",
            JsInspectOpts {
                allow_dynamic_trunc: true,
            },
        ));
    }
    let summary: String = raw_input.chars().take(160).collect();
    (dec, summary)
}

fn handle_workflow(payload: &Value) -> (Decision, String) {
    let args = payload
        .get("toolCall")
        .and_then(|tc| tc.get("args"))
        .and_then(Value::as_object);
    let cwd = get_cwd(payload);

    let script_val = args.and_then(|a| a.get("Script").or_else(|| a.get("script")));
    let sp_val = args.and_then(|a| a.get("ScriptPath").or_else(|| a.get("script_path")));

    if script_val.is_some_and(|v| !v.is_null() && !v.is_string()) {
        return (
            Decision::ForceAsk("delete-guard: run_workflow has non-string Script argument".into()),
            "run_workflow".into(),
        );
    }
    if sp_val.is_some_and(|v| !v.is_null() && !v.is_string()) {
        return (
            Decision::ForceAsk(
                "delete-guard: run_workflow has non-string ScriptPath argument".into(),
            ),
            "run_workflow".into(),
        );
    }

    let script = script_val.and_then(Value::as_str).unwrap_or("").trim();
    let script_path = sp_val.and_then(Value::as_str).unwrap_or("").trim();
    if script.is_empty() && script_path.is_empty() {
        return (
            Decision::ForceAsk(
                "delete-guard: run_workflow missing valid Script/ScriptPath; manual confirmation required".into(),
            ),
            "run_workflow".into(),
        );
    }

    let mut dec = Decision::Allow;
    let mut summary = "run_workflow".to_string();
    if !script.is_empty() {
        let preview: String = script.chars().take(120).collect();
        summary = format!("run_workflow(Script): {preview}");
        let oracle = HookOracle;
        let mut sc = HookShellChecker;
        dec = dec.stricter(inspect_python(
            script,
            &mut sc,
            Some(&oracle),
            cwd.as_deref(),
            "run_workflow(Script)",
            PyInspectOpts {
                allow_syntax_fallback: true,
                allow_dynamic_open_trunc: true,
            },
        ));
    }
    if !script_path.is_empty() {
        let preview: String = script_path.chars().take(120).collect();
        summary = format!("run_workflow(ScriptPath): {preview}");
        let (canon, _) = dg_paths::resolve_canonical_target(script_path, cwd.as_deref());
        if dg_macos_fs::lstat_meta(&canon).is_err() {
            dec = dec.stricter(Decision::ForceAsk(format!(
                "delete-guard: run_workflow ScriptPath '{script_path}' does not exist; manual confirmation required"
            )));
        } else {
            let mut a = Analyzer::new(cwd);
            dec = dec.stricter(a.inspect_script_path_public(
                script_path,
                None,
                Some("python"),
                0,
                true, // force_deny=true for run_workflow(ScriptPath)
            ));
        }
    }
    (dec, summary)
}

/// Write non-`allow` audit entry to `dir/guard.log` using independent `.guard.log.lock`.
pub fn audit_log_to(dir: &Path, mode: &str, dec: &Decision, summary: &str) {
    if dec.is_allow() {
        return;
    }
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let _ = dg_macos_fs::chmod_mode(dir, 0o700);
    let log_path = dir.join("guard.log");
    let bak_path = dir.join("guard.log.1");
    let lock_path = dir.join(".guard.log.lock");

    let lock_opt = dg_macos_fs::open_lock_file(&lock_path).ok();
    let got_lock = lock_opt
        .as_ref()
        .and_then(|lf| dg_macos_fs::flock_try_exclusive(lf).ok())
        .unwrap_or(false);

    if got_lock
        && dg_macos_fs::lstat_meta(&log_path)
            .map(|st| st.size >= LOG_MAX_BYTES)
            .unwrap_or(false)
    {
        let _ = dg_macos_fs::rename_atomic(&log_path, &bak_path);
    }

    let ts = dg_macos_fs::format_local_iso(dg_macos_fs::now_epoch_secs());
    let reason: String = dec
        .format_reason()
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();
    let sum: String = summary.chars().take(200).collect();
    let entry = serde_json::json!({
        "ts": ts,
        "mode": mode,
        "decision": if dec.is_deny() { "deny" } else { "force_ask" },
        "reason": reason,
        "summary": sum,
    });
    if let Ok(mut line) = serde_json::to_vec(&entry) {
        line.push(b'\n');
        if let Ok(mut f) = dg_macos_fs::open_append_0600(&log_path) {
            let _ = f.write_all(&line);
        }
    }
    if got_lock && let Some(ref lf) = lock_opt {
        let _ = dg_macos_fs::flock_unlock(lf);
    }
}

/// Write non-`allow` audit entry to `get_hook_log_dir()/guard.log` using independent `.guard.log.lock`.
pub fn audit_log(mode: &str, dec: &Decision, summary: &str) {
    let dir = dg_paths::get_hook_log_dir();
    audit_log_to(&dir, mode, dec, summary);
}

/// Evaluate a single hook invocation (mode: `cmd` | `write` | `send_input`/`send-input` | `workflow`).
pub fn handle_hook(mode: &str, raw_stdin: &str) -> Decision {
    let dir = dg_paths::get_hook_log_dir();
    handle_hook_with_log_dir(mode, raw_stdin, Some(&dir))
}

fn handle_hook_with_log_dir(mode: &str, raw_stdin: &str, log_dir: Option<&Path>) -> Decision {
    let norm_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "send-input" => "send_input",
        other => {
            return handle_hook_inner(other, raw_stdin, log_dir);
        }
    };
    handle_hook_inner(norm_mode, raw_stdin, log_dir)
}

fn handle_hook_inner(mode: &str, raw_stdin: &str, log_dir: Option<&Path>) -> Decision {
    let payload: Value = if raw_stdin.trim().is_empty() {
        return Decision::ForceAsk(
            "delete-guard: empty hook payload; manual confirmation required".into(),
        );
    } else {
        match serde_json::from_str(raw_stdin) {
            Ok(v) => v,
            Err(e) => {
                return Decision::ForceAsk(format!(
                    "delete-guard fallback (JSONError): {e}; manual confirmation required"
                ));
            }
        }
    };
    if !payload.is_object() {
        return Decision::ForceAsk(
            "delete-guard: invalid hook payload type; manual confirmation required".into(),
        );
    }
    let (dec, summary) = match mode {
        "cmd" => handle_cmd(&payload),
        "write" => handle_write(&payload),
        "send_input" => handle_send_input(&payload),
        "workflow" => handle_workflow(&payload),
        other => (
            Decision::ForceAsk(format!("delete-guard: unknown mode '{other}'")),
            other.to_string(),
        ),
    };
    if let Some(dir) = log_dir {
        audit_log_to(dir, mode, &dec, &summary);
    }
    dec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_on_malformed_inputs() {
        let log_dir = std::env::temp_dir().join(format!(
            "dg-hook-t-log-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(3)
        ));
        assert!(handle_hook_with_log_dir("cmd", "", Some(&log_dir)).is_force_ask());
        assert!(handle_hook_with_log_dir("cmd", "{bad", Some(&log_dir)).is_force_ask());
        assert!(handle_hook_with_log_dir("cmd", "[]", Some(&log_dir)).is_force_ask());
        assert!(
            handle_hook_with_log_dir("bogus", r#"{"cwd":"/tmp"}"#, Some(&log_dir)).is_force_ask()
        );
        assert!(
            handle_hook_with_log_dir(
                "cmd",
                r#"{"toolCall":{"name":"run_command","args":{}}}"#,
                Some(&log_dir)
            )
            .is_force_ask()
        );
        assert!(
            handle_hook_with_log_dir(
                "write",
                r#"{"toolCall":{"name":"write_file","args":{"Content":"x"}}}"#,
                Some(&log_dir)
            )
            .is_force_ask()
        );
        assert!(
            handle_hook_with_log_dir(
                "workflow",
                r#"{"toolCall":{"name":"run_workflow","args":{"Script":42}}}"#,
                Some(&log_dir)
            )
            .is_force_ask()
        );
    }

    #[test]
    fn cmd_write_send_input_and_workflow_modes() {
        let dir = std::env::temp_dir().join(format!(
            "dg-hook-t-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(3)
        ));
        let log_dir = dir.join("logs");
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("ne.txt");
        fs::write(&f, "important").unwrap();
        let fp = f.to_string_lossy().into_owned();

        assert!(handle_hook_with_log_dir("cmd", &serde_json::json!({"cwd": dir, "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf foo"}}}).to_string(), Some(&log_dir)).is_deny());
        assert!(handle_hook_with_log_dir("cmd", &serde_json::json!({"cwd": dir, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status -sb"}}}).to_string(), Some(&log_dir)).is_allow());
        // Omitted Overwrite defaults to overwrite!
        assert!(handle_hook_with_log_dir("write", &serde_json::json!({"cwd": dir, "toolCall": {"name": "write_file", "args": {"Path": fp, "Content": ""}}}).to_string(), Some(&log_dir)).is_deny());
        assert!(handle_hook_with_log_dir("write", &serde_json::json!({"cwd": dir, "toolCall": {"name": "write_file", "args": {"Path": fp, "Content": "", "Overwrite": false}}}).to_string(), Some(&log_dir)).is_allow());
        assert!(handle_hook_with_log_dir("write", &serde_json::json!({"cwd": dir, "toolCall": {"name": "edit_file", "args": {"Path": fp, "Target": "important", "Replacement": "   "}}}).to_string(), Some(&log_dir)).is_deny());
        // send_input 3-engine check
        assert!(handle_hook_with_log_dir("send_input", &serde_json::json!({"cwd": dir, "toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "const fs=require('fs'); fs.rmSync('a')"}}}).to_string(), Some(&log_dir)).is_deny());
        assert!(handle_hook_with_log_dir("send_input", &serde_json::json!({"cwd": dir, "toolCall": {"name": "manage_task", "args": {"Action": "status"}}}).to_string(), Some(&log_dir)).is_allow());
        // workflow Script
        assert!(handle_hook_with_log_dir("workflow", &serde_json::json!({"cwd": dir, "toolCall": {"name": "run_workflow", "args": {"Script": "import os\nos.remove('x')"}}}).to_string(), Some(&log_dir)).is_deny());
        assert!(log_dir.join("guard.log").is_file());
    }
}
