#!/usr/bin/env python3
"""PreToolUse hook entrypoint for delete-guard v3.0.0 (modes: cmd | write | send_input | workflow)."""

from __future__ import annotations

import json
import os
import shlex
import signal
import stat
import sys

if not os.environ.get("PYTHONPYCACHEPREFIX"):
    sys.dont_write_bytecode = True

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

ALLOW = 0
FORCE_ASK = 1
DENY = 2
Decision = tuple[int, str]

_LOG_MAX_BYTES = 1024 * 1024
_EDIT_MAX_BYTES = 262144  # 256 KB cap to keep edit_file inspection well under 2s SIGALRM
_WRITE_PATH_KEYS = ("Path", "path")


def _emit(decision: int, reason: str = "") -> None:
    if decision == DENY:
        obj: dict[str, object] = {"decision": "deny", "reason": reason or "delete-guard blocked irreversible deletion"}
    elif decision == FORCE_ASK:
        obj = {"decision": "force_ask", "reason": reason or "delete-guard requires manual confirmation"}
    else:
        obj = {"decision": "allow"}
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _audit_log(mode: str, decision: int, reason: str, summary: str) -> None:
    if decision == ALLOW:
        return
    try:
        import time

        from protected_paths import get_state_dir

        sdir = get_state_dir()
        os.makedirs(sdir, mode=0o700, exist_ok=True)
        log_path = os.path.join(sdir, "guard.log")
        if os.path.exists(log_path) and os.path.getsize(log_path) >= _LOG_MAX_BYTES:
            os.replace(log_path, log_path + ".1")
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "mode": mode,
            "decision": "deny" if decision == DENY else "force_ask",
            "reason": reason[:300],
            "summary": summary[:200],
        }
        line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(log_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        # Never fail hook if audit dir is read-only
        pass


def _get_cwd(payload: dict[str, object]) -> str | None:
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        return cwd.strip()
    wss = payload.get("workspacePaths")
    if isinstance(wss, list) and wss and isinstance(wss[0], str) and wss[0].strip():
        return wss[0].strip()
    return None


def _handle_cmd(payload: dict[str, object]) -> tuple[Decision, str]:
    from shell_parser import analyze_command

    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    cmd = args.get("CommandLine")
    if cmd is None:
        return (FORCE_ASK, "delete-guard: missing CommandLine argument"), ""
    if not isinstance(cmd, str):
        return (FORCE_ASK, "delete-guard: non-string CommandLine argument"), ""
    is_daemon = bool(args.get("IsDaemon", False))
    cwd = _get_cwd(payload)
    dec = analyze_command(cmd, cwd=cwd, is_daemon=is_daemon)
    return dec, cmd[:160]


def _edit_would_blank_file(canon: str, args: dict[str, object]) -> int | None:
    """Return original byte size if edit_file reduces a non-empty file (<=256KB) to empty/whitespace, else None."""
    from script_inspector import read_regular_file_bounded

    try:
        st = os.stat(canon)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _EDIT_MAX_BYTES:
        return None

    edits_raw = args.get("Edits")
    ops: list[tuple[str, str]] = []
    if isinstance(edits_raw, list) and edits_raw:
        for item in edits_raw:
            if not isinstance(item, dict):
                continue
            tgt = item.get("Target")
            rep = item.get("Replacement")
            if isinstance(tgt, str) and isinstance(rep, str):
                ops.append((tgt, rep))
    else:
        tgt = args.get("Target")
        rep = args.get("Replacement")
        if isinstance(tgt, str) and isinstance(rep, str):
            ops.append((tgt, rep))

    if not ops:
        return None

    text, err = read_regular_file_bounded(canon, max_bytes=_EDIT_MAX_BYTES)
    if err is not None or text is None or not text.strip():
        return None

    updated = text
    changed = False
    for tgt, rep in ops:
        if tgt and tgt in updated:
            updated = updated.replace(tgt, rep)
            changed = True
    if changed and updated.strip() == "":
        return st.st_size
    return None


def _handle_write(payload: dict[str, object]) -> tuple[Decision, str]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tname = str(tc.get("name") or "")
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    cwd = _get_cwd(payload)

    target: str | None = None
    for key in _WRITE_PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            target = val.strip()
            break
    if not target:
        return (FORCE_ASK, "delete-guard: write tool missing target path argument; manual confirmation required"), tname

    from protected_paths import resolve_canonical_target

    canon, _ = resolve_canonical_target(target, cwd=cwd)
    quoted_target = shlex.quote(target)

    if tname == "write_file":
        content = args.get("Content")
        overwrite = args.get("Overwrite")
        is_append = bool(args.get("Append", False))
        is_overwrite = (not is_append) and (overwrite is not False)
        if is_overwrite and isinstance(content, str) and content.strip() == "":
            try:
                st = os.stat(canon)
                if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                    return (
                        DENY,
                        f"[DG-TRUNC-WRITE] write_file blanks existing non-empty file '{target}' ({st.st_size} bytes) | Safe alternative: safe-trash -- {quoted_target} && recreate empty file",
                    ), target
            except OSError:
                pass
    elif tname == "edit_file":
        blanked_size = _edit_would_blank_file(canon, args)
        if blanked_size is not None:
            return (
                DENY,
                f"[DG-TRUNC-WRITE] edit_file wipes existing non-empty file '{target}' ({blanked_size} bytes) to empty/whitespace | Safe alternative: safe-trash -- {quoted_target} && recreate file, or keep content",
            ), target

    return (ALLOW, ""), target


def _static_truncation_risk(raw_target: str, cwd: str | None) -> str | None:
    if not raw_target or raw_target == "/dev/null":
        return None
    from protected_paths import resolve_canonical_target

    canon, _ = resolve_canonical_target(raw_target, cwd=cwd)
    try:
        st = os.stat(canon)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return f"inaccessible existing target '{raw_target}'"
    if stat.S_ISREG(st.st_mode) and st.st_size == 0:
        return None
    return f"existing non-empty file '{raw_target}' ({st.st_size} bytes)"


def _handle_send_input(payload: dict[str, object]) -> tuple[Decision, str]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tname = str(tc.get("name") or "")
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    cwd = _get_cwd(payload)

    action = str(args.get("Action") if "Action" in args else args.get("action") or "").strip().lower()
    if tname == "manage_task" and action != "send_input":
        return (ALLOW, ""), action

    raw_input = args.get("Input") if "Input" in args else args.get("input")
    if raw_input is None or not isinstance(raw_input, str) or not raw_input.strip():
        return (ALLOW, ""), ""

    from script_inspector import inspect_js, inspect_python, stricter
    from shell_parser import analyze_command

    dec = analyze_command(raw_input, cwd=cwd, is_daemon=False)
    dec = stricter(
        dec,
        inspect_python(
            raw_input,
            lambda s: analyze_command(s, cwd=cwd),
            "send_input(py)",
            allow_syntax_fallback=False,
            truncation_checker=lambda p: _static_truncation_risk(p, cwd),
            allow_dynamic_open_trunc=True,
        ),
    )
    first_tok = raw_input.lstrip().split(None, 1)[0] if raw_input.strip() else ""
    if first_tok not in ("echo", "printf", "rg", "grep"):
        dec = stricter(dec, inspect_js(raw_input, lambda s: analyze_command(s, cwd=cwd), "send_input(js)"))
    return dec, raw_input[:160]


def _handle_workflow(payload: dict[str, object]) -> tuple[Decision, str]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    cwd = _get_cwd(payload)

    script_val = args.get("Script") if "Script" in args else args.get("script")
    script_path_val = args.get("ScriptPath") if "ScriptPath" in args else args.get("script_path")

    if script_val is not None and not isinstance(script_val, str):
        return (FORCE_ASK, "delete-guard: run_workflow has non-string Script argument"), "run_workflow"
    if script_path_val is not None and not isinstance(script_path_val, str):
        return (FORCE_ASK, "delete-guard: run_workflow has non-string ScriptPath argument"), "run_workflow"

    script = script_val.strip() if isinstance(script_val, str) else ""
    script_path = script_path_val.strip() if isinstance(script_path_val, str) else ""

    if not script and not script_path:
        return (FORCE_ASK, "delete-guard: run_workflow missing valid Script/ScriptPath; manual confirmation required"), "run_workflow"

    from script_inspector import inspect_python, stricter

    dec: Decision = (ALLOW, "")
    summary = "run_workflow"

    def _lazy_shell_check(cmd_str: str) -> Decision:
        from shell_parser import analyze_command

        return analyze_command(cmd_str, cwd=cwd)

    if script:
        summary = f"run_workflow(Script): {script[:120]}"
        dec = stricter(
            dec,
            inspect_python(
                script,
                _lazy_shell_check,
                "run_workflow(Script)",
                allow_syntax_fallback=True,
                truncation_checker=lambda p: _static_truncation_risk(p, cwd),
                allow_dynamic_open_trunc=True,
            ),
        )

    if script_path:
        from shell_parser import Analyzer, expanded_abs

        summary = f"run_workflow(ScriptPath): {script_path[:120]}"
        abs_path = expanded_abs(script_path, cwd)
        if not os.path.lexists(abs_path):
            dec = stricter(
                dec,
                (FORCE_ASK, f"delete-guard: run_workflow ScriptPath '{script_path}' does not exist; manual confirmation required"),
            )
        else:
            dec = stricter(dec, Analyzer(initial_cwd=cwd)._inspect_script_path(script_path, cwd, "python", 0, force_deny=True))

    return dec, summary


def _alarm_handler(_signum: int, _frame: object) -> None:
    raise TimeoutError("delete-guard analysis timed out")


def main() -> int:
    mode = sys.argv[1].strip().lower() if len(sys.argv) >= 2 else "cmd"
    timeout_sec = 3 if mode == "cmd" else 2
    try:
        signal.signal(signal.SIGALRM, _alarm_handler)
        signal.alarm(timeout_sec)
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw and raw.strip() else {}
        if not isinstance(payload, dict):
            _emit(FORCE_ASK, "delete-guard: invalid hook payload type; manual confirmation required")
            return 0
        if mode == "cmd":
            dec, summary = _handle_cmd(payload)
        elif mode == "write":
            dec, summary = _handle_write(payload)
        elif mode == "send_input":
            dec, summary = _handle_send_input(payload)
        elif mode == "workflow":
            dec, summary = _handle_workflow(payload)
        else:
            dec, summary = (FORCE_ASK, f"delete-guard: unknown mode '{mode}'"), mode
        signal.alarm(0)
        _audit_log(mode, dec[0], dec[1], summary)
        _emit(dec[0], dec[1])
        return 0
    except BaseException as exc:  # noqa: BLE001 — fail-safe converts any error into force_ask
        try:
            signal.alarm(0)
        except Exception:  # noqa: BLE001, S110
            pass
        reason = f"delete-guard fallback ({type(exc).__name__}): manual confirmation required"
        _audit_log(mode, FORCE_ASK, reason, str(exc))
        _emit(FORCE_ASK, reason)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
