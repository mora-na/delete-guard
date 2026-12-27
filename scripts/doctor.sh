#!/bin/sh
# doctor.sh — Health check, SHA256 drift verification, and live hook smoke tests (zero irreversible deletion).
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

PLUGIN_DIR="$HOME/.gemini/config/plugins/delete-guard"
BIN_DIR="$HOME/.local/bin"
REPO_ONLY=0
FAILURES=0

usage() {
  cat <<'EOF'
Usage: ./scripts/doctor.sh [options]

Options:
  --plugin-dir <dir>   Installed plugin directory (default: ~/.gemini/config/plugins/delete-guard)
  --bin-dir <dir>      Installed CLI bin directory (default: ~/.local/bin)
  --repo-only          Validate repository files only without comparing to installed targets
  -h, --help           Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --plugin-dir)
      [ $# -ge 2 ] || { printf 'doctor.sh: missing value for --plugin-dir\n' >&2; exit 64; }
      PLUGIN_DIR="$2"
      shift 2
      ;;
    --plugin-dir=*)
      PLUGIN_DIR="${1#--plugin-dir=}"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || { printf 'doctor.sh: missing value for --bin-dir\n' >&2; exit 64; }
      BIN_DIR="$2"
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#--bin-dir=}"
      shift
      ;;
    --repo-only)
      REPO_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'doctor.sh: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 64
      ;;
  esac
done

ok() {
  printf '[PASS] %s\n' "$1"
}

fail() {
  printf '[FAIL] %s\n' "$1"
  FAILURES=$((FAILURES + 1))
}

pick_python() {
  if [ -x /opt/homebrew/opt/python@3.12/libexec/bin/python3 ]; then
    printf '%s\n' /opt/homebrew/opt/python@3.12/libexec/bin/python3
  else
    command -v python3 2>/dev/null || true
  fi
}

PY=$(pick_python)
if [ -z "$PY" ] || [ ! -x "$PY" ]; then
  fail "python3 interpreter not found"
  exit 1
fi

PLUGIN_FILES="
plugin.json
hooks.json
rules/AGENTS.md
bin/run_guard.sh
bin/delete_guard.py
bin/shell_parser.py
bin/script_inspector.py
bin/protected_paths.py
tests/test_delete_guard.py
"

# 1. Repository completeness & executable bits
for rel in $PLUGIN_FILES; do
  if [ -f "$REPO_DIR/$rel" ]; then
    ok "repo file exists: $rel"
  else
    fail "repo file missing: $rel"
  fi
done
for exe in bin/run_guard.sh bin/delete_guard.py cli/safe-trash cli/safe-restore scripts/install.sh scripts/doctor.sh; do
  if [ -x "$REPO_DIR/$exe" ]; then
    ok "repo executable: $exe"
  else
    fail "repo not executable: $exe"
  fi
done

# 2. JSON validity
for jf in "$REPO_DIR/plugin.json" "$REPO_DIR/hooks.json"; do
  if "$PY" -B -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$jf" 2>/dev/null; then
    ok "valid JSON: $jf"
  else
    fail "invalid JSON: $jf"
  fi
done

# 3. Python AST syntax check (in-memory, never creates __pycache__)
if "$PY" -B -c '
import ast, pathlib, sys
for p in sys.argv[1:]:
    ast.parse(pathlib.Path(p).read_text(encoding="utf-8"), filename=p)
' \
  "$REPO_DIR/bin/delete_guard.py" \
  "$REPO_DIR/bin/shell_parser.py" \
  "$REPO_DIR/bin/script_inspector.py" \
  "$REPO_DIR/bin/protected_paths.py" \
  "$REPO_DIR/cli/safe-trash" \
  "$REPO_DIR/cli/safe-restore" \
  "$REPO_DIR/tests/test_delete_guard.py"; then
  ok "AST syntax check passed for repo Python files & CLIs"
else
  fail "AST syntax check failed"
fi

# Determine active smoke-test target
if [ "$REPO_ONLY" -eq 1 ]; then
  TARGET_PLUGIN_DIR="$REPO_DIR"
  TARGET_ST="$REPO_DIR/cli/safe-trash"
  TARGET_SR="$REPO_DIR/cli/safe-restore"
else
  TARGET_PLUGIN_DIR="$PLUGIN_DIR"
  TARGET_ST="$BIN_DIR/safe-trash"
  TARGET_SR="$BIN_DIR/safe-restore"

  # 4. SHA256 drift check against installed plugin & CLIs
  for rel in $PLUGIN_FILES; do
    if [ ! -f "$PLUGIN_DIR/$rel" ]; then
      fail "MISSING installed file: $PLUGIN_DIR/$rel"
      continue
    fi
    repo_sum=$(shasum -a 256 "$REPO_DIR/$rel" | awk '{print $1}')
    inst_sum=$(shasum -a 256 "$PLUGIN_DIR/$rel" | awk '{print $1}')
    if [ "$repo_sum" = "$inst_sum" ]; then
      ok "MATCH plugin/$rel"
    else
      fail "DRIFT plugin/$rel (repo=${repo_sum%????????????????????????????????????????????????} installed=${inst_sum%????????????????????????????????????????????????})"
    fi
  done

  for cli in safe-trash safe-restore; do
    if [ ! -f "$BIN_DIR/$cli" ]; then
      fail "MISSING installed CLI: $BIN_DIR/$cli"
      continue
    fi
    if [ ! -x "$BIN_DIR/$cli" ]; then
      fail "installed CLI not executable: $BIN_DIR/$cli"
    fi
    repo_sum=$(shasum -a 256 "$REPO_DIR/cli/$cli" | awk '{print $1}')
    inst_sum=$(shasum -a 256 "$BIN_DIR/$cli" | awk '{print $1}')
    if [ "$repo_sum" = "$inst_sum" ]; then
      ok "MATCH cli/$cli"
    else
      fail "DRIFT cli/$cli (repo=${repo_sum%????????????????????????????????????????????????} installed=${inst_sum%????????????????????????????????????????????????})"
    fi
  done
fi

# 5. Live hook smoke tests (isolated audit state dir, never pollutes real guard.log)
AUDIT_DIR="${TMPDIR:-/tmp}/dg-doctor-audit"
if [ -x "$TARGET_PLUGIN_DIR/bin/run_guard.sh" ]; then
  if SAFE_TRASH_STATE_DIR="$AUDIT_DIR" "$PY" -B -c '
import json, os, subprocess, sys
guard = sys.argv[1]
home = os.path.expanduser("~")
cases = [
    ("cmd", {"cwd": home, "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf foo"}}}, "deny", "[DG-DEL-CMD]"),
    ("cmd", {"cwd": home, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status -sb"}}}, "allow", ""),
    ("write", {"cwd": home, "toolCall": {"name": "write_file", "args": {"Path": os.path.join(home, ".gemini/config/AGENTS.md"), "Content": "ok"}}}, "allow", ""),
]
for mode, payload, exp_dec, exp_sub in cases:
    p = subprocess.run(["/bin/sh", guard, mode], input=json.dumps(payload), capture_output=True, text=True, timeout=5, check=False)
    if p.returncode != 0:
        sys.stderr.write(f"rc={p.returncode} mode={mode}\n")
        sys.exit(1)
    data = json.loads(p.stdout.strip())
    if data.get("decision") != exp_dec:
        sys.stderr.write(f"expected {exp_dec} got {data} for {mode}\n")
        sys.exit(1)
    if exp_sub and exp_sub not in data.get("reason", ""):
        sys.stderr.write(f"missing {exp_sub} in {data}\n")
        sys.exit(1)
' "$TARGET_PLUGIN_DIR/bin/run_guard.sh"; then
    ok "hook smoke tests passed (rm->deny, git status->allow, config write->allow)"
  else
    fail "hook smoke tests failed"
  fi
else
  fail "hook wrapper not executable: $TARGET_PLUGIN_DIR/bin/run_guard.sh"
fi

# 6. CLI version & Trash directory writability
if [ -x "$TARGET_ST" ] && st_ver=$("$TARGET_ST" --version 2>/dev/null); then
  ok "safe-trash version: $st_ver"
else
  fail "safe-trash --version failed: $TARGET_ST"
fi
if [ -x "$TARGET_SR" ] && sr_ver=$("$TARGET_SR" --version 2>/dev/null); then
  ok "safe-restore version: $sr_ver"
else
  fail "safe-restore --version failed: $TARGET_SR"
fi
if [ -d "$HOME/.Trash" ] && [ -w "$HOME/.Trash" ] && [ -x "$HOME/.Trash" ]; then
  ok "Trash dir accessible: $HOME/.Trash"
else
  fail "Trash dir not writable/searchable: $HOME/.Trash"
fi

if [ "$FAILURES" -gt 0 ]; then
  printf 'doctor.sh: %d check(s) failed\n' "$FAILURES" >&2
  exit 1
fi
printf 'doctor.sh: all checks passed\n'
