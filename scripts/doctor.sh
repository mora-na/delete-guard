#!/bin/sh
# doctor.sh — Zero-Python health check, Gate B syscall audit, manifest verification & smoke tests.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

PLUGIN_DIR="$HOME/.gemini/config/plugins/delete-guard"
BIN_DIR="$HOME/.local/bin"
REPO_ONLY=0
FAILURES=0
MAX_BIN_BYTES=$((8 * 1024 * 1024))

usage() {
  cat <<'EOF'
Usage: ./scripts/doctor.sh [options]

Options:
  --plugin-dir <dir>   Installed plugin directory (default: ~/.gemini/config/plugins/delete-guard)
  --bin-dir <dir>      Installed CLI bin directory (default: ~/.local/bin)
  --repo-only          Validate repository files and release binary only
  -h, --help           Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
  --plugin-dir)
    [ $# -ge 2 ] || {
      printf 'doctor.sh: missing value for --plugin-dir\n' >&2; exit 64
    }
    PLUGIN_DIR="$2"
    shift 2
    ;;
  --plugin-dir=*)
    PLUGIN_DIR="${1#--plugin-dir=}"
    shift
    ;;
  --bin-dir)
    [ $# -ge 2 ] || {
      printf 'doctor.sh: missing value for --bin-dir\n' >&2; exit 64
    }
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
  -h | --help)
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

check_binary_gate_b() {
  _label=$1
  _path=$2
  if [ -L "$_path" ]; then
    fail "$_label must not be a symlink: $_path"
    return
  fi
  if [ ! -f "$_path" ] || [ ! -x "$_path" ]; then
    fail "$_label missing or not executable: $_path"
    return
  fi
  _size=$(wc -c <"$_path" | tr -d ' ')
  if [ "$_size" -gt "$MAX_BIN_BYTES" ]; then
    fail "$_label exceeds 8 MiB budget: ${_size} bytes"
  else
    ok "$_label size ok: ${_size} bytes"
  fi
  if command -v nm >/dev/null 2>&1; then
    _hits=$(nm -u "$_path" 2>/dev/null | grep -E '_(unlink|unlinkat|rmdir|remove)$' || true)
    if [ -n "$_hits" ]; then
      fail "$_label Gate B forbidden delete syscall(s): $_hits"
    else
      ok "$_label Gate B zero delete syscalls"
    fi
  else
    fail "nm tool not found for Gate B audit"
  fi
}

# 1. Repository metadata & JSON validity (zero Python)
for rel in plugin.json hooks.json rules/AGENTS.md; do
  if [ -f "$REPO_DIR/$rel" ]; then
    ok "repo file exists: $rel"
  else
    fail "repo file missing: $rel"
  fi
done

if command -v jq >/dev/null 2>&1; then
  for jf in "$REPO_DIR/plugin.json" "$REPO_DIR/hooks.json"; do
    if jq -e . "$jf" >/dev/null 2>&1; then
      ok "valid JSON: $jf"
    else
      fail "invalid JSON: $jf"
    fi
  done
else
  fail "jq not found for JSON validation"
fi

if [ "$REPO_ONLY" -eq 1 ]; then
  BIN="$REPO_DIR/target/release/delete-guard"
  check_binary_gate_b "repo release binary" "$BIN"
  if [ -x "$BIN" ]; then
    AUDIT_DIR="${TMPDIR:-/tmp}/dg-doctor-repo-audit-$$"
    _home="$HOME"
    _d1=$(printf '{"cwd":"%s","toolCall":{"name":"run_command","args":{"CommandLine":"rm -rf foo"}}}' "$_home" | DELETE_GUARD_LOG_DIR="$AUDIT_DIR" "$BIN" hook cmd)
    _d2=$(printf '{"cwd":"%s","toolCall":{"name":"run_command","args":{"CommandLine":"git status -sb"}}}' "$_home" | DELETE_GUARD_LOG_DIR="$AUDIT_DIR" "$BIN" hook cmd)
    _d3=$(printf '{"cwd":"%s","toolCall":{"name":"write_file","args":{"Path":"%s/.gemini/config/AGENTS.md","Content":"ok"}}}' "$_home" "$_home" | DELETE_GUARD_LOG_DIR="$AUDIT_DIR" "$BIN" hook write)
    if printf '%s' "$_d1" | grep -q '"decision":"deny"' && printf '%s' "$_d1" | grep -q '\[DG-DEL-CMD\]' &&
      printf '%s' "$_d2" | grep -q '"decision":"allow"' &&
      printf '%s' "$_d3" | grep -q '"decision":"allow"'; then
      ok "repo live hook smoke tests passed"
    else
      fail "repo live hook smoke tests failed: d1=$_d1 d2=$_d2 d3=$_d3"
    fi
  fi
else
  PBIN="$PLUGIN_DIR/bin/delete-guard"
  STBIN="$BIN_DIR/safe-trash"
  SRBIN="$BIN_DIR/safe-restore"
  check_binary_gate_b "installed plugin bin" "$PBIN"
  check_binary_gate_b "installed safe-trash" "$STBIN"
  check_binary_gate_b "installed safe-restore" "$SRBIN"

  # Delegate manifest SHA256, version, live hook smoke, & Trash checks to Rust doctor
  if [ -x "$PBIN" ]; then
    if "$PBIN" doctor --plugin-dir "$PLUGIN_DIR" --bin-dir "$BIN_DIR"; then
      ok "rust doctor subcommand passed"
    else
      fail "rust doctor subcommand failed"
    fi
  fi
fi

if [ "$FAILURES" -gt 0 ]; then
  printf 'doctor.sh: %d check(s) failed\n' "$FAILURES" >&2
  exit 1
fi
printf 'doctor.sh: all checks passed\n'
