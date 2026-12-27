#!/bin/sh
# install.sh — Build (if needed) and atomically install delete-guard v4.0.0 (zero irreversible deletion).
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
BIN="${DELETE_GUARD_BIN:-$REPO_DIR/target/release/delete-guard}"

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh [options]

Options:
  --plugin-dir <dir>   Target plugin directory (default: ~/.gemini/config/plugins/delete-guard)
  --bin-dir <dir>      Target CLI bin directory (default: ~/.local/bin)
  --backup-dir <dir>   Backup destination directory (default: ~/.gemini/config-backups/delete-guard-install-<ts>)
  --dry-run            Print planned actions without writing files
  --no-backup          Skip backing up existing targets before overwriting
  -h, --help           Show this help message
EOF
}

# Normalize --flag=value into --flag value for delete-guard install
if [ $# -gt 0 ]; then
  # Build normalized argument list using positional parameters cleanly
  _orig_n=$#
  _i=0
  while [ "$_i" -lt "$_orig_n" ]; do
    _arg=$1
    shift
    case "$_arg" in
    -h | --help)
      usage
      exit 0
      ;;
    --plugin-dir=* | --bin-dir=* | --backup-dir=* | --repo-dir=*)
      set -- "$@" "${_arg%%=*}" "${_arg#*=}"
      ;;
    *)
      set -- "$@" "$_arg"
      ;;
    esac
    _i=$((_i + 1))
  done
fi

if [ ! -x "$BIN" ]; then
  printf 'install.sh: release binary missing; building with cargo build --release --locked...\n'
  (CDPATH='' cd -- "$REPO_DIR" && cargo build --release --locked)
fi

exec "$BIN" install --repo-dir "$REPO_DIR" "$@"
