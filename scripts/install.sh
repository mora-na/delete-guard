#!/bin/sh
# install.sh — Install or sync delete-guard plugin and safe-trash/safe-restore CLIs (zero irreversible deletion).
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

PLUGIN_DIR="$HOME/.gemini/config/plugins/delete-guard"
BIN_DIR="$HOME/.local/bin"
TS=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR="$HOME/.gemini/config-backups/delete-guard-install-$TS"
BACKUP_DIR_EXPLICIT=0
DRY_RUN=0
DO_BACKUP=1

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

while [ $# -gt 0 ]; do
  case "$1" in
    --plugin-dir)
      [ $# -ge 2 ] || { printf 'install.sh: missing value for --plugin-dir\n' >&2; exit 64; }
      PLUGIN_DIR="$2"
      shift 2
      ;;
    --plugin-dir=*)
      PLUGIN_DIR="${1#--plugin-dir=}"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || { printf 'install.sh: missing value for --bin-dir\n' >&2; exit 64; }
      BIN_DIR="$2"
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#--bin-dir=}"
      shift
      ;;
    --backup-dir)
      [ $# -ge 2 ] || { printf 'install.sh: missing value for --backup-dir\n' >&2; exit 64; }
      BACKUP_DIR="$2"
      BACKUP_DIR_EXPLICIT=1
      shift 2
      ;;
    --backup-dir=*)
      BACKUP_DIR="${1#--backup-dir=}"
      BACKUP_DIR_EXPLICIT=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --no-backup)
      DO_BACKUP=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'install.sh: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 64
      ;;
  esac
done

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

# Validate source repository completeness
for rel in $PLUGIN_FILES; do
  if [ ! -f "$REPO_DIR/$rel" ]; then
    printf 'install.sh: missing repo file: %s\n' "$REPO_DIR/$rel" >&2
    exit 1
  fi
done
for cli in safe-trash safe-restore; do
  if [ ! -f "$REPO_DIR/cli/$cli" ]; then
    printf 'install.sh: missing repo CLI: %s\n' "$REPO_DIR/cli/$cli" >&2
    exit 1
  fi
done

NEEDS_BACKUP=0
if [ -d "$PLUGIN_DIR" ] || [ -e "$BIN_DIR/safe-trash" ] || [ -e "$BIN_DIR/safe-restore" ]; then
  NEEDS_BACKUP=1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  printf '[dry-run] repo:       %s\n' "$REPO_DIR"
  printf '[dry-run] plugin-dir: %s\n' "$PLUGIN_DIR"
  printf '[dry-run] bin-dir:    %s\n' "$BIN_DIR"
  if [ "$DO_BACKUP" -eq 1 ] && [ "$NEEDS_BACKUP" -eq 1 ]; then
    printf '[dry-run] backup-dir: %s\n' "$BACKUP_DIR"
  else
    printf '[dry-run] backup:     skipped\n'
  fi
  for rel in $PLUGIN_FILES; do
    printf '[dry-run] copy %s -> %s/%s\n' "$REPO_DIR/$rel" "$PLUGIN_DIR" "$rel"
  done
  for cli in safe-trash safe-restore; do
    printf '[dry-run] copy %s/cli/%s -> %s/%s\n' "$REPO_DIR" "$cli" "$BIN_DIR" "$cli"
  done
  exit 0
fi

# Back up any existing target before overwriting
BACKUP_CREATED=""
if [ "$DO_BACKUP" -eq 1 ] && [ "$NEEDS_BACKUP" -eq 1 ]; then
  if [ -e "$BACKUP_DIR" ] && [ "$BACKUP_DIR_EXPLICIT" -eq 0 ]; then
    BACKUP_DIR="${BACKUP_DIR}-$$"
  fi
  mkdir -p "$BACKUP_DIR"
  if [ -d "$PLUGIN_DIR" ]; then
    cp -Rp "$PLUGIN_DIR" "$BACKUP_DIR/delete-guard"
  fi
  if [ -e "$BIN_DIR/safe-trash" ]; then
    cp -p "$BIN_DIR/safe-trash" "$BACKUP_DIR/safe-trash"
  fi
  if [ -e "$BIN_DIR/safe-restore" ]; then
    cp -p "$BIN_DIR/safe-restore" "$BACKUP_DIR/safe-restore"
  fi
  BACKUP_CREATED="$BACKUP_DIR"
fi

# Copy plugin tree
mkdir -p "$PLUGIN_DIR/rules" "$PLUGIN_DIR/bin" "$PLUGIN_DIR/tests" "$BIN_DIR"
for rel in $PLUGIN_FILES; do
  cp -p "$REPO_DIR/$rel" "$PLUGIN_DIR/$rel"
done

# Copy CLIs
cp -p "$REPO_DIR/cli/safe-trash" "$BIN_DIR/safe-trash"
cp -p "$REPO_DIR/cli/safe-restore" "$BIN_DIR/safe-restore"

# Ensure executable permissions
chmod 755 "$PLUGIN_DIR/bin/run_guard.sh" "$PLUGIN_DIR/bin/delete_guard.py" "$BIN_DIR/safe-trash" "$BIN_DIR/safe-restore"

printf 'Installed delete-guard to: %s\n' "$PLUGIN_DIR"
printf 'Installed CLIs to:         %s (safe-trash, safe-restore)\n' "$BIN_DIR"
if [ -n "$BACKUP_CREATED" ]; then
  printf 'Backup created at:         %s\n' "$BACKUP_CREATED"
fi
printf 'Next step: %s/doctor.sh --plugin-dir "%s" --bin-dir "%s"\n' "$SCRIPT_DIR" "$PLUGIN_DIR" "$BIN_DIR"
