#!/bin/sh
# run_guard.sh — fail-closed PreToolUse wrapper for delete-guard (never outputs {} or bare exec)
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export PATH

MODE="${1:-cmd}"
case "$0" in
  */*) SCRIPT_DIR=${0%/*} ;;
  *) SCRIPT_DIR=. ;;
esac

fallback() {
  printf '{"decision":"force_ask","reason":"delete-guard fallback: guard failed to execute; manual confirmation required"}\n'
  exit 0
}

PY="${AG_DELETE_GUARD_PYTHON:-}"
if [ -n "$PY" ]; then
  if [ ! -x "$PY" ]; then
    fallback
  fi
elif [ -x /opt/homebrew/opt/python@3.12/libexec/bin/python3 ]; then
  PY="/opt/homebrew/opt/python@3.12/libexec/bin/python3"
else
  PY=$(command -v python3 2>/dev/null || true)
  if [ -z "$PY" ] || [ ! -x "$PY" ]; then
    for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
      if [ -x "$cand" ]; then
        PY="$cand"
        break
      fi
    done
  fi
fi

if [ -z "$PY" ] || [ ! -x "$PY" ]; then
  fallback
fi

: "${PYTHONPYCACHEPREFIX:=/tmp/agy-dg-pyc-${USER:-default}}"
export PYTHONPYCACHEPREFIX

out=$("$PY" -S "$SCRIPT_DIR/delete_guard.py" "$MODE" 2>/dev/null)
rc=$?

if [ "$rc" -ne 0 ] || [ -z "$out" ]; then
  fallback
fi

case "$out" in
  *'"decision"'*)
    printf '%s\n' "$out"
    exit 0
    ;;
  *)
    fallback
    ;;
esac
