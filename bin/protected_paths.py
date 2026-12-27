"""Single source of truth for minimal anti-footgun path checks (Layer 1: safe-trash / safe-restore)."""

from __future__ import annotations

import os
import sys
import unicodedata

if not os.environ.get("PYTHONPYCACHEPREFIX"):
    sys.dont_write_bytecode = True

DEFAULT_STATE_DIR = os.path.join(os.path.expanduser("~"), ".local", "state", "safe-trash")


def get_state_dir() -> str:
    env_dir = os.environ.get("SAFE_TRASH_STATE_DIR", "").strip()
    if env_dir:
        return os.path.expanduser(env_dir)
    return DEFAULT_STATE_DIR


def get_trash_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".Trash")


def normalize_apfs(path: str) -> str:
    """Normalize Unicode NFC and casefold for APFS case-insensitive comparison."""
    cleaned = path.rstrip("/") if path != "/" else "/"
    if not cleaned:
        cleaned = "/"
    return unicodedata.normalize("NFC", cleaned).casefold()


def strip_trailing_slashes(path: str) -> str:
    if path == "/":
        return "/"
    stripped = path.rstrip("/")
    return stripped if stripped else "/"


def expand_user_path(raw_path: str) -> str:
    if raw_path == "~" or raw_path.startswith("~/"):
        return os.path.expanduser(raw_path)
    return raw_path


def _resolve_longest_existing_ancestor(abs_path: str) -> str:
    """Resolve realpath on the longest existing ancestor without dereferencing leaf symlink."""
    cur = strip_trailing_slashes(abs_path)
    tail: list[str] = []
    while True:
        if os.path.lexists(cur):
            real = os.path.realpath(cur)
            if tail:
                return strip_trailing_slashes(os.path.join(real, *reversed(tail)))
            return strip_trailing_slashes(real)
        parent, name = os.path.split(cur)
        if parent == cur:
            return strip_trailing_slashes(abs_path)
        tail.append(name)
        cur = parent


def resolve_canonical_target(
    raw_path: str,
    cwd: str | None = None,
) -> tuple[str, tuple[int, int] | None]:
    """Return (canonical_abs_path_without_leaf_deref, (st_dev, st_ino) | None)."""
    expanded = expand_user_path(raw_path)
    if not os.path.isabs(expanded):
        base = cwd if cwd else os.getcwd()
        expanded = os.path.join(base, expanded)
    expanded = strip_trailing_slashes(expanded)

    # Preserve leaf symlink (do NOT realpath the leaf itself), resolve parent realpath.
    parent = os.path.dirname(expanded)
    name = os.path.basename(expanded)
    if not name:
        canon = "/"
    else:
        canon_parent = _resolve_longest_existing_ancestor(parent)
        canon = "/" + name if canon_parent == "/" else os.path.join(canon_parent, name)
    canon = strip_trailing_slashes(canon)

    ino_pair: tuple[int, int] | None = None
    try:
        st = os.lstat(canon)
        ino_pair = (st.st_dev, st.st_ino)
    except OSError:
        try:
            st = os.lstat(expanded)
            ino_pair = (st.st_dev, st.st_ino)
        except OSError:
            ino_pair = None
    return canon, ino_pair


def _is_equal_or_ancestor(candidate: str, protected: str) -> bool:
    if candidate == protected:
        return True
    if candidate == "/":
        return True
    return protected.startswith(candidate + "/")


def _is_equal_or_descendant(candidate: str, protected: str) -> bool:
    if candidate == protected:
        return True
    if protected == "/":
        return True
    return candidate.startswith(protected + "/")


def _build_paths() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Minimal anti-footgun path floor ONLY: OS core + Trash loop guard + safe-trash state."""
    home = os.path.realpath(os.path.expanduser("~"))
    state_dir = get_state_dir()
    state_canon, _ = resolve_canonical_target(state_dir)
    default_state_canon, _ = resolve_canonical_target(DEFAULT_STATE_DIR)

    trash_exact_and_ancestors = (
        "/",
        "/Users",
        home,
        "/private",
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/var/tmp",
        "/private/var/tmp",
        "/Applications",
        "/Volumes",
    )

    state_subtrees = {default_state_canon, state_canon}
    trash_subtrees = (
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/Library",
        "/etc",
        "/private/etc",
        "/dev",
        os.path.join(home, ".Trash"),
        *sorted(state_subtrees),
    )

    return trash_exact_and_ancestors, trash_subtrees


def _stat_inodes(paths: tuple[str, ...] | set[str] | list[str]) -> set[tuple[int, int]]:
    out: set[tuple[int, int]] = set()
    for p in paths:
        try:
            st = os.lstat(p)
            out.add((st.st_dev, st.st_ino))
        except OSError:
            continue
    return out


def _canon_norm_list(paths: tuple[str, ...] | set[str] | list[str]) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for p in paths:
        canon, _ = resolve_canonical_target(p)
        result.append((p, normalize_apfs(canon)))
    return result


def _check_policy(
    raw_path: str,
    cwd: str | None,
    exact_and_ancestors: tuple[str, ...] | set[str] | list[str],
    subtrees: tuple[str, ...] | set[str] | list[str],
    label: str,
    *,
    check_ancestors_of_subtrees: bool = True,
) -> str | None:
    canon, ino = resolve_canonical_target(raw_path, cwd=cwd)
    cand_norm = normalize_apfs(canon)

    # 1. Exact / ancestor match on protected items
    for display, norm in _canon_norm_list(exact_and_ancestors):
        if _is_equal_or_ancestor(cand_norm, norm):
            if cand_norm == norm:
                return f"{label}: protected path ({display})"
            return f"{label}: ancestor of protected path ({display})"

    # 2. Exact / descendant / optional ancestor match on protected subtrees
    for display, norm in _canon_norm_list(subtrees):
        if _is_equal_or_descendant(cand_norm, norm):
            return f"{label}: inside protected subtree ({display})"
        if check_ancestors_of_subtrees and _is_equal_or_ancestor(cand_norm, norm):
            return f"{label}: ancestor of protected subtree ({display})"

    # 3. Inode match against exact protected entries and state journal files
    if ino is not None:
        all_paths = list(exact_and_ancestors) + list(subtrees)
        for sd in {DEFAULT_STATE_DIR, get_state_dir()}:
            for fn in ("journal.lock", "journal.jsonl"):
                all_paths.append(os.path.join(sd, fn))
        if ino in _stat_inodes(all_paths):
            return f"{label}: matches inode of protected path ({canon})"

    return None


def _check_symlink_target_policy(
    raw_path: str,
    cwd: str | None,
    exact_and_ancestors: tuple[str, ...] | set[str] | list[str],
    subtrees: tuple[str, ...] | set[str] | list[str],
    label: str,
) -> str | None:
    expanded = expand_user_path(raw_path)
    if not os.path.isabs(expanded):
        base = cwd if cwd else os.getcwd()
        expanded = os.path.join(base, expanded)
    expanded = strip_trailing_slashes(expanded)
    if os.path.islink(expanded):
        real = strip_trailing_slashes(os.path.realpath(expanded))
        real_norm = normalize_apfs(real)
        for display, norm in _canon_norm_list(exact_and_ancestors):
            if real_norm == norm:
                return f"{label}: symlink resolves to protected path ({display})"
        for display, norm in _canon_norm_list(subtrees):
            if _is_equal_or_descendant(real_norm, norm):
                return f"{label}: symlink resolves inside protected subtree ({display})"
    return None


def check_trash_protected(raw_path: str, cwd: str | None = None) -> str | None:
    """Return refusal reason if raw_path violates minimal anti-footgun floor, else None."""
    exact_anc, subtrees = _build_paths()
    return _check_policy(
        raw_path,
        cwd,
        exact_anc,
        subtrees,
        "safe-trash refused",
        check_ancestors_of_subtrees=True,
    )


def check_restore_dir_protected(raw_path: str, cwd: str | None = None) -> str | None:
    """Pre-check --to directory against protected subtrees ONLY (allows --to /tmp, rejects ~/.Trash & /etc)."""
    _, subtrees = _build_paths()
    reason = _check_policy(
        raw_path,
        cwd,
        (),
        subtrees,
        "safe-restore refused",
        check_ancestors_of_subtrees=False,
    )
    if reason:
        return reason
    return _check_symlink_target_policy(
        raw_path,
        cwd,
        (),
        subtrees,
        "safe-restore refused",
    )


def check_restore_target_protected(raw_path: str, cwd: str | None = None) -> str | None:
    """Return refusal reason if restoring to raw_path violates minimal anti-footgun floor."""
    exact_anc, subtrees = _build_paths()
    reason = _check_policy(
        raw_path,
        cwd,
        exact_anc,
        subtrees,
        "safe-restore refused",
        check_ancestors_of_subtrees=True,
    )
    if reason:
        return reason
    return _check_symlink_target_policy(
        raw_path,
        cwd,
        exact_anc,
        subtrees,
        "safe-restore refused",
    )


def check_self_protected(*_args: object, **_kwargs: object) -> None:
    """Deprecated compatibility stub: directory self-protection was removed in v3.0.0."""
    return


def check_self_or_ancestor_protected(*_args: object, **_kwargs: object) -> None:
    """Deprecated compatibility stub: directory self-protection was removed in v3.0.0."""
    return
