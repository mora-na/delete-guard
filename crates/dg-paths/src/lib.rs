//! Single source of truth for APFS path normalization, dual-track state directories,
//! and minimal Layer 1 anti-footgun path protection.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use icu_casemap::CaseMapperBorrowed;
use icu_normalizer::ComposingNormalizerBorrowed;

/// Return user's home directory (`$HOME`).
pub fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Default shared Layer 1 state directory (`~/.local/state/safe-trash`).
pub fn default_state_dir() -> PathBuf {
    home_dir().join(".local").join("state").join("safe-trash")
}

/// Layer 1 CLI shared state dir (`SAFE_TRASH_STATE_DIR` > `~/.local/state/safe-trash`).
pub fn get_trash_state_dir() -> PathBuf {
    if let Ok(v) = env::var("SAFE_TRASH_STATE_DIR") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return expand_user_path(trimmed);
        }
    }
    default_state_dir()
}

/// Layer 2 Hook audit log dir:
/// `DELETE_GUARD_LOG_DIR` > `SAFE_TRASH_STATE_DIR` > `PLUGIN_DATA` > `~/.local/state/safe-trash`.
pub fn get_hook_log_dir() -> PathBuf {
    for key in [
        "DELETE_GUARD_LOG_DIR",
        "SAFE_TRASH_STATE_DIR",
        "PLUGIN_DATA",
    ] {
        if let Ok(v) = env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return expand_user_path(trimmed);
            }
        }
    }
    default_state_dir()
}

/// macOS user Trash directory (`~/.Trash`).
pub fn get_trash_dir() -> PathBuf {
    home_dir().join(".Trash")
}

/// Strip trailing slashes while preserving root `"/"`.
pub fn strip_trailing_slashes(path: &str) -> String {
    if path == "/" {
        return "/".to_string();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Expand leading `~` or `~/...`.
pub fn expand_user_path(raw_path: &str) -> PathBuf {
    if raw_path == "~" {
        return home_dir();
    }
    if let Some(rest) = raw_path.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(raw_path)
}

/// Normalize Unicode NFC and apply full case folding (`unicodedata.normalize("NFC", s).casefold()`).
pub fn normalize_apfs(path: &str) -> String {
    let cleaned = strip_trailing_slashes(path);
    let nfc = ComposingNormalizerBorrowed::new_nfc().normalize(&cleaned);
    CaseMapperBorrowed::new().fold_string(&nfc).into_owned()
}

/// Normalize lexical `.` and `..` without touching the filesystem.
fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
            Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn path_lexists(path: &Path) -> bool {
    dg_macos_fs::lstat_meta(path).is_ok()
}

/// Resolve `realpath` on the longest existing ancestor without dereferencing leaf symlink.
fn resolve_longest_existing_ancestor(abs_path: &Path) -> PathBuf {
    let mut cur = PathBuf::from(strip_trailing_slashes(&abs_path.to_string_lossy()));
    let mut tail: Vec<String> = Vec::new();
    loop {
        if path_lexists(&cur) {
            let base = fs::canonicalize(&cur).unwrap_or_else(|_| cur.clone());
            let mut joined = base;
            for seg in tail.iter().rev() {
                joined.push(seg);
            }
            return PathBuf::from(strip_trailing_slashes(&joined.to_string_lossy()));
        }
        let Some(name) = cur.file_name().map(|s| s.to_string_lossy().into_owned()) else {
            return PathBuf::from(strip_trailing_slashes(&abs_path.to_string_lossy()));
        };
        let Some(parent) = cur.parent() else {
            return PathBuf::from(strip_trailing_slashes(&abs_path.to_string_lossy()));
        };
        if parent == cur {
            return PathBuf::from(strip_trailing_slashes(&abs_path.to_string_lossy()));
        }
        tail.push(name);
        cur = parent.to_path_buf();
    }
}

/// Return `(canonical_abs_path_without_leaf_deref, Option<(st_dev, st_ino)>)`.
pub fn resolve_canonical_target(
    raw_path: &str,
    cwd: Option<&Path>,
) -> (PathBuf, Option<(u64, u64)>) {
    let mut expanded = expand_user_path(raw_path);
    if !expanded.is_absolute() {
        let base = cwd
            .map(Path::to_path_buf)
            .or_else(|| env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));
        expanded = base.join(expanded);
    }
    let cleaned = PathBuf::from(strip_trailing_slashes(
        &lexical_clean(&expanded).to_string_lossy(),
    ));

    let canon = match (cleaned.parent(), cleaned.file_name()) {
        (Some(parent), Some(name)) => {
            let canon_parent = resolve_longest_existing_ancestor(parent);
            if canon_parent == Path::new("/") {
                PathBuf::from(format!("/{}", name.to_string_lossy()))
            } else {
                canon_parent.join(name)
            }
        }
        _ => PathBuf::from("/"),
    };
    let canon = PathBuf::from(strip_trailing_slashes(&canon.to_string_lossy()));

    let ino_pair = dg_macos_fs::lstat_meta(&canon)
        .or_else(|_| dg_macos_fs::lstat_meta(&cleaned))
        .ok()
        .map(|st| (st.dev, st.ino));

    (canon, ino_pair)
}

pub fn is_equal_or_ancestor(candidate: &str, protected: &str) -> bool {
    candidate == protected || candidate == "/" || protected.starts_with(&format!("{candidate}/"))
}

pub fn is_equal_or_descendant(candidate: &str, protected: &str) -> bool {
    candidate == protected || protected == "/" || candidate.starts_with(&format!("{protected}/"))
}

fn build_paths() -> (Vec<String>, Vec<String>) {
    let home_raw = home_dir();
    let home = fs::canonicalize(&home_raw).unwrap_or(home_raw);
    let state_dir = get_trash_state_dir();
    let (state_canon, _) = resolve_canonical_target(&state_dir.to_string_lossy(), None);
    let default_sd = default_state_dir();
    let (default_state_canon, _) = resolve_canonical_target(&default_sd.to_string_lossy(), None);

    let exact_and_ancestors = vec![
        "/".to_string(),
        "/Users".to_string(),
        home.to_string_lossy().into_owned(),
        "/private".to_string(),
        "/tmp".to_string(),
        "/private/tmp".to_string(),
        "/var".to_string(),
        "/private/var".to_string(),
        "/var/tmp".to_string(),
        "/private/var/tmp".to_string(),
        "/Applications".to_string(),
        "/Volumes".to_string(),
    ];

    let mut state_subtrees = BTreeSet::new();
    state_subtrees.insert(default_state_canon.to_string_lossy().into_owned());
    state_subtrees.insert(state_canon.to_string_lossy().into_owned());

    let mut subtrees = vec![
        "/System".to_string(),
        "/usr".to_string(),
        "/bin".to_string(),
        "/sbin".to_string(),
        "/Library".to_string(),
        "/etc".to_string(),
        "/private/etc".to_string(),
        "/dev".to_string(),
        home.join(".Trash").to_string_lossy().into_owned(),
    ];
    subtrees.extend(state_subtrees);

    (exact_and_ancestors, subtrees)
}

fn canon_norm_list(paths: &[String]) -> Vec<(String, String)> {
    paths
        .iter()
        .map(|p| {
            let (canon, _) = resolve_canonical_target(p, None);
            (p.clone(), normalize_apfs(&canon.to_string_lossy()))
        })
        .collect()
}

fn stat_inodes(paths: &[PathBuf]) -> BTreeSet<(u64, u64)> {
    let mut out = BTreeSet::new();
    for p in paths {
        if let Ok(st) = dg_macos_fs::lstat_meta(p) {
            out.insert((st.dev, st.ino));
        }
    }
    out
}

fn check_policy(
    raw_path: &str,
    cwd: Option<&Path>,
    exact_and_ancestors: &[String],
    subtrees: &[String],
    label: &str,
    check_ancestors_of_subtrees: bool,
) -> Option<String> {
    let (canon, ino) = resolve_canonical_target(raw_path, cwd);
    let canon_str = canon.to_string_lossy();
    let cand_norm = normalize_apfs(&canon_str);

    for (display, norm) in canon_norm_list(exact_and_ancestors) {
        if is_equal_or_ancestor(&cand_norm, &norm) {
            if cand_norm == norm {
                return Some(format!("{label}: protected path ({display})"));
            }
            return Some(format!("{label}: ancestor of protected path ({display})"));
        }
    }

    for (display, norm) in canon_norm_list(subtrees) {
        if is_equal_or_descendant(&cand_norm, &norm) {
            return Some(format!("{label}: inside protected subtree ({display})"));
        }
        if check_ancestors_of_subtrees && is_equal_or_ancestor(&cand_norm, &norm) {
            return Some(format!(
                "{label}: ancestor of protected subtree ({display})"
            ));
        }
    }

    if let Some(ino_pair) = ino {
        let mut all_paths: Vec<PathBuf> = exact_and_ancestors
            .iter()
            .chain(subtrees.iter())
            .map(PathBuf::from)
            .collect();
        let mut sds = BTreeSet::new();
        sds.insert(default_state_dir());
        sds.insert(get_trash_state_dir());
        for sd in sds {
            all_paths.push(sd.join("journal.lock"));
            all_paths.push(sd.join("journal.jsonl"));
        }
        if stat_inodes(&all_paths).contains(&ino_pair) {
            return Some(format!(
                "{label}: matches inode of protected path ({canon_str})"
            ));
        }
    }

    None
}

fn check_symlink_target_policy(
    raw_path: &str,
    cwd: Option<&Path>,
    exact_and_ancestors: &[String],
    subtrees: &[String],
    label: &str,
) -> Option<String> {
    let mut expanded = expand_user_path(raw_path);
    if !expanded.is_absolute() {
        let base = cwd
            .map(Path::to_path_buf)
            .or_else(|| env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));
        expanded = base.join(expanded);
    }
    let cleaned = PathBuf::from(strip_trailing_slashes(&expanded.to_string_lossy()));
    if let Ok(st) = dg_macos_fs::lstat_meta(&cleaned)
        && st.is_symlink()
        && let Ok(real) = fs::canonicalize(&cleaned)
    {
        let real_norm = normalize_apfs(&strip_trailing_slashes(&real.to_string_lossy()));
        for (display, norm) in canon_norm_list(exact_and_ancestors) {
            if real_norm == norm {
                return Some(format!(
                    "{label}: symlink resolves to protected path ({display})"
                ));
            }
        }
        for (display, norm) in canon_norm_list(subtrees) {
            if is_equal_or_descendant(&real_norm, &norm) {
                return Some(format!(
                    "{label}: symlink resolves inside protected subtree ({display})"
                ));
            }
        }
    }
    None
}

/// Return refusal reason if `raw_path` violates the minimal anti-footgun floor for `safe-trash`.
pub fn check_trash_protected(raw_path: &str, cwd: Option<&Path>) -> Option<String> {
    let (exact_anc, subtrees) = build_paths();
    check_policy(
        raw_path,
        cwd,
        &exact_anc,
        &subtrees,
        "safe-trash refused",
        true,
    )
}

/// Pre-check `--to` directory against protected subtrees ONLY (allows `--to /tmp`, rejects `~/.Trash` & `/etc`).
pub fn check_restore_dir_protected(raw_path: &str, cwd: Option<&Path>) -> Option<String> {
    let (_, subtrees) = build_paths();
    if let Some(reason) = check_policy(raw_path, cwd, &[], &subtrees, "safe-restore refused", false)
    {
        return Some(reason);
    }
    check_symlink_target_policy(raw_path, cwd, &[], &subtrees, "safe-restore refused")
}

/// Return refusal reason if restoring to `raw_path` violates the minimal anti-footgun floor.
pub fn check_restore_target_protected(raw_path: &str, cwd: Option<&Path>) -> Option<String> {
    let (exact_anc, subtrees) = build_paths();
    if let Some(reason) = check_policy(
        raw_path,
        cwd,
        &exact_anc,
        &subtrees,
        "safe-restore refused",
        true,
    ) {
        return Some(reason);
    }
    check_symlink_target_policy(raw_path, cwd, &exact_anc, &subtrees, "safe-restore refused")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apfs_nfc_and_full_casefold() {
        // NFD "e\u{0301}" vs NFC "\u{00e9}"
        let nfd = normalize_apfs("/tmp/caf\u{0065}\u{0301}.txt");
        let nfc = normalize_apfs("/TMP/CAF\u{00c9}.TXT");
        assert_eq!(nfd, nfc);
        assert_eq!(normalize_apfs("/tmp/Straße"), "/tmp/strasse");
    }

    #[test]
    fn minimal_floor_enforced() {
        assert!(check_trash_protected("/", None).is_some());
        assert!(check_trash_protected("/etc", None).is_some());
        assert!(check_trash_protected("/etc/hosts", None).is_some());
        assert!(check_trash_protected("/tmp", None).is_some());
        assert!(check_trash_protected("/private/tmp", None).is_some());
        assert!(
            check_trash_protected(&home_dir().join(".Trash").to_string_lossy(), None).is_some()
        );
        assert!(check_trash_protected(&default_state_dir().to_string_lossy(), None).is_some());
        // Opened directories must be allowed
        assert!(check_trash_protected("/tmp/some-user-file.txt", None).is_none());
        assert!(
            check_trash_protected(
                &home_dir()
                    .join(".gemini/config/plugins/delete-guard")
                    .to_string_lossy(),
                None
            )
            .is_none()
        );
    }

    #[test]
    fn restore_dir_allows_tmp_rejects_etc_and_trash() {
        assert!(check_restore_dir_protected("/tmp", None).is_none());
        assert!(check_restore_dir_protected("/etc", None).is_some());
        assert!(
            check_restore_dir_protected(&home_dir().join(".Trash").to_string_lossy(), None)
                .is_some()
        );
    }
}
