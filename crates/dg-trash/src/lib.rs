//! Atomic, reversible `safe-trash` / `safe-restore` v2.1.0-compatible engine (zero unlink).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "2.1.0";
pub const MAX_HASH_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_NAME_BYTES: usize = 255;
pub const JOURNAL_WARN_LINES: usize = 5000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrashJournalEntry {
    v: u32,
    event: String,
    tx_id: String,
    batch_id: String,
    ts: i64,
    ts_iso: String,
    orig_path: String,
    trash_path: String,
    kind: String,
    st_dev: u64,
    st_ino: u64,
    size: u64,
    mtime_ns: i128,
    mode: u32,
    sha256: Option<String>,
    link_target: Option<String>,
    cwd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RestoreJournalEntry {
    v: u32,
    event: String,
    tx_id: String,
    batch_id: Option<String>,
    ts: i64,
    ts_iso: String,
    trash_path: String,
    restored_to: String,
    backup_path: Option<String>,
}

fn sha256_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn split_ext_like_python(base: &str) -> (&str, &str) {
    // Match os.path.splitext behavior (leading dots without another dot have empty ext)
    if let Some(dot) = base.rfind('.')
        && dot > 0
        && !base[..dot].chars().all(|c| c == '.')
    {
        return (&base[..dot], &base[dot..]);
    }
    (base, "")
}

fn collision_filename(base: &str, ts_tag: &str, tx_id: &str, attempt: u32) -> String {
    let extra = if attempt > 0 {
        format!(".{attempt}")
    } else {
        String::new()
    };
    let suffix = format!(".{ts_tag}.{tx_id}{extra}");
    let (mut stem, mut ext) = split_ext_like_python(base);
    if ext.len() > 32 || stem.is_empty() {
        stem = base;
        ext = "";
    }
    let budget = MAX_NAME_BYTES
        .saturating_sub(suffix.len())
        .saturating_sub(ext.len())
        .max(1);
    let safe_stem = truncate_utf8(stem, budget);
    format!("{safe_stem}{suffix}{ext}")
}

fn count_journal_lines_fast(journal_path: &Path) -> usize {
    let Ok(file) = File::open(journal_path) else {
        return 0;
    };
    BufReader::new(file)
        .bytes()
        .filter(|b| matches!(b, Ok(b'\n')))
        .count()
}

fn path_lexists(path: &Path) -> bool {
    dg_macos_fs::lstat_meta(path).is_ok()
}

fn base_name_str(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Apple Silicon-safe atomic binary deployment (new inode via clonefile/O_EXCL -> chmod 0755 -> rename).
/// Avoids `clonefile` `EEXIST` and avoids `O_TRUNC` code-signature invalidation (`Killed: 9`).
pub fn deploy_binary_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".dg-tmp-{}-{}",
        std::process::id(),
        dg_macos_fs::random_hex(4)
    ));
    match dg_macos_fs::clonefile_nofollow(src, &tmp) {
        Ok(()) => {
            dg_macos_fs::chmod_mode(&tmp, 0o755)?;
        }
        Err(err) if matches!(err.raw_os_error(), Some(18) | Some(45) | Some(1)) => {
            // EXDEV (18), ENOTSUP (45), EPERM (1) fallback: write to a brand-new inode
            let mut in_f = File::open(src)?;
            let mut out_f = dg_macos_fs::open_excl_new_0755(&tmp)?;
            io::copy(&mut in_f, &mut out_f)?;
            out_f.sync_all()?;
            dg_macos_fs::fchmod_mode(&out_f, 0o755)?;
        }
        Err(err) => return Err(err),
    }
    dg_macos_fs::rename_atomic(&tmp, dst)?;
    let _ = dg_macos_fs::fsync_dir(parent);
    Ok(())
}

// ============================================================================
// safe-trash
// ============================================================================

fn trash_usage() -> &'static str {
    "Usage: safe-trash [--json] [--] <path> [path...]\n\
     Atomically move files, directories, or symlinks into ~/.Trash with a reversible journal.\n\
     Do NOT pass -r or -f; directories are moved recursively without flags.\n\
     Exit codes: 0 ok | 1 target/protected/EXDEV error | 2 Trash or state dir inaccessible | 64 bad flag\n"
}

fn check_trash_access(trash_dir: &Path, state_dir: &Path) -> Result<(), String> {
    let trash_ok = dg_macos_fs::lstat_meta(trash_dir)
        .map(|st| st.is_dir())
        .unwrap_or(false)
        && dg_macos_fs::access_wx(trash_dir);
    if !trash_ok {
        return Err(format!(
            "safe-trash: cannot access Trash dir {} (grant write_file(~/.Trash) or check permissions)",
            trash_dir.display()
        ));
    }
    if let Err(err) = fs::create_dir_all(state_dir) {
        return Err(format!(
            "safe-trash: cannot access state dir {} ({err}; grant write permission or set SAFE_TRASH_STATE_DIR)",
            state_dir.display()
        ));
    }
    let _ = dg_macos_fs::chmod_mode(state_dir, 0o700);
    let lock_path = state_dir.join("journal.lock");
    if let Err(err) = dg_macos_fs::open_lock_file(&lock_path) {
        return Err(format!(
            "safe-trash: cannot access state dir {} ({err}; grant write permission or set SAFE_TRASH_STATE_DIR)",
            state_dir.display()
        ));
    }
    Ok(())
}

struct TrashArgs {
    as_json: bool,
    targets: Vec<String>,
}

fn parse_trash_args(argv: &[String]) -> Result<Option<TrashArgs>, (i32, String)> {
    let mut as_json = false;
    let mut targets = Vec::new();
    let mut after_dd = false;
    for arg in argv {
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && (arg == "-h" || arg == "--help") {
            print!("{}", trash_usage());
            return Ok(None);
        }
        if !after_dd && arg == "--version" {
            println!("safe-trash {VERSION}");
            return Ok(None);
        }
        if !after_dd && arg == "--json" {
            as_json = true;
            continue;
        }
        if !after_dd && arg.starts_with('-') && arg != "-" {
            return Err((
                64,
                format!(
                    "safe-trash: invalid option '{arg}' (safe-trash moves files/dirs recursively without -r/-f; use: safe-trash -- <path>...)"
                ),
            ));
        }
        targets.push(arg.clone());
    }
    if targets.is_empty() {
        return Err((64, trash_usage().trim_end().to_string()));
    }
    Ok(Some(TrashArgs { as_json, targets }))
}

struct ValidatedItem {
    raw: String,
    had_trailing_slash: bool,
    canon: PathBuf,
    norm: String,
    base: String,
    st: dg_macos_fs::FsStat,
}

#[derive(Serialize)]
struct TrashResultItem {
    tx_id: String,
    batch_id: String,
    orig_path: String,
    trash_path: String,
    kind: String,
    note: String,
}

pub fn run_trash(argv: &[String]) -> i32 {
    let args = match parse_trash_args(argv) {
        Ok(Some(a)) => a,
        Ok(None) => return 0,
        Err((rc, msg)) => {
            eprintln!("{msg}");
            return rc;
        }
    };

    let trash_dir = dg_paths::get_trash_dir();
    let state_dir = dg_paths::get_trash_state_dir();
    if let Err(msg) = check_trash_access(&trash_dir, &state_dir) {
        eprintln!("{msg}");
        return 2;
    }

    let trash_st = match dg_macos_fs::lstat_meta(&trash_dir) {
        Ok(st) => st,
        Err(err) => {
            eprintln!(
                "safe-trash: cannot stat Trash dir {}: {err}",
                trash_dir.display()
            );
            return 2;
        }
    };

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let cwd_str = cwd.to_string_lossy().into_owned();
    let (cwd_canon, _) = dg_paths::resolve_canonical_target(&cwd_str, None);
    let cwd_norm = dg_paths::normalize_apfs(&cwd_canon.to_string_lossy());

    let mut items: Vec<ValidatedItem> = Vec::new();
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut errors: Vec<String> = Vec::new();

    for raw in &args.targets {
        if raw.is_empty() {
            errors.push("safe-trash: empty path rejected".to_string());
            continue;
        }
        let had_trailing_slash = raw != "/" && raw.ends_with('/');
        let stripped = dg_paths::strip_trailing_slashes(raw);
        if stripped == "." || stripped == ".." {
            errors.push(format!("safe-trash: refusing unsafe relative path: {raw}"));
            continue;
        }
        let stripped_path = Path::new(&stripped);
        let base = base_name_str(stripped_path);
        if base.is_empty() || base == "." || base == ".." || base == "/" {
            errors.push(format!("safe-trash: refusing unsafe basename for: {raw}"));
            continue;
        }

        let (canon, _) = dg_paths::resolve_canonical_target(&stripped, Some(&cwd));
        let cand_norm = dg_paths::normalize_apfs(&canon.to_string_lossy());

        if dg_paths::is_equal_or_ancestor(&cand_norm, &cwd_norm) {
            errors.push(format!(
                "safe-trash: refusing to trash current working directory or its ancestor: {raw}"
            ));
            continue;
        }

        if let Some(reason) = dg_paths::check_trash_protected(&stripped, Some(&cwd)) {
            errors.push(format!("{reason}: {raw}"));
            continue;
        }

        let st = match dg_macos_fs::lstat_meta(&canon) {
            Ok(s) => s,
            Err(err) => {
                errors.push(format!(
                    "safe-trash: not found or inaccessible: {raw} ({err})"
                ));
                continue;
            }
        };

        if !seen_inodes.insert((st.dev, st.ino)) {
            continue;
        }

        if st.dev != trash_st.dev {
            errors.push(format!(
                "safe-trash: cross-device move (EXDEV) not supported for {raw}; use macOS native '/usr/bin/trash {raw}' instead"
            ));
            continue;
        }

        let parent_dir = canon.parent().unwrap_or_else(|| Path::new("/"));
        if !dg_macos_fs::access_wx(parent_dir) {
            errors.push(format!(
                "safe-trash: parent directory not writable: {}",
                parent_dir.display()
            ));
            continue;
        }

        items.push(ValidatedItem {
            raw: raw.clone(),
            had_trailing_slash,
            canon,
            norm: cand_norm,
            base,
            st,
        });
    }

    // Check overlapping parent + child in the same batch
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| items[i].norm.len());
    for a in 0..order.len() {
        for b in (a + 1)..order.len() {
            let ia = order[a];
            let ib = order[b];
            if dg_paths::is_equal_or_ancestor(&items[ia].norm, &items[ib].norm) {
                errors.push(format!(
                    "safe-trash: overlapping parent and child paths in same batch: {} and {}",
                    items[ia].raw, items[ib].raw
                ));
            }
        }
    }

    if !errors.is_empty() {
        for e in errors {
            eprintln!("{e}");
        }
        return 1;
    }

    if items.is_empty() {
        return 0;
    }

    let now_ts = dg_macos_fs::now_epoch_secs();
    let batch_ts = dg_macos_fs::format_local_compact(now_ts);
    let batch_id = format!("b-{batch_ts}-{}", dg_macos_fs::random_hex(3));
    let lock_path = state_dir.join("journal.lock");
    let journal_path = state_dir.join("journal.jsonl");

    let lock_file = match dg_macos_fs::open_lock_file(&lock_path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!(
                "safe-trash: cannot access state dir {} ({err}; grant write permission or set SAFE_TRASH_STATE_DIR)",
                state_dir.display()
            );
            return 2;
        }
    };
    if let Err(err) = dg_macos_fs::flock_exclusive(&lock_file) {
        eprintln!("safe-trash: failed to lock journal: {err}");
        return 2;
    }

    let mut journal_file = match dg_macos_fs::open_append_0600(&journal_path) {
        Ok(f) => f,
        Err(err) => {
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            eprintln!(
                "safe-trash: failed to open journal {}: {err}",
                journal_path.display()
            );
            return 2;
        }
    };

    let mut results: Vec<TrashResultItem> = Vec::new();
    let mut moved_txs: Vec<String> = Vec::new();

    for item in &items {
        let tx_id = format!("t-{}", dg_macos_fs::random_hex(4));
        let kind = item.st.kind();
        let sha256 = if kind == "file" && item.st.size <= MAX_HASH_BYTES {
            sha256_file(&item.canon)
        } else {
            None
        };
        let link_target = if kind == "symlink" {
            fs::read_link(&item.canon)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        let mut dst = if item.base.len() > MAX_NAME_BYTES {
            trash_dir.join(collision_filename(&item.base, &batch_ts, &tx_id, 0))
        } else {
            trash_dir.join(&item.base)
        };
        let mut mv_res = dg_macos_fs::rename_excl(&item.canon, &dst);
        let mut attempt = 0u32;
        while let Err(ref err) = mv_res
            && err.raw_os_error() == Some(17) // EEXIST
            && attempt < 16
        {
            dst = trash_dir.join(collision_filename(&item.base, &batch_ts, &tx_id, attempt));
            mv_res = dg_macos_fs::rename_excl(&item.canon, &dst);
            attempt += 1;
        }

        if let Err(err) = mv_res {
            eprintln!(
                "safe-trash: failed to move {} -> {}: {err}",
                item.raw,
                dst.display()
            );
            if !moved_txs.is_empty() {
                eprintln!(
                    "safe-trash: partial batch {batch_id} moved {} item(s); undo with: safe-restore {batch_id}",
                    moved_txs.len()
                );
            }
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        let (rec_dev, rec_ino) = dg_macos_fs::lstat_meta(&dst)
            .map(|s| (s.dev, s.ino))
            .unwrap_or((item.st.dev, item.st.ino));

        let ts = dg_macos_fs::now_epoch_secs();
        let entry = TrashJournalEntry {
            v: 1,
            event: "trash".to_string(),
            tx_id: tx_id.clone(),
            batch_id: batch_id.clone(),
            ts,
            ts_iso: dg_macos_fs::format_local_iso(ts),
            orig_path: item.canon.to_string_lossy().into_owned(),
            trash_path: dst.to_string_lossy().into_owned(),
            kind: kind.to_string(),
            st_dev: rec_dev,
            st_ino: rec_ino,
            size: item.st.size,
            mtime_ns: item.st.mtime_ns,
            mode: item.st.perm_mode(),
            sha256,
            link_target,
            cwd: cwd_str.clone(),
        };

        let mut line = serde_json::to_vec(&entry).unwrap_or_default();
        line.push(b'\n');
        let write_res = journal_file
            .write_all(&line)
            .and_then(|()| journal_file.sync_all());
        if let Err(err) = write_res {
            match dg_macos_fs::rename_excl(&dst, &item.canon) {
                Ok(()) => eprintln!(
                    "safe-trash: journal write failed ({err}); rolled back {}",
                    item.canon.display()
                ),
                Err(rb_err) => eprintln!(
                    "safe-trash: CRITICAL journal write failed ({err}) AND rollback failed ({rb_err}); file is at {} (original: {})",
                    dst.display(),
                    item.canon.display()
                ),
            }
            if !moved_txs.is_empty() {
                eprintln!(
                    "safe-trash: partial batch {batch_id} moved {} item(s); undo with: safe-restore {batch_id}",
                    moved_txs.len()
                );
            }
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        moved_txs.push(tx_id.clone());
        let note = if item.had_trailing_slash && kind == "symlink" {
            "(symlink moved, target preserved)".to_string()
        } else {
            String::new()
        };
        results.push(TrashResultItem {
            tx_id,
            batch_id: batch_id.clone(),
            orig_path: entry.orig_path,
            trash_path: entry.trash_path,
            kind: entry.kind,
            note,
        });
    }

    let _ = dg_macos_fs::flock_unlock(&lock_file);
    drop(journal_file);
    drop(lock_file);

    if args.as_json {
        #[derive(Serialize)]
        struct Out {
            batch_id: String,
            items: Vec<TrashResultItem>,
        }
        println!(
            "{}",
            serde_json::to_string(&Out {
                batch_id,
                items: results
            })
            .unwrap_or_default()
        );
    } else {
        for r in &results {
            let suffix = if r.note.is_empty() {
                String::new()
            } else {
                format!(" {}", r.note)
            };
            println!(
                "trashed [{}] {} -> {}{} (undo: safe-restore {})",
                r.tx_id, r.orig_path, r.trash_path, suffix, r.tx_id
            );
        }
    }

    let line_count = count_journal_lines_fast(&journal_path);
    if line_count > JOURNAL_WARN_LINES {
        eprintln!(
            "safe-trash: journal has {line_count} entries; consider running 'safe-restore --prune-missing'"
        );
    }
    0
}

// ============================================================================
// safe-restore
// ============================================================================

fn restore_usage() -> &'static str {
    "Usage:\n  \
       safe-restore --list [--all] [--limit N] [--json]\n  \
       safe-restore <tx_id | batch_id> [options]\n  \
       safe-restore --last | --last-file | --path <orig_path> [options]\n  \
       safe-restore --prune-missing [--dry-run] [--json]\n\
     Options: --dry-run, --to <dir>, --backup-existing, --ignore-checksum, --json\n"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreMode {
    List,
    Last,
    LastFile,
    Prune,
    Path,
    Id,
}

struct RestoreOpts {
    mode: RestoreMode,
    id: Option<String>,
    path: Option<String>,
    all: bool,
    limit: usize,
    dry_run: bool,
    to_dir: Option<String>,
    backup_existing: bool,
    ignore_checksum: bool,
    as_json: bool,
}

fn parse_restore_args(argv: &[String]) -> Result<Option<RestoreOpts>, (i32, String)> {
    let mut mode: Option<RestoreMode> = None;
    let mut id: Option<String> = None;
    let mut path: Option<String> = None;
    let mut all = false;
    let mut limit: usize = 20;
    let mut dry_run = false;
    let mut to_dir: Option<String> = None;
    let mut backup_existing = false;
    let mut ignore_checksum = false;
    let mut as_json = false;

    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", restore_usage());
                return Ok(None);
            }
            "--version" => {
                println!("safe-restore {VERSION}");
                return Ok(None);
            }
            "--list" => mode = Some(RestoreMode::List),
            "--last" => mode = Some(RestoreMode::Last),
            "--last-file" => mode = Some(RestoreMode::LastFile),
            "--prune-missing" => mode = Some(RestoreMode::Prune),
            "--path" if i + 1 < argv.len() => {
                mode = Some(RestoreMode::Path);
                path = Some(argv[i + 1].clone());
                i += 1;
            }
            "--to" if i + 1 < argv.len() => {
                to_dir = Some(argv[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--to=") => {
                to_dir = Some(s["--to=".len()..].to_string());
            }
            "--limit" if i + 1 < argv.len() => {
                match argv[i + 1].parse::<i64>() {
                    Ok(n) => limit = n.max(1) as usize,
                    Err(_) => {
                        return Err((
                            64,
                            format!("safe-restore: invalid --limit value: {}", argv[i + 1]),
                        ));
                    }
                }
                i += 1;
            }
            "--all" => all = true,
            "--dry-run" => dry_run = true,
            "--backup-existing" => backup_existing = true,
            "--ignore-checksum" => ignore_checksum = true,
            "--json" => as_json = true,
            s if s.starts_with('-') => {
                return Err((
                    64,
                    format!(
                        "safe-restore: unknown option '{s}'\n{}",
                        restore_usage().trim_end()
                    ),
                ));
            }
            other => {
                if id.is_some() {
                    return Err((
                        64,
                        format!("safe-restore: unexpected extra argument '{other}'"),
                    ));
                }
                mode = Some(RestoreMode::Id);
                id = Some(other.to_string());
            }
        }
        i += 1;
    }

    let Some(mode) = mode else {
        return Err((64, restore_usage().trim_end().to_string()));
    };

    Ok(Some(RestoreOpts {
        mode,
        id,
        path,
        all,
        limit,
        dry_run,
        to_dir,
        backup_existing,
        ignore_checksum,
        as_json,
    }))
}

fn load_journal(journal_path: &Path) -> (Vec<serde_json::Value>, BTreeSet<String>, Vec<String>) {
    let mut entries = Vec::new();
    let mut restored = BTreeSet::new();
    let mut warnings = Vec::new();
    let Ok(file) = File::open(journal_path) else {
        return (entries, restored, warnings);
    };
    let reader = BufReader::new(file);
    for (idx, line_res) in reader.lines().enumerate() {
        let lineno = idx + 1;
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                warnings.push(format!(
                    "safe-restore: skipping unreadable journal line {lineno}: {err}"
                ));
                continue;
            }
        };
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(s) {
            Ok(val) if val.is_object() => {
                if val.get("event").and_then(|v| v.as_str()) == Some("restore")
                    && let Some(tid) = val.get("tx_id").and_then(|v| v.as_str())
                {
                    restored.insert(tid.to_string());
                }
                entries.push(val);
            }
            Ok(_) => warnings.push(format!(
                "safe-restore: skipping non-object journal line {lineno}"
            )),
            Err(err) => warnings.push(format!(
                "safe-restore: skipping corrupted journal line {lineno}: {err}"
            )),
        }
    }
    (entries, restored, warnings)
}

fn entry_str<'a>(e: &'a serde_json::Value, key: &str) -> &'a str {
    e.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn entry_status(entry: &serde_json::Value, restored_ids: &BTreeSet<String>) -> &'static str {
    let tx_id = entry_str(entry, "tx_id");
    if restored_ids.contains(tx_id) {
        return "restored";
    }
    let tp = entry_str(entry, "trash_path");
    if !tp.is_empty() && path_lexists(Path::new(tp)) {
        "trashed"
    } else {
        "purged"
    }
}

fn ensure_safe_parent_dir(dst_path: &Path) -> Result<(), String> {
    let Some(parent) = dst_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent == Path::new("/") {
        return Ok(());
    }
    if parent.is_dir() {
        return Ok(());
    }
    let mut cur = PathBuf::from("/");
    for part in parent.to_string_lossy().split('/').skip(1) {
        if part.is_empty() {
            continue;
        }
        cur.push(part);
        if let Ok(st) = dg_macos_fs::lstat_meta(&cur)
            && st.is_symlink()
            && let Ok(real_nxt) = fs::canonicalize(&cur)
            && let Some(prot) =
                dg_paths::check_restore_target_protected(&real_nxt.to_string_lossy(), None)
        {
            return Err(format!(
                "refusing to traverse symlink '{}' -> '{}' ({prot})",
                cur.display(),
                real_nxt.display()
            ));
        }
    }
    fs::create_dir_all(parent)
        .map_err(|err| format!("cannot create parent directory {}: {err}", parent.display()))
}

fn select_targets<'a>(
    trash_entries: &[&'a serde_json::Value],
    restored_ids: &BTreeSet<String>,
    opts: &RestoreOpts,
) -> Result<Vec<&'a serde_json::Value>, String> {
    match opts.mode {
        RestoreMode::Id => {
            let ident = opts.id.as_deref().unwrap_or("");
            if ident.starts_with("b-") {
                let mut matched: Vec<&serde_json::Value> = trash_entries
                    .iter()
                    .copied()
                    .filter(|e| entry_str(e, "batch_id") == ident)
                    .collect();
                if matched.is_empty() {
                    return Err(format!("safe-restore: batch not found: {ident}"));
                }
                matched.reverse();
                Ok(matched)
            } else {
                let matched = trash_entries
                    .iter()
                    .copied()
                    .rfind(|e| entry_str(e, "tx_id") == ident);
                match matched {
                    Some(e) => Ok(vec![e]),
                    None => Err(format!("safe-restore: transaction not found: {ident}")),
                }
            }
        }
        RestoreMode::Last => {
            for e in trash_entries.iter().rev() {
                if entry_status(e, restored_ids) == "trashed" {
                    let bid = entry_str(e, "batch_id");
                    let mut batch: Vec<&serde_json::Value> = trash_entries
                        .iter()
                        .copied()
                        .filter(|x| {
                            entry_str(x, "batch_id") == bid
                                && entry_status(x, restored_ids) == "trashed"
                        })
                        .collect();
                    batch.reverse();
                    return Ok(batch);
                }
            }
            Err("safe-restore: no restorable Trash entries found".to_string())
        }
        RestoreMode::LastFile => {
            for e in trash_entries.iter().rev() {
                if entry_status(e, restored_ids) == "trashed" {
                    return Ok(vec![*e]);
                }
            }
            Err("safe-restore: no restorable Trash entries found".to_string())
        }
        RestoreMode::Path => {
            let query = opts.path.as_deref().unwrap_or("");
            let (canon_q, _) = dg_paths::resolve_canonical_target(query, None);
            let norm_q = dg_paths::normalize_apfs(&canon_q.to_string_lossy());
            for e in trash_entries.iter().rev() {
                let orig = entry_str(e, "orig_path");
                if !orig.is_empty()
                    && dg_paths::normalize_apfs(orig) == norm_q
                    && entry_status(e, restored_ids) == "trashed"
                {
                    return Ok(vec![*e]);
                }
            }
            Err(format!(
                "safe-restore: no restorable entry found for path: {query}"
            ))
        }
        _ => Err("safe-restore: unsupported mode".to_string()),
    }
}

/// Zero-unlink journal compaction: optional `clonefile` backup + `O_NOFOLLOW` staging + `fsync` + `rename` + `fsync(dir)`.
fn prune_journal_atomic(
    state_dir: &Path,
    journal_path: &Path,
    kept: &[&serde_json::Value],
) -> io::Result<()> {
    let bak = state_dir.join("journal.jsonl.pre-prune.bak");
    let bak1 = state_dir.join("journal.jsonl.pre-prune.bak.1");
    if path_lexists(&bak) {
        let _ = dg_macos_fs::rename_atomic(&bak, &bak1);
    }
    if path_lexists(journal_path)
        && let Err(err) = dg_macos_fs::clonefile_nofollow(journal_path, &bak)
    {
        // Non-APFS ENOTSUP/EXDEV: skip optional CoW snapshot without blocking prune
        if !matches!(err.raw_os_error(), Some(45) | Some(18)) {
            eprintln!("safe-restore: warning: pre-prune backup clone failed ({err})");
        }
    }

    let staging = state_dir.join(".journal.prune.staging");
    let mut sf = dg_macos_fs::open_staging_nofollow_0600(&staging)?;
    for e in kept {
        let mut line = serde_json::to_vec(e).unwrap_or_default();
        line.push(b'\n');
        sf.write_all(&line)?;
    }
    sf.sync_all()?;
    drop(sf);
    dg_macos_fs::rename_atomic(&staging, journal_path)?;
    let _ = dg_macos_fs::fsync_dir(state_dir);
    Ok(())
}

pub fn run_restore(argv: &[String]) -> i32 {
    let opts = match parse_restore_args(argv) {
        Ok(Some(o)) => o,
        Ok(None) => return 0,
        Err((rc, msg)) => {
            eprintln!("{msg}");
            return rc;
        }
    };

    let state_dir = dg_paths::get_trash_state_dir();
    if let Err(err) = fs::create_dir_all(&state_dir) {
        eprintln!(
            "safe-restore: cannot access state dir {} ({err}; grant write permission or set SAFE_TRASH_STATE_DIR)",
            state_dir.display()
        );
        return 2;
    }
    let _ = dg_macos_fs::chmod_mode(&state_dir, 0o700);
    let lock_path = state_dir.join("journal.lock");
    let lock_file = match dg_macos_fs::open_lock_file(&lock_path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!(
                "safe-restore: cannot access state dir {} ({err}; grant write permission or set SAFE_TRASH_STATE_DIR)",
                state_dir.display()
            );
            return 2;
        }
    };
    if let Err(err) = dg_macos_fs::flock_exclusive(&lock_file) {
        eprintln!("safe-restore: failed to lock journal: {err}");
        return 2;
    }

    let journal_path = state_dir.join("journal.jsonl");
    let (entries, mut restored_ids, warnings) = load_journal(&journal_path);
    for w in warnings {
        eprintln!("{w}");
    }
    let trash_entries: Vec<&serde_json::Value> = entries
        .iter()
        .filter(|e| {
            entry_str(e, "event") == "trash" && e.get("tx_id").and_then(|v| v.as_str()).is_some()
        })
        .collect();

    if opts.mode == RestoreMode::List {
        #[derive(Serialize)]
        struct ListRow {
            tx_id: String,
            batch_id: String,
            ts_iso: String,
            status: String,
            kind: String,
            orig_path: String,
            trash_path: String,
        }
        let mut rows = Vec::new();
        for e in trash_entries.iter().rev() {
            let st = entry_status(e, &restored_ids);
            if !opts.all && st != "trashed" {
                continue;
            }
            rows.push(ListRow {
                tx_id: entry_str(e, "tx_id").to_string(),
                batch_id: entry_str(e, "batch_id").to_string(),
                ts_iso: entry_str(e, "ts_iso").to_string(),
                status: st.to_string(),
                kind: entry_str(e, "kind").to_string(),
                orig_path: entry_str(e, "orig_path").to_string(),
                trash_path: entry_str(e, "trash_path").to_string(),
            });
            if rows.len() >= opts.limit {
                break;
            }
        }
        let _ = dg_macos_fs::flock_unlock(&lock_file);
        if opts.as_json {
            #[derive(Serialize)]
            struct Out {
                items: Vec<ListRow>,
            }
            println!(
                "{}",
                serde_json::to_string(&Out { items: rows }).unwrap_or_default()
            );
        } else if rows.is_empty() {
            println!("no matching journal entries");
        } else {
            for r in &rows {
                println!(
                    "{:<8} {} {} {} {:<7} {}",
                    r.status, r.tx_id, r.batch_id, r.ts_iso, r.kind, r.orig_path
                );
            }
        }
        return 0;
    }

    if opts.mode == RestoreMode::Prune {
        let mut kept: Vec<&serde_json::Value> = Vec::new();
        let mut purged_tx_ids: BTreeSet<String> = BTreeSet::new();
        for e in &trash_entries {
            if entry_status(e, &restored_ids) == "purged" {
                purged_tx_ids.insert(entry_str(e, "tx_id").to_string());
            } else {
                kept.push(*e);
            }
        }
        for e in &entries {
            if entry_str(e, "event") == "restore" && !purged_tx_ids.contains(entry_str(e, "tx_id"))
            {
                kept.push(e);
            }
        }
        if !opts.dry_run
            && !purged_tx_ids.is_empty()
            && let Err(err) = prune_journal_atomic(&state_dir, &journal_path, &kept)
        {
            eprintln!("safe-restore: prune write failed: {err}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        let _ = dg_macos_fs::flock_unlock(&lock_file);
        if opts.as_json {
            println!(
                "{}",
                serde_json::json!({
                    "pruned": purged_tx_ids.len(),
                    "dry_run": opts.dry_run
                })
            );
        } else {
            let verb = if opts.dry_run {
                "would prune"
            } else {
                "pruned"
            };
            println!("{verb} {} purged journal entry(ies)", purged_tx_ids.len());
        }
        return 0;
    }

    let targets = match select_targets(&trash_entries, &restored_ids, &opts) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("{msg}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
    };

    let to_dir_canon = if let Some(ref td) = opts.to_dir {
        let (canon, _) = dg_paths::resolve_canonical_target(td, None);
        if let Some(prot) = dg_paths::check_restore_dir_protected(&canon.to_string_lossy(), None) {
            eprintln!("{prot}: --to {td}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        Some(canon)
    } else {
        None
    };

    let mut journal_file = if !opts.dry_run {
        match dg_macos_fs::open_append_0600(&journal_path) {
            Ok(f) => Some(f),
            Err(err) => {
                eprintln!(
                    "safe-restore: cannot open journal {}: {err}",
                    journal_path.display()
                );
                let _ = dg_macos_fs::flock_unlock(&lock_file);
                return 2;
            }
        }
    } else {
        None
    };

    let mut restored_results: Vec<serde_json::Value> = Vec::new();
    for e in targets {
        let tx_id = entry_str(e, "tx_id");
        let trash_path_s = entry_str(e, "trash_path");
        let orig_path_s = entry_str(e, "orig_path");
        let expected_kind = entry_str(e, "kind");
        let expected_sha = e.get("sha256").and_then(|v| v.as_str());
        let expected_ino = e.get("st_ino").and_then(|v| v.as_u64());
        let expected_dev = e.get("st_dev").and_then(|v| v.as_u64());

        if restored_ids.contains(tx_id) {
            eprintln!("safe-restore: already restored (idempotent refusal): {tx_id}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        let trash_path = Path::new(trash_path_s);
        if trash_path_s.is_empty() || !path_lexists(trash_path) {
            eprintln!("safe-restore: missing in Trash (purged): {tx_id} ({trash_path_s})");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        let t_st = match dg_macos_fs::lstat_meta(trash_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("safe-restore: cannot stat {trash_path_s}: {err}");
                let _ = dg_macos_fs::flock_unlock(&lock_file);
                return 1;
            }
        };
        let actual_kind = t_st.kind();
        if !expected_kind.is_empty() && actual_kind != expected_kind {
            eprintln!(
                "safe-restore: kind mismatch for {tx_id}: expected {expected_kind}, found {actual_kind}"
            );
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        if let (Some(ed), Some(ei)) = (expected_dev, expected_ino)
            && (t_st.dev, t_st.ino) != (ed, ei)
        {
            eprintln!("safe-restore: device/inode mismatch for {tx_id} (Trash entry replaced)");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        if let Some(es) = expected_sha
            && actual_kind == "file"
            && !opts.ignore_checksum
            && t_st.size <= MAX_HASH_BYTES
            && sha256_file(trash_path).as_deref() != Some(es)
        {
            eprintln!(
                "safe-restore: sha256 mismatch for {tx_id} (use --ignore-checksum to override)"
            );
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        let dst = if let Some(ref td) = to_dir_canon {
            td.join(base_name_str(Path::new(orig_path_s)))
        } else {
            PathBuf::from(orig_path_s)
        };
        let dst_s = dst.to_string_lossy().into_owned();
        if let Some(prot) = dg_paths::check_restore_target_protected(&dst_s, None) {
            eprintln!("{prot}: {dst_s}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        let dst_exists = path_lexists(&dst);
        if dst_exists && !opts.backup_existing {
            eprintln!(
                "safe-restore: target already exists: {dst_s} (use --backup-existing or --to <dir>)"
            );
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        if opts.dry_run {
            restored_results.push(serde_json::json!({
                "tx_id": tx_id,
                "trash_path": trash_path_s,
                "restored_to": dst_s,
                "dry_run": true
            }));
            continue;
        }

        if let Err(err) = ensure_safe_parent_dir(&dst) {
            eprintln!("safe-restore: {err}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        let backup_path = if dst_exists && opts.backup_existing {
            let ts = dg_macos_fs::format_local_compact(dg_macos_fs::now_epoch_secs());
            let bp = PathBuf::from(format!("{dst_s}.bak.{ts}.{}", dg_macos_fs::random_hex(3)));
            if let Err(err) = dg_macos_fs::rename_excl(&dst, &bp) {
                eprintln!("safe-restore: failed to back up existing target {dst_s}: {err}");
                let _ = dg_macos_fs::flock_unlock(&lock_file);
                return 1;
            }
            Some(bp)
        } else {
            None
        };

        if let Err(err) = dg_macos_fs::rename_excl(trash_path, &dst) {
            if let Some(ref bp) = backup_path {
                match dg_macos_fs::rename_excl(bp, &dst) {
                    Ok(()) => {
                        eprintln!(
                            "safe-restore: restore failed ({err}); rolled back backup to {dst_s}"
                        )
                    }
                    Err(rb_err) => eprintln!(
                        "safe-restore: CRITICAL restore failed ({err}) AND backup rollback failed ({rb_err}); backup at {}, Trash item at {trash_path_s}",
                        bp.display()
                    ),
                }
            } else {
                eprintln!("safe-restore: failed to restore {trash_path_s} -> {dst_s}: {err}");
            }
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        if !path_lexists(&dst) || path_lexists(trash_path) {
            eprintln!("safe-restore: post-move verification failed for {tx_id}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }

        let ts = dg_macos_fs::now_epoch_secs();
        let rec = RestoreJournalEntry {
            v: 1,
            event: "restore".to_string(),
            tx_id: tx_id.to_string(),
            batch_id: e.get("batch_id").and_then(|v| v.as_str()).map(String::from),
            ts,
            ts_iso: dg_macos_fs::format_local_iso(ts),
            trash_path: trash_path_s.to_string(),
            restored_to: dst_s,
            backup_path: backup_path.map(|p| p.to_string_lossy().into_owned()),
        };
        let mut line = serde_json::to_vec(&rec).unwrap_or_default();
        line.push(b'\n');
        if let Some(ref mut jf) = journal_file
            && let Err(err) = jf.write_all(&line).and_then(|()| jf.sync_all())
        {
            eprintln!("safe-restore: journal append failed after restore: {err}");
            let _ = dg_macos_fs::flock_unlock(&lock_file);
            return 1;
        }
        restored_ids.insert(tx_id.to_string());
        restored_results.push(serde_json::to_value(&rec).unwrap_or_default());
    }

    let _ = dg_macos_fs::flock_unlock(&lock_file);
    drop(journal_file);
    drop(lock_file);

    if opts.as_json {
        println!("{}", serde_json::json!({ "restored": restored_results }));
    } else {
        for r in &restored_results {
            if r.get("dry_run").and_then(|v| v.as_bool()) == Some(true) {
                println!(
                    "would restore [{}] {} -> {}",
                    entry_str(r, "tx_id"),
                    entry_str(r, "trash_path"),
                    entry_str(r, "restored_to")
                );
            } else {
                let bp = entry_str(r, "backup_path");
                let bnote = if bp.is_empty() {
                    String::new()
                } else {
                    format!(" (previous backed up to {bp})")
                };
                println!(
                    "restored [{}] {}{}",
                    entry_str(r, "tx_id"),
                    entry_str(r, "restored_to"),
                    bnote
                );
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_filename_utf8_safe_and_bounded() {
        let long_cjk = format!("{}.txt", "测".repeat(100));
        let out = collision_filename(&long_cjk, "20261227-192000", "t-12345678", 0);
        assert!(out.len() <= MAX_NAME_BYTES, "len={}", out.len());
        assert!(out.ends_with(".txt"));
        assert!(out.contains(".20261227-192000.t-12345678"));
    }

    #[test]
    fn trash_rejects_rf_with_64() {
        let res = parse_trash_args(&["-rf".into(), "foo".into()]);
        let Err((rc, msg)) = res else {
            panic!("expected error");
        };
        assert_eq!(rc, 64);
        assert!(msg.contains("without -r/-f"), "msg={msg}");
    }
}
