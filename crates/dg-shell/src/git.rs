//! Git destructive command checker covering all 8 `DG-GIT-*` rule codes (9 subcommands).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use dg_core::{Decision, RuleCode};

use crate::ir::IrWord;

fn expand_user(p: &str) -> String {
    dg_paths::expand_user_path(p).to_string_lossy().into_owned()
}

pub fn check_git<F>(args: &[IrWord], cwd: Option<&Path>, resolve_var: F) -> Decision
where
    F: Fn(&str) -> String,
{
    let vals: Vec<String> = args.iter().map(|w| w.value.clone()).collect();
    let mut git_cwd: Option<PathBuf> = cwd.map(Path::to_path_buf);
    let mut i = 0usize;
    while i < vals.len() {
        let v = vals[i].as_str();
        if v == "-C" && i + 1 < vals.len() {
            let target_c = expand_user(&resolve_var(&vals[i + 1]));
            if target_c.contains('$') || target_c.contains('`') {
                git_cwd = None;
            } else {
                let p = PathBuf::from(&target_c);
                if p.is_absolute() {
                    git_cwd = Some(p);
                } else if let Some(base) = git_cwd {
                    git_cwd = Some(base.join(p));
                }
            }
            i += 2;
            continue;
        }
        if matches!(
            v,
            "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" | "-c"
        ) && i + 1 < vals.len()
        {
            i += 2;
            continue;
        }
        if v.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    if i >= vals.len() {
        return Decision::Allow;
    }
    let sub = vals[i].as_str();
    let rest = &vals[i + 1..];
    let dd_pos = rest.iter().position(|x| x == "--");
    let flags_part = match dd_pos {
        Some(pos) => &rest[..pos],
        None => rest,
    };

    if flags_part.iter().any(|x| x == "-h" || x == "--help") {
        return Decision::Allow;
    }

    match sub {
        "clean" => {
            let mut has_dry = false;
            let mut j = 0usize;
            while j < flags_part.len() {
                let r = flags_part[j].as_str();
                if r == "--dry-run" {
                    has_dry = true;
                } else if r == "--exclude" && j + 1 < flags_part.len() {
                    j += 2;
                    continue;
                } else if r.starts_with("--exclude=") {
                    j += 1;
                    continue;
                } else if r.starts_with('-') && !r.starts_with("--") {
                    for (k, ch) in r[1..].chars().enumerate() {
                        if ch == 'e' {
                            if k + 1 == r.len() - 1 {
                                j += 1;
                            }
                            break;
                        }
                        if ch == 'n' {
                            has_dry = true;
                        }
                    }
                }
                j += 1;
            }
            if !has_dry {
                return Decision::Deny {
                    code: RuleCode::GitClean,
                    message: "'git clean' permanently deletes untracked files".into(),
                    safe_alt: r#"git clean -n && git stash push -u -m "pre-clean-$(date +%Y%m%d-%H%M%S)" (or safe-trash -- <untracked>)"#.into(),
                };
            }
        }
        "rm" => {
            if !flags_part.iter().any(|x| x == "--cached") {
                return Decision::Deny {
                    code: RuleCode::GitRm,
                    message: "'git rm' deletes working-tree files permanently".into(),
                    safe_alt: "safe-trash -- <path> && git rm --cached <path>".into(),
                };
            }
        }
        "branch" => {
            let mut short_flags = String::new();
            for r in flags_part {
                if r.starts_with('-') && !r.starts_with("--") {
                    short_flags.push_str(&r[1..]);
                }
            }
            let has_force_del = short_flags.contains('D')
                || (short_flags.contains('d') && short_flags.contains('f'))
                || ((flags_part.iter().any(|x| x == "--delete") || short_flags.contains('d'))
                    && (flags_part.iter().any(|x| x == "--force") || short_flags.contains('f')));
            if has_force_del {
                return Decision::Deny {
                    code: RuleCode::GitBranch,
                    message: "'git branch -D' force-deletes a branch without verifying merge".into(),
                    safe_alt: "git branch -d <branch> (if merged) or git branch -m <branch> archive/<branch>-$(date +%Y%m%d-%H%M%S)".into(),
                };
            }
        }
        "reset" => {
            if flags_part.iter().any(|x| x == "--hard" || x == "--merge") {
                let shown = flags_part
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                return Decision::Deny {
                    code: RuleCode::GitReset,
                    message: format!("'git reset {shown}' discards uncommitted changes"),
                    safe_alt: r#"git branch backup/pre-reset-$(date +%Y%m%d-%H%M%S) && git reset --soft <ref> && git stash push -u -m "pre-reset""#.into(),
                };
            }
        }
        "checkout" => {
            let alt = r#"git stash push -u -m "pre-checkout-$(date +%Y%m%d-%H%M%S)" [-- <path>]"#;
            if dd_pos.is_some() {
                return Decision::Deny {
                    code: RuleCode::GitCheckout,
                    message: "'git checkout --' discards working-tree changes".into(),
                    safe_alt: alt.into(),
                };
            }
            let mut creating_branch = false;
            let mut pos_args: Vec<&str> = Vec::new();
            let mut j = 0usize;
            while j < flags_part.len() {
                let r = flags_part[j].as_str();
                if matches!(r, "--force" | "--ours" | "--theirs") {
                    return Decision::Deny {
                        code: RuleCode::GitCheckout,
                        message: format!("'git checkout {r}' discards working-tree changes"),
                        safe_alt: alt.into(),
                    };
                }
                if matches!(r, "-b" | "--orphan") {
                    creating_branch = true;
                    j += 2;
                    continue;
                }
                if r == "-B" {
                    return Decision::Deny {
                        code: RuleCode::GitCheckout,
                        message: "'git checkout -B' force-resets an existing branch".into(),
                        safe_alt: alt.into(),
                    };
                }
                if matches!(
                    r,
                    "--conflict"
                        | "--pathspec-from-file"
                        | "-U"
                        | "--unified"
                        | "--inter-hunk-context"
                ) && j + 1 < flags_part.len()
                {
                    j += 2;
                    continue;
                }
                if r.starts_with('-') && !r.starts_with("--") {
                    let fs = &r[1..];
                    for (k, ch) in fs.chars().enumerate() {
                        if ch == 'f' {
                            return Decision::Deny {
                                code: RuleCode::GitCheckout,
                                message: "'git checkout -f' discards working-tree changes".into(),
                                safe_alt: alt.into(),
                            };
                        }
                        if ch == 'B' {
                            return Decision::Deny {
                                code: RuleCode::GitCheckout,
                                message: "'git checkout -B' force-resets an existing branch".into(),
                                safe_alt: alt.into(),
                            };
                        }
                        if ch == 'b' {
                            creating_branch = true;
                            if k + 1 == fs.len() {
                                j += 1;
                            }
                            break;
                        }
                        if ch == 'U' {
                            if k + 1 == fs.len() {
                                j += 1;
                            }
                            break;
                        }
                    }
                    j += 1;
                    continue;
                }
                if r.starts_with("--") {
                    j += 1;
                    continue;
                }
                pos_args.push(r);
                j += 1;
            }
            if pos_args.contains(&".") {
                return Decision::Deny {
                    code: RuleCode::GitCheckout,
                    message: "'git checkout .' discards working-tree changes".into(),
                    safe_alt: alt.into(),
                };
            }
            if !creating_branch && pos_args.len() >= 2 {
                return Decision::Deny {
                    code: RuleCode::GitCheckout,
                    message: "'git checkout <ref> <path>' overwrites working-tree files".into(),
                    safe_alt: alt.into(),
                };
            }
            if !creating_branch
                && pos_args.len() == 1
                && let Some(ref gcwd) = git_cwd
            {
                let (cand, _) = dg_paths::resolve_canonical_target(pos_args[0], Some(gcwd));
                if dg_macos_fs::lstat_meta(&cand).is_ok() {
                    return Decision::Deny {
                        code: RuleCode::GitCheckout,
                        message: format!("'git checkout {}' overwrites existing file", pos_args[0]),
                        safe_alt: alt.into(),
                    };
                }
            }
        }
        "switch" => {
            let mut has_force = false;
            let mut j = 0usize;
            while j < flags_part.len() {
                let r = flags_part[j].as_str();
                if matches!(r, "--force" | "--discard-changes") {
                    has_force = true;
                    break;
                }
                if matches!(r, "-c" | "-C" | "--create" | "--force-create" | "--orphan")
                    && j + 1 < flags_part.len()
                {
                    j += 2;
                    continue;
                }
                if r.starts_with('-') && !r.starts_with("--") {
                    let fs = &r[1..];
                    for (k, ch) in fs.chars().enumerate() {
                        if ch == 'f' {
                            has_force = true;
                            break;
                        }
                        if matches!(ch, 'c' | 'C') {
                            if k + 1 == fs.len() {
                                j += 1;
                            }
                            break;
                        }
                    }
                    if has_force {
                        break;
                    }
                }
                j += 1;
            }
            if has_force {
                return Decision::Deny {
                    code: RuleCode::GitCheckout,
                    message: "'git switch -f/--discard-changes' discards uncommitted changes".into(),
                    safe_alt: r#"git stash push -u -m "pre-switch-$(date +%Y%m%d-%H%M%S)" && git switch <branch>"#.into(),
                };
            }
        }
        "restore" => {
            let mut has_staged = false;
            let mut has_worktree = false;
            let mut pos_args = Vec::new();
            let mut j = 0usize;
            while j < flags_part.len() {
                let r = flags_part[j].as_str();
                if r == "--staged" {
                    has_staged = true;
                } else if r == "--worktree" {
                    has_worktree = true;
                } else if matches!(r, "--source" | "--pathspec-from-file")
                    && j + 1 < flags_part.len()
                {
                    j += 2;
                    continue;
                } else if r.starts_with("--source=") || r.starts_with("--pathspec-from-file=") {
                    j += 1;
                    continue;
                } else if r.starts_with('-') && !r.starts_with("--") {
                    let fs = &r[1..];
                    for (k, ch) in fs.chars().enumerate() {
                        if ch == 'S' {
                            has_staged = true;
                        } else if ch == 'W' {
                            has_worktree = true;
                        } else if ch == 's' {
                            if k + 1 == fs.len() {
                                j += 1;
                            }
                            break;
                        }
                    }
                } else if !r.starts_with("--") {
                    pos_args.push(r);
                }
                j += 1;
            }
            if has_worktree || (!has_staged && (!pos_args.is_empty() || dd_pos.is_some())) {
                return Decision::Deny {
                    code: RuleCode::GitRestore,
                    message: "'git restore' discards working-tree changes".into(),
                    safe_alt: r#"git stash push -u -m "pre-restore-$(date +%Y%m%d-%H%M%S)" -- <path> (or git restore --staged <path> for index only)"#.into(),
                };
            }
        }
        "stash" => {
            if let Some(first) = rest.first()
                && matches!(first.as_str(), "drop" | "clear")
            {
                return Decision::Deny {
                    code: RuleCode::GitStash,
                    message: format!("'git stash {first}' irreversibly discards stashed work"),
                    safe_alt: "git stash branch backup/stash-$(date +%Y%m%d-%H%M%S) stash@{N} or git stash show -p stash@{N} > stash-backup.patch".into(),
                };
            }
        }
        "push" => {
            let mut j = 0usize;
            while j < flags_part.len() {
                let r = flags_part[j].as_str();
                if matches!(
                    r,
                    "-o" | "--push-option" | "--repo" | "--receive-pack" | "--exec"
                ) && j + 1 < flags_part.len()
                {
                    j += 2;
                    continue;
                }
                let is_force = matches!(
                    r,
                    "--force" | "--force-if-includes" | "--force-with-lease" | "--delete" | "-d"
                ) || r.starts_with("--force-with-lease=")
                    || (r.starts_with('-')
                        && !r.starts_with("--")
                        && (r[1..].contains('f') || r[1..].contains('d')))
                    || (!r.starts_with('-') && (r.starts_with('+') || r.starts_with(':')));
                if is_force {
                    return Decision::ForceAsk(format!(
                        "[{}] 'git push {r}' rewrites or deletes remote history | Safe alternative: git revert <commit> && git push (or git branch backup/<branch>-$(date +%Y%m%d-%H%M%S) before user-confirmed push)",
                        RuleCode::GitPushForce.as_str()
                    ));
                }
                j += 1;
            }
        }
        _ => {}
    }

    Decision::Allow
}
