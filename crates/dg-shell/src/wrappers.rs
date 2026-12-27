//! Transparent wrapper stripping applied on every `SimpleCommand` AST node
//! (handles `rtk` anywhere in pipelines/compounds, `env`, `sudo`, `uv run`, `npx`, etc.).

#![forbid(unsafe_code)]

use crate::ir::IrWord;

pub enum WrapperOutcome {
    /// Continue analyzing remaining `words` (possibly with extra sub-commands to check).
    Unwrapped {
        words: Vec<IrWord>,
        extra_cmds: Vec<String>,
    },
    /// Stop inspecting this command (e.g. `command -v rm` only queries path).
    SafeNoOp,
    /// Immediate block triggered by wrapper flag (e.g. `npx -p rimraf ...`).
    ImmediateDeny { code: &'static str, msg: String },
}

const UV_RUN_ARG_TAKING: &[&str] = &[
    "--with",
    "-w",
    "--with-editable",
    "--with-requirements",
    "--python",
    "-p",
    "--project",
    "--directory",
    "--group",
    "--only-group",
    "--no-group",
    "--extra",
    "--from",
    "--env-file",
    "--package",
    "--index-url",
    "--extra-index-url",
];

const DIRECT_DELETE_SET: &[&str] = &[
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "srm",
    "grm",
    "grmdir",
    "gunlink",
    "gshred",
    "rimraf",
    "del-cli",
    "wipe",
    "zf_rm",
    "zf_rmdir",
    "trash-empty",
    "empty-trash",
    "shx",
];

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn is_var_assign_word(w: &IrWord) -> bool {
    let Some(eq) = w.value.find('=') else {
        return false;
    };
    let lhs = &w.value[..eq];
    if lhs.is_empty() {
        return false;
    }
    let mut chars = lhs.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    first_ok && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_nice_numeric_opt(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("-n") {
        let rest = rest.strip_prefix('-').unwrap_or(rest);
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = s.strip_prefix("--") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = s.strip_prefix('-') {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

pub fn strip_wrappers(mut words: Vec<IrWord>) -> WrapperOutcome {
    let mut extra_cmds = Vec::new();

    for _ in 0..16 {
        while words.first().is_some_and(is_var_assign_word) {
            words.remove(0);
        }
        let Some(first) = words.first() else {
            break;
        };
        let base = basename(&first.value).to_string();

        match base.as_str() {
            "rtk" => {
                words.remove(0);
                // Strip global rtk flags if any
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if opt == "--" {
                        break;
                    }
                    if matches!(opt.as_str(), "--config" | "-c") && !words.is_empty() {
                        words.remove(0);
                    }
                }
                if words
                    .first()
                    .is_some_and(|w| matches!(w.value.as_str(), "bypass" | "proxy"))
                {
                    words.remove(0);
                }
                continue;
            }
            "env" => {
                words.remove(0);
                while let Some(w) = words.first() {
                    let v = w.value.as_str();
                    if v == "--" {
                        words.remove(0);
                        break;
                    }
                    if matches!(v, "-u" | "-C" | "-S" | "-P") && words.len() >= 2 {
                        let opt = words.remove(0).value;
                        let val = words.remove(0).value;
                        if opt == "-S" {
                            extra_cmds.push(val);
                        }
                        continue;
                    }
                    if let Some(rest) = v.strip_prefix("-S")
                        && !rest.is_empty()
                    {
                        extra_cmds.push(rest.to_string());
                        words.remove(0);
                        continue;
                    }
                    if v.starts_with('-') || is_var_assign_word(w) {
                        words.remove(0);
                        continue;
                    }
                    break;
                }
                continue;
            }
            "sudo" | "doas" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if matches!(opt.as_str(), "-u" | "-g" | "-p" | "-C" | "-D" | "-r" | "-t")
                        && !words.is_empty()
                    {
                        words.remove(0);
                    }
                    if opt == "--" {
                        break;
                    }
                }
                continue;
            }
            "command" => {
                if words
                    .get(1)
                    .is_some_and(|w| matches!(w.value.as_str(), "-v" | "-V"))
                {
                    return WrapperOutcome::SafeNoOp;
                }
                words.remove(0);
                while words
                    .first()
                    .is_some_and(|w| matches!(w.value.as_str(), "-p" | "--"))
                {
                    if words.remove(0).value == "--" {
                        break;
                    }
                }
                continue;
            }
            "exec" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if opt == "-a" && !words.is_empty() {
                        words.remove(0);
                        continue;
                    }
                    if opt == "--" {
                        break;
                    }
                }
                continue;
            }
            "builtin" | "noglob" | "nocorrect" | "time" | "nohup" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    if words.remove(0).value == "--" {
                        break;
                    }
                }
                continue;
            }
            "nice" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words[0].value.clone();
                    if opt == "-n" && words.len() >= 2 {
                        words.remove(0);
                        words.remove(0);
                    } else if is_nice_numeric_opt(&opt) {
                        words.remove(0);
                    } else if opt == "--" {
                        words.remove(0);
                        break;
                    } else {
                        break;
                    }
                }
                continue;
            }
            "caffeinate" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if matches!(opt.as_str(), "-t" | "-w") && !words.is_empty() {
                        words.remove(0);
                    }
                    if opt == "--" {
                        break;
                    }
                }
                continue;
            }
            "arch" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if matches!(opt.as_str(), "-d" | "-e") && !words.is_empty() {
                        words.remove(0);
                    }
                    if opt == "--" {
                        break;
                    }
                }
                continue;
            }
            "timeout" | "gtimeout" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if matches!(opt.as_str(), "-s" | "--signal" | "-k" | "--kill-after")
                        && !words.is_empty()
                    {
                        words.remove(0);
                    }
                    if opt == "--" {
                        break;
                    }
                }
                if !words.is_empty() {
                    words.remove(0); // duration arg
                }
                continue;
            }
            "stdbuf" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    words.remove(0);
                }
                continue;
            }
            "repeat" if words.len() >= 3 => {
                words.remove(0);
                words.remove(0);
                continue;
            }
            "npx" | "pnpx" | "bunx" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if matches!(opt.as_str(), "-p" | "--package" | "-c" | "--call")
                        && !words.is_empty()
                    {
                        let pkg = words.remove(0).value;
                        if matches!(opt.as_str(), "-c" | "--call") {
                            extra_cmds.push(pkg);
                        } else if pkg.contains("rimraf")
                            || pkg.contains("del-cli")
                            || pkg.contains("trash-empty")
                        {
                            return WrapperOutcome::ImmediateDeny {
                                code: "DG-DEL-CMD",
                                msg: format!("'{base} -p {pkg}' permanently deletes files"),
                            };
                        }
                    }
                    if opt == "--" {
                        break;
                    }
                }
                continue;
            }
            "pnpm" | "npm" | "yarn"
                if words
                    .get(1)
                    .is_some_and(|w| matches!(w.value.as_str(), "exec" | "dlx")) =>
            {
                words.remove(0);
                words.remove(0);
                while words.first().is_some_and(|w| w.value == "--") {
                    words.remove(0);
                }
                continue;
            }
            "pnpm" | "yarn"
                if words
                    .get(1)
                    .is_some_and(|w| DIRECT_DELETE_SET.contains(&w.value.as_str())) =>
            {
                words.remove(0);
                continue;
            }
            "uv" if words.get(1).is_some_and(|w| w.value == "run") => {
                words.remove(0);
                words.remove(0);
                while let Some(w) = words.first() {
                    let opt = w.value.clone();
                    if !opt.starts_with('-') {
                        break;
                    }
                    if opt == "--" {
                        words.remove(0);
                        break;
                    }
                    if matches!(opt.as_str(), "-m" | "--module") {
                        words[0] = IrWord::literal("-m");
                        words.insert(0, IrWord::literal("python3"));
                        break;
                    }
                    if let Some(m) = opt.strip_prefix("--module=") {
                        words[0] = IrWord::literal("-m");
                        words.insert(1, IrWord::literal(m));
                        words.insert(0, IrWord::literal("python3"));
                        break;
                    }
                    if UV_RUN_ARG_TAKING.contains(&opt.as_str()) && words.len() >= 2 {
                        words.remove(0);
                        words.remove(0);
                        continue;
                    }
                    words.remove(0);
                }
                if words.first().is_some_and(|w| w.value == "python3")
                    && words.get(1).is_some_and(|w| w.value == "-m")
                {
                    break;
                }
                continue;
            }
            "uvx" => {
                words.remove(0);
                while words.first().is_some_and(|w| w.value.starts_with('-')) {
                    let opt = words.remove(0).value;
                    if matches!(opt.as_str(), "--from" | "--with" | "-w" | "--python" | "-p")
                        && !words.is_empty()
                    {
                        words.remove(0);
                    }
                }
                continue;
            }
            "pipx" | "poetry" | "conda" if words.get(1).is_some_and(|w| w.value == "run") => {
                words.remove(0);
                words.remove(0);
                if base == "conda"
                    && words
                        .first()
                        .is_some_and(|w| matches!(w.value.as_str(), "-n" | "-p"))
                    && words.len() >= 2
                {
                    words.remove(0);
                    words.remove(0);
                }
                continue;
            }
            _ => break,
        }
    }

    WrapperOutcome::Unwrapped { words, extra_cmds }
}
