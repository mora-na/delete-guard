//! Lexer-aware inspection for Perl, Ruby, PHP, Swift, Awk, osascript, and sqlite3,
//! plus shared script classification & exemption helpers.

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use dg_core::{Decision, RuleCode, ShellChecker};
use phf::phf_set;

const SYSTEM_BIN_PREFIXES: &[&str] = &[
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/opt/homebrew/bin/",
    "/opt/homebrew/sbin/",
    "/usr/local/bin/",
];

const MACHO_ELF_MAGICS: &[[u8; 4]] = &[
    [0xfe, 0xed, 0xfa, 0xce],
    [0xfe, 0xed, 0xfa, 0xcf],
    [0xce, 0xfa, 0xed, 0xfe],
    [0xcf, 0xfa, 0xed, 0xfe],
    [0xca, 0xfe, 0xba, 0xbe],
    [0xbe, 0xba, 0xfe, 0xca],
    [0x7f, b'E', b'L', b'F'],
];

static TRUSTED_DOC_TOOLS_SCRIPTS: phf::Set<&'static str> = phf_set! {
    "ooxml_tool.py",
    "render_icon.cjs",
    "soffice_convert.py",
    "visual_qa.py",
    "xlsx_recalc.py",
};

pub fn is_temp_or_scratch_path(abs_path: &str) -> bool {
    let norm = abs_path.to_ascii_lowercase();
    for prefix in ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"] {
        if norm.starts_with(prefix) {
            return true;
        }
    }
    if (norm.starts_with("/var/folders/") || norm.starts_with("/private/var/folders/"))
        && norm.contains("/t/")
    {
        return true;
    }
    if let Ok(tmpdir) = env::var("TMPDIR") {
        let t = tmpdir.trim().to_ascii_lowercase();
        let t = t.trim_end_matches('/');
        if !t.is_empty() && norm.starts_with(&format!("{t}/")) {
            return true;
        }
    }
    norm.contains("/.gemini/antigravity/brain/") || norm.contains("/scratch/")
}

pub fn is_native_or_system_binary(abs_path: &str) -> bool {
    let norm = abs_path.to_ascii_lowercase();
    if SYSTEM_BIN_PREFIXES.iter().any(|p| norm.starts_with(p)) {
        return true;
    }
    let Ok(mut f) = File::open(abs_path) else {
        return false;
    };
    let mut head = [0u8; 4];
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    MACHO_ELF_MAGICS.contains(&head)
}

pub fn is_exempt_build_wrapper(raw_cmd: &str, abs_path: &str) -> bool {
    if is_temp_or_scratch_path(abs_path) {
        return false;
    }
    let abs_base = Path::new(abs_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let raw_base = Path::new(raw_cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches!(abs_base, "gradlew" | "mvnw") || matches!(raw_base, "gradlew" | "mvnw") {
        return true;
    }
    let norm = abs_path.replace('\\', "/");
    norm.contains("/node_modules/.bin/")
        || norm.contains("/.venv/bin/")
        || norm.contains("/venv/bin/")
}

pub fn is_trusted_helper_script(abs_path: &str) -> bool {
    if abs_path.is_empty() {
        return false;
    }
    let p = Path::new(abs_path);
    let Ok(st) = dg_macos_fs::lstat_meta(p) else {
        return false;
    };
    if st.is_symlink() || !st.is_reg() {
        return false;
    }
    let Ok(real_p) = fs::canonicalize(p) else {
        return false;
    };
    let trusted_raw = dg_paths::home_dir()
        .join(".local")
        .join("share")
        .join("doc-tools")
        .join("scripts");
    let Ok(trusted_dir) = fs::canonicalize(trusted_raw) else {
        return false;
    };
    let same_dir = real_p.parent() == Some(trusted_dir.as_path());
    let base_ok = real_p
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| TRUSTED_DOC_TOOLS_SCRIPTS.contains(n));
    same_dir && base_ok
}

// ============================================================================
// Lexer-aware comment & string stripping
// ============================================================================

#[derive(Clone, Copy)]
struct CommentStyle {
    hash: bool,
    double_slash: bool,
    block_c: bool,
    double_dash: bool,
    paren_star: bool,
    backtick_is_exec: bool,
}

fn strip_comments(code: &str, style: CommentStyle) -> String {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut paren_star_depth = 0usize;

    while i < n {
        let b = bytes[i];
        if paren_star_depth > 0 {
            if b == b'(' && i + 1 < n && bytes[i + 1] == b'*' {
                paren_star_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && i + 1 < n && bytes[i + 1] == b')' {
                paren_star_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if let Some(q) = in_quote {
            out.push(code[i..].chars().next().unwrap_or('\0'));
            let step = code[i..].chars().next().map_or(1, char::len_utf8);
            if b == b'\\' && i + step < n {
                let next_ch = code[i + step..].chars().next().unwrap_or('\0');
                out.push(next_ch);
                i += step + next_ch.len_utf8();
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += step;
            continue;
        }

        if style.block_c && b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i < n {
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if style.double_slash && b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if style.double_dash && b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if style.paren_star && b == b'(' && i + 1 < n && bytes[i + 1] == b'*' {
            paren_star_depth = 1;
            i += 2;
            continue;
        }
        if style.hash && b == b'#' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' || (style.backtick_is_exec && b == b'`') {
            in_quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        let ch = code[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Replace quoted string contents with empty quotes (`""` / `''`) so literal text like
/// `puts "File.delete"` or `echo "unlink"` does not trigger API identifier checks.
fn strip_plain_strings(code: &str) -> String {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let q = b;
            out.push(q as char);
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    let step = code[i + 1..].chars().next().map_or(1, char::len_utf8);
                    i += 1 + step;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                let step = code[i..].chars().next().map_or(1, char::len_utf8);
                i += step;
            }
            out.push(q as char);
            continue;
        }
        let ch = code[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(word) {
        let start = pos + rel;
        let end = start + wb.len();
        let left_ok = start == 0 || !is_ident_char(hb[start - 1]);
        let right_ok = end == hb.len() || !is_ident_char(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn has_word_call(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(word) {
        let start = pos + rel;
        let end = start + wb.len();
        let left_ok = start == 0 || !is_ident_char(hb[start - 1]);
        if left_ok {
            let after = haystack[end..].trim_start();
            if after.starts_with('(') {
                return true;
            }
        }
        pos = start + 1;
    }
    false
}

fn promote_with_alt(sub: Decision, default_alt: &str) -> Decision {
    match sub {
        Decision::Allow => Decision::Allow,
        Decision::ForceAsk(msg) => Decision::ForceAsk(msg),
        Decision::Deny {
            code,
            message,
            safe_alt,
        } => {
            let alt = if safe_alt.is_empty() {
                default_alt.to_string()
            } else {
                safe_alt
            };
            Decision::Deny {
                code,
                message,
                safe_alt: alt,
            }
        }
    }
}

fn read_quoted_literal(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || (bytes[0] != b'\'' && bytes[0] != b'"') {
        return None;
    }
    let q = bytes[0];
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let ch = s[i + 1..].chars().next()?;
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if bytes[i] == q {
            return Some((out, i + 1));
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn extract_balanced_delim(
    code: &str,
    open_idx: usize,
    open_ch: char,
    close_ch: char,
) -> Option<(String, usize)> {
    let mut depth = 1usize;
    let mut i = open_idx + open_ch.len_utf8();
    let bytes = code.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let step = code[i + 1..].chars().next().map_or(1, char::len_utf8);
            i += 1 + step;
            continue;
        }
        let ch = code[i..].chars().next()?;
        if open_ch != close_ch && ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some((
                    code[open_idx + open_ch.len_utf8()..i].to_string(),
                    i + ch.len_utf8(),
                ));
            }
        }
        i += ch.len_utf8();
    }
    None
}

fn check_quote_exec(
    code: &str,
    prefix: &str,
    allow_ws: bool,
    shell_checker: &mut dyn ShellChecker,
    cwd: Option<&Path>,
    default_alt: &str,
) -> Decision {
    let mut dec = Decision::Allow;
    let hb = code.as_bytes();
    let pb = prefix.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(prefix) {
        let start = pos + rel;
        let end = start + pb.len();
        let left_ok = !prefix.starts_with(|c: char| c.is_ascii_alphanumeric())
            || start == 0
            || !is_ident_char(hb[start - 1]);
        if left_ok {
            let mut idx = end;
            if allow_ws {
                while idx < hb.len() && hb[idx].is_ascii_whitespace() {
                    idx += 1;
                }
            }
            if idx < hb.len()
                && let Some(open_ch) = code[idx..].chars().next()
                && matches!(open_ch, '(' | '[' | '{' | '<' | '/' | '|' | '!' | '#')
            {
                let close_ch = match open_ch {
                    '(' => ')',
                    '[' => ']',
                    '{' => '}',
                    '<' => '>',
                    other => other,
                };
                if let Some((inner, next_pos)) =
                    extract_balanced_delim(code, idx, open_ch, close_ch)
                {
                    let sub = shell_checker.check_shell(&inner, cwd, 1);
                    dec = dec.stricter(promote_with_alt(sub, default_alt));
                    pos = next_pos;
                    continue;
                }
            }
        }
        pos = end;
    }
    dec
}

fn check_backticks(
    code: &str,
    shell_checker: &mut dyn ShellChecker,
    cwd: Option<&Path>,
    default_alt: &str,
) -> Decision {
    let mut dec = Decision::Allow;
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            if let Some((_, len)) = read_quoted_literal(&code[i..]) {
                i += len;
                continue;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'`'
            && let Some((inner, next)) = extract_balanced_delim(code, i, '`', '`')
        {
            let sub = shell_checker.check_shell(&inner, cwd, 1);
            dec = dec.stricter(promote_with_alt(sub, default_alt));
            i = next;
            continue;
        }
        i += code[i..].chars().next().map_or(1, char::len_utf8);
    }
    dec
}

fn check_func_first_string_arg(
    code: &str,
    fn_names: &[&str],
    require_paren: bool,
    shell_checker: &mut dyn ShellChecker,
    cwd: Option<&Path>,
    default_alt: &str,
) -> Decision {
    let mut dec = Decision::Allow;
    let hb = code.as_bytes();
    for &fname in fn_names {
        let mut pos = 0usize;
        while let Some(rel) = code[pos..].find(fname) {
            let start = pos + rel;
            let end = start + fname.len();
            let left_ok = start == 0 || !is_ident_char(hb[start - 1]);
            if left_ok {
                let rest = code[end..].trim_start();
                let arg_slice = if let Some(after_p) = rest.strip_prefix('(') {
                    Some(after_p.trim_start())
                } else if !require_paren {
                    Some(rest)
                } else {
                    None
                };
                if let Some(arg_s) = arg_slice
                    && let Some((lit, lit_len)) = read_quoted_literal(arg_s)
                {
                    let mut combined = lit;
                    // For Ruby multi-arg system("rm", "-f", "a") join subsequent literal string args
                    let mut tail = arg_s[lit_len..].trim_start();
                    while let Some(after_comma) = tail.strip_prefix(',') {
                        let next_s = after_comma.trim_start();
                        if let Some((part, plen)) = read_quoted_literal(next_s) {
                            combined.push(' ');
                            combined.push_str(&part);
                            tail = next_s[plen..].trim_start();
                        } else {
                            break;
                        }
                    }
                    let sub = shell_checker.check_shell(&combined, cwd, 1);
                    dec = dec.stricter(promote_with_alt(sub, default_alt));
                }
            }
            pos = end;
        }
    }
    dec
}

fn check_awk_pipes(
    code: &str,
    shell_checker: &mut dyn ShellChecker,
    cwd: Option<&Path>,
    default_alt: &str,
) -> Decision {
    let mut dec = Decision::Allow;
    let bytes = code.as_bytes();
    // | "cmd"
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'|'
            && (i == 0 || bytes[i - 1] != b'|')
            && (i + 1 >= bytes.len() || bytes[i + 1] != b'|')
        {
            let after = code[i + 1..].trim_start();
            if let Some((cmd_lit, _)) = read_quoted_literal(after) {
                let sub = shell_checker.check_shell(&cmd_lit, cwd, 1);
                dec = dec.stricter(promote_with_alt(sub, default_alt));
            }
        }
        if bytes[i] == b'"'
            && let Some((cmd_lit, len)) = read_quoted_literal(&code[i..])
        {
            let after = code[i + len..].trim_start();
            if let Some(after_pipe) = after.strip_prefix('|')
                && !after_pipe.starts_with('|')
                && has_word(after_pipe.trim_start(), "getline")
            {
                let sub = shell_checker.check_shell(&cmd_lit, cwd, 1);
                dec = dec.stricter(promote_with_alt(sub, default_alt));
            }
            i += len;
            continue;
        }
        i += code[i..].chars().next().map_or(1, char::len_utf8);
    }
    dec
}

/// Inspect Perl, Ruby, PHP, Swift, Awk, osascript, or sqlite3 code using lexer-aware comment
/// and plain-string stripping.
pub fn inspect_other_lang(
    lang: &str,
    code: &str,
    shell_checker: &mut dyn ShellChecker,
    cwd: Option<&Path>,
    source_label: &str,
) -> Decision {
    let mut dec = Decision::Allow;
    match lang {
        "perl" => {
            let alt = r#"system("safe-trash", "--", $path)"#;
            let no_comments = strip_comments(
                code,
                CommentStyle {
                    hash: true,
                    double_slash: false,
                    block_c: false,
                    double_dash: false,
                    paren_star: false,
                    backtick_is_exec: true,
                },
            );
            let no_strs = strip_plain_strings(&no_comments);
            for api in ["unlink", "rmdir", "rmtree", "remove_tree", "truncate"] {
                if has_word(&no_strs, api) {
                    dec = dec.stricter(Decision::Deny {
                        code: RuleCode::LangDel,
                        message: format!(
                            "Perl file deletion/truncation API '{api}' detected ({source_label})"
                        ),
                        safe_alt: alt.to_string(),
                    });
                    break;
                }
            }
            dec = dec.stricter(check_quote_exec(
                &no_comments,
                "qx",
                true,
                shell_checker,
                cwd,
                alt,
            ));
            dec = dec.stricter(check_backticks(&no_comments, shell_checker, cwd, alt));
            dec = dec.stricter(check_func_first_string_arg(
                &no_comments,
                &["system", "exec"],
                false,
                shell_checker,
                cwd,
                alt,
            ));
        }
        "ruby" => {
            let alt = r#"system("safe-trash", "--", path)"#;
            let no_comments = strip_comments(
                code,
                CommentStyle {
                    hash: true,
                    double_slash: false,
                    block_c: false,
                    double_dash: false,
                    paren_star: false,
                    backtick_is_exec: true,
                },
            );
            let no_strs = strip_plain_strings(&no_comments);
            for api in [
                "File.delete",
                "File.unlink",
                "File.truncate",
                "Dir.delete",
                "Dir.rmdir",
                "Dir.unlink",
                "FileUtils.rm",
                "FileUtils.rm_f",
                "FileUtils.rm_r",
                "FileUtils.rm_rf",
                "FileUtils.remove",
                "FileUtils.remove_entry",
                "FileUtils.remove_entry_secure",
                "FileUtils.remove_file",
                "FileUtils.remove_dir",
                "FileUtils.rmtree",
            ] {
                if no_strs.contains(api) {
                    dec = dec.stricter(Decision::Deny {
                        code: RuleCode::LangDel,
                        message: format!(
                            "Ruby file deletion/truncation API '{api}' detected ({source_label})"
                        ),
                        safe_alt: alt.to_string(),
                    });
                    break;
                }
            }
            dec = dec.stricter(check_quote_exec(
                &no_comments,
                "%x",
                false,
                shell_checker,
                cwd,
                alt,
            ));
            dec = dec.stricter(check_backticks(&no_comments, shell_checker, cwd, alt));
            dec = dec.stricter(check_func_first_string_arg(
                &no_comments,
                &[
                    "system",
                    "exec",
                    "spawn",
                    "IO.popen",
                    "Open3.capture2",
                    "Open3.capture2e",
                    "Open3.capture3",
                    "Open3.popen2",
                    "Open3.popen2e",
                    "Open3.popen3",
                ],
                false,
                shell_checker,
                cwd,
                alt,
            ));
        }
        "php" => {
            let alt = r#"exec("safe-trash -- " . escapeshellarg($path))"#;
            let no_comments = strip_comments(
                code,
                CommentStyle {
                    hash: true,
                    double_slash: true,
                    block_c: true,
                    double_dash: false,
                    paren_star: false,
                    backtick_is_exec: true,
                },
            );
            let no_strs = strip_plain_strings(&no_comments);
            for api in ["unlink", "rmdir", "ftruncate"] {
                if has_word_call(&no_strs, api) {
                    dec = dec.stricter(Decision::Deny {
                        code: RuleCode::LangDel,
                        message: format!(
                            "PHP file deletion/truncation API '{api}()' detected ({source_label})"
                        ),
                        safe_alt: alt.to_string(),
                    });
                    break;
                }
            }
            dec = dec.stricter(check_backticks(&no_comments, shell_checker, cwd, alt));
            dec = dec.stricter(check_func_first_string_arg(
                &no_comments,
                &["shell_exec", "exec", "system", "passthru"],
                true,
                shell_checker,
                cwd,
                alt,
            ));
        }
        "swift" => {
            let no_comments = strip_comments(
                code,
                CommentStyle {
                    hash: false,
                    double_slash: true,
                    block_c: true,
                    double_dash: false,
                    paren_star: false,
                    backtick_is_exec: false,
                },
            );
            let no_strs = strip_plain_strings(&no_comments);
            if has_word_call(&no_strs, "removeItem") {
                dec = dec.stricter(Decision::Deny {
                    code: RuleCode::LangDel,
                    message: format!("Swift removeItem() detected ({source_label})"),
                    safe_alt: "safe-trash -- <path>".to_string(),
                });
            }
        }
        "awk" => {
            let alt = "safe-trash -- <path>";
            let no_comments = strip_comments(
                code,
                CommentStyle {
                    hash: true,
                    double_slash: false,
                    block_c: false,
                    double_dash: false,
                    paren_star: false,
                    backtick_is_exec: false,
                },
            );
            dec = dec.stricter(check_func_first_string_arg(
                &no_comments,
                &["system"],
                true,
                shell_checker,
                cwd,
                alt,
            ));
            dec = dec.stricter(check_awk_pipes(&no_comments, shell_checker, cwd, alt));
        }
        "osascript" => {
            let alt = r#"do shell script "safe-trash -- " & quoted form of POSIX path of target"#;
            let no_comments = strip_comments(
                code,
                CommentStyle {
                    hash: true,
                    double_slash: false,
                    block_c: false,
                    double_dash: true,
                    paren_star: true,
                    backtick_is_exec: false,
                },
            );
            let no_strs_lower = strip_plain_strings(&no_comments).to_ascii_lowercase();
            let empty_trash = (has_word(&no_strs_lower, "empty")
                && has_word(&no_strs_lower, "trash"))
                || no_strs_lower.contains("removeitematpath")
                || no_strs_lower.contains("removeitematurl");
            let delete_target = has_word(&no_strs_lower, "delete")
                && ["finder", "file", "folder", "item", "system events"]
                    .iter()
                    .any(|kw| no_strs_lower.contains(kw));
            if empty_trash || delete_target {
                dec = dec.stricter(Decision::Deny {
                    code: RuleCode::LangDel,
                    message: format!("osascript deletion/empty-trash blocked ({source_label})"),
                    safe_alt: alt.to_string(),
                });
            }
            // Extract `do shell script "..."` / `doShellScript("...")` from comment-stripped code
            let lower = no_comments.to_ascii_lowercase();
            for pat in ["do shell script", "doshellscript"] {
                let mut pos = 0usize;
                while let Some(rel) = lower[pos..].find(pat) {
                    let end = pos + rel + pat.len();
                    let rest = no_comments[end..].trim_start();
                    let arg_s = rest.strip_prefix('(').map_or(rest, str::trim_start);
                    if let Some((lit, _)) = read_quoted_literal(arg_s) {
                        let sub = shell_checker.check_shell(&lit, cwd, 1);
                        dec = dec.stricter(promote_with_alt(sub, alt));
                    }
                    pos = end;
                }
            }
        }
        "sqlite3" => {
            let alt = "safe-trash -- <path>";
            for line in code.lines() {
                let trimmed = line.trim_start();
                for prefix in [".shell ", ".system "] {
                    if let Some(cmd) = trimmed.strip_prefix(prefix) {
                        let sub = shell_checker.check_shell(cmd.trim(), cwd, 1);
                        dec = dec.stricter(promote_with_alt(sub, alt));
                    }
                }
            }
        }
        _ => {}
    }
    dec
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockShell;
    impl ShellChecker for MockShell {
        fn check_shell(&mut self, cmd: &str, _cwd: Option<&Path>, _depth: usize) -> Decision {
            if cmd.contains("rm ") || cmd.starts_with("rm") {
                Decision::Deny {
                    code: RuleCode::DelCmd,
                    message: format!("blocked {cmd}"),
                    safe_alt: "safe-trash -- <path>".into(),
                }
            } else {
                Decision::Allow
            }
        }
    }

    #[test]
    fn comments_and_plain_strings_do_not_false_positive() {
        let mut sc = MockShell;
        assert!(
            inspect_other_lang(
                "perl",
                "# unlink 'a';\nprint \"unlink 'a'\";\n",
                &mut sc,
                None,
                "pl"
            )
            .is_allow()
        );
        assert!(
            inspect_other_lang(
                "ruby",
                "# File.delete('a')\nputs \"File.delete('a')\"\n",
                &mut sc,
                None,
                "rb"
            )
            .is_allow()
        );
        assert!(
            inspect_other_lang(
                "php",
                "<?php // unlink('a');\n/* rmdir('b'); */\necho \"unlink('c')\";\n",
                &mut sc,
                None,
                "php"
            )
            .is_allow()
        );
        assert!(
            inspect_other_lang(
                "swift",
                "// fm.removeItem(at: url)\nprint(\"removeItem()\")\n",
                &mut sc,
                None,
                "swift"
            )
            .is_allow()
        );
        assert!(
            inspect_other_lang(
                "osascript",
                "-- empty trash\n(* tell application \"Finder\" to delete file \"a\" *)\n",
                &mut sc,
                None,
                "scpt"
            )
            .is_allow()
        );
        assert!(
            inspect_other_lang(
                "awk",
                "# system(\"rm -f a\")\n{ print $1 }\n",
                &mut sc,
                None,
                "awk"
            )
            .is_allow()
        );
    }

    #[test]
    fn real_deletes_and_shell_exec_caught_across_all_7_langs() {
        let mut sc = MockShell;
        assert!(inspect_other_lang("perl", "unlink 'a';", &mut sc, None, "pl").is_deny());
        assert!(inspect_other_lang("perl", "qx(rm -f a);", &mut sc, None, "pl").is_deny());
        assert!(inspect_other_lang("ruby", "FileUtils.rm_rf('d')", &mut sc, None, "rb").is_deny());
        assert!(inspect_other_lang("ruby", "%x[rm -f a]", &mut sc, None, "rb").is_deny());
        assert!(
            inspect_other_lang("ruby", "system('rm', '-f', 'a')", &mut sc, None, "rb").is_deny()
        );
        assert!(inspect_other_lang("php", "<?php unlink('a');", &mut sc, None, "php").is_deny());
        assert!(
            inspect_other_lang("php", "<?php shell_exec('rm -f a');", &mut sc, None, "php")
                .is_deny()
        );
        assert!(
            inspect_other_lang(
                "swift",
                "try FileManager.default.removeItem(atPath: p)",
                &mut sc,
                None,
                "swift"
            )
            .is_deny()
        );
        assert!(
            inspect_other_lang(
                "awk",
                r#"BEGIN { system("rm -f a") }"#,
                &mut sc,
                None,
                "awk"
            )
            .is_deny()
        );
        assert!(
            inspect_other_lang(
                "awk",
                r#"BEGIN { print "x" | "rm -f a" }"#,
                &mut sc,
                None,
                "awk"
            )
            .is_deny()
        );
        assert!(
            inspect_other_lang(
                "awk",
                r#"BEGIN { "rm -f a" | getline line }"#,
                &mut sc,
                None,
                "awk"
            )
            .is_deny()
        );
        assert!(
            inspect_other_lang(
                "osascript",
                r#"tell application "Finder" to empty trash"#,
                &mut sc,
                None,
                "scpt"
            )
            .is_deny()
        );
        assert!(
            inspect_other_lang(
                "osascript",
                r#"do shell script "rm -f a""#,
                &mut sc,
                None,
                "scpt"
            )
            .is_deny()
        );
        assert!(inspect_other_lang("sqlite3", ".shell rm -f a\n", &mut sc, None, "sql").is_deny());
        // Safe shell call returns Allow
        assert!(inspect_other_lang("perl", "qx(echo ok);", &mut sc, None, "pl").is_allow());
        assert!(inspect_other_lang("sqlite3", ".tables\n", &mut sc, None, "sql").is_allow());
    }

    #[test]
    fn classification_helpers() {
        assert!(is_temp_or_scratch_path("/tmp/foo.py"));
        assert!(is_temp_or_scratch_path("/private/var/folders/aa/bb/T/x.sh"));
        assert!(is_temp_or_scratch_path(
            "/Users/a/.gemini/antigravity/brain/id/scratch/x.py"
        ));
        assert!(!is_temp_or_scratch_path(
            "/Users/a/work/repo/scripts/build.py"
        ));
        assert!(is_native_or_system_binary("/bin/ls"));
        assert!(is_native_or_system_binary("/opt/homebrew/bin/rg"));
        assert!(is_exempt_build_wrapper(
            "./gradlew",
            "/Users/a/work/app/gradlew"
        ));
        assert!(is_exempt_build_wrapper(
            "eslint",
            "/Users/a/work/app/node_modules/.bin/eslint"
        ));
        assert!(!is_exempt_build_wrapper("./gradlew", "/tmp/gradlew"));
    }
}
