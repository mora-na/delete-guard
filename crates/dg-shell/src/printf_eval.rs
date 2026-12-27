//! Unified static `printf` evaluator shared by:
//! 1. Upstream pipe inspection (`printf "%s" "rm -f a" | sh`, `printf "%s\n" "open('f','w').close()" | python3`)
//! 2. Empty-output truncation detection (`printf '%.0s' 'ignored' > nonempty`)
//! 3. `printf -v VAR ...` variable binding & TOCTOU `may_written` content extraction.

#![forbid(unsafe_code)]

use crate::ir::IrWord;

const MAX_PRINTF_BYTES: usize = 65_536;
const MAX_PRINTF_ITERS: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintfEval {
    /// Output written to stdout.
    Static(String),
    /// Output written to shell variable via `printf -v <var>`.
    AssignedVar { var: String, value: String },
    /// Contains dynamic/unresolved arguments or exceeds safety cap.
    Dynamic,
}

fn unescape_printf(s: &str, stop_on_backslash_c: bool) -> (String, bool) {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => {
                    out.push('\n');
                    i += 2;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                }
                b'a' => {
                    out.push('\x07');
                    i += 2;
                }
                b'b' => {
                    out.push('\x08');
                    i += 2;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 2;
                }
                b'v' => {
                    out.push('\x0b');
                    i += 2;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                }
                b'\'' => {
                    out.push('\'');
                    i += 2;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                }
                b'c' if stop_on_backslash_c => return (out, true),
                b'x' => {
                    let mut hex = String::new();
                    let mut j = i + 2;
                    while j < bytes.len() && hex.len() < 2 && bytes[j].is_ascii_hexdigit() {
                        hex.push(bytes[j] as char);
                        j += 1;
                    }
                    if let Ok(v) = u8::from_str_radix(&hex, 16)
                        && !hex.is_empty()
                    {
                        out.push(v as char);
                        i = j;
                    } else {
                        out.push('\\');
                        i += 1;
                    }
                }
                b'0'..=b'7' => {
                    let mut oct = String::new();
                    let mut j = i + 1;
                    while j < bytes.len() && oct.len() < 3 && matches!(bytes[j], b'0'..=b'7') {
                        oct.push(bytes[j] as char);
                        j += 1;
                    }
                    if let Ok(v) = u8::from_str_radix(&oct, 8) {
                        out.push(v as char);
                        i = j;
                    } else {
                        out.push('\\');
                        i += 1;
                    }
                }
                other => {
                    out.push('\\');
                    out.push(other as char);
                    i += 2;
                }
            }
        } else {
            let ch = s[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, false)
}

fn shell_quote_q(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'.' | b'-' | b':' | b'@'))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub fn eval_static_printf(words: &[IrWord]) -> PrintfEval {
    // Expect words[0] == "printf" (or caller passes args after printf)
    let mut idx = 0usize;
    if words
        .first()
        .is_some_and(|w| w.value.rsplit('/').next() == Some("printf"))
    {
        idx = 1;
    }

    let mut assign_var: Option<String> = None;
    while idx < words.len() {
        let v = words[idx].value.as_str();
        if v == "--" {
            idx += 1;
            break;
        }
        if v == "-v" && idx + 1 < words.len() {
            assign_var = Some(words[idx + 1].value.clone());
            idx += 2;
            continue;
        }
        if let Some(rest) = v.strip_prefix("-v")
            && !rest.is_empty()
        {
            assign_var = Some(rest.to_string());
            idx += 1;
            continue;
        }
        break;
    }

    if idx >= words.len() {
        let empty = String::new();
        return match assign_var {
            Some(var) => PrintfEval::AssignedVar { var, value: empty },
            None => PrintfEval::Static(empty),
        };
    }

    // Any unresolved command substitution or unquoted var makes output dynamic
    if words[idx..].iter().any(|w| w.has_cmd_subst) {
        return PrintfEval::Dynamic;
    }

    let fmt = words[idx].value.as_str();
    let args: Vec<&str> = words[idx + 1..].iter().map(|w| w.value.as_str()).collect();
    let mut arg_i = 0usize;
    let mut out = String::new();
    let mut iters = 0usize;

    loop {
        iters += 1;
        if iters > MAX_PRINTF_ITERS || out.len() > MAX_PRINTF_BYTES {
            return PrintfEval::Dynamic;
        }
        let start_arg_i = arg_i;
        let bytes = fmt.as_bytes();
        let mut i = 0usize;
        let mut stopped = false;

        while i < bytes.len() {
            if out.len() > MAX_PRINTF_BYTES {
                return PrintfEval::Dynamic;
            }
            if bytes[i] == b'\\' {
                let (piece, stop) = unescape_printf(&fmt[i..i + (bytes.len() - i).min(4)], true);
                if stop {
                    out.push_str(&piece);
                    stopped = true;
                    break;
                }
                // Handle single escape cleanly
                if i + 1 < bytes.len() {
                    let esc_len = match bytes[i + 1] {
                        b'x' => {
                            let mut j = i + 2;
                            while j < bytes.len() && j < i + 4 && bytes[j].is_ascii_hexdigit() {
                                j += 1;
                            }
                            j - i
                        }
                        b'0'..=b'7' => {
                            let mut j = i + 1;
                            while j < bytes.len() && j < i + 4 && matches!(bytes[j], b'0'..=b'7') {
                                j += 1;
                            }
                            j - i
                        }
                        _ => 2,
                    };
                    let (decoded, st) = unescape_printf(&fmt[i..i + esc_len], true);
                    out.push_str(&decoded);
                    if st {
                        stopped = true;
                        break;
                    }
                    i += esc_len;
                    continue;
                }
            }
            if bytes[i] == b'%' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                    out.push('%');
                    i += 2;
                    continue;
                }
                // Parse optional flags, width, precision
                let mut j = i + 1;
                while j < bytes.len() && matches!(bytes[j], b'-' | b'+' | b' ' | b'0' | b'#') {
                    j += 1;
                }
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let mut precision: Option<usize> = None;
                if j < bytes.len() && bytes[j] == b'.' {
                    j += 1;
                    let p_start = j;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    precision = if j == p_start {
                        Some(0)
                    } else {
                        fmt[p_start..j].parse::<usize>().ok()
                    };
                }
                if j >= bytes.len() {
                    return PrintfEval::Dynamic;
                }
                let spec = bytes[j];
                let arg = args.get(arg_i).copied().unwrap_or("");
                arg_i += 1;
                match spec {
                    b's' => {
                        if let Some(p) = precision {
                            let cut: String = arg.chars().take(p).collect();
                            out.push_str(&cut);
                        } else {
                            out.push_str(arg);
                        }
                    }
                    b'b' => {
                        let (decoded, st) = unescape_printf(arg, true);
                        if let Some(p) = precision {
                            let cut: String = decoded.chars().take(p).collect();
                            out.push_str(&cut);
                        } else {
                            out.push_str(&decoded);
                        }
                        if st {
                            stopped = true;
                            break;
                        }
                    }
                    b'q' => out.push_str(&shell_quote_q(arg)),
                    b'c' => {
                        if let Some(ch) = arg.chars().next() {
                            out.push(ch);
                        }
                    }
                    b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                        let val: i64 = arg.parse().unwrap_or(0);
                        match spec {
                            b'd' | b'i' => out.push_str(&val.to_string()),
                            b'u' => out.push_str(&(val as u64).to_string()),
                            b'o' => out.push_str(&format!("{val:o}")),
                            b'x' => out.push_str(&format!("{val:x}")),
                            b'X' => out.push_str(&format!("{val:X}")),
                            _ => {}
                        }
                    }
                    _ => return PrintfEval::Dynamic,
                }
                i = j + 1;
                continue;
            }
            let ch = fmt[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }

        if stopped || arg_i >= args.len() || arg_i == start_arg_i {
            break;
        }
    }

    match assign_var {
        Some(var) => PrintfEval::AssignedVar { var, value: out },
        None => PrintfEval::Static(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> IrWord {
        IrWord::literal(s)
    }

    #[test]
    fn printf_formats_and_edge_cases() {
        assert_eq!(
            eval_static_printf(&[w("printf"), w("%s"), w("rm -f a")]),
            PrintfEval::Static("rm -f a".into())
        );
        assert_eq!(
            eval_static_printf(&[w("printf"), w("%s\\n"), w("open('a','w').close()")]),
            PrintfEval::Static("open('a','w').close()\n".into())
        );
        assert_eq!(
            eval_static_printf(&[w("printf"), w("%.0s"), w("ignored")]),
            PrintfEval::Static("".into())
        );
        assert_eq!(
            eval_static_printf(&[w("printf"), w("%.0b"), w("ignored")]),
            PrintfEval::Static("".into())
        );
        assert_eq!(
            eval_static_printf(&[w("printf"), w("-v"), w("CMD"), w("%s"), w("rm")]),
            PrintfEval::AssignedVar {
                var: "CMD".into(),
                value: "rm".into()
            }
        );
        assert_eq!(
            eval_static_printf(&[w("printf"), w("--"), w("%s"), w("-foo")]),
            PrintfEval::Static("-foo".into())
        );
        assert_eq!(
            eval_static_printf(&[w("printf"), w("%b"), w("hello\\cignored")]),
            PrintfEval::Static("hello".into())
        );
    }
}
