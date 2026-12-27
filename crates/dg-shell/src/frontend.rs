//! Two-stage shell parser frontend:
//! Stage 1: Quote- and heredoc-aware Zsh pre-adaptation (`=(...)`, unquoted `|&`).
//! Stage 2: `brush-parser 0.5.0` AST + `word::parse` / `word::parse_heredoc` lowering into `ShellIr`.
//! Fallback: Deterministic quote-aware lexer on `ParseError` (never silently allows).

#![forbid(unsafe_code)]

use std::io::Cursor;

use brush_parser::ast::{
    self, AndOr, AssignmentValue, Command, CommandPrefixOrSuffixItem, CompoundCommand,
    CompoundList, IoFileRedirectKind, IoFileRedirectTarget, IoRedirect, Pipeline,
    SeparatorOperator,
};
use brush_parser::word::{self, WordPiece, WordPieceWithSource};
use brush_parser::{Parser, ParserOptions};

use crate::ir::{IrNode, IrRedir, IrSimpleCmd, IrSubst, IrWord, RedirOp};

pub fn parse_to_ir(src: &str) -> IrNode {
    let adapted = zsh_preadapt(src);
    let opts = ParserOptions::default();
    let mut parser = Parser::new(Cursor::new(adapted.as_str()), &opts);
    match parser.parse_program() {
        Ok(prog) => {
            let mut nodes = Vec::new();
            for cc in prog.complete_commands {
                for item in cc.0 {
                    nodes.push(lower_and_or(&item.0, item.1, &opts));
                }
            }
            if nodes.len() == 1 {
                nodes.remove(0)
            } else {
                IrNode::Seq(nodes)
            }
        }
        Err(_) => {
            // Deterministic safe fallback lexer — never silently return Allow on Zsh parse errors
            fallback_parse(src)
        }
    }
}

/// Quote-aware Zsh pre-adaptation: normalizes unquoted `=(...)` -> `<(...)` and `|&` -> `2>&1 |`.
/// Never mutates content inside single quotes, double quotes, or comments.
fn zsh_preadapt(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 8);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut at_cmd_boundary = true;

    while i < n {
        let b = bytes[i];
        if in_single {
            let ch = src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if b == b'\'' {
                in_single = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            let ch = src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if b == b'\\' && i + 1 < n {
                let nxt = src[i + 1..].chars().next().unwrap_or('\0');
                out.push(nxt);
                i += 1 + nxt.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += ch.len_utf8();
            continue;
        }
        // Unquoted state
        if b == b'\\' && i + 1 < n {
            out.push('\\');
            let nxt = src[i + 1..].chars().next().unwrap_or('\0');
            out.push(nxt);
            i += 1 + nxt.len_utf8();
            at_cmd_boundary = false;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            at_cmd_boundary = false;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            at_cmd_boundary = false;
            continue;
        }
        if b == b'#' && at_cmd_boundary {
            while i < n && bytes[i] != b'\n' {
                let ch = src[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        // Zsh `=(cmd)` process substitution -> `<(cmd)`
        if b == b'=' && i + 1 < n && bytes[i + 1] == b'(' {
            // Avoid rewriting array assignments `arr=(a b)` where char before `=` is ident char
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b']');
            if !prev_is_ident {
                out.push('<');
                out.push('(');
                i += 2;
                at_cmd_boundary = true;
                continue;
            }
        }
        // Zsh `|&` -> `2>&1 |`
        if b == b'|' && i + 1 < n && bytes[i + 1] == b'&' {
            out.push_str("2>&1 |");
            i += 2;
            at_cmd_boundary = true;
            continue;
        }
        at_cmd_boundary = matches!(b, b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')');
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn lower_and_or(list: &ast::AndOrList, sep: SeparatorOperator, opts: &ParserOptions) -> IrNode {
    let mut node = lower_pipeline(&list.first, opts);
    for item in &list.additional {
        node = match item {
            AndOr::And(p) => IrNode::And(Box::new(node), Box::new(lower_pipeline(p, opts))),
            AndOr::Or(p) => IrNode::Or(Box::new(node), Box::new(lower_pipeline(p, opts))),
        };
    }
    if matches!(sep, SeparatorOperator::Async) {
        IrNode::Background(Box::new(node))
    } else {
        node
    }
}

fn lower_compound_list(list: &CompoundList, opts: &ParserOptions) -> IrNode {
    let mut nodes = Vec::new();
    for item in &list.0 {
        nodes.push(lower_and_or(&item.0, item.1.clone(), opts));
    }
    if nodes.len() == 1 {
        nodes.remove(0)
    } else {
        IrNode::Seq(nodes)
    }
}

fn lower_pipeline(pipe: &Pipeline, opts: &ParserOptions) -> IrNode {
    let mut node = if pipe.seq.len() == 1 {
        lower_command(&pipe.seq[0], opts)
    } else {
        IrNode::Pipeline(pipe.seq.iter().map(|c| lower_command(c, opts)).collect())
    };
    if pipe.bang {
        node = IrNode::Not(Box::new(node));
    }
    node
}

fn lower_command(cmd: &Command, opts: &ParserOptions) -> IrNode {
    match cmd {
        Command::Simple(sc) => IrNode::Simple(lower_simple(sc, opts)),
        Command::Compound(cc, redirs) => {
            let mut inner = lower_compound_cmd(cc, opts);
            if let Some(rl) = redirs {
                let ir_redirs: Vec<IrRedir> = rl.0.iter().map(|r| lower_redir(r, opts)).collect();
                if !ir_redirs.is_empty() {
                    let holder = IrNode::Simple(IrSimpleCmd {
                        assigns: Vec::new(),
                        words: Vec::new(),
                        redirs: ir_redirs,
                    });
                    inner = IrNode::Seq(vec![inner, holder]);
                }
            }
            inner
        }
        Command::Function(fd) => {
            let body = lower_compound_cmd(&fd.body.0, opts);
            IrNode::FuncDef {
                name: fd.fname.value.clone(),
                body: Box::new(body),
            }
        }
    }
}

fn lower_compound_cmd(cc: &CompoundCommand, opts: &ParserOptions) -> IrNode {
    match cc {
        CompoundCommand::BraceGroup(bg) => {
            IrNode::BraceGroup(Box::new(lower_compound_list(&bg.list, opts)))
        }
        CompoundCommand::Subshell(ss) => {
            IrNode::Subshell(Box::new(lower_compound_list(&ss.list, opts)))
        }
        CompoundCommand::IfClause(ic) => {
            let mut branches = vec![(
                lower_compound_list(&ic.condition, opts),
                lower_compound_list(&ic.then, opts),
            )];
            let mut else_b = None;
            if let Some(elses) = &ic.elses {
                for el in elses {
                    if let Some(cond) = &el.condition {
                        branches.push((
                            lower_compound_list(cond, opts),
                            lower_compound_list(&el.body, opts),
                        ));
                    } else {
                        else_b = Some(Box::new(lower_compound_list(&el.body, opts)));
                    }
                }
            }
            IrNode::If { branches, else_b }
        }
        CompoundCommand::ForClause(fc) => {
            let items = fc
                .values
                .as_ref()
                .map(|vs| vs.iter().map(|w| lower_word(&w.value, opts)).collect());
            IrNode::For {
                var: fc.variable_name.clone(),
                items,
                body: Box::new(lower_compound_list(&fc.body.list, opts)),
            }
        }
        CompoundCommand::WhileClause(wc) => IrNode::While {
            until: false,
            cond: Box::new(lower_compound_list(&wc.0, opts)),
            body: Box::new(lower_compound_list(&wc.1.list, opts)),
        },
        CompoundCommand::UntilClause(uc) => IrNode::While {
            until: true,
            cond: Box::new(lower_compound_list(&uc.0, opts)),
            body: Box::new(lower_compound_list(&uc.1.list, opts)),
        },
        CompoundCommand::CaseClause(cc) => {
            let arms = cc
                .cases
                .iter()
                .filter_map(|ci| ci.cmd.as_ref().map(|c| lower_compound_list(c, opts)))
                .collect();
            IrNode::Case { arms }
        }
        CompoundCommand::Coprocess(cp) => {
            IrNode::Background(Box::new(lower_command(&cp.body, opts)))
        }
        _ => IrNode::Seq(Vec::new()),
    }
}

fn lower_simple(sc: &ast::SimpleCommand, opts: &ParserOptions) -> IrSimpleCmd {
    let mut out = IrSimpleCmd::default();
    let push_item = |item: &CommandPrefixOrSuffixItem, out: &mut IrSimpleCmd| match item {
        CommandPrefixOrSuffixItem::IoRedirect(r) => out.redirs.push(lower_redir(r, opts)),
        CommandPrefixOrSuffixItem::Word(w) => out.words.push(lower_word(&w.value, opts)),
        CommandPrefixOrSuffixItem::AssignmentWord(a, raw_w) => {
            let name = a.name.base_name().to_string();
            let val_word = match &a.value {
                AssignmentValue::Scalar(sw) => lower_word(&sw.value, opts),
                AssignmentValue::Array(_) => lower_word(&raw_w.value, opts),
            };
            if out.words.is_empty() {
                out.assigns.push((name, val_word));
            } else {
                out.words.push(lower_word(&raw_w.value, opts));
            }
        }
        CommandPrefixOrSuffixItem::ProcessSubstitution(kind, sub) => {
            let raw = format!("{kind}{sub}");
            let mut w = IrWord::literal(raw);
            w.has_cmd_subst = true;
            // Extract inner body directly without parens via Display fallback
            let body = sub.list.to_string();
            w.substitutions.push(IrSubst { body });
            out.words.push(w);
        }
    };
    if let Some(pref) = &sc.prefix {
        for item in &pref.0 {
            push_item(item, &mut out);
        }
    }
    if let Some(cmd_w) = &sc.word_or_name {
        out.words.push(lower_word(&cmd_w.value, opts));
    }
    if let Some(suff) = &sc.suffix {
        for item in &suff.0 {
            push_item(item, &mut out);
        }
    }
    out
}

fn lower_redir(r: &IoRedirect, opts: &ParserOptions) -> IrRedir {
    match r {
        IoRedirect::File(fd, kind, target) => {
            let op = match kind {
                IoFileRedirectKind::Read => RedirOp::Read,
                IoFileRedirectKind::Write => RedirOp::Write,
                IoFileRedirectKind::Append => RedirOp::Append,
                IoFileRedirectKind::ReadAndWrite => RedirOp::ReadWrite,
                IoFileRedirectKind::Clobber => RedirOp::Clobber,
                IoFileRedirectKind::DuplicateInput | IoFileRedirectKind::DuplicateOutput => {
                    RedirOp::Dup
                }
            };
            let (tgt_str, tgt_word) = match target {
                IoFileRedirectTarget::Filename(w) | IoFileRedirectTarget::Duplicate(w) => {
                    let iw = lower_word(&w.value, opts);
                    (iw.value.clone(), Some(iw))
                }
                IoFileRedirectTarget::Fd(n) => (n.to_string(), None),
                IoFileRedirectTarget::ProcessSubstitution(_, sub) => {
                    let body = sub.list.to_string();
                    let mut iw = IrWord::literal(body.clone());
                    iw.has_cmd_subst = true;
                    iw.substitutions.push(IrSubst { body: body.clone() });
                    (body, Some(iw))
                }
            };
            IrRedir {
                op,
                target: tgt_str,
                fd: fd.and_then(|n| u32::try_from(n).ok()),
                heredoc_body: None,
                target_word: tgt_word,
            }
        }
        IoRedirect::OutputAndError(w, append) => {
            let iw = lower_word(&w.value, opts);
            IrRedir {
                op: if *append {
                    RedirOp::Append
                } else {
                    RedirOp::Write
                },
                target: iw.value.clone(),
                fd: None,
                heredoc_body: None,
                target_word: Some(iw),
            }
        }
        IoRedirect::HereString(fd, w) => {
            let iw = lower_word(&w.value, opts);
            IrRedir {
                op: RedirOp::HereString,
                target: iw.value.clone(),
                fd: fd.and_then(|n| u32::try_from(n).ok()),
                heredoc_body: Some(iw.value.clone()),
                target_word: Some(iw),
            }
        }
        IoRedirect::HereDocument(fd, hd) => {
            let body = hd.doc.value.clone();
            let mut target_word = None;
            if hd.requires_expansion
                && let Ok(pieces) = word::parse_heredoc(&body, opts)
            {
                let mut iw = IrWord::default();
                collect_word_pieces(&body, &pieces, &mut iw, false);
                if !iw.substitutions.is_empty() {
                    target_word = Some(iw);
                }
            }
            IrRedir {
                op: RedirOp::HereDoc,
                target: hd.here_end.value.clone(),
                fd: fd.and_then(|n| u32::try_from(n).ok()),
                heredoc_body: Some(body),
                target_word,
            }
        }
    }
}

/// Stage 2: Lower a raw word through `brush_parser::word::parse` so `$(...)`, backticks,
/// ANSI-C `$'\x72\x6d'`, and double-quoted substitutions are ALWAYS extracted.
pub fn lower_word(raw: &str, opts: &ParserOptions) -> IrWord {
    let mut out = IrWord {
        raw: raw.to_string(),
        ..IrWord::default()
    };
    if let Ok(pieces) = word::parse(raw, opts) {
        collect_word_pieces(raw, &pieces, &mut out, false);
        if out.value.is_empty() && !raw.is_empty() && !raw.contains('\'') && !raw.contains('"') {
            out.value = raw.to_string();
        }
    } else {
        out.value = fallback_unquote_word(raw, &mut out);
    }
    out
}

fn decode_ansi_c(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' => {
                    let mut j = i + 2;
                    while j < bytes.len() && j < i + 4 && bytes[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    if j > i + 2
                        && let Ok(v) = u8::from_str_radix(&raw[i + 2..j], 16)
                    {
                        out.push(v as char);
                        i = j;
                        continue;
                    }
                }
                b'0'..=b'7' => {
                    let mut j = i + 1;
                    while j < bytes.len() && j < i + 4 && matches!(bytes[j], b'0'..=b'7') {
                        j += 1;
                    }
                    if let Ok(v) = u8::from_str_radix(&raw[i + 1..j], 8) {
                        out.push(v as char);
                        i = j;
                        continue;
                    }
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                b'\'' => {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                    continue;
                }
                other => {
                    out.push(other as char);
                    i += 2;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn collect_word_pieces(
    raw_src: &str,
    pieces: &[WordPieceWithSource],
    out: &mut IrWord,
    in_double: bool,
) {
    let slice_src = |pws: &WordPieceWithSource| -> String {
        raw_src
            .get(pws.start_index..pws.end_index)
            .unwrap_or("")
            .to_string()
    };
    for pws in pieces {
        match &pws.piece {
            WordPiece::Text(t) => {
                out.value.push_str(t);
            }
            WordPiece::SingleQuotedText(s) => {
                out.has_single_quote = true;
                out.value.push_str(s);
            }
            WordPiece::AnsiCQuotedText(s) => {
                out.has_ansi_c = true;
                let decoded = decode_ansi_c(s);
                out.value.push_str(&decoded);
            }
            WordPiece::DoubleQuotedSequence(inner)
            | WordPiece::GettextDoubleQuotedSequence(inner) => {
                out.has_double_quote = true;
                collect_word_pieces(raw_src, inner, out, true);
            }
            WordPiece::EscapeSequence(e) => {
                let unesc = e.strip_prefix('\\').unwrap_or(e);
                out.value.push_str(unesc);
            }
            WordPiece::TildeExpansion(_) => {
                let src_s = slice_src(pws);
                out.value.push_str(&src_s);
            }
            WordPiece::ParameterExpansion(_) => {
                let src_s = slice_src(pws);
                if !in_double {
                    out.has_unquoted_var = true;
                }
                out.value.push_str(&src_s);
            }
            WordPiece::CommandSubstitution(body)
            | WordPiece::BackquotedCommandSubstitution(body) => {
                let src_s = slice_src(pws);
                out.has_cmd_subst = true;
                let trimmed = body
                    .strip_prefix("$(")
                    .and_then(|s| s.strip_suffix(')'))
                    .or_else(|| body.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
                    .unwrap_or(body);
                out.substitutions.push(IrSubst {
                    body: trimmed.to_string(),
                });
                out.value.push_str(&src_s);
            }
            WordPiece::ArithmeticExpression(_) => {
                let src_s = slice_src(pws);
                out.value.push_str(&src_s);
            }
        }
    }
}

fn fallback_unquote_word(raw: &str, out: &mut IrWord) -> String {
    let bytes = raw.as_bytes();
    let mut val = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            out.has_ansi_c = true;
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'\'' {
                    break;
                }
                j += 1;
            }
            val.push_str(&decode_ansi_c(&raw[start..j]));
            i = (j + 1).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\'' {
            out.has_single_quote = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch = raw[i..].chars().next().unwrap_or('\0');
                val.push(ch);
                i += ch.len_utf8();
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            out.has_double_quote = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = raw[i + 1..].chars().next().unwrap_or('\0');
                    val.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                let ch = raw[i..].chars().next().unwrap_or('\0');
                val.push(ch);
                i += ch.len_utf8();
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let ch = raw[i + 1..].chars().next().unwrap_or('\0');
            val.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        val.push(ch);
        i += ch.len_utf8();
    }
    val
}

/// Deterministic safe fallback lexer when `brush-parser` fails on unusual Zsh syntax.
/// Splits into simple segments respecting quotes so explicit deletes/truncations/git discards
/// are STILL caught and never silently allowed.
fn fallback_parse(src: &str) -> IrNode {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut words: Vec<IrWord> = Vec::new();
    let mut redirs: Vec<IrRedir> = Vec::new();
    let mut nodes: Vec<(String, IrNode)> = Vec::new();
    let mut prev_op = String::new();

    let flush = |words: &mut Vec<IrWord>,
                 redirs: &mut Vec<IrRedir>,
                 prev_op: &mut String,
                 nodes: &mut Vec<(String, IrNode)>| {
        if !words.is_empty() || !redirs.is_empty() {
            let sc = IrSimpleCmd {
                assigns: Vec::new(),
                words: std::mem::take(words),
                redirs: std::mem::take(redirs),
            };
            nodes.push((std::mem::take(prev_op), IrNode::Simple(sc)));
        }
    };

    while i < n {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if b == b'\n' || b == b';' {
            flush(&mut words, &mut redirs, &mut prev_op, &mut nodes);
            prev_op = ";".to_string();
            i += 1;
            continue;
        }
        if b == b'&' && i + 1 < n && bytes[i + 1] == b'&' {
            flush(&mut words, &mut redirs, &mut prev_op, &mut nodes);
            prev_op = "&&".to_string();
            i += 2;
            continue;
        }
        if b == b'|' && i + 1 < n && bytes[i + 1] == b'|' {
            flush(&mut words, &mut redirs, &mut prev_op, &mut nodes);
            prev_op = "||".to_string();
            i += 2;
            continue;
        }
        if b == b'|' {
            flush(&mut words, &mut redirs, &mut prev_op, &mut nodes);
            prev_op = "|".to_string();
            i += 1;
            continue;
        }
        if b == b'>' {
            let op = if i + 1 < n && bytes[i + 1] == b'>' {
                i += 2;
                RedirOp::Append
            } else if i + 1 < n && bytes[i + 1] == b'|' {
                i += 2;
                RedirOp::Clobber
            } else {
                i += 1;
                RedirOp::Write
            };
            while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            let start = i;
            while i < n && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b';' | b'|' | b'&') {
                i += 1;
            }
            let mut iw = IrWord::default();
            iw.value = fallback_unquote_word(&src[start..i], &mut iw);
            redirs.push(IrRedir {
                op,
                target: iw.value.clone(),
                fd: None,
                heredoc_body: None,
                target_word: Some(iw),
            });
            continue;
        }
        // Read word respecting quotes
        let start = i;
        let mut in_s = false;
        let mut in_d = false;
        while i < n {
            let c = bytes[i];
            if in_s {
                if c == b'\'' {
                    in_s = false;
                }
                i += 1;
                continue;
            }
            if in_d {
                if c == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if c == b'"' {
                    in_d = false;
                }
                i += 1;
                continue;
            }
            if c == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if c == b'\'' {
                in_s = true;
                i += 1;
                continue;
            }
            if c == b'"' {
                in_d = true;
                i += 1;
                continue;
            }
            if matches!(c, b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'>' | b'<') {
                break;
            }
            i += 1;
        }
        if i > start {
            let raw = &src[start..i];
            let mut iw = IrWord {
                raw: raw.to_string(),
                ..IrWord::default()
            };
            iw.value = fallback_unquote_word(raw, &mut iw);
            if raw.contains("$(") || raw.contains('`') || raw.contains("=(") || raw.contains("<(") {
                iw.has_cmd_subst = true;
            }
            words.push(iw);
        } else {
            i += 1;
        }
    }
    flush(&mut words, &mut redirs, &mut prev_op, &mut nodes);

    let mut iter = nodes.into_iter();
    let Some((_, first)) = iter.next() else {
        return IrNode::Seq(Vec::new());
    };
    let mut acc = first;
    for (op, node) in iter {
        acc = match op.as_str() {
            "&&" => IrNode::And(Box::new(acc), Box::new(node)),
            "||" => IrNode::Or(Box::new(acc), Box::new(node)),
            "|" => IrNode::Pipeline(vec![acc, node]),
            _ => IrNode::Seq(vec![acc, node]),
        };
    }
    acc
}
