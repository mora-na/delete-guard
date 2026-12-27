//! True Shell AST analyzer (`dg-shell`):
//! - Stage 1 quote-aware Zsh pre-adaptation + Stage 2 `brush-parser 0.5.0` two-stage lowering
//! - Dual-lattice `FlowState` with complete GEN/KILL (incl. `install`/`dd of=`/dir targets/`!`/`|`/subshell)
//! - Unified `eval_static_printf`
//! - Per-`SimpleCommand` wrapper stripping (incl. segment-internal `rtk`)
//! - Call-site-only shell function expansion
//! - Full 17 `[DG-*]` rule parity.

#![forbid(unsafe_code)]

pub mod dataflow;
pub mod frontend;
pub mod git;
pub mod ir;
pub mod printf_eval;
pub mod wrappers;

use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};

use dg_core::{
    AnalysisBudget, Decision, RuleCode, ShellChecker, TruncationOracle, exceeds_bracket_depth,
};
use dg_lang_js::{JsInspectOpts, inspect_js};
use dg_lang_misc::{
    inspect_other_lang, is_exempt_build_wrapper, is_native_or_system_binary,
    is_temp_or_scratch_path, is_trusted_helper_script,
};
use dg_lang_py::{PyInspectOpts, inspect_python};
use phf::phf_set;

use crate::dataflow::{CwdState, FlowState};
use crate::ir::{IrNode, IrRedir, IrSimpleCmd, IrWord, RedirOp};
use crate::printf_eval::{PrintfEval, eval_static_printf};
use crate::wrappers::{WrapperOutcome, strip_wrappers};

static SHELLS: phf::Set<&'static str> = phf_set! {
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh",
};
static DIRECT_DELETE_CMDS: phf::Set<&'static str> = phf_set! {
    "rm", "rmdir", "unlink", "shred", "srm", "grm", "grmdir", "gunlink", "gshred",
    "rimraf", "del-cli", "wipe", "zf_rm", "zf_rmdir",
};
static SYS_DESTRUCTIVE_CMDS: phf::Set<&'static str> = phf_set! {
    "trash-empty", "empty-trash",
};
static MULTI_CALL_WRAPPERS: phf::Set<&'static str> = phf_set! {
    "busybox", "toybox", "coreutils",
};
static NO_OP_CMDS: phf::Set<&'static str> = phf_set! { ":", "true", "false" };

fn is_python_bin(base: &str) -> bool {
    if base == "doc-py" {
        return true;
    }
    for prefix in ["python", "pypy"] {
        if let Some(rest) = base.strip_prefix(prefix)
            && (rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        {
            return true;
        }
    }
    false
}

fn is_js_bin(base: &str) -> bool {
    if matches!(base, "bun" | "deno" | "tsx" | "ts-node" | "doc-node") {
        return true;
    }
    if let Some(rest) = base.strip_prefix("node") {
        return rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    }
    false
}

fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'.' | b'-' | b':' | b'@' | b'+')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

fn which_cmd(cmd: &str) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }
    let p = Path::new(cmd);
    if cmd.contains('/') {
        let ok = dg_macos_fs::stat_meta(p)
            .map(|st| st.is_reg() && (st.mode & 0o111 != 0))
            .unwrap_or(false);
        return if ok { Some(p.to_path_buf()) } else { None };
    }
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let cand = dir.join(cmd);
        if dg_macos_fs::stat_meta(&cand)
            .map(|st| st.is_reg() && (st.mode & 0o111 != 0))
            .unwrap_or(false)
        {
            return Some(cand);
        }
    }
    None
}

fn has_dynamic_or_glob(text: &str) -> bool {
    text.bytes()
        .any(|b| matches!(b, b'$' | b'`' | b'*' | b'?' | b'['))
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

#[derive(Debug, Clone)]
enum UpstreamOutput {
    None,
    Static(String),
}

pub struct Analyzer {
    pub budget: AnalysisBudget,
    nodes_used: usize,
    call_stack: BTreeSet<String>,
    pub initial_cwd: Option<PathBuf>,
}

impl Analyzer {
    pub fn new(initial_cwd: Option<PathBuf>) -> Self {
        Self {
            budget: AnalysisBudget::default(),
            nodes_used: 0,
            call_stack: BTreeSet::new(),
            initial_cwd,
        }
    }

    fn bump_node(&mut self) -> Option<Decision> {
        self.nodes_used += 1;
        if self.nodes_used > self.budget.max_nodes {
            Some(Decision::ForceAsk(
                "delete-guard: command complexity limit exceeded; manual approval required".into(),
            ))
        } else {
            None
        }
    }

    pub fn analyze(&mut self, cmd: &str, depth: usize) -> Decision {
        if cmd.len() > self.budget.max_cmd_bytes {
            return Decision::ForceAsk(
                "delete-guard: CommandLine exceeds 64 KB inspection limit; manual confirmation required".into(),
            );
        }
        if depth > self.budget.max_depth {
            return Decision::ForceAsk(
                "delete-guard: command nesting depth exceeded; manual confirmation required".into(),
            );
        }
        if exceeds_bracket_depth(cmd, self.budget.max_bracket_depth) {
            return Decision::ForceAsk(
                "delete-guard: extreme bracket nesting depth exceeded; manual confirmation required".into(),
            );
        }
        if cmd.trim().is_empty() {
            return Decision::Allow;
        }
        let ir = frontend::parse_to_ir(cmd);
        let mut state = FlowState::new(self.initial_cwd.clone());
        self.eval_node(&ir, &mut state, &UpstreamOutput::None, depth)
    }

    /// Inspect a script file path directly (used by `run_workflow(ScriptPath)` with `force_deny=true`).
    pub fn inspect_script_path_public(
        &mut self,
        raw_path: &str,
        cwd: Option<&Path>,
        lang_hint: Option<&str>,
        depth: usize,
        force_deny: bool,
    ) -> Decision {
        let mut state = FlowState::new(
            cwd.map(Path::to_path_buf)
                .or_else(|| self.initial_cwd.clone()),
        );
        self.inspect_script_path(raw_path, &mut state, lang_hint, depth, force_deny)
    }

    fn trunc_risk_with_state(&self, raw_target: &str, state: &FlowState) -> Option<String> {
        let resolved = state.resolve_vars(raw_target);
        if resolved.is_empty()
            || resolved == "/dev/null"
            || resolved.starts_with('&')
            || resolved.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        if has_dynamic_or_glob(&resolved) {
            return Some(format!("unresolved/glob target '{raw_target}'"));
        }
        let base = match &state.cwd {
            CwdState::Known(p) => p.as_path(),
            CwdState::Unknown => {
                if !Path::new(&resolved).is_absolute() {
                    return Some(format!("relative target '{raw_target}' under unknown cwd"));
                }
                Path::new("/")
            }
        };
        if let Some(key) = state.canon_key(&resolved)
            && state.must_trashed.contains(&key)
        {
            return None;
        }
        let (canon, _) = dg_paths::resolve_canonical_target(&resolved, Some(base));
        match dg_macos_fs::stat_meta(&canon) {
            Ok(st) => {
                if st.is_reg() && st.size == 0 {
                    None
                } else {
                    Some(format!(
                        "existing non-empty file '{raw_target}' ({} bytes)",
                        st.size
                    ))
                }
            }
            Err(err) if matches!(err.raw_os_error(), Some(2) | Some(20)) => None, // ENOENT / ENOTDIR
            Err(_) => Some(format!("inaccessible existing target '{raw_target}'")),
        }
    }

    fn eval_node(
        &mut self,
        node: &IrNode,
        state: &mut FlowState,
        upstream: &UpstreamOutput,
        depth: usize,
    ) -> Decision {
        if let Some(d) = self.bump_node() {
            return d;
        }
        match node {
            IrNode::Seq(items) => {
                let mut dec = Decision::Allow;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        // `;` / `\n` clears must_trashed (control-flow soundness)
                        state.must_trashed.clear();
                    }
                    dec = dec.stricter(self.eval_node(item, state, &UpstreamOutput::None, depth));
                }
                dec
            }
            IrNode::And(lhs, rhs) => {
                let d1 = self.eval_node(lhs, state, upstream, depth);
                // `&&` propagates lhs.must_trashed to rhs
                let d2 = self.eval_node(rhs, state, &UpstreamOutput::None, depth);
                d1.stricter(d2)
            }
            IrNode::Or(lhs, rhs) => {
                let mut left_state = state.clone();
                let d1 = self.eval_node(lhs, &mut left_state, upstream, depth);
                let mut right_state = state.clone();
                right_state.must_trashed.clear();
                right_state.or_tainted = true;
                let d2 = self.eval_node(rhs, &mut right_state, &UpstreamOutput::None, depth);
                *state = FlowState::join_branches(&[left_state, right_state], state);
                state.or_tainted = false;
                d1.stricter(d2)
            }
            IrNode::Not(inner) => {
                let d = self.eval_node(inner, state, upstream, depth);
                // `!` inverts exit status: must_trashed is NOT guaranteed after `! cmd`
                state.must_trashed.clear();
                d
            }
            IrNode::Pipeline(stages) => {
                let mut dec = Decision::Allow;
                let mut cur_up = UpstreamOutput::None;
                let mut stage_states = Vec::with_capacity(stages.len());
                for st in stages {
                    let mut ss = state.clone();
                    ss.must_trashed.clear(); // Pipeline stages run concurrently
                    let next_up = self.compute_stage_output(st, &ss, &cur_up);
                    dec = dec.stricter(self.eval_node(st, &mut ss, &cur_up, depth));
                    cur_up = next_up;
                    stage_states.push(ss);
                }
                for ss in &stage_states {
                    state.merge_fs_may_from(ss);
                }
                state.must_trashed.clear();
                dec
            }
            IrNode::Background(inner) => {
                let mut bg_state = state.clone();
                bg_state.must_trashed.clear();
                let dec = self.eval_node(inner, &mut bg_state, &UpstreamOutput::None, depth);
                state.merge_fs_may_from(&bg_state);
                state.must_trashed.clear();
                dec
            }
            IrNode::Subshell(inner) => {
                // Process-local state isolated, filesystem-global state (`may_*`) merged back
                let mut sub = state.clone();
                let dec = self.eval_node(inner, &mut sub, upstream, depth);
                state.merge_fs_may_from(&sub);
                dec
            }
            IrNode::BraceGroup(inner) => self.eval_node(inner, state, upstream, depth),
            IrNode::If { branches, else_b } => {
                let mut dec = Decision::Allow;
                let mut exit_states = Vec::new();
                for (cond, then_b) in branches {
                    let mut c_state = state.clone();
                    c_state.cond_depth += 1;
                    dec = dec.stricter(self.eval_node(
                        cond,
                        &mut c_state,
                        &UpstreamOutput::None,
                        depth,
                    ));
                    let mut t_state = c_state;
                    dec = dec.stricter(self.eval_node(
                        then_b,
                        &mut t_state,
                        &UpstreamOutput::None,
                        depth,
                    ));
                    t_state.cond_depth = state.cond_depth;
                    exit_states.push(t_state);
                }
                if let Some(eb) = else_b {
                    let mut e_state = state.clone();
                    e_state.cond_depth += 1;
                    dec = dec.stricter(self.eval_node(
                        eb,
                        &mut e_state,
                        &UpstreamOutput::None,
                        depth,
                    ));
                    e_state.cond_depth = state.cond_depth;
                    exit_states.push(e_state);
                } else {
                    // Missing else branch -> empty must_trashed intersection
                    let mut fallthrough = state.clone();
                    fallthrough.must_trashed.clear();
                    exit_states.push(fallthrough);
                }
                *state = FlowState::join_branches(&exit_states, state);
                dec
            }
            IrNode::For { var, items, body } => {
                let mut dec = Decision::Allow;
                let mut body_state = state.clone();
                body_state.cond_depth += 1;
                body_state.must_trashed.clear();
                if let Some(ws) = items {
                    let lits: Vec<String> = ws
                        .iter()
                        .filter(|w| !w.has_dynamic())
                        .take(64)
                        .map(|w| w.value.clone())
                        .collect();
                    if !lits.is_empty() {
                        body_state.loop_vars.insert(var.clone(), lits);
                    }
                }
                dec = dec.stricter(self.eval_node(
                    body,
                    &mut body_state,
                    &UpstreamOutput::None,
                    depth,
                ));
                state.merge_fs_may_from(&body_state);
                state.must_trashed.clear();
                dec
            }
            IrNode::While { cond, body, .. } => {
                let mut dec = Decision::Allow;
                let mut c_state = state.clone();
                c_state.cond_depth += 1;
                c_state.must_trashed.clear();
                dec =
                    dec.stricter(self.eval_node(cond, &mut c_state, &UpstreamOutput::None, depth));
                dec =
                    dec.stricter(self.eval_node(body, &mut c_state, &UpstreamOutput::None, depth));
                state.merge_fs_may_from(&c_state);
                state.must_trashed.clear();
                dec
            }
            IrNode::Case { arms } => {
                let mut dec = Decision::Allow;
                let mut exit_states = Vec::new();
                for arm in arms {
                    let mut a_state = state.clone();
                    a_state.cond_depth += 1;
                    a_state.must_trashed.clear();
                    dec = dec.stricter(self.eval_node(
                        arm,
                        &mut a_state,
                        &UpstreamOutput::None,
                        depth,
                    ));
                    a_state.cond_depth = state.cond_depth;
                    exit_states.push(a_state);
                }
                if !exit_states.is_empty() {
                    let joined = FlowState::join_branches(&exit_states, state);
                    state.merge_fs_may_from(&joined);
                }
                state.must_trashed.clear();
                dec
            }
            IrNode::FuncDef { name, body } => {
                // Store definition; analyze ONLY when called!
                state.funcs.insert(name.clone(), (**body).clone());
                Decision::Allow
            }
            IrNode::Simple(sc) => self.eval_simple(sc, state, upstream, depth),
        }
    }

    fn compute_stage_output(
        &self,
        node: &IrNode,
        state: &FlowState,
        prev_up: &UpstreamOutput,
    ) -> UpstreamOutput {
        let IrNode::Simple(sc) = node else {
            return UpstreamOutput::None;
        };
        let words = match strip_wrappers(sc.words.clone()) {
            WrapperOutcome::Unwrapped { words, .. } => words,
            _ => return UpstreamOutput::None,
        };
        let Some(first) = words.first() else {
            return UpstreamOutput::None;
        };
        let base = basename(&first.value);
        match base {
            "printf" => match eval_static_printf(&words) {
                PrintfEval::Static(s) => UpstreamOutput::Static(s),
                _ => UpstreamOutput::None,
            },
            "echo" => {
                let mut idx = 1usize;
                let mut no_nl = false;
                while idx < words.len() {
                    match words[idx].value.as_str() {
                        "-n" => {
                            no_nl = true;
                            idx += 1;
                        }
                        "-e" | "-E" => idx += 1,
                        _ => break,
                    }
                }
                if words[idx..].iter().any(|w| w.has_cmd_subst) {
                    return UpstreamOutput::None;
                }
                let joined = words[idx..]
                    .iter()
                    .map(|w| state.resolve_vars(&w.value))
                    .collect::<Vec<_>>()
                    .join(" ");
                let s = if no_nl { joined } else { format!("{joined}\n") };
                UpstreamOutput::Static(s)
            }
            "cat" => {
                for r in &sc.redirs {
                    if matches!(r.op, RedirOp::HereDoc | RedirOp::HereString)
                        && let Some(body) = &r.heredoc_body
                    {
                        return UpstreamOutput::Static(body.clone());
                    }
                }
                UpstreamOutput::None
            }
            "tee" => prev_up.clone(),
            _ => UpstreamOutput::None,
        }
    }

    fn eval_simple(
        &mut self,
        sc: &IrSimpleCmd,
        state: &mut FlowState,
        upstream: &UpstreamOutput,
        depth: usize,
    ) -> Decision {
        let mut dec = Decision::Allow;

        // 1. Inspect command/process substitutions in assignments, words, and redirects
        for (_, w) in &sc.assigns {
            for s in &w.substitutions {
                dec = dec.stricter(self.analyze_nested(&s.body, state, depth + 1));
            }
        }
        for w in &sc.words {
            for s in &w.substitutions {
                dec = dec.stricter(self.analyze_nested(&s.body, state, depth + 1));
            }
        }
        for r in &sc.redirs {
            if let Some(tw) = &r.target_word {
                for s in &tw.substitutions {
                    dec = dec.stricter(self.analyze_nested(&s.body, state, depth + 1));
                }
            }
        }

        // 2. Apply pure prefix variable assignments when no command follows
        if sc.words.is_empty() {
            for (k, v) in &sc.assigns {
                if !v.has_cmd_subst {
                    let resolved = state.resolve_vars(&v.value);
                    state.env_vars.insert(k.clone(), resolved);
                } else {
                    state.env_vars.remove(k);
                }
            }
            dec = dec.stricter(self.check_write_redirs(&sc.redirs, "", &sc.words, state));
            self.record_write_and_kill_redirs(&sc.redirs, "", &sc.words, upstream, state);
            return dec;
        }

        // Temporarily apply prefix env vars if needed during analysis
        let mut temp_env_restore = Vec::new();
        for (k, v) in &sc.assigns {
            if !v.has_cmd_subst {
                let prev = state
                    .env_vars
                    .insert(k.clone(), state.resolve_vars(&v.value));
                temp_env_restore.push((k.clone(), prev));
            }
        }

        // 3. Strip transparent wrappers on every SimpleCommand node (incl. per-node rtk)
        let unwrapped = match strip_wrappers(sc.words.clone()) {
            WrapperOutcome::SafeNoOp => {
                self.restore_temp_env(state, temp_env_restore);
                return dec;
            }
            WrapperOutcome::ImmediateDeny { code, msg } => {
                self.restore_temp_env(state, temp_env_restore);
                let rc = if code == "DG-DEL-SYS" {
                    RuleCode::DelSys
                } else {
                    RuleCode::DelCmd
                };
                return dec.stricter(Decision::Deny {
                    code: rc,
                    message: msg,
                    safe_alt: "safe-trash -- <path>...".into(),
                });
            }
            WrapperOutcome::Unwrapped { words, extra_cmds } => {
                for extra in extra_cmds {
                    dec = dec.stricter(self.analyze_nested(&extra, state, depth + 1));
                }
                words
            }
        };

        let Some(cmd_word) = unwrapped.first() else {
            dec = dec.stricter(self.check_write_redirs(&sc.redirs, "", &unwrapped, state));
            self.record_write_and_kill_redirs(&sc.redirs, "", &unwrapped, upstream, state);
            self.restore_temp_env(state, temp_env_restore);
            return dec;
        };

        // 4. Normalize Zsh leading `=cmd`
        let mut raw_cmd_val = cmd_word.value.as_str();
        if raw_cmd_val.starts_with('=')
            && !cmd_word.has_single_quote
            && !cmd_word.has_double_quote
            && !cmd_word.has_cmd_subst
            && raw_cmd_val.len() > 1
        {
            raw_cmd_val = &raw_cmd_val[1..];
        }
        let cmd_base_raw = basename(raw_cmd_val);

        // 5. Check write/truncation redirections BEFORE KILL updates `must_trashed`
        dec = dec.stricter(self.check_write_redirs(&sc.redirs, cmd_base_raw, &unwrapped, state));

        // 6. ANSI-C obfuscated command check
        let resolved_val = state.resolve_vars(raw_cmd_val);
        let resolved_base = basename(&resolved_val).to_string();
        if cmd_word.has_ansi_c {
            if DIRECT_DELETE_CMDS.contains(resolved_base.as_str()) {
                self.restore_temp_env(state, temp_env_restore);
                return dec.stricter(Decision::Deny {
                    code: RuleCode::DelCmd,
                    message: format!("obfuscated delete command '{resolved_base}' is blocked"),
                    safe_alt: "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>)".into(),
                });
            }
            if SYS_DESTRUCTIVE_CMDS.contains(resolved_base.as_str()) {
                self.restore_temp_env(state, temp_env_restore);
                return dec.stricter(Decision::Deny {
                    code: RuleCode::DelSys,
                    message: format!("obfuscated destructive command '{resolved_base}' is blocked"),
                    safe_alt: "manual user action only".into(),
                });
            }
        }

        // 7. Variable-dispatched command (`$CMD` or `for` loop var)
        let cmd_base = if cmd_base_raw.contains('$') || cmd_base_raw.contains('`') {
            if resolved_base != cmd_base_raw
                && !resolved_base.contains('$')
                && !resolved_base.contains('`')
            {
                resolved_base.clone()
            } else {
                let var_name = cmd_base_raw
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .or_else(|| cmd_base_raw.strip_prefix('$'));
                if let Some(vn) = var_name
                    && let Some(lits) = state.loop_vars.remove(vn)
                {
                    for lit in &lits {
                        let mut sub_words = vec![IrWord::literal(lit.clone())];
                        sub_words.extend(unwrapped[1..].iter().cloned());
                        let sub_sc = IrSimpleCmd {
                            assigns: Vec::new(),
                            words: sub_words,
                            redirs: sc.redirs.clone(),
                        };
                        dec = dec.stricter(self.eval_simple(&sub_sc, state, upstream, depth));
                    }
                    state.loop_vars.insert(vn.to_string(), lits);
                    self.record_write_and_kill_redirs(
                        &sc.redirs,
                        cmd_base_raw,
                        &unwrapped,
                        upstream,
                        state,
                    );
                    self.restore_temp_env(state, temp_env_restore);
                    return dec;
                }
                self.record_write_and_kill_redirs(
                    &sc.redirs,
                    cmd_base_raw,
                    &unwrapped,
                    upstream,
                    state,
                );
                self.restore_temp_env(state, temp_env_restore);
                return dec;
            }
        } else {
            cmd_base_raw.to_string()
        };

        // 8. Invoke shell function body at call site (with cycle guard)
        if let Some(func_body) = state.funcs.get(&cmd_base).cloned()
            && !self.call_stack.contains(&cmd_base)
        {
            self.call_stack.insert(cmd_base.clone());
            let f_dec = self.eval_node(&func_body, state, upstream, depth + 1);
            self.call_stack.remove(&cmd_base);
            dec = dec.stricter(f_dec);
            self.record_write_and_kill_redirs(&sc.redirs, &cmd_base, &unwrapped, upstream, state);
            self.restore_temp_env(state, temp_env_restore);
            return dec;
        }

        // 9. Handle `cd` / `pushd` updating `CwdState`
        if matches!(cmd_base.as_str(), "cd" | "pushd") {
            let target = unwrapped
                .get(1)
                .map(|w| state.resolve_vars(&w.value))
                .unwrap_or_else(|| dg_paths::home_dir().to_string_lossy().into_owned());
            if target.contains('$') || target.contains('`') || target == "-" {
                state.cwd = CwdState::Unknown;
            } else {
                let exp = dg_paths::expand_user_path(&target);
                let next = if exp.is_absolute() {
                    exp
                } else if let CwdState::Known(cur) = &state.cwd {
                    cur.join(exp)
                } else {
                    state.cwd = CwdState::Unknown;
                    self.restore_temp_env(state, temp_env_restore);
                    return dec;
                };
                let (canon, _) = dg_paths::resolve_canonical_target(&next.to_string_lossy(), None);
                state.cwd = CwdState::Known(canon);
            }
            self.restore_temp_env(state, temp_env_restore);
            return dec;
        }

        // 10. Handle `export` / `local` / `declare` / `typeset` / `printf -v` variable tracking
        if cmd_base == "printf"
            && let PrintfEval::AssignedVar { var, value } = eval_static_printf(&unwrapped)
        {
            state.env_vars.insert(var, value);
        }
        if matches!(
            cmd_base.as_str(),
            "export" | "local" | "declare" | "typeset"
        ) {
            for w in &unwrapped[1..] {
                if let Some((k, v)) = w.value.split_once('=')
                    && !w.has_cmd_subst
                {
                    state.env_vars.insert(k.to_string(), state.resolve_vars(v));
                }
            }
        }

        // 11. Track `ln` symlinks & hardlinks
        if cmd_base == "ln" {
            let non_flags: Vec<&str> = unwrapped[1..]
                .iter()
                .map(|w| w.value.as_str())
                .filter(|v| !v.starts_with('-'))
                .collect();
            if non_flags.len() >= 2 {
                let tgt = non_flags[0];
                let link_p = non_flags[1];
                if let CwdState::Known(base) = &state.cwd {
                    let (canon_link, _) = dg_paths::resolve_canonical_target(link_p, Some(base));
                    state.may_links.insert(canon_link, tgt.to_string());
                }
                state.kill_target(link_p);
            }
        }

        // 12. Check symlinked delete binaries (both in-command `ln` and on-disk symlinks)
        let abs_cmd_cand = if resolved_val.contains('/') {
            state
                .cwd
                .as_path()
                .map(|base| dg_paths::resolve_canonical_target(&resolved_val, Some(base)).0)
        } else {
            None
        };
        if let Some(ref cand) = abs_cmd_cand
            && let Some(target) = state.may_links.get(cand)
        {
            let tb = basename(target).to_string();
            if DIRECT_DELETE_CMDS.contains(tb.as_str()) {
                self.restore_temp_env(state, temp_env_restore);
                return dec.stricter(Decision::Deny {
                    code: RuleCode::DelCmd,
                    message: format!(
                        "symlink '{resolved_val}' points to forbidden delete command '{tb}'"
                    ),
                    safe_alt: "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>)".into(),
                });
            }
        }
        if !resolved_val.is_empty()
            && !NO_OP_CMDS.contains(cmd_base.as_str())
            && !has_dynamic_or_glob(&cmd_base)
            && !matches!(cmd_base.as_str(), "safe-trash" | "safe-restore")
        {
            let found = abs_cmd_cand
                .clone()
                .filter(|p| dg_macos_fs::lstat_meta(p).is_ok())
                .or_else(|| which_cmd(&resolved_val));
            if let Some(wp) = found
                && let Ok(real_bin) = std::fs::canonicalize(&wp)
                && let Some(rb) = real_bin.file_name().and_then(|s| s.to_str())
                && DIRECT_DELETE_CMDS.contains(rb)
            {
                self.restore_temp_env(state, temp_env_restore);
                return dec.stricter(Decision::Deny {
                    code: RuleCode::DelCmd,
                    message: format!("'{raw_cmd_val}' resolves to forbidden delete binary '{rb}'"),
                    safe_alt: "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>)".into(),
                });
            }
        }

        // 13. Direct forbidden delete / sys-destructive commands
        if DIRECT_DELETE_CMDS.contains(cmd_base.as_str()) {
            self.restore_temp_env(state, temp_env_restore);
            return dec.stricter(Decision::Deny {
                code: RuleCode::DelCmd,
                message: format!("'{cmd_base}' permanently deletes files"),
                safe_alt: "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>; undo: safe-restore --last)".into(),
            });
        }
        if SYS_DESTRUCTIVE_CMDS.contains(cmd_base.as_str()) {
            self.restore_temp_env(state, temp_env_restore);
            return dec.stricter(Decision::Deny {
                code: RuleCode::DelSys,
                message: format!("'{cmd_base}' permanently purges Trash"),
                safe_alt: "manual user action only".into(),
            });
        }
        if cmd_base == "zmodload" && unwrapped[1..].iter().any(|w| w.value.contains("zsh/files")) {
            self.restore_temp_env(state, temp_env_restore);
            return dec.stricter(Decision::Deny {
                code: RuleCode::DelCmd,
                message: "'zmodload zsh/files' exposes built-in zf_rm/zf_rmdir".into(),
                safe_alt: "safe-trash -- <path>...".into(),
            });
        }
        if MULTI_CALL_WRAPPERS.contains(cmd_base.as_str())
            && let Some(sub_w) = unwrapped.get(1)
        {
            let sub = basename(&sub_w.value);
            if DIRECT_DELETE_CMDS.contains(sub) {
                self.restore_temp_env(state, temp_env_restore);
                return dec.stricter(Decision::Deny {
                    code: RuleCode::DelCmd,
                    message: format!("'{cmd_base} {sub}' permanently deletes files"),
                    safe_alt: "safe-trash -- <path>...".into(),
                });
            }
        }
        if cmd_base == "shx"
            && let Some(sub_w) = unwrapped.get(1)
            && matches!(sub_w.value.as_str(), "rm" | "rmdir" | "unlink")
        {
            self.restore_temp_env(state, temp_env_restore);
            return dec.stricter(Decision::Deny {
                code: RuleCode::DelCmd,
                message: format!("'shx {}' permanently deletes files", sub_w.value),
                safe_alt: "safe-trash -- <path>...".into(),
            });
        }
        if cmd_base == "tmutil" && unwrapped.get(1).is_some_and(|w| w.value == "delete") {
            self.restore_temp_env(state, temp_env_restore);
            return dec.stricter(Decision::Deny {
                code: RuleCode::DelSys,
                message: "'tmutil delete' permanently deletes backups".into(),
                safe_alt: "manual user action only".into(),
            });
        }
        if cmd_base == "diskutil"
            && let Some(sub_w) = unwrapped.get(1)
            && matches!(sub_w.value.as_str(), "eraseDisk" | "eraseVolume" | "apfs")
        {
            let joined = unwrapped[1..]
                .iter()
                .take(3)
                .map(|w| w.value.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            if sub_w.value != "apfs"
                || joined.contains("deleteVolume")
                || joined.contains("deleteContainer")
            {
                self.restore_temp_env(state, temp_env_restore);
                return dec.stricter(Decision::Deny {
                    code: RuleCode::DelSys,
                    message: format!(
                        "destructive 'diskutil {joined}' permanently erases volumes/data"
                    ),
                    safe_alt: "manual user action only".into(),
                });
            }
        }

        // 14. Truncation & overwrite commands
        match cmd_base.as_str() {
            "truncate" => {
                dec = dec.stricter(self.check_truncate_cmd(&unwrapped[1..], state));
            }
            "mv" | "gmv" => {
                let non_flags: Vec<&str> = unwrapped[1..]
                    .iter()
                    .map(|w| w.value.as_str())
                    .filter(|v| !v.starts_with('-'))
                    .collect();
                if non_flags.last().copied() == Some("/dev/null") {
                    dec = dec.stricter(Decision::Deny {
                        code: RuleCode::DelCmd,
                        message: format!("'{cmd_base} ... /dev/null' discards files irreversibly"),
                        safe_alt: "safe-trash -- <path>...".into(),
                    });
                }
            }
            "cp" | "gcp" => {
                let non_flags: Vec<&str> = unwrapped[1..]
                    .iter()
                    .map(|w| w.value.as_str())
                    .filter(|v| !v.starts_with('-'))
                    .collect();
                if non_flags.len() >= 2
                    && non_flags[0] == "/dev/null"
                    && let Some(dst) = non_flags.last()
                    && *dst != "/dev/null"
                    && let Some(risk) = self.trunc_risk_with_state(dst, state)
                {
                    let qt = sh_quote(dst);
                    dec = dec.stricter(Decision::Deny {
                        code: RuleCode::TruncCmd,
                        message: format!("'{cmd_base} /dev/null {dst}' blanks {risk}"),
                        safe_alt: format!("safe-trash -- {qt} && : > {qt}"),
                    });
                }
            }
            "install" | "ginstall" => {
                dec = dec.stricter(self.check_install_cmd(&cmd_base, &unwrapped[1..], state));
            }
            "dd" => {
                for w in &unwrapped[1..] {
                    if let Some(of_tgt) = w.value.strip_prefix("of=")
                        && let Some(risk) = self.trunc_risk_with_state(of_tgt, state)
                    {
                        let qt = sh_quote(of_tgt);
                        dec = dec.stricter(Decision::Deny {
                            code: RuleCode::TruncCmd,
                            message: format!("'dd of={of_tgt}' overwrites/truncates {risk}"),
                            safe_alt: format!(
                                "safe-trash -- {qt} && dd ... (or cp -p {qt} {qt}.bak.$(date +%Y%m%d-%H%M%S))"
                            ),
                        });
                    }
                }
            }
            "rsync" => {
                for w in &unwrapped[1..] {
                    if w.value.starts_with("--delete")
                        || matches!(w.value.as_str(), "--del" | "--remove-source-files")
                    {
                        dec = dec.stricter(Decision::Deny {
                            code: RuleCode::DelFlag,
                            message: format!("'rsync {}' permanently deletes files", w.value),
                            safe_alt: "rsync --backup --backup-dir=<bak_dir> (or preview with -n and move via safe-trash)".into(),
                        });
                    }
                }
            }
            "tar" => {
                if unwrapped[1..].iter().any(|w| w.value == "--remove-files") {
                    dec = dec.stricter(Decision::Deny {
                        code: RuleCode::DelFlag,
                        message: "'tar --remove-files' permanently deletes source files".into(),
                        safe_alt: "archive with tar first, then safe-trash -- <source>".into(),
                    });
                }
                if unwrapped[1..].iter().any(|w| {
                    w.value == "--extract"
                        || (w.value.starts_with('-')
                            && !w.value.starts_with("--")
                            && w.value.contains('x'))
                }) {
                    state.kill_cwd_subtree();
                }
            }
            "zip" => {
                for w in &unwrapped[1..] {
                    if w.value == "--move"
                        || (w.value.starts_with('-')
                            && !w.value.starts_with("--")
                            && w.value.contains('m'))
                    {
                        dec = dec.stricter(Decision::Deny {
                            code: RuleCode::DelFlag,
                            message: "'zip -m/--move' permanently deletes source files".into(),
                            safe_alt: "archive with zip first, then safe-trash -- <source>".into(),
                        });
                    }
                }
            }
            "unzip" => {
                state.kill_cwd_subtree();
            }
            "git" => {
                let st_ref = &*state;
                dec = dec.stricter(git::check_git(&unwrapped[1..], state.cwd.as_path(), |s| {
                    st_ref.resolve_vars(s)
                }));
            }
            "find" | "gfind" => dec = dec.stricter(self.check_find(&unwrapped[1..], state, depth)),
            "fd" | "fdfind" => dec = dec.stricter(self.check_fd(&unwrapped[1..], state, depth)),
            "xargs" | "gxargs" => {
                dec = dec.stricter(self.check_xargs(&unwrapped[1..], state, depth))
            }
            "zargs" => {
                if let Some(pos) = unwrapped[1..].iter().position(|w| w.value == "--") {
                    let tail = &unwrapped[1 + pos + 1..];
                    if !tail.is_empty() {
                        let cmd_s = tail
                            .iter()
                            .map(|w| sh_quote(&w.value))
                            .collect::<Vec<_>>()
                            .join(" ");
                        dec = dec.stricter(self.analyze_nested(&cmd_s, state, depth + 1));
                    }
                }
            }
            "parallel" => {
                let tail: Vec<&str> = unwrapped[1..]
                    .iter()
                    .map(|w| w.value.as_str())
                    .filter(|v| !v.starts_with('-') && *v != ":::")
                    .collect();
                if !tail.is_empty() {
                    dec = dec.stricter(self.analyze_nested(&tail.join(" "), state, depth + 1));
                }
            }
            "eval" => {
                if unwrapped.len() >= 2 {
                    let s = unwrapped[1..]
                        .iter()
                        .map(|w| w.value.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    dec = dec.stricter(self.analyze_nested(&s, state, depth + 1));
                }
            }
            "source" | "." => {
                if let Some(sp) = unwrapped.get(1)
                    && !sp.has_dynamic()
                {
                    dec = dec.stricter(self.inspect_script_path(
                        &sp.value,
                        state,
                        Some("shell"),
                        depth,
                        false,
                    ));
                }
            }
            "trap" => {
                if let Some(t) = unwrapped.get(1)
                    && !t.value.starts_with('-')
                {
                    dec = dec.stricter(self.analyze_nested(&t.value, state, depth + 1));
                }
            }
            "alias" => {
                for w in &unwrapped[1..] {
                    if let Some((_, rhs)) = w.value.split_once('=') {
                        dec = dec.stricter(self.analyze_nested(rhs, state, depth + 1));
                    }
                }
            }
            "safe-trash" => self.record_trashed(&cmd_base, &unwrapped[1..], state),
            "safe-restore" => {}
            _ => {
                if SHELLS.contains(cmd_base.as_str()) {
                    dec = dec.stricter(self.check_shell_launcher(
                        &unwrapped[1..],
                        &sc.redirs,
                        state,
                        upstream,
                        depth,
                    ));
                } else if is_python_bin(&cmd_base) {
                    dec = dec.stricter(self.check_python_launcher(
                        &cmd_base,
                        &unwrapped[1..],
                        &sc.redirs,
                        state,
                        upstream,
                        depth,
                    ));
                } else if is_js_bin(&cmd_base) {
                    dec = dec.stricter(self.check_js_launcher(
                        &cmd_base,
                        &unwrapped[1..],
                        &sc.redirs,
                        state,
                        upstream,
                        depth,
                    ));
                } else if matches!(
                    cmd_base.as_str(),
                    "perl" | "ruby" | "php" | "swift" | "awk" | "gawk" | "osascript" | "sqlite3"
                ) {
                    dec = dec.stricter(self.check_other_launcher(
                        &cmd_base,
                        &unwrapped[1..],
                        &sc.redirs,
                        state,
                        upstream,
                        depth,
                    ));
                } else if abs_cmd_cand.is_some() && real_is_trash_bin(abs_cmd_cand.as_deref()) {
                    self.record_trashed("trash", &unwrapped[1..], state);
                } else if raw_cmd_val.contains('/') {
                    // Direct workspace/temp script execution check (`./script.sh`, `/tmp/foo.py`)
                    dec = dec.stricter(self.inspect_script_path(
                        raw_cmd_val,
                        state,
                        None,
                        depth,
                        false,
                    ));
                }
            }
        }

        // 15. Apply KILL & TOCTOU `may_written` updates AFTER checking current command's truncations
        self.record_write_and_kill_redirs(&sc.redirs, &cmd_base, &unwrapped, upstream, state);
        self.record_command_kills(&cmd_base, &unwrapped[1..], upstream, state);
        self.restore_temp_env(state, temp_env_restore);
        dec
    }

    fn restore_temp_env(&self, state: &mut FlowState, saved: Vec<(String, Option<String>)>) {
        for (k, prev) in saved {
            match prev {
                Some(v) => {
                    state.env_vars.insert(k, v);
                }
                None => {
                    state.env_vars.remove(&k);
                }
            }
        }
    }

    fn analyze_nested(&mut self, cmd: &str, state: &FlowState, depth: usize) -> Decision {
        let mut child = Analyzer {
            budget: self.budget,
            nodes_used: self.nodes_used,
            call_stack: self.call_stack.clone(),
            initial_cwd: state.cwd.as_path().map(Path::to_path_buf),
        };
        let dec = child.analyze(cmd, depth);
        self.nodes_used = child.nodes_used;
        dec
    }

    fn record_trashed(&self, cmd_base: &str, args: &[IrWord], state: &mut FlowState) {
        let mut after_dd = false;
        for w in args {
            let v = w.value.as_str();
            if !after_dd && v == "--" {
                after_dd = true;
                continue;
            }
            if cmd_base == "safe-trash"
                && !after_dd
                && matches!(v, "--json" | "-h" | "--help" | "--version")
            {
                continue;
            }
            if !after_dd && v.starts_with('-') && v != "-" {
                continue;
            }
            let resolved = state.resolve_vars(v);
            state.gen_trashed(&resolved);
        }
    }

    fn record_write_and_kill_redirs(
        &self,
        redirs: &[IrRedir],
        cmd_base: &str,
        words: &[IrWord],
        upstream: &UpstreamOutput,
        state: &mut FlowState,
    ) {
        let static_body = if cmd_base == "printf" {
            match eval_static_printf(words) {
                PrintfEval::Static(s) => Some(s),
                _ => None,
            }
        } else if cmd_base == "echo" {
            let mut idx = 1usize;
            while idx < words.len() && matches!(words[idx].value.as_str(), "-n" | "-e" | "-E") {
                idx += 1;
            }
            if words[idx..].iter().any(|w| w.has_cmd_subst) {
                None
            } else {
                Some(
                    words[idx..]
                        .iter()
                        .map(|w| state.resolve_vars(&w.value))
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            }
        } else if cmd_base == "cat" {
            redirs
                .iter()
                .find(|r| matches!(r.op, RedirOp::HereDoc | RedirOp::HereString))
                .and_then(|r| r.heredoc_body.clone())
        } else if cmd_base == "tee" {
            match upstream {
                UpstreamOutput::Static(s) => Some(s.clone()),
                UpstreamOutput::None => None,
            }
        } else {
            None
        };

        for r in redirs {
            if matches!(
                r.op,
                RedirOp::Write | RedirOp::Clobber | RedirOp::Append | RedirOp::ReadWrite
            ) {
                let tgt = state.resolve_vars(&r.target);
                if !tgt.is_empty() && tgt != "/dev/null" {
                    state.kill_target(&tgt);
                    state.mark_written(&tgt, static_body.clone());
                }
            }
        }
        if cmd_base == "tee" {
            for w in &words[1..] {
                if w.value.starts_with('-') || w.value == "/dev/null" {
                    continue;
                }
                let tgt = state.resolve_vars(&w.value);
                state.kill_target(&tgt);
                state.mark_written(&tgt, static_body.clone());
            }
        }
    }

    /// Complete KILL & TOCTOU propagation for `cp`/`mv`/`install`/`dd`/`touch`/`curl -o`/`wget -O`.
    fn record_command_kills(
        &self,
        cmd_base: &str,
        args: &[IrWord],
        _upstream: &UpstreamOutput,
        state: &mut FlowState,
    ) {
        match cmd_base {
            "cp" | "gcp" | "mv" | "gmv" | "install" | "ginstall" => {
                let (is_dir_mode, target_dir, pos) = parse_copy_install_args(cmd_base, args);
                if is_dir_mode {
                    return;
                }
                let mut dsts: Vec<String> = Vec::new();
                let mut src_list: Vec<&str> = Vec::new();
                if let Some(td) = target_dir {
                    src_list.extend(pos.iter().copied());
                    for s in &src_list {
                        let joined = format!("{}/{}", td.trim_end_matches('/'), basename(s));
                        dsts.push(joined);
                    }
                    dsts.push(td);
                } else if pos.len() >= 2 {
                    let dst = pos[pos.len() - 1];
                    src_list.extend(pos[..pos.len() - 1].iter().copied());
                    let dst_is_dir = state
                        .cwd
                        .as_path()
                        .map(|b| dg_paths::resolve_canonical_target(dst, Some(b)).0)
                        .is_some_and(|p| p.is_dir());
                    if pos.len() > 2 || dst_is_dir {
                        for s in &src_list {
                            dsts.push(format!("{}/{}", dst.trim_end_matches('/'), basename(s)));
                        }
                    }
                    dsts.push(dst.to_string());
                }
                let mut inherited_content: Option<String> = None;
                for s in &src_list {
                    if let Some(k) = state.canon_key(s)
                        && let Some(Some(body)) = state.may_written.get(&k)
                    {
                        inherited_content = Some(body.clone());
                        break;
                    }
                }
                for d in dsts {
                    state.kill_target(&d);
                    state.mark_written(&d, inherited_content.clone());
                }
            }
            "dd" => {
                let mut if_content: Option<String> = None;
                let mut of_tgt: Option<String> = None;
                for w in args {
                    if let Some(iv) = w.value.strip_prefix("if=")
                        && let Some(k) = state.canon_key(iv)
                        && let Some(Some(body)) = state.may_written.get(&k)
                    {
                        if_content = Some(body.clone());
                    }
                    if let Some(ov) = w.value.strip_prefix("of=") {
                        of_tgt = Some(ov.to_string());
                    }
                }
                if let Some(dst) = of_tgt
                    && dst != "/dev/null"
                {
                    state.kill_target(&dst);
                    state.mark_written(&dst, if_content);
                }
            }
            "touch" => {
                for w in args {
                    if !w.value.starts_with('-') {
                        state.kill_target(&w.value);
                    }
                }
            }
            "curl" => {
                let mut i = 0;
                while i < args.len() {
                    let v = args[i].value.as_str();
                    if matches!(v, "-o" | "--output") && i + 1 < args.len() {
                        state.kill_target(&args[i + 1].value);
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
            }
            "wget" => {
                let mut i = 0;
                while i < args.len() {
                    let v = args[i].value.as_str();
                    if v == "-O" && i + 1 < args.len() {
                        state.kill_target(&args[i + 1].value);
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
            }
            _ => {}
        }
    }

    fn check_write_redirs(
        &self,
        redirs: &[IrRedir],
        cmd_base: &str,
        words: &[IrWord],
        state: &FlowState,
    ) -> Decision {
        let mut dec = Decision::Allow;
        let has_devnull_in = redirs
            .iter()
            .any(|r| r.op == RedirOp::Read && r.target == "/dev/null");
        let is_empty_printf = cmd_base == "printf"
            && matches!(eval_static_printf(words), PrintfEval::Static(s) if s.trim().is_empty());
        let is_empty_echo = cmd_base == "echo" && {
            let mut idx = 1usize;
            while idx < words.len() && matches!(words[idx].value.as_str(), "-n" | "-e" | "-E") {
                idx += 1;
            }
            !words[idx..].iter().any(|w| w.has_cmd_subst)
                && words[idx..].iter().all(|w| w.value.trim().is_empty())
        };
        let is_blank_producer = matches!(cmd_base, "" | ":" | "true")
            || is_empty_printf
            || is_empty_echo
            || (cmd_base == "cat"
                && (has_devnull_in || words[1..].iter().any(|w| w.value == "/dev/null")));

        for r in redirs {
            if matches!(r.op, RedirOp::Write | RedirOp::Clobber)
                && is_blank_producer
                && let Some(risk) = self.trunc_risk_with_state(&r.target, state)
            {
                let qt = sh_quote(&r.target);
                dec = dec.stricter(Decision::Deny {
                    code: RuleCode::TruncCmd,
                    message: format!(
                        "redirection '{} {}' blanks {risk}",
                        if r.op == RedirOp::Clobber { ">|" } else { ">" },
                        r.target
                    ),
                    safe_alt: format!("safe-trash -- {qt} && : > {qt}"),
                });
            }
        }

        if cmd_base == "tee" && has_devnull_in {
            let is_append = words[1..].iter().any(|w| {
                w.value == "--append"
                    || (w.value.starts_with('-')
                        && !w.value.starts_with("--")
                        && w.value.contains('a'))
            });
            if !is_append {
                for w in &words[1..] {
                    if w.value.starts_with('-') || w.value == "/dev/null" {
                        continue;
                    }
                    if let Some(risk) = self.trunc_risk_with_state(&w.value, state) {
                        let qt = sh_quote(&w.value);
                        dec = dec.stricter(Decision::Deny {
                            code: RuleCode::TruncCmd,
                            message: format!("'tee {} < /dev/null' blanks {risk}", w.value),
                            safe_alt: format!("safe-trash -- {qt} && : > {qt}"),
                        });
                    }
                }
            }
        }
        dec
    }

    fn check_truncate_cmd(&self, args: &[IrWord], state: &FlowState) -> Decision {
        let mut dec = Decision::Allow;
        let mut targets = Vec::new();
        let mut after_dd = false;
        let mut i = 0usize;
        while i < args.len() {
            let v = args[i].value.as_str();
            if !after_dd && v == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if !after_dd
                && matches!(v, "-s" | "--size" | "-r" | "--reference")
                && i + 1 < args.len()
            {
                i += 2;
                continue;
            }
            if !after_dd && v.starts_with('-') {
                i += 1;
                continue;
            }
            targets.push(v);
            i += 1;
        }
        for tgt in targets {
            if let Some(risk) = self.trunc_risk_with_state(tgt, state) {
                let qt = sh_quote(tgt);
                dec = dec.stricter(Decision::Deny {
                    code: RuleCode::TruncCmd,
                    message: format!("'truncate' modifies/blanks {risk}"),
                    safe_alt: format!("safe-trash -- {qt} && : > {qt}"),
                });
            }
        }
        dec
    }

    fn check_install_cmd(&self, cmd_base: &str, args: &[IrWord], state: &FlowState) -> Decision {
        let (is_dir_mode, target_dir, pos) = parse_copy_install_args(cmd_base, args);
        if is_dir_mode {
            return Decision::Allow;
        }
        let dst = if let Some(td) = target_dir {
            if pos.contains(&"/dev/null") {
                Some(format!("{}/null", td.trim_end_matches('/')))
            } else {
                None
            }
        } else if pos.len() >= 2 && pos[..pos.len() - 1].contains(&"/dev/null") {
            let last = pos[pos.len() - 1];
            if last != "/dev/null" {
                Some(last.to_string())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(d) = dst
            && let Some(risk) = self.trunc_risk_with_state(&d, state)
        {
            let qt = sh_quote(&d);
            return Decision::Deny {
                code: RuleCode::TruncCmd,
                message: format!("'{cmd_base} /dev/null {d}' blanks {risk}"),
                safe_alt: format!("safe-trash -- {qt} && : > {qt}"),
            };
        }
        Decision::Allow
    }

    fn check_find(&mut self, args: &[IrWord], state: &FlowState, depth: usize) -> Decision {
        let mut dec = Decision::Allow;
        let vals: Vec<&str> = args.iter().map(|w| w.value.as_str()).collect();
        let mut i = 0usize;
        while i < vals.len() {
            if vals[i] == "-delete" {
                dec = dec.stricter(Decision::Deny {
                    code: RuleCode::DelFlag,
                    message: "'find -delete' permanently deletes matched files".into(),
                    safe_alt: "find ... -print0 | xargs -0 safe-trash --".into(),
                });
            } else if matches!(vals[i], "-exec" | "-execdir" | "-ok" | "-okdir") {
                i += 1;
                let mut sub = Vec::new();
                while i < vals.len() && vals[i] != ";" && vals[i] != "+" {
                    sub.push(sh_quote(vals[i]));
                    i += 1;
                }
                if !sub.is_empty() {
                    dec = dec.stricter(self.analyze_nested(&sub.join(" "), state, depth + 1));
                }
            }
            i += 1;
        }
        dec
    }

    fn check_fd(&mut self, args: &[IrWord], state: &FlowState, depth: usize) -> Decision {
        let mut dec = Decision::Allow;
        let vals: Vec<&str> = args.iter().map(|w| w.value.as_str()).collect();
        let mut i = 0usize;
        while i < vals.len() {
            let v = vals[i];
            let attached = v
                .strip_prefix("--exec=")
                .or_else(|| v.strip_prefix("--exec-batch="))
                .or_else(|| {
                    if v.len() > 2 && (v.starts_with("-x") || v.starts_with("-X")) {
                        Some(&v[2..])
                    } else {
                        None
                    }
                });
            if let Some(first) = attached {
                let mut sub = vec![sh_quote(first)];
                i += 1;
                while i < vals.len() && vals[i] != ";" {
                    sub.push(sh_quote(vals[i]));
                    i += 1;
                }
                dec = dec.stricter(self.analyze_nested(&sub.join(" "), state, depth + 1));
            } else if matches!(v, "-x" | "--exec" | "-X" | "--exec-batch") {
                i += 1;
                let mut sub = Vec::new();
                while i < vals.len() && vals[i] != ";" {
                    sub.push(sh_quote(vals[i]));
                    i += 1;
                }
                if !sub.is_empty() {
                    dec = dec.stricter(self.analyze_nested(&sub.join(" "), state, depth + 1));
                }
            }
            i += 1;
        }
        dec
    }

    fn check_xargs(&mut self, args: &[IrWord], state: &FlowState, depth: usize) -> Decision {
        let mut i = 0usize;
        while i < args.len() {
            let v = args[i].value.as_str();
            if v == "--" {
                i += 1;
                break;
            }
            if matches!(
                v,
                "-I" | "-L" | "-n" | "-P" | "-d" | "-s" | "-S" | "-E" | "-a" | "-J"
            ) && i + 1 < args.len()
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
        if i < args.len() {
            let sub = args[i..]
                .iter()
                .map(|w| sh_quote(&w.value))
                .collect::<Vec<_>>()
                .join(" ");
            return self.analyze_nested(&sub, state, depth + 1);
        }
        Decision::Allow
    }

    fn check_shell_launcher(
        &mut self,
        args: &[IrWord],
        redirs: &[IrRedir],
        state: &mut FlowState,
        upstream: &UpstreamOutput,
        depth: usize,
    ) -> Decision {
        let mut dec = Decision::Allow;
        let mut i = 0usize;
        let mut saw_n = false;
        while i < args.len() {
            let v = args[i].value.as_str();
            if v == "--" {
                i += 1;
                break;
            }
            if matches!(v, "-o" | "+o" | "-O" | "+O") && i + 1 < args.len() {
                i += 2;
                continue;
            }
            if let Some(rest) = v.strip_prefix('+') {
                if rest.contains('n') {
                    saw_n = false;
                }
                i += 1;
                continue;
            }
            if !v.starts_with('-') || v == "-" {
                break;
            }
            if matches!(v, "--version" | "--help") {
                i += 1;
                continue;
            }
            if !v.starts_with("--") {
                if v[1..].contains('c') {
                    if let Some(cmd_arg) = args.get(i + 1) {
                        return self.analyze_nested(&cmd_arg.value, state, depth + 1);
                    }
                    return Decision::Allow;
                }
                if v[1..].contains('n') {
                    saw_n = true;
                }
            }
            i += 1;
        }
        if saw_n {
            return Decision::Allow;
        }
        for r in redirs {
            if matches!(r.op, RedirOp::HereDoc | RedirOp::HereString)
                && let Some(body) = &r.heredoc_body
            {
                dec = dec.stricter(self.analyze_nested(body, state, depth + 1));
            }
        }
        if let UpstreamOutput::Static(s) = upstream {
            dec = dec.stricter(self.analyze_nested(s, state, depth + 1));
        }
        if let Some(script_arg) = args.get(i)
            && !matches!(script_arg.value.as_str(), "-" | "/dev/stdin")
        {
            dec = dec.stricter(self.inspect_script_path(
                &script_arg.value,
                state,
                Some("shell"),
                depth,
                false,
            ));
        }
        dec
    }

    fn check_python_launcher(
        &mut self,
        cmd_base: &str,
        args: &[IrWord],
        redirs: &[IrRedir],
        state: &FlowState,
        upstream: &UpstreamOutput,
        depth: usize,
    ) -> Decision {
        let mut dec = Decision::Allow;
        let inline_opts = PyInspectOpts {
            allow_syntax_fallback: true,
            allow_dynamic_open_trunc: true,
        };
        let mut i = 0usize;
        while i < args.len() {
            let v = args[i].value.as_str();
            if v == "--" {
                i += 1;
                break;
            }
            if matches!(v, "-V" | "-VV" | "--version" | "-h" | "--help") {
                i += 1;
                continue;
            }
            if v == "-c" || (v.starts_with('-') && !v.starts_with("--") && v[1..].contains('c')) {
                let code = if v != "-c" {
                    let pos = v[1..].find('c').map(|p| p + 2).unwrap_or(v.len());
                    if pos < v.len() {
                        Some(&v[pos..])
                    } else {
                        args.get(i + 1).map(|w| w.value.as_str())
                    }
                } else {
                    args.get(i + 1).map(|w| w.value.as_str())
                };
                if let Some(c) = code {
                    let oracle = StateOracle {
                        analyzer: self,
                        state,
                    };
                    let mut sc = SubShellChecker {
                        cwd: state.cwd.as_path().map(Path::to_path_buf),
                        depth: depth + 1,
                    };
                    dec = dec.stricter(inspect_python(
                        c,
                        &mut sc,
                        Some(&oracle),
                        state.cwd.as_path(),
                        &format!("{cmd_base} -c"),
                        inline_opts,
                    ));
                }
                return dec;
            }
            if v == "-m" && i + 1 < args.len() {
                let mod_name = args[i + 1].value.as_str();
                let mod_args = &args[i + 2..];
                if mod_name == "venv" && mod_args.iter().any(|w| w.value == "--clear") {
                    return dec.stricter(Decision::Deny {
                        code: RuleCode::DelFlag,
                        message: "'python -m venv --clear' wipes existing target directory".into(),
                        safe_alt: "safe-trash -- <venv> && python3 -m venv <venv>".into(),
                    });
                }
                if mod_name == "timeit" {
                    let oracle = StateOracle {
                        analyzer: self,
                        state,
                    };
                    let mut sc = SubShellChecker {
                        cwd: state.cwd.as_path().map(Path::to_path_buf),
                        depth: depth + 1,
                    };
                    let mut j = 0usize;
                    while j < mod_args.len() {
                        let ma = mod_args[j].value.as_str();
                        if matches!(ma, "-s" | "--setup") && j + 1 < mod_args.len() {
                            dec = dec.stricter(inspect_python(
                                &mod_args[j + 1].value,
                                &mut sc,
                                Some(&oracle),
                                state.cwd.as_path(),
                                "python -m timeit -s",
                                inline_opts,
                            ));
                            j += 2;
                            continue;
                        }
                        if let Some(s) = ma.strip_prefix("--setup=") {
                            dec = dec.stricter(inspect_python(
                                s,
                                &mut sc,
                                Some(&oracle),
                                state.cwd.as_path(),
                                "python -m timeit --setup",
                                inline_opts,
                            ));
                        } else if matches!(
                            ma,
                            "-n" | "-r" | "--number" | "--repeat" | "-u" | "--unit"
                        ) {
                            j += 2;
                            continue;
                        } else if !ma.starts_with('-') {
                            dec = dec.stricter(inspect_python(
                                ma,
                                &mut sc,
                                Some(&oracle),
                                state.cwd.as_path(),
                                "python -m timeit",
                                inline_opts,
                            ));
                        }
                        j += 1;
                    }
                }
                return dec;
            }
            if v.starts_with('-') {
                if matches!(v, "-W" | "-X" | "--check-hash-based-pycs") {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            break;
        }
        let oracle = StateOracle {
            analyzer: self,
            state,
        };
        let mut sc = SubShellChecker {
            cwd: state.cwd.as_path().map(Path::to_path_buf),
            depth: depth + 1,
        };
        for r in redirs {
            if matches!(r.op, RedirOp::HereDoc | RedirOp::HereString)
                && let Some(body) = &r.heredoc_body
            {
                dec = dec.stricter(inspect_python(
                    body,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    &format!("{cmd_base} heredoc"),
                    inline_opts,
                ));
            }
        }
        if let UpstreamOutput::Static(s) = upstream {
            dec = dec.stricter(inspect_python(
                s,
                &mut sc,
                Some(&oracle),
                state.cwd.as_path(),
                "piped python",
                inline_opts,
            ));
        }
        if let Some(script_arg) = args.get(i)
            && script_arg.value != "-"
        {
            let mut st_clone = state.clone();
            dec = dec.stricter(self.inspect_script_path(
                &script_arg.value,
                &mut st_clone,
                Some("python"),
                depth,
                false,
            ));
        }
        dec
    }

    fn check_js_launcher(
        &mut self,
        cmd_base: &str,
        args: &[IrWord],
        redirs: &[IrRedir],
        state: &FlowState,
        upstream: &UpstreamOutput,
        depth: usize,
    ) -> Decision {
        let mut dec = Decision::Allow;
        let inline_opts = JsInspectOpts {
            allow_dynamic_trunc: true,
        };
        let mut i = 0usize;
        while i < args.len() {
            let v = args[i].value.as_str();
            if v == "--" {
                i += 1;
                break;
            }
            if cmd_base == "deno" && v == "eval" && i + 1 < args.len() {
                let oracle = StateOracle {
                    analyzer: self,
                    state,
                };
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                return dec.stricter(inspect_js(
                    &args[i + 1].value,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    "deno eval",
                    inline_opts,
                ));
            }
            if let Some(code) = v
                .strip_prefix("--eval=")
                .or_else(|| v.strip_prefix("--print="))
            {
                let oracle = StateOracle {
                    analyzer: self,
                    state,
                };
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                let lbl = if v.starts_with("--eval=") {
                    format!("{cmd_base} --eval=")
                } else {
                    format!("{cmd_base} --print=")
                };
                return dec.stricter(inspect_js(
                    code,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    &lbl,
                    inline_opts,
                ));
            }
            if matches!(v, "-e" | "--eval" | "-p" | "--print") && i + 1 < args.len() {
                let oracle = StateOracle {
                    analyzer: self,
                    state,
                };
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                return dec.stricter(inspect_js(
                    &args[i + 1].value,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    &format!("{cmd_base} -e"),
                    inline_opts,
                ));
            }
            if v.len() > 2 && (v.starts_with("-e") || v.starts_with("-p")) {
                let oracle = StateOracle {
                    analyzer: self,
                    state,
                };
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                return dec.stricter(inspect_js(
                    &v[2..],
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    &format!("{cmd_base} -e"),
                    inline_opts,
                ));
            }
            if v.starts_with('-') {
                if matches!(v, "-r" | "--require" | "--import" | "--loader") {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            break;
        }
        let oracle = StateOracle {
            analyzer: self,
            state,
        };
        let mut sc = SubShellChecker {
            cwd: state.cwd.as_path().map(Path::to_path_buf),
            depth: depth + 1,
        };
        for r in redirs {
            if matches!(r.op, RedirOp::HereDoc | RedirOp::HereString)
                && let Some(body) = &r.heredoc_body
            {
                dec = dec.stricter(inspect_js(
                    body,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    &format!("{cmd_base} heredoc"),
                    inline_opts,
                ));
            }
        }
        if let UpstreamOutput::Static(s) = upstream {
            dec = dec.stricter(inspect_js(
                s,
                &mut sc,
                Some(&oracle),
                state.cwd.as_path(),
                "piped js",
                inline_opts,
            ));
        }
        if let Some(script_arg) = args.get(i)
            && script_arg.value != "-"
        {
            let mut st_clone = state.clone();
            dec = dec.stricter(self.inspect_script_path(
                &script_arg.value,
                &mut st_clone,
                Some("js"),
                depth,
                false,
            ));
        }
        dec
    }

    fn check_other_launcher(
        &mut self,
        cmd_base: &str,
        args: &[IrWord],
        redirs: &[IrRedir],
        state: &FlowState,
        upstream: &UpstreamOutput,
        depth: usize,
    ) -> Decision {
        let mut dec = Decision::Allow;
        let mut sc = SubShellChecker {
            cwd: state.cwd.as_path().map(Path::to_path_buf),
            depth: depth + 1,
        };
        let lang = if cmd_base == "gawk" { "awk" } else { cmd_base };
        let mut saw_inline = false;
        let mut i = 0usize;
        let mut script_pos: Option<&str> = None;
        while i < args.len() {
            let v = args[i].value.as_str();
            if v == "--" {
                if script_pos.is_none()
                    && let Some(next) = args.get(i + 1)
                {
                    script_pos = Some(next.value.as_str());
                }
                break;
            }
            if matches!(v, "-e" | "-E" | "-r") && i + 1 < args.len() {
                saw_inline = true;
                dec = dec.stricter(inspect_other_lang(
                    lang,
                    &args[i + 1].value,
                    &mut sc,
                    state.cwd.as_path(),
                    &format!("{cmd_base} {v}"),
                ));
                if lang != "osascript" {
                    return dec;
                }
                i += 2;
                continue;
            }
            if lang == "perl" && v.starts_with('-') && !v.starts_with("--") {
                if let Some(pos) = v[1..].find(['e', 'E']) {
                    saw_inline = true;
                    let after = &v[1 + pos + 1..];
                    let code = if !after.is_empty() {
                        Some(after)
                    } else {
                        args.get(i + 1).map(|w| w.value.as_str())
                    };
                    if let Some(c) = code {
                        dec = dec.stricter(inspect_other_lang(
                            lang,
                            c,
                            &mut sc,
                            state.cwd.as_path(),
                            "perl -e",
                        ));
                        return dec;
                    }
                }
                if matches!(v, "-I" | "-M" | "-m") && i + 1 < args.len() {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if matches!(lang, "ruby" | "php") && v.starts_with('-') && !v.starts_with("--") {
                if v.len() > 2 && matches!(&v[..2], "-e" | "-r") {
                    dec = dec.stricter(inspect_other_lang(
                        lang,
                        &v[2..],
                        &mut sc,
                        state.cwd.as_path(),
                        &format!("{cmd_base} {}", &v[..2]),
                    ));
                    return dec;
                }
                if matches!(v, "-I" | "-C" | "-c" | "-d") && i + 1 < args.len() {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if lang == "osascript" && matches!(v, "-l" | "-s") && i + 1 < args.len() {
                i += 2;
                continue;
            }
            if v.starts_with('-') {
                i += 1;
                continue;
            }
            if script_pos.is_none() {
                script_pos = Some(v);
            }
            i += 1;
        }
        if lang == "awk"
            && let Some(prog) = args.iter().find(|w| !w.value.starts_with('-'))
        {
            return dec.stricter(inspect_other_lang(
                "awk",
                &prog.value,
                &mut sc,
                state.cwd.as_path(),
                cmd_base,
            ));
        }
        if lang == "sqlite3"
            && let Some(sql) = args.iter().filter(|w| !w.value.starts_with('-')).nth(1)
        {
            dec = dec.stricter(inspect_other_lang(
                "sqlite3",
                &sql.value,
                &mut sc,
                state.cwd.as_path(),
                "sqlite3",
            ));
        }
        for r in redirs {
            if matches!(r.op, RedirOp::HereDoc | RedirOp::HereString)
                && let Some(body) = &r.heredoc_body
            {
                dec = dec.stricter(inspect_other_lang(
                    lang,
                    body,
                    &mut sc,
                    state.cwd.as_path(),
                    &format!("{cmd_base} heredoc"),
                ));
            }
        }
        if let UpstreamOutput::Static(s) = upstream {
            dec = dec.stricter(inspect_other_lang(
                lang,
                s,
                &mut sc,
                state.cwd.as_path(),
                &format!("piped {cmd_base}"),
            ));
        }
        if !saw_inline
            && matches!(lang, "perl" | "ruby" | "php" | "swift" | "osascript")
            && let Some(sp) = script_pos
            && sp != "-"
        {
            let mut st_clone = state.clone();
            dec =
                dec.stricter(self.inspect_script_path(sp, &mut st_clone, Some(lang), depth, false));
        }
        dec
    }

    fn inspect_script_path(
        &mut self,
        raw_path: &str,
        state: &mut FlowState,
        lang_hint: Option<&str>,
        depth: usize,
        force_deny: bool,
    ) -> Decision {
        if raw_path.is_empty() || has_dynamic_or_glob(raw_path) {
            return Decision::Allow;
        }
        let Some(base) = state.cwd.as_path() else {
            return Decision::Allow;
        };
        let (canon, _) = dg_paths::resolve_canonical_target(raw_path, Some(base));
        let abs_str = canon.to_string_lossy().into_owned();
        if is_native_or_system_binary(&abs_str)
            || is_exempt_build_wrapper(raw_path, &abs_str)
            || is_trusted_helper_script(&abs_str)
        {
            return Decision::Allow;
        }
        let key = dg_paths::normalize_apfs(&abs_str);
        let is_tainted = state.may_written.contains_key(&key);
        let in_temp = is_temp_or_scratch_path(&abs_str);
        let text = if let Some(Some(tainted_body)) = state.may_written.get(&key) {
            tainted_body.clone()
        } else {
            match dg_macos_fs::lstat_meta(&canon) {
                Ok(st) if !st.is_reg() && !st.is_symlink() => {
                    return Decision::ForceAsk(format!(
                        "delete-guard: refusing to allow uninspected special file script '{raw_path}'"
                    ));
                }
                Ok(_) => match dg_macos_fs::read_regular_file_bounded(&canon, 65_536) {
                    Ok(Some(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
                    Ok(None) => return Decision::Allow, // >64KB regular workspace script exempt
                    Err(_) => {
                        return if in_temp || is_tainted || force_deny {
                            Decision::ForceAsk(format!(
                                "delete-guard: cannot inspect script '{raw_path}'; manual confirmation required"
                            ))
                        } else {
                            Decision::Allow
                        };
                    }
                },
                Err(_) => return Decision::Allow,
            }
        };

        let lang = lang_hint.unwrap_or_else(|| {
            let lower = abs_str.to_ascii_lowercase();
            let first = text.lines().next().unwrap_or("");
            if lower.ends_with(".py") || first.contains("python") {
                "python"
            } else if lower.ends_with(".js")
                || lower.ends_with(".jsx")
                || lower.ends_with(".mjs")
                || lower.ends_with(".cjs")
                || lower.ends_with(".ts")
                || lower.ends_with(".tsx")
                || first.contains("node")
            {
                "js"
            } else if lower.ends_with(".pl") || first.contains("perl") {
                "perl"
            } else if lower.ends_with(".rb") || first.contains("ruby") {
                "ruby"
            } else if lower.ends_with(".php") || first.contains("php") {
                "php"
            } else if lower.ends_with(".swift") || first.contains("swift") {
                "swift"
            } else if lower.ends_with(".scpt")
                || lower.ends_with(".applescript")
                || first.contains("osascript")
            {
                "osascript"
            } else if lower.ends_with(".sh")
                || lower.ends_with(".bash")
                || lower.ends_with(".zsh")
                || first.starts_with("#!")
                || is_tainted
            {
                "shell"
            } else {
                ""
            }
        });

        let sub = match lang {
            "python" => {
                let oracle = StateOracle {
                    analyzer: self,
                    state,
                };
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                inspect_python(
                    &text,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    raw_path,
                    PyInspectOpts {
                        allow_syntax_fallback: true,
                        allow_dynamic_open_trunc: false,
                    },
                )
            }
            "js" => {
                let oracle = StateOracle {
                    analyzer: self,
                    state,
                };
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                inspect_js(
                    &text,
                    &mut sc,
                    Some(&oracle),
                    state.cwd.as_path(),
                    raw_path,
                    JsInspectOpts {
                        allow_dynamic_trunc: false,
                    },
                )
            }
            "shell" => self.analyze_nested(&text, state, depth + 1),
            "" => Decision::Allow,
            other => {
                let mut sc = SubShellChecker {
                    cwd: state.cwd.as_path().map(Path::to_path_buf),
                    depth: depth + 1,
                };
                inspect_other_lang(other, &text, &mut sc, state.cwd.as_path(), raw_path)
            }
        };

        if sub.is_allow() {
            return Decision::Allow;
        }
        if in_temp || is_tainted || force_deny {
            return sub;
        }
        let reason = sub.format_reason().unwrap_or_default();
        Decision::ForceAsk(format!(
            "[{}] workspace script '{raw_path}' contains deletion logic ({reason}) | Safe alternative: review script or replace delete calls with safe-trash -- <path>",
            RuleCode::WsScriptDel.as_str()
        ))
    }
}

fn real_is_trash_bin(path: Option<&Path>) -> bool {
    path.and_then(|p| std::fs::canonicalize(p).ok())
        .is_some_and(|real| real == Path::new("/usr/bin/trash"))
}

fn parse_copy_install_args<'a>(
    cmd_base: &str,
    args: &'a [IrWord],
) -> (bool, Option<String>, Vec<&'a str>) {
    let is_install = matches!(cmd_base, "install" | "ginstall");
    let mut is_dir_mode = false;
    let mut target_dir: Option<String> = None;
    let mut pos: Vec<&'a str> = Vec::new();
    let mut after_dd = false;
    let mut i = 0usize;
    while i < args.len() {
        let v = args[i].value.as_str();
        if after_dd {
            pos.push(v);
            i += 1;
            continue;
        }
        if v == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if is_install && v == "--directory" {
            is_dir_mode = true;
            i += 1;
            continue;
        }
        if matches!(
            v,
            "--mode" | "--owner" | "--group" | "--suffix" | "--target-directory"
        ) && i + 1 < args.len()
        {
            if v == "--target-directory" {
                target_dir = Some(args[i + 1].value.clone());
            }
            i += 2;
            continue;
        }
        if let Some(td) = v.strip_prefix("--target-directory=") {
            target_dir = Some(td.to_string());
            i += 1;
            continue;
        }
        if v.starts_with("--") {
            i += 1;
            continue;
        }
        if v.starts_with('-') && v != "-" {
            let flags = &v[1..];
            let mut skip_next = false;
            for (k, ch) in flags.chars().enumerate() {
                if is_install && ch == 'd' {
                    is_dir_mode = true;
                } else if matches!(ch, 'm' | 'o' | 'g' | 'f' | 'B' | 't') {
                    let attached = &flags[k + 1..];
                    if ch == 't' {
                        if !attached.is_empty() {
                            target_dir = Some(attached.to_string());
                        } else if i + 1 < args.len() {
                            target_dir = Some(args[i + 1].value.clone());
                        }
                    }
                    if attached.is_empty() {
                        skip_next = true;
                    }
                    break;
                }
            }
            i += if skip_next { 2 } else { 1 };
            continue;
        }
        pos.push(v);
        i += 1;
    }
    (is_dir_mode, target_dir, pos)
}

struct StateOracle<'a> {
    analyzer: &'a Analyzer,
    state: &'a FlowState,
}

impl TruncationOracle for StateOracle<'_> {
    fn truncation_risk(&self, raw_target: &str, _cwd: Option<&Path>) -> Option<String> {
        self.analyzer.trunc_risk_with_state(raw_target, self.state)
    }
}

struct SubShellChecker {
    cwd: Option<PathBuf>,
    depth: usize,
}

impl ShellChecker for SubShellChecker {
    fn check_shell(&mut self, cmd: &str, cwd: Option<&Path>, _depth: usize) -> Decision {
        let eff_cwd = cwd.map(Path::to_path_buf).or_else(|| self.cwd.clone());
        let mut a = Analyzer::new(eff_cwd);
        a.analyze(cmd, self.depth)
    }
}

/// Top-level command analyzer entrypoint.
pub fn analyze_command(cmd: &str, cwd: Option<&Path>) -> Decision {
    let mut a = Analyzer::new(cwd.map(Path::to_path_buf));
    a.analyze(cmd, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_tmp_dir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dg-sh-test-{label}-{}-{}",
            std::process::id(),
            dg_macos_fs::random_hex(3)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn heredoc_quoting_and_two_stage_word_parse() {
        // Single-quoted heredoc must NOT trigger on $(rm -rf a)
        assert!(
            analyze_command(
                "cat <<'EOF' > /tmp/dg-note-nonexistent.md\n$(rm -rf a)\nEOF",
                None
            )
            .is_allow()
        );
        // Unquoted heredoc MUST trigger on $(rm -rf a)
        assert!(analyze_command("cat <<EOF\n$(rm -rf a)\nEOF", None).is_deny());
        // Double-quoted command substitution & ANSI-C via two-stage word::parse
        assert!(analyze_command(r#"echo "$(rm -f a)""#, None).is_deny());
        assert!(analyze_command(r"$'\x72\x6d' -f a", None).is_deny());
        // Zsh process substitution & =cmd
        assert!(analyze_command("cat =(rm -f a)", None).is_deny());
        assert!(analyze_command("=rm -f a", None).is_deny());
    }

    #[test]
    fn flowstate_gen_kill_not_pipeline_subshell_and_unknown_cwd() {
        let dir = make_tmp_dir("flow");
        let f = dir.join("nonempty.txt");
        fs::write(&f, "precious data").unwrap();
        let fs_s = f.to_string_lossy();

        // Allowed safe-trash && : > f
        assert!(
            analyze_command(&format!("safe-trash -- {fs_s} && : > {fs_s}"), Some(&dir)).is_allow()
        );
        // KILL by redirect >
        assert!(
            analyze_command(
                &format!("safe-trash -- {fs_s} && echo hi > {fs_s} && : > {fs_s}"),
                Some(&dir)
            )
            .is_deny()
        );
        // KILL by install
        assert!(
            analyze_command(
                &format!("safe-trash -- {fs_s} && install /etc/hosts {fs_s} && : > {fs_s}"),
                Some(&dir)
            )
            .is_deny()
        );
        // KILL by dd of=
        assert!(
            analyze_command(
                &format!(
                    "safe-trash -- {fs_s} && dd if=/dev/zero of={fs_s} bs=1 count=1 && : > {fs_s}"
                ),
                Some(&dir)
            )
            .is_deny()
        );
        // Negation ! clears must_trashed
        assert!(
            analyze_command(&format!("! safe-trash -- {fs_s} && : > {fs_s}"), Some(&dir)).is_deny()
        );
        // Pipeline clears must_trashed
        assert!(
            analyze_command(&format!("safe-trash -- {fs_s} | : > {fs_s}"), Some(&dir)).is_deny()
        );
        // Seq & Or clear must_trashed
        assert!(
            analyze_command(&format!("safe-trash -- {fs_s}; : > {fs_s}"), Some(&dir)).is_deny()
        );
        assert!(
            analyze_command(
                &format!("true || safe-trash -- {fs_s} && : > {fs_s}"),
                Some(&dir)
            )
            .is_deny()
        );
        // Subshell preserves may_written TOCTOU
        assert!(
            analyze_command(
                "(echo 'rm -f a' > /tmp/dg-toctou-test.sh) && sh /tmp/dg-toctou-test.sh",
                Some(&dir)
            )
            .is_deny()
        );
        // Unknown cwd rejects relative truncation
        assert!(analyze_command("cd \"$UNKNOWN_DIR\" && : > rel.txt", Some(&dir)).is_deny());
    }

    #[test]
    fn printf_eval_wrappers_and_unused_funcs() {
        let dir = make_tmp_dir("misc");
        let f = dir.join("ne.txt");
        fs::write(&f, "data").unwrap();
        let fs_s = f.to_string_lossy();

        // Unified eval_static_printf
        assert!(analyze_command(r#"printf "%s" "rm -f a" | sh"#, Some(&dir)).is_deny());
        assert!(
            analyze_command(
                &format!(r#"printf "%s\n" "open('{fs_s}','w').close()" | python3"#),
                Some(&dir)
            )
            .is_deny()
        );
        assert!(
            analyze_command(&format!("printf '%.0s' 'ignored' > {fs_s}"), Some(&dir)).is_deny()
        );
        assert!(analyze_command(r#"printf -v CMD '%s' 'rm'; $CMD -f a"#, Some(&dir)).is_deny());

        // Per-node rtk stripping & wrappers
        assert!(analyze_command("echo ok && /opt/homebrew/bin/rtk rm -f a", Some(&dir)).is_deny());
        assert!(analyze_command("rtk bypass rm -f a", Some(&dir)).is_deny());
        assert!(analyze_command("env sudo command rm -f a", Some(&dir)).is_deny());
        assert!(analyze_command("npx -y rimraf dist", Some(&dir)).is_deny());
        assert!(analyze_command("uv run python -m venv --clear .venv", Some(&dir)).is_deny());

        // Call-site-only expansion: unused function definition -> Allow; called -> Deny; recursive terminates
        assert!(analyze_command("f() { rm -f a; }; echo ok", Some(&dir)).is_allow());
        assert!(analyze_command("f() { rm -f a; }; f", Some(&dir)).is_deny());
        assert!(analyze_command("f() { f; }; f", Some(&dir)).is_allow());
    }

    #[test]
    fn git_install_and_safe_commands() {
        assert!(analyze_command("git status -sb", None).is_allow());
        assert!(analyze_command("git reset --soft HEAD~1", None).is_allow());
        assert!(analyze_command("git rm --cached f", None).is_allow());
        assert!(analyze_command("git clean -n", None).is_allow());
        assert!(analyze_command("git reset --hard", None).is_deny());
        assert!(analyze_command("git clean -fd", None).is_deny());
        assert!(analyze_command("git branch -D feat", None).is_deny());
        assert!(analyze_command("git push --force-with-lease", None).is_force_ask());
        assert!(analyze_command("find . -delete", None).is_deny());
        assert!(analyze_command("rsync --delete a/ b/", None).is_deny());
        assert!(analyze_command("mv foo /dev/null", None).is_deny());
        assert!(analyze_command("rg \"rm -rf\" .", None).is_allow());
        assert!(analyze_command("git commit -m \"docs: rm -rf\"", None).is_allow());
    }

    #[test]
    fn swift_and_gawk_launchers_wired() {
        assert!(
            analyze_command(
                r#"swift -e 'try FileManager.default.removeItem(atPath: "a")'"#,
                None
            )
            .is_deny()
        );
        assert!(analyze_command(r#"swift -e 'print("hello")'"#, None).is_allow());
        assert!(analyze_command(r#"gawk 'BEGIN { system("rm -f a") }'"#, None).is_deny());
        assert!(analyze_command(r#"gawk '{print $1}'"#, None).is_allow());
    }
}
