//! True Python 3.12+ AST inspector using `rustpython-parser 0.4.0`.
//!
//! Features:
//! - Lexically scoped `PyEnv` (eliminates cross-function `open_var_targets` pollution)
//! - Tracks `Path` variable bindings (`Path("a", "b")`, `p1 / "c"`, `p1.joinpath("c")`, aliases)
//! - Local string literal propagation (`p = "a.txt"; open(p, "w").close()`)
//! - Empty `writelines(...)` literal/variable detection (`[]`, `range(0)`, `[""]`, `iter([])`, etc.)
//! - `allow_dynamic_open_trunc` policy on `open(..., 'w')`, `Path.write_text("")`, and `write_bytes(b"")`

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::path::Path;

use dg_core::{Decision, RuleCode, ShellChecker, TruncationOracle};
use phf::phf_set;
use rustpython_parser::ast::{self, Constant, Expr, Keyword, Operator, Stmt};
use rustpython_parser::{Mode, parse};

const PY_SAFE_ALT: &str = r#"subprocess.run(["safe-trash", "--", path], check=True)"#;

static PY_OS_DELETE_ATTRS: phf::Set<&'static str> = phf_set! {
    "remove", "unlink", "rmdir", "removedirs", "truncate", "ftruncate",
};
static PY_OS_EXEC_ATTRS: phf::Set<&'static str> = phf_set! {
    "system", "popen",
    "execl", "execle", "execlp", "execlpe",
    "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "posix_spawn", "posix_spawnp",
};
static PY_SHUTIL_DELETE: phf::Set<&'static str> = phf_set! { "rmtree" };
static PY_METHOD_DELETE: phf::Set<&'static str> = phf_set! { "unlink", "rmdir" };
static PY_SUBPROCESS_CALLS: phf::Set<&'static str> = phf_set! {
    "run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput",
};
static PY_ASYNCIO_EXEC: phf::Set<&'static str> = phf_set! {
    "create_subprocess_shell", "create_subprocess_exec",
};
static PY_CTYPES_DELETE: phf::Set<&'static str> = phf_set! {
    "unlink", "remove", "rmdir", "system",
};
static PY_PATH_CTORS: phf::Set<&'static str> = phf_set! {
    "Path", "pathlib.Path", "PosixPath", "pathlib.PosixPath",
    "PurePosixPath", "pathlib.PurePosixPath", "PurePath", "pathlib.PurePath",
};

#[derive(Debug, Clone, Copy)]
pub struct PyInspectOpts {
    pub allow_syntax_fallback: bool,
    pub allow_dynamic_open_trunc: bool,
}

impl Default for PyInspectOpts {
    fn default() -> Self {
        Self {
            allow_syntax_fallback: true,
            allow_dynamic_open_trunc: false,
        }
    }
}

#[derive(Debug, Clone)]
enum PathBinding {
    Literal(String),
    Dynamic,
}

#[derive(Debug, Clone)]
struct OpenHandle {
    target: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct PyEnv {
    mod_aliases: HashMap<String, String>,
    name_aliases: HashMap<String, String>,
    delete_name_refs: HashSet<String>,
    exec_name_refs: HashSet<String>,
    str_vars: HashMap<String, String>,
    path_vars: HashMap<String, PathBinding>,
    handle_vars: HashMap<String, OpenHandle>,
    empty_iter_vars: HashSet<String>,
}

impl PyEnv {
    fn clear_binding(&mut self, name: &str) {
        self.str_vars.remove(name);
        self.path_vars.remove(name);
        self.handle_vars.remove(name);
        self.empty_iter_vars.remove(name);
    }

    fn shadow_param(&mut self, name: &str) {
        self.clear_binding(name);
        self.mod_aliases.remove(name);
        self.name_aliases.remove(name);
        self.delete_name_refs.remove(name);
        self.exec_name_refs.remove(name);
    }

    fn resolve_ref(&self, dotted: &str) -> String {
        let mut parts = dotted.split('.');
        let Some(first) = parts.next() else {
            return dotted.to_string();
        };
        let rest: Vec<&str> = parts.collect();
        let head = if let Some(n) = self.name_aliases.get(first) {
            n.as_str()
        } else if let Some(m) = self.mod_aliases.get(first) {
            m.as_str()
        } else {
            return dotted.to_string();
        };
        if rest.is_empty() {
            head.to_string()
        } else {
            format!("{head}.{}", rest.join("."))
        }
    }
}

fn has_py_fallback_token(code: &str) -> bool {
    const TOKENS: &[&str] = &[
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.removedirs",
        "os.truncate",
        "os.ftruncate",
        "posix.remove",
        "posix.unlink",
        "posix.rmdir",
        "shutil.rmtree",
        ".unlink(",
        ".rmdir(",
    ];
    TOKENS.iter().any(|t| code.contains(t))
}

fn dotted_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Name(n) => Some(n.id.to_string()),
        Expr::Attribute(a) => {
            let base = dotted_name(&a.value)?;
            Some(format!("{base}.{}", a.attr))
        }
        _ => None,
    }
}

fn deny_py(msg: impl Into<String>) -> Decision {
    Decision::Deny {
        code: RuleCode::PyDel,
        message: msg.into(),
        safe_alt: PY_SAFE_ALT.to_string(),
    }
}

fn promote_shell_decision(sub: Decision) -> Decision {
    match sub {
        Decision::Allow => Decision::Allow,
        Decision::ForceAsk(msg) => Decision::ForceAsk(msg),
        Decision::Deny {
            code,
            message,
            safe_alt,
        } => Decision::Deny {
            code,
            message,
            safe_alt: if safe_alt.is_empty() {
                PY_SAFE_ALT.to_string()
            } else {
                safe_alt
            },
        },
    }
}

fn extract_str_expr(expr: &Expr, env: &PyEnv) -> Option<String> {
    match expr {
        Expr::Constant(c) => match &c.value {
            Constant::Str(s) => Some(s.clone()),
            _ => None,
        },
        Expr::Name(n) => env.str_vars.get(n.id.as_str()).cloned(),
        Expr::Call(call) => extract_path_binding_call(call, env).and_then(|b| match b {
            PathBinding::Literal(s) => Some(s),
            PathBinding::Dynamic => None,
        }),
        _ => None,
    }
}

fn join_path_parts(parts: &[String]) -> String {
    let mut out = String::new();
    for p in parts {
        if p.starts_with('/') || out.is_empty() {
            out = p.clone();
        } else if out.ends_with('/') {
            out.push_str(p);
        } else {
            out.push('/');
            out.push_str(p);
        }
    }
    out
}

fn is_path_ctor(func: &Expr, env: &PyEnv) -> bool {
    dotted_name(func)
        .map(|d| env.resolve_ref(&d))
        .is_some_and(|r| PY_PATH_CTORS.contains(r.as_str()))
}

fn extract_path_binding_call(call: &ast::ExprCall, env: &PyEnv) -> Option<PathBinding> {
    if is_path_ctor(&call.func, env) {
        if !call.keywords.is_empty() {
            return Some(PathBinding::Dynamic);
        }
        let mut parts = Vec::new();
        for a in &call.args {
            if let Some(s) = extract_str_expr(a, env) {
                parts.push(s);
            } else {
                return Some(PathBinding::Dynamic);
            }
        }
        return Some(if parts.is_empty() {
            PathBinding::Literal(".".to_string())
        } else {
            PathBinding::Literal(join_path_parts(&parts))
        });
    }
    if let Expr::Attribute(attr) = call.func.as_ref()
        && attr.attr.as_str() == "joinpath"
        && let Some(base) = extract_path_binding(&attr.value, env)
    {
        return match base {
            PathBinding::Literal(b) => {
                let mut parts = vec![b];
                for a in &call.args {
                    if let Some(s) = extract_str_expr(a, env) {
                        parts.push(s);
                    } else {
                        return Some(PathBinding::Dynamic);
                    }
                }
                Some(PathBinding::Literal(join_path_parts(&parts)))
            }
            PathBinding::Dynamic => Some(PathBinding::Dynamic),
        };
    }
    None
}

fn extract_path_binding(expr: &Expr, env: &PyEnv) -> Option<PathBinding> {
    match expr {
        Expr::Name(n) => env.path_vars.get(n.id.as_str()).cloned(),
        Expr::Call(call) => extract_path_binding_call(call, env),
        Expr::BinOp(bo) if matches!(bo.op, Operator::Div) => {
            let left = extract_path_binding(&bo.left, env)?;
            match (left, extract_str_expr(&bo.right, env)) {
                (PathBinding::Literal(l), Some(r)) => {
                    Some(PathBinding::Literal(join_path_parts(&[l, r])))
                }
                _ => Some(PathBinding::Dynamic),
            }
        }
        _ => None,
    }
}

fn is_blank_const_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Constant(c) => match &c.value {
            Constant::Str(s) => s.trim().is_empty(),
            Constant::Bytes(b) => b.is_empty(),
            _ => false,
        },
        _ => false,
    }
}

fn is_empty_write_arg(call: &ast::ExprCall) -> bool {
    if call.args.len() > 1 {
        return false;
    }
    let data = if let Some(first) = call.args.first() {
        Some(first)
    } else {
        call.keywords
            .iter()
            .find(|kw| matches!(kw.arg.as_deref(), Some("data" | "s" | "b")))
            .map(|kw| &kw.value)
    };
    data.is_some_and(is_blank_const_expr)
}

fn is_zero_int_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Constant(c) => match &c.value {
            Constant::Int(n) => n.to_string() == "0",
            _ => false,
        },
        _ => false,
    }
}

fn is_int_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::Constant(c) if matches!(c.value, Constant::Int(_)))
}

fn is_empty_iterable_expr(expr: &Expr, env: &PyEnv) -> bool {
    match expr {
        Expr::Name(n) => env.empty_iter_vars.contains(n.id.as_str()),
        Expr::Constant(c) => match &c.value {
            Constant::Str(s) => s.trim().is_empty(),
            Constant::Bytes(b) => b.is_empty(),
            _ => false,
        },
        Expr::List(l) => l.elts.iter().all(is_blank_const_expr),
        Expr::Tuple(t) => t.elts.iter().all(is_blank_const_expr),
        Expr::Set(s) => s.elts.iter().all(is_blank_const_expr),
        Expr::Dict(d) => d.keys.is_empty(),
        Expr::ListComp(lc) => is_blank_const_expr(&lc.elt),
        Expr::SetComp(sc) => is_blank_const_expr(&sc.elt),
        Expr::GeneratorExp(ge) => is_blank_const_expr(&ge.elt),
        Expr::BinOp(bo) if matches!(bo.op, Operator::Mult) => {
            (is_empty_iterable_expr(&bo.left, env) && is_int_expr(&bo.right))
                || (is_empty_iterable_expr(&bo.right, env) && is_int_expr(&bo.left))
                || (is_zero_int_expr(&bo.right) || is_zero_int_expr(&bo.left))
        }
        Expr::Call(call) => {
            let Some(name) = dotted_name(&call.func).map(|d| env.resolve_ref(&d)) else {
                return false;
            };
            match name.as_str() {
                "list" | "tuple" | "set" | "frozenset" | "dict" => {
                    call.args.is_empty() && call.keywords.is_empty()
                }
                "range" => {
                    call.args.len() == 1
                        && call.keywords.is_empty()
                        && is_zero_int_expr(&call.args[0])
                }
                "iter" => {
                    call.args.len() == 1
                        && call.keywords.is_empty()
                        && is_empty_iterable_expr(&call.args[0], env)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_empty_writelines_call(call: &ast::ExprCall, env: &PyEnv) -> bool {
    let arg = if let Some(first) = call.args.first() {
        Some(first)
    } else {
        call.keywords
            .iter()
            .find(|kw| kw.arg.as_deref() == Some("lines"))
            .map(|kw| &kw.value)
    };
    arg.is_some_and(|e| is_empty_iterable_expr(e, env))
}

fn find_kw<'a>(keywords: &'a [Keyword], name: &str) -> Option<&'a Expr> {
    keywords
        .iter()
        .find(|kw| kw.arg.as_deref() == Some(name))
        .map(|kw| &kw.value)
}

/// Returns `(is_open_call, is_write_trunc_mode, literal_target)`.
fn parse_open_call(call: &ast::ExprCall, env: &PyEnv) -> (bool, bool, Option<String>) {
    let (target_expr, mode_expr) = if let Some(d) = dotted_name(&call.func)
        && matches!(
            env.resolve_ref(&d).as_str(),
            "open" | "builtins.open" | "io.open"
        ) {
        let tgt = call
            .args
            .first()
            .or_else(|| find_kw(&call.keywords, "file"));
        let mode = call.args.get(1).or_else(|| find_kw(&call.keywords, "mode"));
        (tgt, mode)
    } else if let Expr::Attribute(attr) = call.func.as_ref()
        && attr.attr.as_str() == "open"
        && let Some(binding) = extract_path_binding(&attr.value, env)
    {
        let mode = call
            .args
            .first()
            .or_else(|| find_kw(&call.keywords, "mode"));
        let lit = match binding {
            PathBinding::Literal(s) => Some(s),
            PathBinding::Dynamic => None,
        };
        let is_trunc = mode
            .and_then(|m| extract_str_expr(m, env))
            .is_some_and(|m| m.contains('w'));
        return (true, is_trunc, lit);
    } else {
        return (false, false, None);
    };

    let lit_target = target_expr.and_then(|e| extract_str_expr(e, env));
    let is_trunc = mode_expr
        .and_then(|m| extract_str_expr(m, env))
        .is_some_and(|m| m.contains('w'));
    (true, is_trunc, lit_target)
}

fn target_trunc_risk(
    lit_target: Option<&str>,
    oracle: Option<&dyn TruncationOracle>,
    cwd: Option<&Path>,
    allow_dynamic: bool,
) -> Option<String> {
    if let Some(lit) = lit_target {
        if let Some(o) = oracle {
            o.truncation_risk(lit, cwd)
        } else {
            Some(format!("file '{lit}'"))
        }
    } else if allow_dynamic {
        Some("target path".to_string())
    } else {
        None
    }
}

fn extract_static_cmd(call: &ast::ExprCall, leaf: &str) -> Option<String> {
    if call.args.is_empty() {
        return None;
    }
    if leaf.starts_with("spawn") && call.args.len() >= 2 {
        let mode_is_str = matches!(
            &call.args[0],
            Expr::Constant(c) if matches!(c.value, Constant::Str(_))
        );
        if !mode_is_str
            && let Expr::Constant(c) = &call.args[1]
            && let Constant::Str(cmd0) = &c.value
        {
            let mut parts = vec![cmd0.clone()];
            if let Some(next) = call.args.get(2) {
                match next {
                    Expr::List(l) => {
                        let strs: Option<Vec<String>> = l
                            .elts
                            .iter()
                            .map(|e| match e {
                                Expr::Constant(ec) => match &ec.value {
                                    Constant::Str(s) => Some(s.clone()),
                                    _ => None,
                                },
                                _ => None,
                            })
                            .collect();
                        if let Some(s) = strs {
                            return Some(s.join(" "));
                        }
                    }
                    Expr::Tuple(t) => {
                        let strs: Option<Vec<String>> = t
                            .elts
                            .iter()
                            .map(|e| match e {
                                Expr::Constant(ec) => match &ec.value {
                                    Constant::Str(s) => Some(s.clone()),
                                    _ => None,
                                },
                                _ => None,
                            })
                            .collect();
                        if let Some(s) = strs {
                            return Some(s.join(" "));
                        }
                    }
                    _ => {
                        for extra in &call.args[2..] {
                            if let Expr::Constant(ec) = extra
                                && let Constant::Str(s) = &ec.value
                            {
                                parts.push(s.clone());
                            }
                        }
                    }
                }
            }
            return Some(parts.join(" "));
        }
    }

    if leaf == "create_subprocess_exec" || leaf.starts_with("exec") {
        let mut parts = Vec::new();
        for a in &call.args {
            if let Expr::Constant(c) = a
                && let Constant::Str(s) = &c.value
            {
                parts.push(s.clone());
            } else {
                break;
            }
        }
        if !parts.is_empty() {
            return Some(parts.join(" "));
        }
    }

    match &call.args[0] {
        Expr::Constant(c) => match &c.value {
            Constant::Str(s) => Some(s.clone()),
            _ => None,
        },
        Expr::List(l) => {
            let strs: Option<Vec<String>> = l
                .elts
                .iter()
                .map(|e| match e {
                    Expr::Constant(ec) => match &ec.value {
                        Constant::Str(s) => Some(s.clone()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            strs.map(|v| v.join(" "))
        }
        Expr::Tuple(t) => {
            let strs: Option<Vec<String>> = t
                .elts
                .iter()
                .map(|e| match e {
                    Expr::Constant(ec) => match &ec.value {
                        Constant::Str(s) => Some(s.clone()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            strs.map(|v| v.join(" "))
        }
        _ => None,
    }
}

fn collect_arg_names(args: &ast::Arguments) -> Vec<String> {
    let mut out = Vec::new();
    let push_arg = |a: &ast::ArgWithDefault, out: &mut Vec<String>| {
        out.push(a.def.arg.to_string());
    };
    for a in &args.posonlyargs {
        push_arg(a, &mut out);
    }
    for a in &args.args {
        push_arg(a, &mut out);
    }
    if let Some(va) = &args.vararg {
        out.push(va.arg.to_string());
    }
    for a in &args.kwonlyargs {
        push_arg(a, &mut out);
    }
    if let Some(kw) = &args.kwarg {
        out.push(kw.arg.to_string());
    }
    out
}

fn collect_target_names(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Name(n) => out.push(n.id.to_string()),
        Expr::Tuple(t) => {
            for e in &t.elts {
                collect_target_names(e, out);
            }
        }
        Expr::List(l) => {
            for e in &l.elts {
                collect_target_names(e, out);
            }
        }
        Expr::Starred(s) => collect_target_names(&s.value, out),
        _ => {}
    }
}

/// Inspect whether every load of `var_name` in `stmts` is strictly a blanking op
/// (`.close()`, `.flush()`, `.truncate()`, empty `.write("")`, or empty `.writelines([])`).
/// Returns `(only_blanked, saw_close_or_truncate)`.
fn var_only_blanked(var_name: &str, stmts: &[Stmt], env: &PyEnv) -> (bool, bool) {
    let mut saw_close = false;
    for stmt in stmts {
        let mut only_ok = true;
        let mut reassigned = false;
        let check_value_only = matches!(
            stmt,
            Stmt::Assign(a)
                if a.targets.iter().any(|t| matches!(t, Expr::Name(n) if n.id.as_str() == var_name))
        );
        if check_value_only {
            if let Stmt::Assign(a) = stmt {
                check_expr_loads(var_name, &a.value, env, &mut only_ok, &mut saw_close);
            }
            reassigned = true;
        } else {
            check_stmt_loads(
                var_name,
                stmt,
                env,
                &mut only_ok,
                &mut saw_close,
                &mut reassigned,
            );
        }
        if !only_ok {
            return (false, saw_close);
        }
        if reassigned {
            break;
        }
    }
    (true, saw_close)
}

fn check_expr_loads(
    var_name: &str,
    expr: &Expr,
    env: &PyEnv,
    only_ok: &mut bool,
    saw_close: &mut bool,
) {
    if !*only_ok {
        return;
    }
    match expr {
        Expr::Call(call) => {
            if let Expr::Attribute(attr) = call.func.as_ref()
                && let Expr::Name(n) = attr.value.as_ref()
                && n.id.as_str() == var_name
            {
                let m = attr.attr.as_str();
                let is_allowed_method = matches!(m, "close" | "truncate" | "flush")
                    || (m == "write" && is_empty_write_arg(call))
                    || (m == "writelines" && is_empty_writelines_call(call, env));
                if is_allowed_method {
                    if matches!(m, "close" | "truncate") {
                        *saw_close = true;
                    }
                    for a in &call.args {
                        check_expr_loads(var_name, a, env, only_ok, saw_close);
                    }
                    for kw in &call.keywords {
                        check_expr_loads(var_name, &kw.value, env, only_ok, saw_close);
                    }
                    return;
                }
                *only_ok = false;
                return;
            }
            check_expr_loads(var_name, &call.func, env, only_ok, saw_close);
            for a in &call.args {
                check_expr_loads(var_name, a, env, only_ok, saw_close);
            }
            for kw in &call.keywords {
                check_expr_loads(var_name, &kw.value, env, only_ok, saw_close);
            }
        }
        Expr::Name(n) if n.id.as_str() == var_name => {
            *only_ok = false;
        }
        Expr::Attribute(a) => check_expr_loads(var_name, &a.value, env, only_ok, saw_close),
        Expr::Subscript(s) => {
            check_expr_loads(var_name, &s.value, env, only_ok, saw_close);
            check_expr_loads(var_name, &s.slice, env, only_ok, saw_close);
        }
        Expr::BinOp(b) => {
            check_expr_loads(var_name, &b.left, env, only_ok, saw_close);
            check_expr_loads(var_name, &b.right, env, only_ok, saw_close);
        }
        Expr::UnaryOp(u) => check_expr_loads(var_name, &u.operand, env, only_ok, saw_close),
        Expr::BoolOp(b) => {
            for v in &b.values {
                check_expr_loads(var_name, v, env, only_ok, saw_close);
            }
        }
        Expr::Compare(c) => {
            check_expr_loads(var_name, &c.left, env, only_ok, saw_close);
            for comp in &c.comparators {
                check_expr_loads(var_name, comp, env, only_ok, saw_close);
            }
        }
        Expr::IfExp(ie) => {
            check_expr_loads(var_name, &ie.test, env, only_ok, saw_close);
            check_expr_loads(var_name, &ie.body, env, only_ok, saw_close);
            check_expr_loads(var_name, &ie.orelse, env, only_ok, saw_close);
        }
        Expr::List(l) => {
            for e in &l.elts {
                check_expr_loads(var_name, e, env, only_ok, saw_close);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                check_expr_loads(var_name, e, env, only_ok, saw_close);
            }
        }
        Expr::Set(s) => {
            for e in &s.elts {
                check_expr_loads(var_name, e, env, only_ok, saw_close);
            }
        }
        Expr::Dict(d) => {
            for k in d.keys.iter().flatten() {
                check_expr_loads(var_name, k, env, only_ok, saw_close);
            }
            for v in &d.values {
                check_expr_loads(var_name, v, env, only_ok, saw_close);
            }
        }
        Expr::Await(a) => check_expr_loads(var_name, &a.value, env, only_ok, saw_close),
        Expr::Yield(y) => {
            if let Some(v) = &y.value {
                check_expr_loads(var_name, v, env, only_ok, saw_close);
            }
        }
        Expr::YieldFrom(yf) => check_expr_loads(var_name, &yf.value, env, only_ok, saw_close),
        Expr::Starred(s) => check_expr_loads(var_name, &s.value, env, only_ok, saw_close),
        Expr::JoinedStr(js) => {
            for v in &js.values {
                check_expr_loads(var_name, v, env, only_ok, saw_close);
            }
        }
        Expr::FormattedValue(fv) => check_expr_loads(var_name, &fv.value, env, only_ok, saw_close),
        Expr::NamedExpr(ne) => check_expr_loads(var_name, &ne.value, env, only_ok, saw_close),
        Expr::Lambda(lam) => check_expr_loads(var_name, &lam.body, env, only_ok, saw_close),
        _ => {}
    }
}

fn check_stmt_loads(
    var_name: &str,
    stmt: &Stmt,
    env: &PyEnv,
    only_ok: &mut bool,
    saw_close: &mut bool,
    reassigned: &mut bool,
) {
    if !*only_ok {
        return;
    }
    match stmt {
        Stmt::Expr(e) => check_expr_loads(var_name, &e.value, env, only_ok, saw_close),
        Stmt::Assign(a) => {
            check_expr_loads(var_name, &a.value, env, only_ok, saw_close);
            let mut names = Vec::new();
            for t in &a.targets {
                collect_target_names(t, &mut names);
            }
            if names.iter().any(|n| n == var_name) {
                *reassigned = true;
            }
        }
        Stmt::AnnAssign(a) => {
            if let Some(v) = &a.value {
                check_expr_loads(var_name, v, env, only_ok, saw_close);
            }
            let mut names = Vec::new();
            collect_target_names(&a.target, &mut names);
            if names.iter().any(|n| n == var_name) {
                *reassigned = true;
            }
        }
        Stmt::Return(r) => {
            if let Some(v) = &r.value {
                check_expr_loads(var_name, v, env, only_ok, saw_close);
            }
        }
        Stmt::If(i) => {
            check_expr_loads(var_name, &i.test, env, only_ok, saw_close);
            for s in &i.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for s in &i.orelse {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::For(f) => {
            check_expr_loads(var_name, &f.iter, env, only_ok, saw_close);
            for s in &f.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for s in &f.orelse {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::AsyncFor(f) => {
            check_expr_loads(var_name, &f.iter, env, only_ok, saw_close);
            for s in &f.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for s in &f.orelse {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::While(w) => {
            check_expr_loads(var_name, &w.test, env, only_ok, saw_close);
            for s in &w.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for s in &w.orelse {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::With(w) => {
            for item in &w.items {
                check_expr_loads(var_name, &item.context_expr, env, only_ok, saw_close);
            }
            for s in &w.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::AsyncWith(w) => {
            for item in &w.items {
                check_expr_loads(var_name, &item.context_expr, env, only_ok, saw_close);
            }
            for s in &w.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::Try(t) => {
            for s in &t.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for h in &t.handlers {
                let ast::ExceptHandler::ExceptHandler(eh) = h;
                for s in &eh.body {
                    check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
                }
            }
            for s in &t.orelse {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for s in &t.finalbody {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::TryStar(t) => {
            for s in &t.body {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for h in &t.handlers {
                let ast::ExceptHandler::ExceptHandler(eh) = h;
                for s in &eh.body {
                    check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
                }
            }
            for s in &t.orelse {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
            for s in &t.finalbody {
                check_stmt_loads(var_name, s, env, only_ok, saw_close, reassigned);
            }
        }
        Stmt::Raise(r) => {
            if let Some(e) = &r.exc {
                check_expr_loads(var_name, e, env, only_ok, saw_close);
            }
        }
        Stmt::Assert(a) => {
            check_expr_loads(var_name, &a.test, env, only_ok, saw_close);
        }
        _ => {}
    }
}

struct Inspector<'a> {
    shell_checker: &'a mut dyn ShellChecker,
    trunc_oracle: Option<&'a dyn TruncationOracle>,
    cwd: Option<&'a Path>,
    source_label: &'a str,
    opts: PyInspectOpts,
    decision: Decision,
}

impl<'a> Inspector<'a> {
    fn raise(&mut self, d: Decision) {
        self.decision = std::mem::replace(&mut self.decision, Decision::Allow).stricter(d);
    }

    fn walk_stmts(&mut self, stmts: &[Stmt], env: &mut PyEnv, is_outer_scope: bool) {
        for (idx, stmt) in stmts.iter().enumerate() {
            match stmt {
                Stmt::Import(imp) => {
                    for alias in &imp.names {
                        let name = alias.name.to_string();
                        let local = alias
                            .asname
                            .as_ref()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| name.split('.').next().unwrap_or(&name).to_string());
                        env.clear_binding(&local);
                        env.mod_aliases.insert(local, name);
                    }
                }
                Stmt::ImportFrom(imp) => {
                    let mod_name = imp
                        .module
                        .as_ref()
                        .map(|m| m.to_string())
                        .unwrap_or_default();
                    for alias in &imp.names {
                        let aname = alias.name.to_string();
                        if aname == "*" {
                            if matches!(mod_name.as_str(), "os" | "posix" | "nt") {
                                for k in PY_OS_DELETE_ATTRS.iter() {
                                    env.delete_name_refs.insert((*k).to_string());
                                }
                                for k in PY_OS_EXEC_ATTRS.iter() {
                                    env.exec_name_refs.insert((*k).to_string());
                                }
                            } else if mod_name == "shutil" {
                                for k in PY_SHUTIL_DELETE.iter() {
                                    env.delete_name_refs.insert((*k).to_string());
                                }
                            }
                            continue;
                        }
                        let local = alias
                            .asname
                            .as_ref()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| aname.clone());
                        let full = if mod_name.is_empty() {
                            aname.clone()
                        } else {
                            format!("{mod_name}.{aname}")
                        };
                        env.clear_binding(&local);
                        env.name_aliases.insert(local.clone(), full.clone());
                        if (matches!(mod_name.as_str(), "os" | "posix" | "nt")
                            && PY_OS_DELETE_ATTRS.contains(aname.as_str()))
                            || (mod_name == "shutil" && PY_SHUTIL_DELETE.contains(aname.as_str()))
                        {
                            env.delete_name_refs.insert(local);
                            self.raise(deny_py(format!(
                                "Python imports {full} ({})",
                                self.source_label
                            )));
                        } else if (matches!(mod_name.as_str(), "os" | "posix")
                            && PY_OS_EXEC_ATTRS.contains(aname.as_str()))
                            || (mod_name == "subprocess"
                                && PY_SUBPROCESS_CALLS.contains(aname.as_str()))
                            || (mod_name == "asyncio" && PY_ASYNCIO_EXEC.contains(aname.as_str()))
                            || (mod_name == "pty" && aname == "spawn")
                        {
                            env.exec_name_refs.insert(local);
                        }
                    }
                }
                Stmt::FunctionDef(fd) => {
                    let mut child_env = env.clone();
                    for param in collect_arg_names(&fd.args) {
                        child_env.shadow_param(&param);
                    }
                    for d in &fd.decorator_list {
                        self.walk_expr(d, env);
                    }
                    self.walk_stmts(&fd.body, &mut child_env, true);
                }
                Stmt::AsyncFunctionDef(fd) => {
                    let mut child_env = env.clone();
                    for param in collect_arg_names(&fd.args) {
                        child_env.shadow_param(&param);
                    }
                    for d in &fd.decorator_list {
                        self.walk_expr(d, env);
                    }
                    self.walk_stmts(&fd.body, &mut child_env, true);
                }
                Stmt::ClassDef(cd) => {
                    for b in &cd.bases {
                        self.walk_expr(b, env);
                    }
                    let mut child_env = env.clone();
                    self.walk_stmts(&cd.body, &mut child_env, false);
                }
                Stmt::Expr(e) => {
                    if let Expr::Call(call) = e.value.as_ref() {
                        let (is_op, is_trunc, lit) = parse_open_call(call, env);
                        if is_op && is_trunc {
                            if let Some(risk) = target_trunc_risk(
                                lit.as_deref(),
                                self.trunc_oracle,
                                self.cwd,
                                self.opts.allow_dynamic_open_trunc,
                            ) {
                                self.raise(deny_py(format!(
                                    "Python bare open(..., 'w') blanks {risk} ({})",
                                    self.source_label
                                )));
                            }
                            continue;
                        }
                    }
                    self.walk_expr(&e.value, env);
                }
                Stmt::Assign(a) => {
                    // Track bare open(..., 'w') before evaluating RHS into env
                    if a.targets.len() == 1
                        && let Expr::Name(n) = &a.targets[0]
                    {
                        let var_name = n.id.to_string();
                        // Inspect RHS in current env first
                        self.walk_expr(&a.value, env);
                        // Compute new bindings before clearing old
                        let new_str = extract_str_expr(&a.value, env);
                        let new_path = extract_path_binding(&a.value, env);
                        let new_empty_iter = is_empty_iterable_expr(&a.value, env);
                        let new_open = if let Expr::Call(call) = a.value.as_ref() {
                            let (is_op, is_trunc, lit) = parse_open_call(call, env);
                            if is_op {
                                if is_trunc {
                                    let (only_blanked, saw_close) =
                                        var_only_blanked(&var_name, &stmts[idx + 1..], env);
                                    if only_blanked
                                        && (is_outer_scope || saw_close)
                                        && let Some(risk) = target_trunc_risk(
                                            lit.as_deref(),
                                            self.trunc_oracle,
                                            self.cwd,
                                            self.opts.allow_dynamic_open_trunc,
                                        )
                                    {
                                        self.raise(deny_py(format!(
                                            "Python open(..., 'w') without non-empty write blanks {risk} ({})",
                                            self.source_label
                                        )));
                                    }
                                }
                                Some(OpenHandle { target: lit })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        env.clear_binding(&var_name);
                        if let Some(s) = new_str {
                            env.str_vars.insert(var_name.clone(), s);
                        }
                        if let Some(pb) = new_path {
                            env.path_vars.insert(var_name.clone(), pb);
                        }
                        if let Some(oh) = new_open {
                            env.handle_vars.insert(var_name.clone(), oh);
                        }
                        if new_empty_iter {
                            env.empty_iter_vars.insert(var_name);
                        }
                    } else {
                        self.walk_expr(&a.value, env);
                        let mut names = Vec::new();
                        for t in &a.targets {
                            collect_target_names(t, &mut names);
                        }
                        for nm in names {
                            env.clear_binding(&nm);
                        }
                    }
                }
                Stmt::AnnAssign(a) => {
                    if let Some(v) = &a.value {
                        self.walk_expr(v, env);
                    }
                    let mut names = Vec::new();
                    collect_target_names(&a.target, &mut names);
                    if names.len() == 1
                        && let Some(v) = &a.value
                    {
                        let nm = names.remove(0);
                        let new_str = extract_str_expr(v, env);
                        let new_path = extract_path_binding(v, env);
                        let new_empty = is_empty_iterable_expr(v, env);
                        env.clear_binding(&nm);
                        if let Some(s) = new_str {
                            env.str_vars.insert(nm.clone(), s);
                        }
                        if let Some(pb) = new_path {
                            env.path_vars.insert(nm.clone(), pb);
                        }
                        if new_empty {
                            env.empty_iter_vars.insert(nm);
                        }
                    } else {
                        for nm in names {
                            env.clear_binding(&nm);
                        }
                    }
                }
                Stmt::AugAssign(a) => {
                    self.walk_expr(&a.value, env);
                    let mut names = Vec::new();
                    collect_target_names(&a.target, &mut names);
                    for nm in names {
                        env.clear_binding(&nm);
                    }
                }
                Stmt::With(w) => {
                    let mut child_env = env.clone();
                    for item in &w.items {
                        self.walk_expr(&item.context_expr, env);
                        if let Expr::Call(call) = &item.context_expr {
                            let (is_op, is_trunc, lit) = parse_open_call(call, env);
                            if is_op {
                                let blanked = match &item.optional_vars {
                                    None => true,
                                    Some(v) => {
                                        if let Expr::Name(n) = v.as_ref() {
                                            let nm = n.id.to_string();
                                            child_env.clear_binding(&nm);
                                            child_env.handle_vars.insert(
                                                nm.clone(),
                                                OpenHandle {
                                                    target: lit.clone(),
                                                },
                                            );
                                            var_only_blanked(&nm, &w.body, &child_env).0
                                        } else {
                                            false
                                        }
                                    }
                                };
                                if is_trunc
                                    && blanked
                                    && let Some(risk) = target_trunc_risk(
                                        lit.as_deref(),
                                        self.trunc_oracle,
                                        self.cwd,
                                        self.opts.allow_dynamic_open_trunc,
                                    )
                                {
                                    self.raise(deny_py(format!(
                                        "Python 'with open(..., w)' blanks {risk} ({})",
                                        self.source_label
                                    )));
                                }
                            }
                        } else if let Some(v) = &item.optional_vars {
                            let mut names = Vec::new();
                            collect_target_names(v, &mut names);
                            for nm in names {
                                child_env.clear_binding(&nm);
                            }
                        }
                    }
                    self.walk_stmts(&w.body, &mut child_env, false);
                }
                Stmt::AsyncWith(w) => {
                    let mut child_env = env.clone();
                    for item in &w.items {
                        self.walk_expr(&item.context_expr, env);
                        if let Some(v) = &item.optional_vars {
                            let mut names = Vec::new();
                            collect_target_names(v, &mut names);
                            for nm in names {
                                child_env.clear_binding(&nm);
                            }
                        }
                    }
                    self.walk_stmts(&w.body, &mut child_env, false);
                }
                Stmt::If(i) => {
                    self.walk_expr(&i.test, env);
                    let mut b_env = env.clone();
                    self.walk_stmts(&i.body, &mut b_env, false);
                    let mut e_env = env.clone();
                    self.walk_stmts(&i.orelse, &mut e_env, false);
                }
                Stmt::For(f) => {
                    self.walk_expr(&f.iter, env);
                    let mut b_env = env.clone();
                    let mut names = Vec::new();
                    collect_target_names(&f.target, &mut names);
                    for nm in names {
                        b_env.shadow_param(&nm);
                    }
                    self.walk_stmts(&f.body, &mut b_env, false);
                    let mut e_env = env.clone();
                    self.walk_stmts(&f.orelse, &mut e_env, false);
                }
                Stmt::AsyncFor(f) => {
                    self.walk_expr(&f.iter, env);
                    let mut b_env = env.clone();
                    let mut names = Vec::new();
                    collect_target_names(&f.target, &mut names);
                    for nm in names {
                        b_env.shadow_param(&nm);
                    }
                    self.walk_stmts(&f.body, &mut b_env, false);
                    let mut e_env = env.clone();
                    self.walk_stmts(&f.orelse, &mut e_env, false);
                }
                Stmt::While(w) => {
                    self.walk_expr(&w.test, env);
                    let mut b_env = env.clone();
                    self.walk_stmts(&w.body, &mut b_env, false);
                    let mut e_env = env.clone();
                    self.walk_stmts(&w.orelse, &mut e_env, false);
                }
                Stmt::Try(t) => {
                    let mut b_env = env.clone();
                    self.walk_stmts(&t.body, &mut b_env, false);
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        let mut h_env = env.clone();
                        if let Some(nm) = &eh.name {
                            h_env.shadow_param(nm.as_str());
                        }
                        self.walk_stmts(&eh.body, &mut h_env, false);
                    }
                    let mut o_env = env.clone();
                    self.walk_stmts(&t.orelse, &mut o_env, false);
                    let mut f_env = env.clone();
                    self.walk_stmts(&t.finalbody, &mut f_env, false);
                }
                Stmt::TryStar(t) => {
                    let mut b_env = env.clone();
                    self.walk_stmts(&t.body, &mut b_env, false);
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        let mut h_env = env.clone();
                        if let Some(nm) = &eh.name {
                            h_env.shadow_param(nm.as_str());
                        }
                        self.walk_stmts(&eh.body, &mut h_env, false);
                    }
                    let mut o_env = env.clone();
                    self.walk_stmts(&t.orelse, &mut o_env, false);
                    let mut f_env = env.clone();
                    self.walk_stmts(&t.finalbody, &mut f_env, false);
                }
                Stmt::Return(r) => {
                    if let Some(v) = &r.value {
                        self.walk_expr(v, env);
                    }
                }
                Stmt::Raise(r) => {
                    if let Some(e) = &r.exc {
                        self.walk_expr(e, env);
                    }
                }
                Stmt::Assert(a) => {
                    self.walk_expr(&a.test, env);
                }
                Stmt::Delete(d) => {
                    for t in &d.targets {
                        self.walk_expr(t, env);
                    }
                }
                Stmt::Match(m) => {
                    self.walk_expr(&m.subject, env);
                    for case in &m.cases {
                        let mut c_env = env.clone();
                        self.walk_stmts(&case.body, &mut c_env, false);
                    }
                }
                Stmt::TypeAlias(_)
                | Stmt::Global(_)
                | Stmt::Nonlocal(_)
                | Stmt::Pass(_)
                | Stmt::Break(_)
                | Stmt::Continue(_) => {}
            }
        }
    }

    fn walk_expr(&mut self, expr: &Expr, env: &PyEnv) {
        match expr {
            Expr::Call(call) => {
                self.check_call(call, env);
                self.walk_expr(&call.func, env);
                for a in &call.args {
                    self.walk_expr(a, env);
                }
                for kw in &call.keywords {
                    self.walk_expr(&kw.value, env);
                }
            }
            Expr::Attribute(attr) => {
                let m = attr.attr.as_str();
                if PY_METHOD_DELETE.contains(m) {
                    self.raise(deny_py(format!(
                        "Python .{m} deletes local file ({})",
                        self.source_label
                    )));
                    return;
                }
                if let Expr::Subscript(sub) = attr.value.as_ref() {
                    let sub_t = dotted_name(&sub.value).unwrap_or_default();
                    if (sub_t == "sys.modules" || sub_t.ends_with(".modules"))
                        && (PY_OS_DELETE_ATTRS.contains(m)
                            || PY_SHUTIL_DELETE.contains(m)
                            || PY_METHOD_DELETE.contains(m))
                    {
                        self.raise(deny_py(format!(
                            "Python sys.modules.{m} deletes/truncates local file ({})",
                            self.source_label
                        )));
                        return;
                    }
                }
                if let Expr::Call(inner_call) = attr.value.as_ref() {
                    let ct = dotted_name(&inner_call.func).unwrap_or_default();
                    if (ct == "sys.modules.get" || ct.ends_with(".modules.get"))
                        && (PY_OS_DELETE_ATTRS.contains(m)
                            || PY_SHUTIL_DELETE.contains(m)
                            || PY_METHOD_DELETE.contains(m))
                    {
                        self.raise(deny_py(format!(
                            "Python sys.modules.get().{m} deletes/truncates local file ({})",
                            self.source_label
                        )));
                        return;
                    }
                }
                if let Some(d) = dotted_name(expr) {
                    let resolved = env.resolve_ref(&d);
                    let parts: Vec<&str> = resolved.split('.').collect();
                    if parts.len() >= 2 {
                        let parent = parts[parts.len() - 2];
                        let leaf = parts[parts.len() - 1];
                        if (matches!(parent, "os" | "posix" | "nt")
                            && PY_OS_DELETE_ATTRS.contains(leaf))
                            || (parent == "shutil" && PY_SHUTIL_DELETE.contains(leaf))
                            || (parent == "ctypes" && PY_CTYPES_DELETE.contains(leaf))
                            || (parent == "Path" && PY_METHOD_DELETE.contains(leaf))
                        {
                            self.raise(deny_py(format!(
                                "Python references {resolved} ({})",
                                self.source_label
                            )));
                        }
                    }
                }
                self.walk_expr(&attr.value, env);
            }
            Expr::Name(n) => {
                if env.delete_name_refs.contains(n.id.as_str()) {
                    self.raise(deny_py(format!(
                        "Python references delete alias '{}' ({})",
                        n.id, self.source_label
                    )));
                }
            }
            Expr::Lambda(lam) => {
                let mut child_env = env.clone();
                for p in collect_arg_names(&lam.args) {
                    child_env.shadow_param(&p);
                }
                self.walk_expr(&lam.body, &child_env);
            }
            Expr::Subscript(s) => {
                self.walk_expr(&s.value, env);
                self.walk_expr(&s.slice, env);
            }
            Expr::BinOp(b) => {
                self.walk_expr(&b.left, env);
                self.walk_expr(&b.right, env);
            }
            Expr::UnaryOp(u) => self.walk_expr(&u.operand, env),
            Expr::BoolOp(b) => {
                for v in &b.values {
                    self.walk_expr(v, env);
                }
            }
            Expr::Compare(c) => {
                self.walk_expr(&c.left, env);
                for comp in &c.comparators {
                    self.walk_expr(comp, env);
                }
            }
            Expr::IfExp(ie) => {
                self.walk_expr(&ie.test, env);
                self.walk_expr(&ie.body, env);
                self.walk_expr(&ie.orelse, env);
            }
            Expr::List(l) => {
                for e in &l.elts {
                    self.walk_expr(e, env);
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.walk_expr(e, env);
                }
            }
            Expr::Set(s) => {
                for e in &s.elts {
                    self.walk_expr(e, env);
                }
            }
            Expr::Dict(d) => {
                for k in d.keys.iter().flatten() {
                    self.walk_expr(k, env);
                }
                for v in &d.values {
                    self.walk_expr(v, env);
                }
            }
            Expr::ListComp(lc) => {
                let mut c_env = env.clone();
                for g in &lc.generators {
                    self.walk_expr(&g.iter, &c_env);
                    let mut names = Vec::new();
                    collect_target_names(&g.target, &mut names);
                    for nm in names {
                        c_env.shadow_param(&nm);
                    }
                    for i in &g.ifs {
                        self.walk_expr(i, &c_env);
                    }
                }
                self.walk_expr(&lc.elt, &c_env);
            }
            Expr::SetComp(sc) => {
                let mut c_env = env.clone();
                for g in &sc.generators {
                    self.walk_expr(&g.iter, &c_env);
                    let mut names = Vec::new();
                    collect_target_names(&g.target, &mut names);
                    for nm in names {
                        c_env.shadow_param(&nm);
                    }
                }
                self.walk_expr(&sc.elt, &c_env);
            }
            Expr::GeneratorExp(ge) => {
                let mut c_env = env.clone();
                for g in &ge.generators {
                    self.walk_expr(&g.iter, &c_env);
                    let mut names = Vec::new();
                    collect_target_names(&g.target, &mut names);
                    for nm in names {
                        c_env.shadow_param(&nm);
                    }
                }
                self.walk_expr(&ge.elt, &c_env);
            }
            Expr::DictComp(dc) => {
                let mut c_env = env.clone();
                for g in &dc.generators {
                    self.walk_expr(&g.iter, &c_env);
                    let mut names = Vec::new();
                    collect_target_names(&g.target, &mut names);
                    for nm in names {
                        c_env.shadow_param(&nm);
                    }
                }
                self.walk_expr(&dc.key, &c_env);
                self.walk_expr(&dc.value, &c_env);
            }
            Expr::Await(a) => self.walk_expr(&a.value, env),
            Expr::Yield(y) => {
                if let Some(v) = &y.value {
                    self.walk_expr(v, env);
                }
            }
            Expr::YieldFrom(yf) => self.walk_expr(&yf.value, env),
            Expr::Starred(s) => self.walk_expr(&s.value, env),
            Expr::JoinedStr(js) => {
                for v in &js.values {
                    self.walk_expr(v, env);
                }
            }
            Expr::FormattedValue(fv) => self.walk_expr(&fv.value, env),
            Expr::NamedExpr(ne) => self.walk_expr(&ne.value, env),
            Expr::Slice(s) => {
                if let Some(l) = &s.lower {
                    self.walk_expr(l, env);
                }
                if let Some(u) = &s.upper {
                    self.walk_expr(u, env);
                }
                if let Some(st) = &s.step {
                    self.walk_expr(st, env);
                }
            }
            Expr::Constant(_) => {}
        }
    }

    fn check_call(&mut self, call: &ast::ExprCall, env: &PyEnv) {
        let fn_expr = call.func.as_ref();

        // Check A: chained open(p, 'w').close() / .write('') / .writelines([]) / open(p, ...).truncate(...)
        if let Expr::Attribute(attr) = fn_expr
            && let Expr::Call(inner_call) = attr.value.as_ref()
        {
            let (is_op, is_trunc, lit) = parse_open_call(inner_call, env);
            if is_op {
                let m = attr.attr.as_str();
                if m == "truncate" {
                    if let Some(risk) =
                        target_trunc_risk(lit.as_deref(), self.trunc_oracle, self.cwd, true)
                    {
                        self.raise(deny_py(format!(
                            "Python open().truncate() truncates {risk} ({})",
                            self.source_label
                        )));
                    }
                    return;
                }
                if is_trunc
                    && (m == "close"
                        || (m == "write" && is_empty_write_arg(call))
                        || (m == "writelines" && is_empty_writelines_call(call, env)))
                {
                    if let Some(risk) = target_trunc_risk(
                        lit.as_deref(),
                        self.trunc_oracle,
                        self.cwd,
                        self.opts.allow_dynamic_open_trunc,
                    ) {
                        self.raise(deny_py(format!(
                            "Python open(..., 'w').{m}() blanks {risk} ({})",
                            self.source_label
                        )));
                    }
                    return;
                }
            }
        }

        // Check E: scoped file_handle.truncate(...)
        if let Expr::Attribute(attr) = fn_expr
            && attr.attr.as_str() == "truncate"
            && let Expr::Name(n) = attr.value.as_ref()
            && let Some(handle) = env.handle_vars.get(n.id.as_str())
        {
            if let Some(risk) =
                target_trunc_risk(handle.target.as_deref(), self.trunc_oracle, self.cwd, true)
            {
                self.raise(deny_py(format!(
                    "Python {}.truncate() truncates {risk} ({})",
                    n.id, self.source_label
                )));
            }
            return;
        }

        // Check F: Path(...).write_text("") / p2.write_bytes(b"") with unified allow_dynamic_open_trunc
        if let Expr::Attribute(attr) = fn_expr
            && matches!(attr.attr.as_str(), "write_text" | "write_bytes")
            && is_empty_write_arg(call)
            && let Some(binding) = extract_path_binding(&attr.value, env)
        {
            let lit = match &binding {
                PathBinding::Literal(s) => Some(s.as_str()),
                PathBinding::Dynamic => None,
            };
            if let Some(risk) = target_trunc_risk(
                lit,
                self.trunc_oracle,
                self.cwd,
                self.opts.allow_dynamic_open_trunc,
            ) {
                self.raise(deny_py(format!(
                    "Python Path.{}() blanks {risk} ({})",
                    attr.attr, self.source_label
                )));
            }
            return;
        }

        // Direct dotted os/posix/nt/shutil/ctypes/exec/subprocess checks
        if let Some(d) = dotted_name(fn_expr) {
            let resolved = env.resolve_ref(&d);
            let parts: Vec<&str> = resolved.split('.').collect();
            let leaf = parts.last().copied().unwrap_or("");
            let parent = if parts.len() >= 2 {
                parts[parts.len() - 2]
            } else {
                ""
            };

            if matches!(parent, "os" | "posix" | "nt") && PY_OS_DELETE_ATTRS.contains(leaf) {
                self.raise(deny_py(format!(
                    "Python {resolved}() deletes/truncates local file ({})",
                    self.source_label
                )));
                return;
            }
            if parent == "shutil" && PY_SHUTIL_DELETE.contains(leaf) {
                self.raise(deny_py(format!(
                    "Python {resolved}() deletes local directory ({})",
                    self.source_label
                )));
                return;
            }
            if (resolved.contains("ctypes")
                || (parts.len() >= 2 && resolved.to_ascii_lowercase().contains("cdll")))
                && PY_CTYPES_DELETE.contains(leaf)
            {
                self.raise(deny_py(format!(
                    "Python ctypes {resolved}() ({})",
                    self.source_label
                )));
                return;
            }

            let is_exec = (matches!(parent, "os" | "posix") && PY_OS_EXEC_ATTRS.contains(leaf))
                || (parent == "subprocess" && PY_SUBPROCESS_CALLS.contains(leaf))
                || (parent == "asyncio" && PY_ASYNCIO_EXEC.contains(leaf))
                || (parent == "pty" && leaf == "spawn")
                || (parts.len() == 1 && env.exec_name_refs.contains(parts[0]));
            if is_exec {
                if let Some(cmd_str) = extract_static_cmd(call, leaf) {
                    let sub = self.shell_checker.check_shell(&cmd_str, self.cwd, 1);
                    self.raise(promote_shell_decision(sub));
                }
                return;
            }
        }

        if let Expr::Attribute(attr) = fn_expr {
            let m = attr.attr.as_str();
            if PY_METHOD_DELETE.contains(m) {
                self.raise(deny_py(format!(
                    "Python .{m}() deletes local file ({})",
                    self.source_label
                )));
            } else if PY_CTYPES_DELETE.contains(m) {
                let chain = dotted_name(&attr.value).unwrap_or_default();
                let res_chain = env.resolve_ref(&chain).to_ascii_lowercase();
                if res_chain.contains("ctypes")
                    || chain.to_ascii_lowercase().contains("cdll")
                    || chain.to_ascii_lowercase().contains("libc")
                {
                    self.raise(deny_py(format!(
                        "Python ctypes .{m}() ({})",
                        self.source_label
                    )));
                } else if let Expr::Call(inner) = attr.value.as_ref() {
                    let idot = dotted_name(&inner.func).unwrap_or_default();
                    if env
                        .resolve_ref(&idot)
                        .to_ascii_lowercase()
                        .contains("ctypes")
                    {
                        self.raise(deny_py(format!(
                            "Python ctypes {m}() ({})",
                            self.source_label
                        )));
                    }
                }
            }
        } else if let Expr::Name(n) = fn_expr
            && env.delete_name_refs.contains(n.id.as_str())
        {
            self.raise(deny_py(format!(
                "Python aliased delete call {}() ({})",
                n.id, self.source_label
            )));
        }
    }
}

/// Inspect Python source code using `rustpython-parser 0.4.0` true AST.
pub fn inspect_python(
    code: &str,
    shell_checker: &mut dyn ShellChecker,
    trunc_oracle: Option<&dyn TruncationOracle>,
    cwd: Option<&Path>,
    source_label: &str,
    opts: PyInspectOpts,
) -> Decision {
    let parsed = match parse(code, Mode::Module, source_label) {
        Ok(ast::Mod::Module(m)) => m,
        Ok(_) => return Decision::Allow,
        Err(_) => {
            if opts.allow_syntax_fallback && has_py_fallback_token(code) {
                return Decision::ForceAsk(format!(
                    "[DG-PY-DEL] unparseable Python with delete/truncate tokens ({source_label}) | Safe alternative: {PY_SAFE_ALT}"
                ));
            }
            return Decision::Allow;
        }
    };

    let mut env = PyEnv::default();
    let mut insp = Inspector {
        shell_checker,
        trunc_oracle,
        cwd,
        source_label,
        opts,
        decision: Decision::Allow,
    };
    insp.walk_stmts(&parsed.body, &mut env, true);
    insp.decision
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockShell;
    impl ShellChecker for MockShell {
        fn check_shell(&mut self, cmd: &str, _cwd: Option<&Path>, _depth: usize) -> Decision {
            if cmd.starts_with("rm ") || cmd.contains(" rm ") {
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

    struct MockOracle;
    impl TruncationOracle for MockOracle {
        fn truncation_risk(&self, raw_target: &str, _cwd: Option<&Path>) -> Option<String> {
            if raw_target.contains("nonempty") || raw_target.contains("dir/a.txt") {
                Some(format!("existing non-empty file '{raw_target}' (42 bytes)"))
            } else {
                None
            }
        }
    }

    fn check_inline(code: &str) -> Decision {
        let mut sc = MockShell;
        let oracle = MockOracle;
        inspect_python(
            code,
            &mut sc,
            Some(&oracle),
            None,
            "python3 -c",
            PyInspectOpts {
                allow_syntax_fallback: true,
                allow_dynamic_open_trunc: true,
            },
        )
    }

    fn check_file(code: &str) -> Decision {
        let mut sc = MockShell;
        let oracle = MockOracle;
        inspect_python(
            code,
            &mut sc,
            Some(&oracle),
            None,
            "script.py",
            PyInspectOpts {
                allow_syntax_fallback: true,
                allow_dynamic_open_trunc: false,
            },
        )
    }

    #[test]
    fn pep695_pep701_and_core_deletes() {
        assert!(check_inline("type Alias[T] = list[T]\nx = f\"a {'b'}\"\n").is_allow());
        assert!(check_inline("import os; os.remove('f')").is_deny());
        assert!(check_inline("import os as o; o.unlink('f')").is_deny());
        assert!(check_inline("from os import rmdir as rd; rd('d')").is_deny());
        assert!(check_inline("import shutil; shutil.rmtree('d')").is_deny());
        assert!(check_inline("from pathlib import Path; Path('f').unlink()").is_deny());
        assert!(check_inline("import subprocess; subprocess.run(['rm', '-f', 'x'])").is_deny());
        assert!(check_inline("import sys; sys.modules['os'].remove('x')").is_deny());
        assert!(check_inline("import ctypes; ctypes.CDLL('libc.dylib').unlink(b'x')").is_deny());
        // Syntax fallback -> ForceAsk when enabled
        assert!(check_inline("def broken(: os.remove('a')").is_force_ask());
    }

    #[test]
    fn scoped_env_prevents_cross_function_pollution() {
        let code = r#"
def a():
    f = open("nonempty.txt", "r")
    return f.read()

def b(f):
    f.truncate(10)

def c():
    f = CustomObj()
    f.truncate(10)
"#;
        assert!(
            check_inline(code).is_allow(),
            "cross-function f must not pollute b/c"
        );
    }

    #[test]
    fn path_variable_tracking_and_empty_writelines() {
        assert!(
            check_inline(
                "from pathlib import Path\np2 = Path('nonempty.txt')\np2.open('w').close()"
            )
            .is_deny()
        );
        assert!(
            check_inline("from pathlib import Path\np2 = Path('dir', 'a.txt')\np2.write_text('')")
                .is_deny()
        );
        assert!(
            check_inline("from pathlib import Path\np = Path('dir') / 'a.txt'\np.write_bytes(b'')")
                .is_deny()
        );
        assert!(check_inline("from pathlib import Path\np = Path('dir').joinpath('a.txt')\nwith p.open('w'): pass").is_deny());
        assert!(
            check_inline("f = open('nonempty.txt', 'w'); f.writelines([]); f.close()").is_deny()
        );
        assert!(check_inline("open('nonempty.txt', 'w').writelines(['', '  \\n'])").is_deny());
        assert!(
            check_inline(
                "lines = []; f = open('nonempty.txt', 'w'); f.writelines(lines); f.close()"
            )
            .is_deny()
        );
        assert!(
            check_inline("f = open('nonempty.txt', 'w'); f.writelines(range(0)); f.close()")
                .is_deny()
        );
        assert!(
            check_inline("f = open('nonempty.txt', 'w'); f.writelines(iter([])); f.close()")
                .is_deny()
        );
        // Dynamic Path write_text('') in inline vs file script
        assert!(
            check_inline(
                "import sys\nfrom pathlib import Path\np2 = Path(sys.argv[1])\np2.write_text('')"
            )
            .is_deny()
        );
        assert!(
            check_file("from pathlib import Path\ndef s(x): Path(x).write_text('')").is_allow()
        );
    }

    #[test]
    fn zero_false_positives_on_valid_writes() {
        assert!(
            check_inline(
                "import json\nf = open('nonempty.txt', 'w')\njson.dump({'a': 1}, f)\nf.close()"
            )
            .is_allow()
        );
        assert!(
            check_inline("with open('nonempty.txt', 'w') as f:\n    print('ok', file=f)")
                .is_allow()
        );
        assert!(check_inline("open('nonempty.txt', 'w').write('hello')").is_allow());
        assert!(check_inline("open('missing.txt', 'w').close()").is_allow());
        assert!(check_inline("open('empty.txt', 'w').close()").is_allow());
        assert!(check_inline("obj.truncate(10)").is_allow());
        assert!(
            check_inline("from pathlib import Path\nPath('nonempty.txt').write_text('ok')")
                .is_allow()
        );
        assert!(
            check_inline("f = open('nonempty.txt', 'w'); f.writelines(['hello']); f.close()")
                .is_allow()
        );
    }
}
