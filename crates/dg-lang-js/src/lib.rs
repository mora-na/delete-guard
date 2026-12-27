//! True JS/TS/JSX/TSX AST inspector using `oxc_parser =0.158.0` (no `regular_expression`).
//!
//! Features:
//! - Immune to regex literals (`/foo'bar/`), comments, plain strings, and `{ remove: true }` object literals
//! - Supports `execFileSync("rm", ["-rf", "a"])` array args and ``Bun.$`rm -rf a` `` tagged templates
//! - Zero-false-positive JS/TS implicit truncation (`fs.writeFileSync(p, "")`, `fs.openSync(p, "w")`)

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::path::Path;

use dg_core::{Decision, RuleCode, ShellChecker, TruncationOracle};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Declaration, Expression, ImportDeclarationSpecifier,
    MemberExpression, ObjectPropertyKind, PropertyKey, Statement, VariableDeclarator,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use phf::phf_set;

const JS_SAFE_ALT: &str = r#"execFileSync("safe-trash", ["--", path])"#;

static FS_MODULES: phf::Set<&'static str> = phf_set! {
    "fs", "node:fs", "fs/promises", "node:fs/promises", "fs-extra",
};
static CP_MODULES: phf::Set<&'static str> = phf_set! {
    "child_process", "node:child_process",
};
static FS_DELETE_OPS: phf::Set<&'static str> = phf_set! {
    "rm", "rmSync", "unlink", "unlinkSync", "rmdir", "rmdirSync",
    "remove", "removeSync", "emptyDir", "emptyDirSync",
    "truncate", "truncateSync", "ftruncate", "ftruncateSync",
};
static UNCOND_DELETE_CALLS: phf::Set<&'static str> = phf_set! {
    "rmSync", "unlinkSync", "rmdirSync", "rimraf", "rimrafSync",
    "removeSync", "emptyDir", "emptyDirSync", "truncateSync", "ftruncateSync",
};
static DENO_DELETE_OPS: phf::Set<&'static str> = phf_set! {
    "remove", "removeSync", "truncate", "truncateSync",
};
static CP_EXEC_OPS: phf::Set<&'static str> = phf_set! {
    "execSync", "exec", "spawn", "spawnSync", "execFile", "execFileSync", "fork",
};
static FS_WRITE_OPS: phf::Set<&'static str> = phf_set! {
    "writeFileSync", "writeFile",
};
static FS_OPEN_OPS: phf::Set<&'static str> = phf_set! {
    "openSync",
};

#[derive(Debug, Clone, Copy, Default)]
pub struct JsInspectOpts {
    pub allow_dynamic_trunc: bool,
}

#[derive(Default, Clone)]
struct JsEnv {
    fs_aliases: HashSet<String>,
    fs_delete_bindings: HashSet<String>,
    fs_write_bindings: HashSet<String>,
    fs_open_bindings: HashSet<String>,
    fs_close_bindings: HashSet<String>,
    cp_aliases: HashSet<String>,
    cp_exec_bindings: HashSet<String>,
    rimraf_bindings: HashSet<String>,
    str_vars: HashMap<String, String>,
    open_fd_vars: HashMap<String, Option<String>>,
    fd_written: HashSet<String>,
    fd_closed: HashSet<String>,
    fd_escaped: HashSet<String>,
}

impl JsEnv {
    fn with_defaults() -> Self {
        let mut env = Self::default();
        for a in ["fs", "fse", "fsPromises", "fsExtra"] {
            env.fs_aliases.insert(a.to_string());
        }
        env
    }
}

fn deny_js(msg: impl Into<String>) -> Decision {
    Decision::Deny {
        code: RuleCode::JsDel,
        message: msg.into(),
        safe_alt: JS_SAFE_ALT.to_string(),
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
                JS_SAFE_ALT.to_string()
            } else {
                safe_alt
            },
        },
    }
}

fn unwrap_expr<'a>(mut e: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        match e {
            Expression::ParenthesizedExpression(p) => e = &p.expression,
            Expression::TSAsExpression(t) => e = &t.expression,
            Expression::TSSatisfiesExpression(t) => e = &t.expression,
            Expression::TSNonNullExpression(t) => e = &t.expression,
            Expression::ChainExpression(_) => return e,
            _ => return e,
        }
    }
}

fn extract_static_str(e: &Expression<'_>, env: &JsEnv) -> Option<String> {
    let e = unwrap_expr(e);
    match e {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first().and_then(|q| {
                q.value
                    .cooked
                    .as_ref()
                    .and_then(|c| c.as_str().map(str::to_string))
                    .or_else(|| Some(q.value.raw.to_string()))
            })
        }
        Expression::Identifier(id) => env.str_vars.get(id.name.as_str()).cloned(),
        Expression::BinaryExpression(b)
            if matches!(b.operator, oxc_ast::ast::BinaryOperator::Addition) =>
        {
            let l = extract_static_str(&b.left, env)?;
            let r = extract_static_str(&b.right, env)?;
            Some(format!("{l}{r}"))
        }
        _ => None,
    }
}

fn is_empty_js_content(e: &Expression<'_>, env: &JsEnv) -> bool {
    let e = unwrap_expr(e);
    if let Some(s) = extract_static_str(e, env) {
        return s.trim().is_empty();
    }
    if let Expression::CallExpression(call) = e {
        // Buffer.alloc(0) or Buffer.from("")
        if let Some((obj, prop)) = static_member_parts(&call.callee)
            && obj == "Buffer"
        {
            if prop == "alloc"
                && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && matches!(unwrap_expr(arg0), Expression::NumericLiteral(n) if n.value == 0.0)
            {
                return true;
            }
            if prop == "from"
                && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(s) = extract_static_str(arg0, env)
            {
                return s.is_empty();
            }
        }
    }
    false
}

fn is_fs_module_expr(e: &Expression<'_>) -> bool {
    let e = unwrap_expr(e);
    match e {
        Expression::AwaitExpression(a) => is_fs_module_expr(&a.argument),
        Expression::CallExpression(call) => {
            let is_req = matches!(unwrap_expr(&call.callee), Expression::Identifier(id) if id.name == "require");
            if is_req
                && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Expression::StringLiteral(s) = unwrap_expr(arg0)
            {
                return s.value.as_str().is_some_and(|v| FS_MODULES.contains(v));
            }
            false
        }
        Expression::ImportExpression(imp) => {
            matches!(unwrap_expr(&imp.source), Expression::StringLiteral(s) if s.value.as_str().is_some_and(|v| FS_MODULES.contains(v)))
        }
        _ => false,
    }
}

fn is_cp_module_expr(e: &Expression<'_>) -> bool {
    let e = unwrap_expr(e);
    match e {
        Expression::AwaitExpression(a) => is_cp_module_expr(&a.argument),
        Expression::CallExpression(call) => {
            let is_req = matches!(unwrap_expr(&call.callee), Expression::Identifier(id) if id.name == "require");
            if is_req
                && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Expression::StringLiteral(s) = unwrap_expr(arg0)
            {
                return s.value.as_str().is_some_and(|v| CP_MODULES.contains(v));
            }
            false
        }
        Expression::ImportExpression(imp) => {
            matches!(unwrap_expr(&imp.source), Expression::StringLiteral(s) if s.value.as_str().is_some_and(|v| CP_MODULES.contains(v)))
        }
        _ => false,
    }
}

fn is_rimraf_module_expr(e: &Expression<'_>) -> bool {
    let e = unwrap_expr(e);
    match e {
        Expression::CallExpression(call) => {
            matches!(unwrap_expr(&call.callee), Expression::Identifier(id) if id.name == "require")
                && call
                    .arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .is_some_and(|a| matches!(unwrap_expr(a), Expression::StringLiteral(s) if s.value == "rimraf"))
        }
        _ => false,
    }
}

fn is_fs_expr(e: &Expression<'_>, env: &JsEnv) -> bool {
    let e = unwrap_expr(e);
    match e {
        Expression::Identifier(id) => env.fs_aliases.contains(id.name.as_str()),
        Expression::ChainExpression(c) => match &c.expression {
            oxc_ast::ast::ChainElement::TSNonNullExpression(t) => is_fs_expr(&t.expression, env),
            oxc_ast::ast::ChainElement::StaticMemberExpression(s) => {
                is_fs_expr(&s.object, env) && s.property.name == "promises"
            }
            _ => false,
        },
        Expression::StaticMemberExpression(s) => {
            s.property.name == "promises" && is_fs_expr(&s.object, env)
        }
        _ => is_fs_module_expr(e),
    }
}

fn static_member_parts<'a>(e: &'a Expression<'a>) -> Option<(&'a str, &'a str)> {
    let e = unwrap_expr(e);
    match e {
        Expression::StaticMemberExpression(s) => {
            if let Expression::Identifier(id) = unwrap_expr(&s.object) {
                Some((id.name.as_str(), s.property.name.as_str()))
            } else {
                None
            }
        }
        Expression::ChainExpression(c) => {
            if let oxc_ast::ast::ChainElement::StaticMemberExpression(s) = &c.expression
                && let Expression::Identifier(id) = unwrap_expr(&s.object)
            {
                Some((id.name.as_str(), s.property.name.as_str()))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
        PropertyKey::StringLiteral(s) => s.value.as_str().map(str::to_string),
        _ => None,
    }
}

fn is_write_open_flags(flag: &str) -> bool {
    flag.contains('w') && !flag.contains('x')
}

struct JsInspector<'a> {
    shell_checker: &'a mut dyn ShellChecker,
    trunc_oracle: Option<&'a dyn TruncationOracle>,
    cwd: Option<&'a Path>,
    source_label: &'a str,
    opts: JsInspectOpts,
    env: JsEnv,
    decision: Decision,
}

impl<'a> JsInspector<'a> {
    fn raise(&mut self, d: Decision) {
        self.decision = std::mem::replace(&mut self.decision, Decision::Allow).stricter(d);
    }

    fn trunc_risk(&self, lit_target: Option<&str>) -> Option<String> {
        if let Some(lit) = lit_target {
            if let Some(o) = self.trunc_oracle {
                o.truncation_risk(lit, self.cwd)
            } else {
                Some(format!("file '{lit}'"))
            }
        } else if self.opts.allow_dynamic_trunc {
            Some("target path".to_string())
        } else {
            None
        }
    }

    fn record_import_decl(&mut self, decl: &oxc_ast::ast::ImportDeclaration<'_>) {
        let Some(src) = decl.source.value.as_str() else {
            return;
        };
        let is_fs = FS_MODULES.contains(src);
        let is_cp = CP_MODULES.contains(src);
        let is_rimraf = src == "rimraf";
        let Some(specs) = &decl.specifiers else {
            return;
        };
        for spec in specs {
            match spec {
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    let local = d.local.name.to_string();
                    if is_fs {
                        self.env.fs_aliases.insert(local);
                    } else if is_cp {
                        self.env.cp_aliases.insert(local);
                    } else if is_rimraf {
                        self.env.rimraf_bindings.insert(local);
                    }
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(n) => {
                    let local = n.local.name.to_string();
                    if is_fs {
                        self.env.fs_aliases.insert(local);
                    } else if is_cp {
                        self.env.cp_aliases.insert(local);
                    }
                }
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    let imported = s.imported.name().to_string();
                    let local = s.local.name.to_string();
                    if is_fs {
                        if FS_DELETE_OPS.contains(imported.as_str()) {
                            self.env.fs_delete_bindings.insert(local.clone());
                            self.raise(deny_js(format!(
                                "JS/TS imports fs.{imported} ({})",
                                self.source_label
                            )));
                        }
                        if FS_WRITE_OPS.contains(imported.as_str()) {
                            self.env.fs_write_bindings.insert(local.clone());
                        }
                        if FS_OPEN_OPS.contains(imported.as_str()) {
                            self.env.fs_open_bindings.insert(local.clone());
                        }
                        if imported == "closeSync" {
                            self.env.fs_close_bindings.insert(local.clone());
                        }
                        if imported == "promises" {
                            self.env.fs_aliases.insert(local);
                        }
                    } else if is_cp && CP_EXEC_OPS.contains(imported.as_str()) {
                        self.env.cp_exec_bindings.insert(local);
                    } else if is_rimraf && matches!(imported.as_str(), "rimraf" | "rimrafSync") {
                        self.env.rimraf_bindings.insert(local);
                    }
                }
            }
        }
    }

    fn record_var_declarator(&mut self, d: &VariableDeclarator<'_>) {
        let Some(init) = &d.init else {
            return;
        };
        let init_u = unwrap_expr(init);
        if let BindingPattern::BindingIdentifier(id) = &d.id {
            let name = id.name.to_string();
            if is_fs_module_expr(init_u) {
                self.env.fs_aliases.insert(name.clone());
            } else if is_cp_module_expr(init_u) {
                self.env.cp_aliases.insert(name.clone());
            } else if is_rimraf_module_expr(init_u) {
                self.env.rimraf_bindings.insert(name.clone());
            } else if let Expression::StaticMemberExpression(s) = init_u
                && is_fs_expr(&s.object, &self.env)
            {
                let prop = s.property.name.as_str();
                if prop == "promises" {
                    self.env.fs_aliases.insert(name.clone());
                } else if FS_DELETE_OPS.contains(prop) {
                    self.env.fs_delete_bindings.insert(name.clone());
                    self.raise(deny_js(format!(
                        "JS/TS aliases fs.{prop} ({})",
                        self.source_label
                    )));
                } else if FS_WRITE_OPS.contains(prop) {
                    self.env.fs_write_bindings.insert(name.clone());
                } else if FS_OPEN_OPS.contains(prop) {
                    self.env.fs_open_bindings.insert(name.clone());
                } else if prop == "closeSync" {
                    self.env.fs_close_bindings.insert(name.clone());
                }
            } else if let Some(s) = extract_static_str(init_u, &self.env) {
                self.env.str_vars.insert(name.clone(), s);
            } else if let Expression::CallExpression(call) = init_u
                && let Some(tgt) = self.is_open_sync_write_call(call)
            {
                self.env.open_fd_vars.insert(name.clone(), tgt);
            }
        } else if let BindingPattern::ObjectPattern(obj) = &d.id {
            let init_is_fs = is_fs_expr(init_u, &self.env);
            let init_is_cp = is_cp_module_expr(init_u)
                || matches!(init_u, Expression::Identifier(id) if self.env.cp_aliases.contains(id.name.as_str()));
            if init_is_fs || init_is_cp {
                for prop in &obj.properties {
                    let Some(kname) = prop_key_name(&prop.key) else {
                        continue;
                    };
                    let local = match &prop.value {
                        BindingPattern::BindingIdentifier(bi) => Some(bi.name.to_string()),
                        BindingPattern::AssignmentPattern(ap) => match &ap.left {
                            BindingPattern::BindingIdentifier(bi) => Some(bi.name.to_string()),
                            _ => None,
                        },
                        _ => None,
                    };
                    let Some(local) = local else { continue };
                    if init_is_fs {
                        if FS_DELETE_OPS.contains(kname.as_str()) {
                            self.env.fs_delete_bindings.insert(local.clone());
                            self.raise(deny_js(format!(
                                "JS/TS destructures fs.{kname} ({})",
                                self.source_label
                            )));
                        }
                        if FS_WRITE_OPS.contains(kname.as_str()) {
                            self.env.fs_write_bindings.insert(local.clone());
                        }
                        if FS_OPEN_OPS.contains(kname.as_str()) {
                            self.env.fs_open_bindings.insert(local.clone());
                        }
                        if kname == "closeSync" {
                            self.env.fs_close_bindings.insert(local.clone());
                        }
                        if kname == "promises" {
                            self.env.fs_aliases.insert(local);
                        }
                    } else if init_is_cp && CP_EXEC_OPS.contains(kname.as_str()) {
                        self.env.cp_exec_bindings.insert(local);
                    }
                }
            }
        }
        self.visit_expr(init);
    }

    /// Returns `Some(lit_target_opt)` iff `call` is `fs.openSync(target, flags)` with `'w'` flag (not `'wx'`).
    fn is_open_sync_write_call(&self, call: &CallExpression<'_>) -> Option<Option<String>> {
        let callee = unwrap_expr(&call.callee);
        let is_open_sync = match callee {
            Expression::Identifier(id) => self.env.fs_open_bindings.contains(id.name.as_str()),
            Expression::StaticMemberExpression(s) => {
                s.property.name == "openSync" && is_fs_expr(&s.object, &self.env)
            }
            Expression::ChainExpression(c) => {
                if let oxc_ast::ast::ChainElement::StaticMemberExpression(s) = &c.expression {
                    s.property.name == "openSync" && is_fs_expr(&s.object, &self.env)
                } else {
                    false
                }
            }
            _ => false,
        };
        if !is_open_sync {
            return None;
        }
        let flag_arg = call.arguments.get(1).and_then(Argument::as_expression)?;
        let flag_str = extract_static_str(flag_arg, &self.env)?;
        if !is_write_open_flags(&flag_str) {
            return None;
        }
        let lit_tgt = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(|a| extract_static_str(a, &self.env));
        Some(lit_tgt)
    }

    fn visit_stmts(&mut self, stmts: &[Statement<'_>]) {
        for stmt in stmts {
            match stmt {
                Statement::ImportDeclaration(d) => self.record_import_decl(d),
                Statement::ExportNamedDeclaration(_) => {}
                Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                    oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                        if let Some(b) = &f.body {
                            self.visit_stmts(&b.statements);
                        }
                    }
                    _ => {
                        if let Some(ex) = e.declaration.as_expression() {
                            self.visit_expr(ex);
                        }
                    }
                },
                Statement::VariableDeclaration(vd) => {
                    for d in &vd.declarations {
                        self.record_var_declarator(d);
                    }
                }
                Statement::ExpressionStatement(es) => {
                    if let Expression::CallExpression(call) = unwrap_expr(&es.expression)
                        && let Some(lit_tgt) = self.is_open_sync_write_call(call)
                    {
                        if let Some(risk) = self.trunc_risk(lit_tgt.as_deref()) {
                            self.raise(deny_js(format!(
                                "JS/TS bare fs.openSync(..., 'w') blanks {risk} ({})",
                                self.source_label
                            )));
                        }
                        continue;
                    }
                    self.visit_expr(&es.expression);
                }
                Statement::BlockStatement(b) => self.visit_stmts(&b.body),
                Statement::IfStatement(i) => {
                    self.visit_expr(&i.test);
                    self.visit_stmts(std::slice::from_ref(&i.consequent));
                    if let Some(alt) = &i.alternate {
                        self.visit_stmts(std::slice::from_ref(alt));
                    }
                }
                Statement::ForStatement(f) => {
                    if let Some(init) = &f.init {
                        match init {
                            oxc_ast::ast::ForStatementInit::VariableDeclaration(vd) => {
                                for d in &vd.declarations {
                                    self.record_var_declarator(d);
                                }
                            }
                            _ => {
                                if let Some(e) = init.as_expression() {
                                    self.visit_expr(e);
                                }
                            }
                        }
                    }
                    if let Some(t) = &f.test {
                        self.visit_expr(t);
                    }
                    if let Some(u) = &f.update {
                        self.visit_expr(u);
                    }
                    self.visit_stmts(std::slice::from_ref(&f.body));
                }
                Statement::ForInStatement(f) => {
                    self.visit_expr(&f.right);
                    self.visit_stmts(std::slice::from_ref(&f.body));
                }
                Statement::ForOfStatement(f) => {
                    self.visit_expr(&f.right);
                    self.visit_stmts(std::slice::from_ref(&f.body));
                }
                Statement::WhileStatement(w) => {
                    self.visit_expr(&w.test);
                    self.visit_stmts(std::slice::from_ref(&w.body));
                }
                Statement::DoWhileStatement(d) => {
                    self.visit_stmts(std::slice::from_ref(&d.body));
                    self.visit_expr(&d.test);
                }
                Statement::TryStatement(t) => {
                    self.visit_stmts(&t.block.body);
                    if let Some(h) = &t.handler {
                        self.visit_stmts(&h.body.body);
                    }
                    if let Some(f) = &t.finalizer {
                        self.visit_stmts(&f.body);
                    }
                }
                Statement::ReturnStatement(r) => {
                    if let Some(arg) = &r.argument {
                        if let Expression::Identifier(id) = unwrap_expr(arg)
                            && self.env.open_fd_vars.contains_key(id.name.as_str())
                        {
                            self.env.fd_escaped.insert(id.name.to_string());
                        }
                        self.visit_expr(arg);
                    }
                }
                Statement::ThrowStatement(t) => self.visit_expr(&t.argument),
                Statement::SwitchStatement(s) => {
                    self.visit_expr(&s.discriminant);
                    for c in &s.cases {
                        self.visit_stmts(&c.consequent);
                    }
                }
                Statement::FunctionDeclaration(f) => {
                    if let Some(b) = &f.body {
                        self.visit_stmts(&b.statements);
                    }
                }
                Statement::ClassDeclaration(c) => self.visit_class_body(&c.body),
                _ => {
                    if let Some(d) = stmt.as_declaration() {
                        self.visit_decl(d);
                    }
                }
            }
        }
    }

    fn visit_decl(&mut self, d: &Declaration<'_>) {
        match d {
            Declaration::VariableDeclaration(vd) => {
                for dec in &vd.declarations {
                    self.record_var_declarator(dec);
                }
            }
            Declaration::FunctionDeclaration(f) => {
                if let Some(b) = &f.body {
                    self.visit_stmts(&b.statements);
                }
            }
            Declaration::ClassDeclaration(c) => self.visit_class_body(&c.body),
            _ => {}
        }
    }

    fn visit_class_body(&mut self, body: &oxc_ast::ast::ClassBody<'_>) {
        for elem in &body.body {
            match elem {
                oxc_ast::ast::ClassElement::MethodDefinition(m) => {
                    if let Some(b) = &m.value.body {
                        self.visit_stmts(&b.statements);
                    }
                }
                oxc_ast::ast::ClassElement::PropertyDefinition(p) => {
                    if let Some(v) = &p.value {
                        self.visit_expr(v);
                    }
                }
                oxc_ast::ast::ClassElement::StaticBlock(sb) => self.visit_stmts(&sb.body),
                _ => {}
            }
        }
    }

    fn check_static_exec_call(&mut self, call: &CallExpression<'_>) {
        let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) else {
            return;
        };
        let cmd_str = match unwrap_expr(arg0) {
            Expression::ArrayExpression(arr) => {
                let parts: Option<Vec<String>> = arr
                    .elements
                    .iter()
                    .map(|el| {
                        el.as_expression()
                            .and_then(|e| extract_static_str(e, &self.env))
                    })
                    .collect();
                parts.map(|p| p.join(" "))
            }
            other => {
                let first = extract_static_str(other, &self.env);
                if let Some(f) = first {
                    let mut parts = vec![f];
                    if let Some(arg1) = call.arguments.get(1).and_then(Argument::as_expression)
                        && let Expression::ArrayExpression(arr) = unwrap_expr(arg1)
                    {
                        for el in &arr.elements {
                            if let Some(e) = el.as_expression()
                                && let Some(s) = extract_static_str(e, &self.env)
                            {
                                parts.push(s);
                            }
                        }
                    }
                    Some(parts.join(" "))
                } else {
                    None
                }
            }
        };
        if let Some(cmd) = cmd_str {
            let sub = self.shell_checker.check_shell(&cmd, self.cwd, 1);
            self.raise(promote_shell_decision(sub));
        }
    }

    fn visit_member_ref(&mut self, m: &MemberExpression<'_>) {
        match m {
            MemberExpression::StaticMemberExpression(s) => {
                let prop = s.property.name.as_str();
                if is_fs_expr(&s.object, &self.env) && FS_DELETE_OPS.contains(prop) {
                    self.raise(deny_js(format!(
                        "JS/TS fs.{prop} deletion/truncation reference ({})",
                        self.source_label
                    )));
                }
                self.visit_expr(&s.object);
            }
            MemberExpression::ComputedMemberExpression(c) => {
                if is_fs_expr(&c.object, &self.env)
                    && let Some(prop) = extract_static_str(&c.expression, &self.env)
                    && FS_DELETE_OPS.contains(prop.as_str())
                {
                    self.raise(deny_js(format!(
                        "JS/TS computed fs['{prop}'] reference ({})",
                        self.source_label
                    )));
                }
                self.visit_expr(&c.object);
                self.visit_expr(&c.expression);
            }
            MemberExpression::PrivateFieldExpression(p) => {
                self.visit_expr(&p.object);
            }
        }
    }

    fn visit_call(&mut self, call: &CallExpression<'_>) {
        let callee = unwrap_expr(&call.callee);

        // Handle `import("node:fs").then(f => ...)` / `import("child_process").then(cp => ...)`
        if let Expression::StaticMemberExpression(s) = callee
            && s.property.name == "then"
            && (is_fs_module_expr(&s.object) || is_cp_module_expr(&s.object))
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
        {
            let is_fs_imp = is_fs_module_expr(&s.object);
            let param_name = match unwrap_expr(arg0) {
                Expression::ArrowFunctionExpression(af) => af.params.items.first().and_then(|p| {
                    if let BindingPattern::BindingIdentifier(bi) = &p.pattern {
                        Some(bi.name.to_string())
                    } else {
                        None
                    }
                }),
                Expression::FunctionExpression(fe) => fe.params.items.first().and_then(|p| {
                    if let BindingPattern::BindingIdentifier(bi) = &p.pattern {
                        Some(bi.name.to_string())
                    } else {
                        None
                    }
                }),
                _ => None,
            };
            if let Some(pn) = param_name {
                let inserted = if is_fs_imp {
                    self.env.fs_aliases.insert(pn.clone())
                } else {
                    self.env.cp_aliases.insert(pn.clone())
                };
                self.visit_expr(arg0);
                if inserted {
                    if is_fs_imp {
                        self.env.fs_aliases.remove(&pn);
                    } else {
                        self.env.cp_aliases.remove(&pn);
                    }
                }
                return;
            }
        }

        // Reflect.apply(fs.rmSync, ...)
        if let Some((obj, prop)) = static_member_parts(callee)
            && obj == "Reflect"
            && prop == "apply"
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
        {
            self.visit_expr(arg0);
        }

        // Check `fs.closeSync(fd)` or `fs.closeSync(fs.openSync(p, 'w'))`
        let is_close_sync = match callee {
            Expression::Identifier(id) => self.env.fs_close_bindings.contains(id.name.as_str()),
            Expression::StaticMemberExpression(s) => {
                s.property.name == "closeSync" && is_fs_expr(&s.object, &self.env)
            }
            _ => false,
        };
        if is_close_sync
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
        {
            let a0 = unwrap_expr(arg0);
            if let Expression::CallExpression(inner) = a0
                && let Some(lit_tgt) = self.is_open_sync_write_call(inner)
            {
                if let Some(risk) = self.trunc_risk(lit_tgt.as_deref()) {
                    self.raise(deny_js(format!(
                        "JS/TS fs.closeSync(fs.openSync(..., 'w')) blanks {risk} ({})",
                        self.source_label
                    )));
                }
                return;
            } else if let Expression::Identifier(id) = a0
                && self.env.open_fd_vars.contains_key(id.name.as_str())
            {
                self.env.fd_closed.insert(id.name.to_string());
                return;
            }
        }

        // Check `fs.writeSync(fd, data)` -> marks fd as written ONLY if data is not statically empty
        let is_write_sync = matches!(
            callee,
            Expression::StaticMemberExpression(s)
                if s.property.name == "writeSync" && is_fs_expr(&s.object, &self.env)
        );
        if is_write_sync
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
            && let Expression::Identifier(id) = unwrap_expr(arg0)
        {
            let is_empty_write = call
                .arguments
                .get(1)
                .and_then(Argument::as_expression)
                .is_some_and(|d| is_empty_js_content(d, &self.env));
            if !is_empty_write {
                self.env.fd_written.insert(id.name.to_string());
            }
        }

        // Check fs.writeFileSync(p, "") / fs.writeFile(p, "", cb) / fs.promises.writeFile(p, "")
        let is_write_file = match callee {
            Expression::Identifier(id) => self.env.fs_write_bindings.contains(id.name.as_str()),
            Expression::StaticMemberExpression(s) => {
                FS_WRITE_OPS.contains(s.property.name.as_str()) && is_fs_expr(&s.object, &self.env)
            }
            Expression::ChainExpression(c) => {
                if let oxc_ast::ast::ChainElement::StaticMemberExpression(s) = &c.expression {
                    FS_WRITE_OPS.contains(s.property.name.as_str())
                        && is_fs_expr(&s.object, &self.env)
                } else {
                    false
                }
            }
            _ => false,
        };
        if is_write_file
            && let (Some(tgt_arg), Some(data_arg)) = (
                call.arguments.first().and_then(Argument::as_expression),
                call.arguments.get(1).and_then(Argument::as_expression),
            )
            && is_empty_js_content(data_arg, &self.env)
        {
            let lit_tgt = extract_static_str(tgt_arg, &self.env);
            if let Some(risk) = self.trunc_risk(lit_tgt.as_deref()) {
                self.raise(deny_js(format!(
                    "JS/TS writeFile blanks {risk} ({})",
                    self.source_label
                )));
            }
        }

        // Direct / aliased / destructured / computed fs delete calls
        match callee {
            Expression::Identifier(id) => {
                let nm = id.name.as_str();
                if UNCOND_DELETE_CALLS.contains(nm)
                    || self.env.fs_delete_bindings.contains(nm)
                    || self.env.rimraf_bindings.contains(nm)
                {
                    self.raise(deny_js(format!(
                        "JS/TS file deletion/truncation call '{nm}()' ({})",
                        self.source_label
                    )));
                } else if CP_EXEC_OPS.contains(nm) || self.env.cp_exec_bindings.contains(nm) {
                    self.check_static_exec_call(call);
                }
            }
            Expression::StaticMemberExpression(s) => {
                let prop = s.property.name.as_str();
                if is_fs_expr(&s.object, &self.env) && FS_DELETE_OPS.contains(prop) {
                    self.raise(deny_js(format!(
                        "JS/TS fs.{prop}() deletion/truncation call ({})",
                        self.source_label
                    )));
                } else if matches!(unwrap_expr(&s.object), Expression::Identifier(id) if id.name == "Deno")
                    && DENO_DELETE_OPS.contains(prop)
                {
                    self.raise(deny_js(format!(
                        "Deno.{prop}() deletion/truncation call ({})",
                        self.source_label
                    )));
                } else if (matches!(unwrap_expr(&s.object), Expression::Identifier(id) if id.name == "Bun")
                    && matches!(prop, "spawn" | "spawnSync"))
                    || (CP_EXEC_OPS.contains(prop)
                        && (is_cp_module_expr(&s.object)
                            || matches!(unwrap_expr(&s.object), Expression::Identifier(id) if self.env.cp_aliases.contains(id.name.as_str()))))
                {
                    self.check_static_exec_call(call);
                }
            }
            Expression::ComputedMemberExpression(c) => {
                if is_fs_expr(&c.object, &self.env) {
                    self.raise(deny_js(format!(
                        "JS/TS computed fs member call ({})",
                        self.source_label
                    )));
                }
            }
            Expression::ChainExpression(ch) => {
                if let oxc_ast::ast::ChainElement::StaticMemberExpression(s) = &ch.expression {
                    let prop = s.property.name.as_str();
                    if is_fs_expr(&s.object, &self.env) && FS_DELETE_OPS.contains(prop) {
                        self.raise(deny_js(format!(
                            "JS/TS optional fs?.{prop}() call ({})",
                            self.source_label
                        )));
                    } else if matches!(unwrap_expr(&s.object), Expression::Identifier(id) if id.name == "Deno")
                        && DENO_DELETE_OPS.contains(prop)
                    {
                        self.raise(deny_js(format!(
                            "Deno?.{prop}() call ({})",
                            self.source_label
                        )));
                    }
                } else if let oxc_ast::ast::ChainElement::ComputedMemberExpression(c) =
                    &ch.expression
                    && is_fs_expr(&c.object, &self.env)
                {
                    self.raise(deny_js(format!(
                        "JS/TS optional computed fs member call ({})",
                        self.source_label
                    )));
                }
            }
            _ => {}
        }

        self.visit_expr(&call.callee);
        for arg in &call.arguments {
            if let Some(e) = arg.as_expression() {
                if let Expression::Identifier(id) = unwrap_expr(e)
                    && self.env.open_fd_vars.contains_key(id.name.as_str())
                    && !is_close_sync
                    && !is_write_sync
                {
                    self.env.fd_escaped.insert(id.name.to_string());
                }
                self.visit_expr(e);
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::CallExpression(c) => self.visit_call(c),
            Expression::TaggedTemplateExpression(tt) => {
                // Bun.$`rm -rf a`
                if let Some((obj, prop)) = static_member_parts(&tt.tag)
                    && obj == "Bun"
                    && prop == "$"
                    && tt.quasi.expressions.is_empty()
                    && let Some(q) = tt.quasi.quasis.first()
                {
                    let cmd = q
                        .value
                        .cooked
                        .as_ref()
                        .and_then(|c| c.as_str().map(str::to_string))
                        .unwrap_or_else(|| q.value.raw.to_string());
                    let sub = self.shell_checker.check_shell(&cmd, self.cwd, 1);
                    self.raise(promote_shell_decision(sub));
                }
                self.visit_expr(&tt.tag);
                for e in &tt.quasi.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::PrivateFieldExpression(_) => {
                if let Some(m) = expr.as_member_expression() {
                    self.visit_member_ref(m);
                }
            }
            Expression::ChainExpression(c) => match &c.expression {
                oxc_ast::ast::ChainElement::CallExpression(call) => self.visit_call(call),
                oxc_ast::ast::ChainElement::StaticMemberExpression(s) => {
                    if is_fs_expr(&s.object, &self.env)
                        && FS_DELETE_OPS.contains(s.property.name.as_str())
                    {
                        self.raise(deny_js(format!(
                            "JS/TS optional fs?.{} reference ({})",
                            s.property.name, self.source_label
                        )));
                    }
                    self.visit_expr(&s.object);
                }
                oxc_ast::ast::ChainElement::ComputedMemberExpression(cm) => {
                    self.visit_expr(&cm.object);
                    self.visit_expr(&cm.expression);
                }
                _ => {}
            },
            Expression::ArrowFunctionExpression(af) => match &af.body {
                oxc_ast::ast::ArrowFunctionBody::FunctionBody(b) => self.visit_stmts(&b.statements),
                other => {
                    if let Some(ex) = other.as_expression() {
                        self.visit_expr(ex);
                    }
                }
            },
            Expression::FunctionExpression(fe) => {
                if let Some(b) = &fe.body {
                    self.visit_stmts(&b.statements);
                }
            }
            Expression::AwaitExpression(a) => self.visit_expr(&a.argument),
            Expression::ParenthesizedExpression(p) => self.visit_expr(&p.expression),
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::AssignmentExpression(a) => self.visit_expr(&a.right),
            Expression::ConditionalExpression(c) => {
                self.visit_expr(&c.test);
                self.visit_expr(&c.consequent);
                self.visit_expr(&c.alternate);
            }
            Expression::BinaryExpression(b) => {
                self.visit_expr(&b.left);
                self.visit_expr(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expr(&l.left);
                self.visit_expr(&l.right);
            }
            Expression::UnaryExpression(u) => self.visit_expr(&u.argument),
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                // Plain object literal `{ remove: true, truncate: 80 }` is NOT a deletion call!
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.visit_expr(&p.value);
                    }
                }
            }
            Expression::NewExpression(ne) => {
                self.visit_expr(&ne.callee);
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::TSAsExpression(t) => self.visit_expr(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.visit_expr(&t.expression),
            Expression::TSNonNullExpression(t) => self.visit_expr(&t.expression),
            _ => {}
        }
    }

    fn finalize_open_fds(&mut self) {
        for (name, tgt) in self.env.open_fd_vars.clone() {
            if !self.env.fd_written.contains(&name)
                && !self.env.fd_escaped.contains(&name)
                && let Some(risk) = self.trunc_risk(tgt.as_deref())
            {
                let msg = if self.env.fd_closed.contains(&name) {
                    format!(
                        "JS/TS fs.openSync(..., 'w') closed without write blanks {risk} ({})",
                        self.source_label
                    )
                } else {
                    format!(
                        "JS/TS fs.openSync(..., 'w') unused/unwritten blanks {risk} ({})",
                        self.source_label
                    )
                };
                self.raise(deny_js(msg));
            }
        }
    }
}

/// Inspect JS/MJS/CJS/TS/JSX/TSX source code using `oxc_parser =0.158.0` true AST.
pub fn inspect_js(
    code: &str,
    shell_checker: &mut dyn ShellChecker,
    trunc_oracle: Option<&dyn TruncationOracle>,
    cwd: Option<&Path>,
    source_label: &str,
    opts: JsInspectOpts,
) -> Decision {
    let alloc = Allocator::default();
    let parsed_tsx = Parser::new(&alloc, code, SourceType::tsx()).parse();
    let program = if parsed_tsx.diagnostics.is_empty() {
        parsed_tsx.program
    } else {
        let alloc2 = Allocator::default();
        let parsed_ts = Parser::new(&alloc2, code, SourceType::ts()).parse();
        if parsed_ts.diagnostics.is_empty() {
            let mut insp = JsInspector {
                shell_checker,
                trunc_oracle,
                cwd,
                source_label,
                opts,
                env: JsEnv::with_defaults(),
                decision: Decision::Allow,
            };
            insp.visit_stmts(&parsed_ts.program.body);
            insp.finalize_open_fds();
            return insp.decision;
        }
        parsed_tsx.program
    };

    let mut insp = JsInspector {
        shell_checker,
        trunc_oracle,
        cwd,
        source_label,
        opts,
        env: JsEnv::with_defaults(),
        decision: Decision::Allow,
    };
    insp.visit_stmts(&program.body);
    insp.finalize_open_fds();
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
            if raw_target.contains("nonempty") {
                Some(format!("existing non-empty file '{raw_target}' (99 bytes)"))
            } else {
                None
            }
        }
    }

    fn check(code: &str, allow_dyn: bool) -> Decision {
        let mut sc = MockShell;
        let o = MockOracle;
        inspect_js(
            code,
            &mut sc,
            Some(&o),
            None,
            "node -e",
            JsInspectOpts {
                allow_dynamic_trunc: allow_dyn,
            },
        )
    }

    #[test]
    fn zero_false_positives_on_regex_strings_objects_and_str_truncate() {
        assert!(
            check(
                r#"const r = /foo'bar/; console.log("fs.rmSync('a')");"#,
                true
            )
            .is_allow()
        );
        assert!(check(r#"import fs from 'fs'; const opts = { remove: true, truncate: 80 }; console.log(opts);"#, true).is_allow());
        assert!(check(r#"const s = "hello"; s.truncate(80);"#, true).is_allow());
        assert!(
            check(
                r#"// fs.rmSync('a')
/* Deno.remove('b') */
console.log('ok');"#,
                true
            )
            .is_allow()
        );
        assert!(
            check(
                r#"import { execSync } from 'child_process'; execSync(cmdVar);"#,
                true
            )
            .is_allow()
        );
    }

    #[test]
    fn catches_all_js_ts_bun_deno_deletions() {
        assert!(check("const fs = require('fs'); fs.rmSync('a');", true).is_deny());
        assert!(check("const f = require('node:fs'); f.unlinkSync('a');", true).is_deny());
        assert!(check("import { rmSync as del } from 'fs'; del('a');", true).is_deny());
        assert!(check("require('fs/promises').rm('a');", true).is_deny());
        assert!(check("const fs = require('fs'); fs['rm' + 'Sync']('a');", true).is_deny());
        assert!(
            check(
                "const fs = require('fs'); Reflect.apply(fs.rmSync, fs, ['a']);",
                true
            )
            .is_deny()
        );
        assert!(check("Deno.removeSync('a');", true).is_deny());
        assert!(check("Deno.truncateSync('a', 0);", true).is_deny());
        assert!(
            check(
                "import { execFileSync } from 'child_process'; execFileSync('rm', ['-rf', 'a']);",
                true
            )
            .is_deny()
        );
        assert!(
            check(
                "import { execSync } from 'child_process'; execSync('rm -f a');",
                true
            )
            .is_deny()
        );
        assert!(check("Bun.spawn(['rm', '-rf', 'a']);", true).is_deny());
        assert!(check("Bun.$`rm -rf a`;", true).is_deny());
    }

    #[test]
    fn decision2_js_implicit_truncation_zero_false_positives() {
        // Deny on existing non-empty file
        assert!(
            check(
                "import fs from 'fs'; fs.writeFileSync('nonempty.txt', '');",
                true
            )
            .is_deny()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.writeFileSync('nonempty.txt', '  \\n');",
                true
            )
            .is_deny()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.writeFileSync('nonempty.txt', Buffer.alloc(0));",
                true
            )
            .is_deny()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.promises.writeFile('nonempty.txt', '');",
                true
            )
            .is_deny()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.closeSync(fs.openSync('nonempty.txt', 'w'));",
                true
            )
            .is_deny()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.openSync('nonempty.txt', 'w');",
                true
            )
            .is_deny()
        );
        assert!(check("import fs from 'fs'; const fd = fs.openSync('nonempty.txt', 'w'); fs.closeSync(fd);", true).is_deny());
        assert!(check("import fs from 'fs'; const fd = fs.openSync('nonempty.txt', 'w'); fs.writeSync(fd, ''); fs.closeSync(fd);", true).is_deny());
        assert!(check("import fs from 'fs'; const fd = fs.openSync('nonempty.txt', 'w'); fs.writeSync(fd, Buffer.alloc(0)); fs.closeSync(fd);", true).is_deny());
        assert!(
            check(
                "import { openSync } from 'node:fs'; const fd = openSync('nonempty.txt', 'w');",
                true
            )
            .is_deny()
        );
        // Allow on nonexistent, empty, exclusive create, real write, or dynamic target in file script
        assert!(
            check(
                "import fs from 'fs'; fs.writeFileSync('missing.txt', '');",
                true
            )
            .is_allow()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.writeFileSync('nonempty.txt', 'hello');",
                true
            )
            .is_allow()
        );
        assert!(
            check(
                "import fs from 'fs'; fs.writeFileSync('nonempty.txt', bodyVar);",
                true
            )
            .is_allow()
        );
        assert!(check("import fs from 'fs'; fs.writeFileSync(pathVar, '');", false).is_allow());
        assert!(
            check(
                "import fs from 'fs'; fs.openSync('nonempty.txt', 'wx');",
                true
            )
            .is_allow()
        );
        assert!(check("import fs from 'fs'; const fd = fs.openSync('nonempty.txt', 'w'); fs.writeSync(fd, 'hi'); fs.closeSync(fd);", true).is_allow());
        assert!(check("import fs from 'fs'; function f() { const fd = fs.openSync('nonempty.txt', 'w'); return fd; }", true).is_allow());
    }
}
