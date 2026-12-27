//! Dual-lattice dataflow state (`FlowState`) with complete Must-Trashed GEN/KILL
//! and May-Written/May-Links propagation across shell control flow.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use crate::ir::IrNode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CwdState {
    Known(PathBuf),
    Unknown,
}

impl CwdState {
    pub fn as_path(&self) -> Option<&Path> {
        match self {
            Self::Known(p) => Some(p.as_path()),
            Self::Unknown => None,
        }
    }
}

/// Canonical APFS-normalized path key.
pub type CanonKey = String;

#[derive(Debug, Clone)]
pub struct FlowState {
    /// Must-Analysis: keys guaranteed trashed AND not yet recreated/overwritten.
    pub must_trashed: BTreeSet<CanonKey>,
    /// May-Analysis: keys possibly written within the current command (TOCTOU tracking).
    pub may_written: BTreeMap<CanonKey, Option<String>>,
    /// Symlinks/hardlinks created in this command (`norm_link -> raw_target`).
    pub may_links: HashMap<PathBuf, String>,
    /// Shell-local working directory (cloned into subshells; never escapes subshell/pipeline).
    pub cwd: CwdState,
    /// Literal variable assignments (`KEY=val`).
    pub env_vars: HashMap<String, String>,
    /// Static `for v in a b` literal lists.
    pub loop_vars: HashMap<String, Vec<String>>,
    /// Function definitions (evaluated only at call sites).
    pub funcs: HashMap<String, IrNode>,
    /// Set when inside an `||` right-hand side.
    pub or_tainted: bool,
    /// Nested conditional depth (`if` / `case` / `while` / `for`).
    pub cond_depth: usize,
}

impl FlowState {
    pub fn new(initial_cwd: Option<PathBuf>) -> Self {
        let cwd_path = initial_cwd.or_else(|| std::env::current_dir().ok());
        let cwd = match cwd_path {
            Some(p) => CwdState::Known(p),
            None => CwdState::Unknown,
        };
        Self {
            must_trashed: BTreeSet::new(),
            may_written: BTreeMap::new(),
            may_links: HashMap::new(),
            cwd,
            env_vars: HashMap::new(),
            loop_vars: HashMap::new(),
            funcs: HashMap::new(),
            or_tainted: false,
            cond_depth: 0,
        }
    }

    pub fn canon_key(&self, raw_path: &str) -> Option<CanonKey> {
        let base = self.cwd.as_path()?;
        let resolved = self.resolve_vars(raw_path);
        if resolved.is_empty() || resolved.contains('$') || resolved.contains('`') {
            return None;
        }
        let (canon, _) = dg_paths::resolve_canonical_target(&resolved, Some(base));
        Some(dg_paths::normalize_apfs(&canon.to_string_lossy()))
    }

    pub fn resolve_vars(&self, raw: &str) -> String {
        let mut s = raw.to_string();
        for _ in 0..3 {
            if !s.contains('$') {
                break;
            }
            let bytes = s.as_bytes();
            let mut out = String::with_capacity(s.len());
            let mut changed = false;
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'$' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'{'
                        && let Some(end_rel) = s[i + 2..].find('}')
                    {
                        let var = &s[i + 2..i + 2 + end_rel];
                        if let Some(val) = self.env_vars.get(var) {
                            out.push_str(val);
                            changed = true;
                            i += 3 + end_rel;
                            continue;
                        }
                    } else if bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_' {
                        let mut j = i + 2;
                        while j < bytes.len()
                            && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                        {
                            j += 1;
                        }
                        let var = &s[i + 1..j];
                        if let Some(val) = self.env_vars.get(var) {
                            out.push_str(val);
                            changed = true;
                            i = j;
                            continue;
                        }
                    }
                }
                let ch = s[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            if !changed {
                break;
            }
            s = out;
        }
        s
    }

    /// GEN: record a safely trashed target iff not `||`-tainted and not inside conditional branch.
    pub fn gen_trashed(&mut self, raw_target: &str) {
        if self.or_tainted || self.cond_depth > 0 {
            return;
        }
        if raw_target.contains('$')
            || raw_target.contains('`')
            || raw_target.contains('*')
            || raw_target.contains('?')
            || raw_target.contains('[')
        {
            return;
        }
        if let Some(key) = self.canon_key(raw_target) {
            self.must_trashed.insert(key);
        }
    }

    /// KILL: remove a recreated/overwritten target key (and descendants if directory prefix).
    pub fn kill_target(&mut self, raw_target: &str) {
        if raw_target.is_empty() || raw_target == "/dev/null" {
            return;
        }
        let Some(key) = self.canon_key(raw_target) else {
            // Dynamic overwrite target conservatively clears must_trashed
            self.must_trashed.clear();
            return;
        };
        let prefix = format!("{key}/");
        self.must_trashed
            .retain(|k| k != &key && !k.starts_with(&prefix));
    }

    /// KILL subtree when archive extraction (`tar -x` / `unzip`) writes unknown files into `cwd`.
    pub fn kill_cwd_subtree(&mut self) {
        match &self.cwd {
            CwdState::Known(p) => {
                let (canon, _) = dg_paths::resolve_canonical_target(&p.to_string_lossy(), None);
                let norm = dg_paths::normalize_apfs(&canon.to_string_lossy());
                let prefix = format!("{norm}/");
                self.must_trashed
                    .retain(|k| k != &norm && !k.starts_with(&prefix));
            }
            CwdState::Unknown => self.must_trashed.clear(),
        }
    }

    /// Record possible file write for TOCTOU tracking.
    pub fn mark_written(&mut self, raw_target: &str, content: Option<String>) {
        if raw_target.is_empty()
            || raw_target == "/dev/null"
            || raw_target.starts_with('&')
            || raw_target.bytes().all(|b| b.is_ascii_digit())
        {
            return;
        }
        if let Some(key) = self.canon_key(raw_target) {
            self.may_written.insert(key, content);
        }
    }

    /// Merge filesystem-global side effects (`may_written`, `may_links`) from a subshell/pipeline
    /// WITHOUT leaking process-local `cwd`, `env_vars`, `loop_vars`, or `funcs`.
    pub fn merge_fs_may_from(&mut self, child: &FlowState) {
        for (k, v) in &child.may_written {
            self.may_written
                .entry(k.clone())
                .and_modify(|existing| {
                    if existing.is_none() {
                        *existing = v.clone();
                    }
                })
                .or_insert_with(|| v.clone());
        }
        for (k, v) in &child.may_links {
            self.may_links.insert(k.clone(), v.clone());
        }
    }

    /// Intersect `must_trashed` across branches while unioning `may_*`.
    pub fn join_branches(states: &[FlowState], template: &FlowState) -> FlowState {
        let mut out = template.clone();
        if states.is_empty() {
            return out;
        }
        let mut must = states[0].must_trashed.clone();
        for s in &states[1..] {
            must.retain(|k| s.must_trashed.contains(k));
        }
        out.must_trashed = must;
        for s in states {
            out.merge_fs_may_from(s);
        }
        out
    }
}
