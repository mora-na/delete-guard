//! Core types, rule codes, hook output contract, analysis budget, and DI traits.

#![forbid(unsafe_code)]

use serde::Serialize;
use std::path::Path;

pub const MAX_CMD_BYTES: usize = 65_536;
pub const MAX_EDIT_BYTES: usize = 262_144;
pub const MAX_DEPTH: usize = 6;
pub const MAX_NODES: usize = 1_000;
pub const MAX_BRACKET_DEPTH: usize = 256;

/// All 17 `[DG-*]` rule codes defined in `docs/RULES.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleCode {
    DelCmd,
    DelSys,
    DelFlag,
    TruncCmd,
    TruncWrite,
    GitClean,
    GitRm,
    GitReset,
    GitCheckout,
    GitRestore,
    GitStash,
    GitBranch,
    GitPushForce,
    PyDel,
    JsDel,
    LangDel,
    WsScriptDel,
}

impl RuleCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DelCmd => "DG-DEL-CMD",
            Self::DelSys => "DG-DEL-SYS",
            Self::DelFlag => "DG-DEL-FLAG",
            Self::TruncCmd => "DG-TRUNC-CMD",
            Self::TruncWrite => "DG-TRUNC-WRITE",
            Self::GitClean => "DG-GIT-CLEAN",
            Self::GitRm => "DG-GIT-RM",
            Self::GitReset => "DG-GIT-RESET",
            Self::GitCheckout => "DG-GIT-CHECKOUT",
            Self::GitRestore => "DG-GIT-RESTORE",
            Self::GitStash => "DG-GIT-STASH",
            Self::GitBranch => "DG-GIT-BRANCH",
            Self::GitPushForce => "DG-GIT-PUSH-FORCE",
            Self::PyDel => "DG-PY-DEL",
            Self::JsDel => "DG-JS-DEL",
            Self::LangDel => "DG-LANG-DEL",
            Self::WsScriptDel => "DG-WS-SCRIPT-DEL",
        }
    }
}

/// Ordered hook decision (`Allow < ForceAsk < Deny`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    ForceAsk(String),
    Deny {
        code: RuleCode,
        message: String,
        safe_alt: String,
    },
}

#[derive(Serialize)]
struct HookOutput<'a> {
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

impl Decision {
    pub fn severity(&self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::ForceAsk(_) => 1,
            Self::Deny { .. } => 2,
        }
    }

    pub fn stricter(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    pub fn format_reason(&self) -> Option<String> {
        match self {
            Self::Allow => None,
            Self::ForceAsk(msg) => Some(msg.clone()),
            Self::Deny {
                code,
                message,
                safe_alt,
            } => Some(format!(
                "[{}] {} | Safe alternative: {}",
                code.as_str(),
                message,
                safe_alt
            )),
        }
    }

    /// Strict protojson serialization: `allow` MUST omit `reason`.
    pub fn to_hook_json(&self) -> String {
        let reason_str = self.format_reason();
        let kind = match self {
            Self::Allow => "allow",
            Self::ForceAsk(_) => "force_ask",
            Self::Deny { .. } => "deny",
        };
        let payload = HookOutput {
            decision: kind,
            reason: reason_str.as_deref(),
        };
        serde_json::to_string(&payload).unwrap_or_else(|_| {
            r#"{"decision":"force_ask","reason":"delete-guard fallback (serialize error): manual confirmation required"}"#.to_string()
        })
    }

    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }

    pub fn is_force_ask(&self) -> bool {
        matches!(self, Self::ForceAsk(_))
    }
}

/// Static complexity budget shared across shell and language analyzers.
#[derive(Debug, Clone, Copy)]
pub struct AnalysisBudget {
    pub max_cmd_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_bracket_depth: usize,
}

impl Default for AnalysisBudget {
    fn default() -> Self {
        Self {
            max_cmd_bytes: MAX_CMD_BYTES,
            max_depth: MAX_DEPTH,
            max_nodes: MAX_NODES,
            max_bracket_depth: MAX_BRACKET_DEPTH,
        }
    }
}

/// Dependency-inversion callback used by language inspectors to evaluate static sub-commands.
pub trait ShellChecker {
    fn check_shell(&mut self, cmd: &str, cwd: Option<&Path>, depth: usize) -> Decision;
}

/// Dependency-inversion callback returning a risk description if truncating `raw_target` loses data.
pub trait TruncationOracle {
    fn truncation_risk(&self, raw_target: &str, cwd: Option<&Path>) -> Option<String>;
}

/// O(n) pre-flight check against extreme bracket nesting before invoking recursive parsers.
pub fn exceeds_bracket_depth(input: &str, max_depth: usize) -> bool {
    let mut depth: usize = 0;
    for b in input.bytes() {
        match b {
            b'(' | b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
            b')' | b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_json_omits_reason() {
        let j = Decision::Allow.to_hook_json();
        assert_eq!(j, r#"{"decision":"allow"}"#);
    }

    #[test]
    fn deny_json_matches_contract() {
        let d = Decision::Deny {
            code: RuleCode::DelCmd,
            message: "'rm' blocked".into(),
            safe_alt: "safe-trash -- <path>".into(),
        };
        let reason = d.format_reason().expect("deny reason");
        assert!(reason.starts_with("[DG-DEL-CMD] "));
        assert!(reason.contains(" | Safe alternative: safe-trash -- <path>"));
        let v: serde_json::Value = serde_json::from_str(&d.to_hook_json()).unwrap();
        assert_eq!(v["decision"], "deny");
        assert_eq!(v["reason"], reason);
    }

    #[test]
    fn stricter_precedence() {
        let ask = Decision::ForceAsk("ask".into());
        let deny = Decision::Deny {
            code: RuleCode::TruncCmd,
            message: "m".into(),
            safe_alt: "a".into(),
        };
        assert!(Decision::Allow.stricter(ask.clone()).is_force_ask());
        assert!(ask.stricter(deny).is_deny());
    }

    #[test]
    fn bracket_depth_preflight() {
        assert!(!exceeds_bracket_depth("((((ok))))", 10));
        assert!(exceeds_bracket_depth(&"(".repeat(300), MAX_BRACKET_DEPTH));
    }
}
