//! Parser-agnostic intermediate representation (`ShellIr`) decoupling `dg-shell` rules
//! from any specific shell parser AST.

#![forbid(unsafe_code)]

#[derive(Debug, Clone)]
pub enum IrNode {
    Seq(Vec<IrNode>),
    And(Box<IrNode>, Box<IrNode>),
    Or(Box<IrNode>, Box<IrNode>),
    Not(Box<IrNode>),
    Pipeline(Vec<IrNode>),
    Background(Box<IrNode>),
    Subshell(Box<IrNode>),
    BraceGroup(Box<IrNode>),
    If {
        branches: Vec<(IrNode, IrNode)>,
        else_b: Option<Box<IrNode>>,
    },
    For {
        var: String,
        items: Option<Vec<IrWord>>,
        body: Box<IrNode>,
    },
    While {
        until: bool,
        cond: Box<IrNode>,
        body: Box<IrNode>,
    },
    Case {
        arms: Vec<IrNode>,
    },
    FuncDef {
        name: String,
        body: Box<IrNode>,
    },
    Simple(IrSimpleCmd),
}

#[derive(Debug, Clone, Default)]
pub struct IrSimpleCmd {
    pub assigns: Vec<(String, IrWord)>,
    pub words: Vec<IrWord>,
    pub redirs: Vec<IrRedir>,
}

#[derive(Debug, Clone, Default)]
pub struct IrWord {
    pub raw: String,
    pub value: String,
    pub has_single_quote: bool,
    pub has_double_quote: bool,
    pub has_ansi_c: bool,
    pub has_unquoted_var: bool,
    pub has_cmd_subst: bool,
    pub substitutions: Vec<IrSubst>,
}

impl IrWord {
    pub fn literal(s: impl Into<String>) -> Self {
        let v = s.into();
        Self {
            raw: v.clone(),
            value: v,
            ..Self::default()
        }
    }

    pub fn has_dynamic(&self) -> bool {
        self.has_unquoted_var
            || self.has_cmd_subst
            || self.value.contains('$')
            || self.value.contains('`')
    }
}

#[derive(Debug, Clone)]
pub struct IrSubst {
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirOp {
    Read,
    Write,
    Clobber,
    Append,
    ReadWrite,
    HereDoc,
    HereString,
    Dup,
}

#[derive(Debug, Clone)]
pub struct IrRedir {
    pub op: RedirOp,
    pub target: String,
    pub fd: Option<u32>,
    pub heredoc_body: Option<String>,
    pub target_word: Option<IrWord>,
}
