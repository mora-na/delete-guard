"""O(n) POSIX/zsh command lexer and recursive analyzer for delete-guard v3.0.0."""

from __future__ import annotations

import os
import re
import shlex
import stat
import sys

if not os.environ.get("PYTHONPYCACHEPREFIX"):
    sys.dont_write_bytecode = True

ALLOW = 0
FORCE_ASK = 1
DENY = 2
Decision = tuple[int, str]


def stricter(a: Decision, b: Decision) -> Decision:
    return b if b[0] > a[0] else a


MAX_CMD_BYTES = 65536
MAX_DEPTH = 6
MAX_NODES = 1000

_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh"})
_DIRECT_DELETE_CMDS = frozenset(
    {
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
    }
)
_SYS_DESTRUCTIVE_CMDS = frozenset({"trash-empty", "empty-trash"})
_MULTI_CALL_WRAPPERS = frozenset({"busybox", "toybox", "coreutils"})
_CONTROL_KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "fi", "for", "in", "do", "done", "while", "until", "case", "esac", "!", "select", "coproc"}
)
_UV_RUN_ARG_TAKING = frozenset(
    {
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
    }
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PY_BIN_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|pypy(?:\d+(?:\.\d+)*)?|doc-py)$")
_JS_BIN_RE = re.compile(r"^(?:node(?:\d+(?:\.\d+)*)?|bun|deno|tsx|ts-node|doc-node)$")
_VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_GLOB_CHARS = frozenset({"*", "?", "["})
_SAFE_SH_ASSIGN_VAL_RE = re.compile(r"^[A-Za-z0-9_./:-]+$")
_NO_OP_CMDS = frozenset({":", "true", "false"})


def _dg(code: str, message: str, safe_alt: str) -> str:
    return f"[{code}] {message} | Safe alternative: {safe_alt}"


class Word:
    __slots__ = (
        "assign_lhs_unquoted",
        "has_ansi_c",
        "has_cmd_subst",
        "has_double_quote",
        "has_single_quote",
        "has_unquoted_glob",
        "has_unquoted_var",
        "raw",
        "value",
    )

    def __init__(
        self,
        raw: str,
        value: str,
        has_single_quote: bool = False,
        has_double_quote: bool = False,
        has_ansi_c: bool = False,
        has_unquoted_var: bool = False,
        has_unquoted_glob: bool = False,
        has_cmd_subst: bool = False,
        assign_lhs_unquoted: bool = False,
    ) -> None:
        self.raw = raw
        self.value = value
        self.has_single_quote = has_single_quote
        self.has_double_quote = has_double_quote
        self.has_ansi_c = has_ansi_c
        self.has_unquoted_var = has_unquoted_var
        self.has_unquoted_glob = has_unquoted_glob
        self.has_cmd_subst = has_cmd_subst
        self.assign_lhs_unquoted = assign_lhs_unquoted


class Redir:
    __slots__ = ("heredoc_body", "op", "target", "target_word")

    def __init__(
        self,
        op: str,
        target: str,
        target_word: Word | None = None,
        heredoc_body: str | None = None,
    ) -> None:
        self.op = op
        self.target = target
        self.target_word = target_word
        self.heredoc_body = heredoc_body


class Segment:
    __slots__ = ("next_op", "pipe_from_prev", "pipe_to_next", "prev_op", "prev_seg_index", "redirs", "words")

    def __init__(
        self,
        pipe_from_prev: bool = False,
        prev_op: str = "",
        prev_seg_index: int | None = None,
    ) -> None:
        self.words: list[Word] = []
        self.redirs: list[Redir] = []
        self.pipe_from_prev = pipe_from_prev
        self.pipe_to_next = False
        self.prev_op = prev_op
        self.next_op = ""
        self.prev_seg_index = prev_seg_index


def _expand_user_path(raw_path: str) -> str:
    if raw_path == "~" or raw_path.startswith("~/"):
        return os.path.expanduser(raw_path)
    return raw_path


def _sh_quote(s: str) -> str:
    return shlex.quote(s)


def _which(cmd: str) -> str | None:
    if not cmd:
        return None
    if os.path.sep in cmd:
        return cmd if os.path.isfile(cmd) and os.access(cmd, os.X_OK) else None
    path_env = os.environ.get("PATH", "")
    for d in path_env.split(os.pathsep):
        if not d:
            continue
        cand = os.path.join(d, cmd)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _decode_ansi_c(raw: str) -> str:
    """Decode simple bash $'...' escape sequences (e.g. $'\\x72\\x6d' -> 'rm')."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "x" and i + 3 < n:
                hx = raw[i + 2 : i + 4]
                if re.fullmatch(r"[0-9a-fA-F]{2}", hx):
                    out.append(chr(int(hx, 16)))
                    i += 4
                    continue
            if nxt in "01234567":
                j = i + 1
                while j < n and j < i + 4 and raw[j] in "01234567":
                    j += 1
                out.append(chr(int(raw[i + 1 : j], 8)))
                i = j
                continue
            esc_map = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}
            out.append(esc_map.get(nxt, nxt))
            i += 2
        else:
            out.append(raw[i])
            i += 1
    return "".join(out)


def _match_balanced_paren(s: str, start: int) -> int:
    """Given s[start] == '(', return index of matching ')' respecting quotes/escapes, or -1."""
    depth = 1
    i = start + 1
    n = len(s)
    in_sq = False
    in_dq = False
    while i < n and depth > 0:
        ch = s[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            elif ch == "$" and i + 1 < n and s[i + 1] == "(":
                end = _match_balanced_paren(s, i + 1)
                if end != -1:
                    i = end + 1
                    continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_substitutions(cmd: str) -> list[str]:
    """Extract all command/process substitutions outside single quotes."""
    subs: list[str] = []
    i = 0
    n = len(cmd)
    in_sq = False
    in_dq = False
    while i < n:
        ch = cmd[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if not in_dq and ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = not in_dq
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            if i + 2 < n and cmd[i + 2] == "(":
                end_arith = _match_balanced_paren(cmd, i + 1)
                if end_arith != -1:
                    inner = (
                        cmd[i + 3 : end_arith - 1]
                        if end_arith > i + 3 and cmd[end_arith - 1] == ")"
                        else cmd[i + 3 : end_arith]
                    )
                    subs.extend(_extract_substitutions(inner))
                    i = end_arith + 1
                    continue
            end = _match_balanced_paren(cmd, i + 1)
            if end != -1:
                subs.append(cmd[i + 2 : end])
                i = end + 1
                continue
        if not in_dq and ch in ("<", ">", "=") and i + 1 < n and cmd[i + 1] == "(":
            end = _match_balanced_paren(cmd, i + 1)
            if end != -1:
                subs.append(cmd[i + 2 : end])
                i = end + 1
                continue
        if ch == "`":
            j = i + 1
            buf: list[str] = []
            while j < n:
                if cmd[j] == "\\" and j + 1 < n and cmd[j + 1] in ("`", "\\", "$"):
                    buf.append(cmd[j + 1])
                    j += 2
                    continue
                if cmd[j] == "`":
                    break
                buf.append(cmd[j])
                j += 1
            if j < n:
                subs.append("".join(buf))
                i = j + 1
                continue
        i += 1
    return subs


def _tokenize_shell(cmd: str) -> list[Segment]:
    """Single-pass POSIX/zsh tokenizer producing segments with attached redirs and heredocs."""
    segments: list[Segment] = []
    cur = Segment()
    pending_heredocs: list[tuple[Redir, str, bool]] = []

    i = 0
    n = len(cmd)

    def flush_segment(next_op: str = "") -> None:
        nonlocal cur
        if cur.words or cur.redirs or next_op in (";;", ";&", ";;&"):
            cur.next_op = next_op
            cur.pipe_to_next = next_op in ("|", "|&")
            segments.append(cur)
            prev_idx = len(segments) - 1
            cur = Segment(
                pipe_from_prev=next_op in ("|", "|&"),
                prev_op=next_op,
                prev_seg_index=prev_idx,
            )
        else:
            cur.prev_op = next_op
            cur.pipe_from_prev = next_op in ("|", "|&")

    def consume_heredocs() -> None:
        nonlocal i, pending_heredocs
        if not pending_heredocs:
            return
        for redir, delim, strip_tabs in pending_heredocs:
            lines: list[str] = []
            while i < n:
                nl = cmd.find("\n", i)
                if nl == -1:
                    line = cmd[i:]
                    i = n
                else:
                    line = cmd[i:nl]
                    i = nl + 1
                cmp_line = line.lstrip("\t") if strip_tabs else line
                if cmp_line == delim:
                    break
                lines.append(line)
            redir.heredoc_body = "\n".join(lines)
        pending_heredocs = []

    def read_word() -> Word:
        nonlocal i
        start = i
        val_parts: list[str] = []
        has_sq = False
        has_dq = False
        has_ac = False
        has_uv = False
        has_ug = False
        has_cs = False

        while i < n:
            ch = cmd[i]
            if ch in (" ", "\t", "\r", "\n", ";", "&", "|", "(", ")", "<", ">"):
                break
            if ch in ("{", "}") and not cmd.startswith("{}", i) and not (ch == "}" and i > 0 and cmd[i - 1] == "{"):
                break
            if ch == "#" and i == start:
                nl = cmd.find("\n", i)
                i = n if nl == -1 else nl
                break
            if ch == "\\" and i + 1 < n:
                nxt = cmd[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                val_parts.append(nxt)
                i += 2
                continue
            if ch == "'":
                has_sq = True
                j = cmd.find("'", i + 1)
                if j == -1:
                    val_parts.append(cmd[i + 1 :])
                    i = n
                else:
                    val_parts.append(cmd[i + 1 : j])
                    i = j + 1
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
                has_ac = True
                j = i + 2
                inner_start = j
                while j < n:
                    if cmd[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if cmd[j] == "'":
                        break
                    j += 1
                val_parts.append(_decode_ansi_c(cmd[inner_start:j]))
                i = j + 1 if j < n else n
                continue
            if ch == '"':
                has_dq = True
                i += 1
                while i < n:
                    c2 = cmd[i]
                    if c2 == "\\" and i + 1 < n:
                        nxt2 = cmd[i + 1]
                        if nxt2 in ('"', "\\", "$", "`", "\n"):
                            if nxt2 != "\n":
                                val_parts.append(nxt2)
                            i += 2
                            continue
                        val_parts.append("\\" + nxt2)
                        i += 2
                        continue
                    if c2 == '"':
                        i += 1
                        break
                    if c2 == "$":
                        has_uv = True
                        if i + 1 < n and cmd[i + 1] == "(":
                            has_cs = True
                            end = _match_balanced_paren(cmd, i + 1)
                            if end != -1:
                                val_parts.append(cmd[i : end + 1])
                                i = end + 1
                                continue
                    if c2 == "`":
                        has_cs = True
                    val_parts.append(c2)
                    i += 1
                continue
            if ch == "$":
                has_uv = True
                if i + 1 < n and cmd[i + 1] == "(":
                    has_cs = True
                    end = _match_balanced_paren(cmd, i + 1)
                    if end != -1:
                        val_parts.append(cmd[i : end + 1])
                        i = end + 1
                        continue
                if i + 1 < n and cmd[i + 1] == "{":
                    depth = 1
                    j = i + 2
                    while j < n and depth > 0:
                        if cmd[j] == "{":
                            depth += 1
                        elif cmd[j] == "}":
                            depth -= 1
                        j += 1
                    val_parts.append(cmd[i:j])
                    i = j
                    continue
                val_parts.append(ch)
                i += 1
                continue
            if ch == "`":
                has_cs = True
                val_parts.append(ch)
                i += 1
                continue
            if ch in _GLOB_CHARS:
                has_ug = True
            val_parts.append(ch)
            i += 1

        raw = cmd[start:i]
        eq_pos = raw.find("=")
        lhs_unquoted = eq_pos > 0 and bool(_IDENT_RE.match(raw[:eq_pos]))
        return Word(
            raw=raw,
            value="".join(val_parts),
            has_single_quote=has_sq,
            has_double_quote=has_dq,
            has_ansi_c=has_ac,
            has_unquoted_var=has_uv,
            has_unquoted_glob=has_ug,
            has_cmd_subst=has_cs,
            assign_lhs_unquoted=lhs_unquoted,
        )

    while i < n:
        ch = cmd[i]
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "\n":
            i += 1
            flush_segment("\n")
            consume_heredocs()
            continue
        if ch == "#" and not cur.words and not cur.redirs:
            nl = cmd.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "#" and i > 0 and cmd[i - 1] in (" ", "\t"):
            nl = cmd.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if cmd.startswith(";;&", i):
            i += 3
            flush_segment(";;&")
            continue
        if cmd.startswith(";;", i):
            i += 2
            flush_segment(";;")
            continue
        if cmd.startswith(";&", i):
            i += 2
            flush_segment(";&")
            continue
        if cmd.startswith("&&", i):
            i += 2
            flush_segment("&&")
            continue
        if cmd.startswith("||", i):
            i += 2
            flush_segment("||")
            continue
        if cmd.startswith("|&", i):
            i += 2
            flush_segment("|&")
            continue
        if ch in (";", "|", "&", "(", ")"):
            i += 1
            flush_segment(ch)
            continue
        if ch in ("{", "}") and not cmd.startswith("{}", i):
            i += 1
            flush_segment(ch)
            continue
        if ch in ("=", "<", ">") and i + 1 < n and cmd[i + 1] == "(":
            end = _match_balanced_paren(cmd, i + 1)
            if end != -1:
                raw_ps = cmd[i : end + 1]
                cur.words.append(Word(raw=raw_ps, value=raw_ps, has_cmd_subst=True))
                i = end + 1
                continue
        if ch in ("<", ">") or (
            ch.isdigit()
            and i + 1 < n
            and cmd[i + 1] in ("<", ">")
            and (i == 0 or cmd[i - 1] in (" ", "\t", "\n", ";", "&", "|"))
        ):
            if ch.isdigit():
                i += 1
            if cmd.startswith("<<<", i):
                op = "<<<"
                i += 3
            elif cmd.startswith("<<-", i):
                op = "<<-"
                i += 3
            elif cmd.startswith("<<", i):
                op = "<<"
                i += 2
            elif cmd.startswith(">|", i):
                op = ">|"
                i += 2
            elif cmd.startswith(">>", i):
                op = ">>"
                i += 2
            elif cmd.startswith("<>", i):
                op = "<>"
                i += 2
            elif cmd.startswith(">&", i) or cmd.startswith("<&", i):
                op = cmd[i : i + 2]
                i += 2
            else:
                op = cmd[i]
                i += 1
            while i < n and cmd[i] in (" ", "\t"):
                i += 1
            if i < n and cmd[i] in ("<", ">", "(") and cmd.startswith(("(",), i + 1):
                end = _match_balanced_paren(cmd, i + 1)
                if end != -1:
                    tgt = cmd[i : end + 1]
                    cur.redirs.append(Redir(op=op, target=tgt, target_word=Word(raw=tgt, value=tgt, has_cmd_subst=True)))
                    i = end + 1
                    continue
            tw = read_word()
            r = Redir(op=op, target=tw.value, target_word=tw)
            cur.redirs.append(r)
            if op in ("<<", "<<-"):
                pending_heredocs.append((r, tw.value, op == "<<-"))
            continue

        w = read_word()
        if w.raw or w.value:
            cur.words.append(w)

    flush_segment("")
    consume_heredocs()
    return segments


class Analyzer:
    def __init__(self, initial_cwd: str | None = None, is_daemon: bool = False) -> None:
        self.initial_cwd = initial_cwd or os.getcwd()
        self.is_daemon = is_daemon
        self.nodes = 0
        self.env_vars: dict[str, str] = {}
        self.symlinks: dict[str, str] = {}
        self.loop_vars: dict[str, list[str]] = {}
        self.for_stack: list[str] = []
        self.case_stack: list[bool] = []
        self.if_depth: int = 0
        self._or_tainted: bool = False
        self.trashed_targets: set[str] = set()
        self.written_targets: dict[str, str | None] = {}

    def _canon_norm_key(self, raw_path: str, cwd: str | None) -> str:
        from protected_paths import normalize_apfs, resolve_canonical_target

        resolved = self._resolve_var_prefix(raw_path)
        canon, _ = resolve_canonical_target(resolved, cwd=cwd)
        return normalize_apfs(canon)

    def _has_dynamic_or_glob(self, text: str) -> bool:
        return any(ch in text for ch in ("$", "`", "*", "?", "["))

    def _truncation_risk(self, raw_target: str, cwd: str | None) -> str | None:
        """Return risk description if truncating raw_target could destroy data, else None."""
        from protected_paths import resolve_canonical_target

        resolved = self._resolve_var_prefix(raw_target)
        if not resolved or resolved == "/dev/null" or resolved.startswith("&") or resolved.isdigit():
            return None
        if self._has_dynamic_or_glob(resolved):
            return f"unresolved/glob target '{raw_target}'"
        if self._canon_norm_key(resolved, cwd) in self.trashed_targets:
            return None
        canon, _ = resolve_canonical_target(resolved, cwd=cwd)
        try:
            st = os.stat(canon)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            return f"inaccessible existing target '{raw_target}'"
        if stat.S_ISREG(st.st_mode) and st.st_size == 0:
            return None
        return f"existing non-empty file '{raw_target}' ({st.st_size} bytes)"

    def _record_trashed_targets(self, cmd_base: str, args: list[Word], cwd: str | None) -> None:
        if self._or_tainted or self.if_depth > 0 or self.case_stack:
            return
        after_dd = False
        for w in args:
            v = w.value
            if not after_dd and v == "--":
                after_dd = True
                continue
            if cmd_base == "safe-trash":
                if not after_dd and v in ("--json", "-h", "--help", "--version"):
                    continue
                if not after_dd and v.startswith("-") and v != "-":
                    continue
            elif not after_dd and v.startswith("-") and v != "-":
                continue
            resolved = self._resolve_var_prefix(v)
            if not resolved or self._has_dynamic_or_glob(resolved):
                continue
            self.trashed_targets.add(self._canon_norm_key(resolved, cwd))

    def _extract_literal_content(self, seg: Segment, prev_seg: Segment | None, cmd_base: str, words: list[Word]) -> str | None:
        if cmd_base in ("echo", "printf"):
            idx = 1
            while idx < len(words) and words[idx].value in ("-n", "-e", "-E"):
                idx += 1
            if any(w.has_cmd_subst for w in words[idx:]):
                return None
            return "\n".join(w.value for w in words[idx:]) if cmd_base == "echo" else "".join(w.value for w in words[idx:])
        if cmd_base == "cat":
            for r in seg.redirs:
                if r.op in ("<<", "<<-") and r.heredoc_body is not None:
                    return r.heredoc_body
                if r.op == "<<<" and r.target is not None:
                    return r.target
        if cmd_base == "tee" and prev_seg is not None and prev_seg.words:
            pbase = os.path.basename(prev_seg.words[0].value)
            if pbase in ("echo", "printf"):
                idx = 1
                while idx < len(prev_seg.words) and prev_seg.words[idx].value in ("-n", "-e", "-E"):
                    idx += 1
                if not any(w.has_cmd_subst for w in prev_seg.words[idx:]):
                    return "\n".join(w.value for w in prev_seg.words[idx:])
            if pbase == "cat":
                for r in prev_seg.redirs:
                    if r.op in ("<<", "<<-") and r.heredoc_body is not None:
                        return r.heredoc_body
                    if r.op == "<<<" and r.target is not None:
                        return r.target
        return None

    def _record_write_targets(self, seg: Segment, prev_seg: Segment | None, cmd_base: str, words: list[Word], cwd: str | None) -> None:
        static_body = self._extract_literal_content(seg, prev_seg, cmd_base, words)
        for r in seg.redirs:
            if r.op in (">", ">|", ">>", "<>"):
                tgt = self._resolve_var_prefix(r.target)
                if not tgt or tgt == "/dev/null" or tgt.startswith("&") or tgt.isdigit() or "$" in tgt:
                    continue
                key = self._canon_norm_key(tgt, cwd)
                if r.op == ">>" and key in self.written_targets and self.written_targets[key] is not None and static_body is not None:
                    self.written_targets[key] = f"{self.written_targets[key]}\n{static_body}"
                else:
                    self.written_targets[key] = static_body
        if cmd_base == "tee":
            for w in words[1:]:
                if w.value.startswith("-") or w.value == "/dev/null":
                    continue
                tgt = self._resolve_var_prefix(w.value)
                if tgt and "$" not in tgt:
                    key = self._canon_norm_key(tgt, cwd)
                    self.written_targets[key] = static_body
        if cmd_base in ("cp", "mv"):
            non_flags = [w.value for w in words[1:] if not w.value.startswith("-")]
            if len(non_flags) >= 2:
                srcs, dst = non_flags[:-1], non_flags[-1]
                dst_res = self._resolve_var_prefix(dst)
                if dst_res and dst_res != "/dev/null" and "$" not in dst_res:
                    dst_key = self._canon_norm_key(dst_res, cwd)
                    tainted_content: str | None = None
                    found_taint = False
                    for src in srcs:
                        src_res = self._resolve_var_prefix(src)
                        if src_res and "$" not in src_res:
                            sk = self._canon_norm_key(src_res, cwd)
                            if sk in self.written_targets:
                                found_taint = True
                                if tainted_content is None and self.written_targets[sk] is not None:
                                    tainted_content = self.written_targets[sk]
                    if found_taint:
                        self.written_targets[dst_key] = tainted_content

    def _bump_node(self) -> Decision | None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            return (FORCE_ASK, "delete-guard: command complexity limit exceeded; manual approval required")
        return None

    def analyze(self, cmd: str, depth: int = 0) -> Decision:
        if len(cmd.encode("utf-8", errors="replace")) > MAX_CMD_BYTES:
            return (FORCE_ASK, "delete-guard: CommandLine exceeds 64 KB inspection limit; manual confirmation required")
        if depth > MAX_DEPTH:
            return (FORCE_ASK, "delete-guard: command nesting depth exceeded; manual confirmation required")
        if not cmd.strip():
            return (ALLOW, "")

        decision: Decision = (ALLOW, "")

        for sub in _extract_substitutions(cmd):
            over = self._bump_node()
            if over:
                return stricter(decision, over)
            decision = stricter(decision, self.analyze(sub, depth + 1))

        segments = _tokenize_shell(cmd)
        cwd: str | None = self.initial_cwd
        saved_case = self.case_stack
        saved_for = self.for_stack
        saved_loop = self.loop_vars
        saved_if = self.if_depth
        saved_or = self._or_tainted
        saved_trashed = self.trashed_targets
        self.case_stack = []
        self.for_stack = []
        self.loop_vars = dict(saved_loop)
        self.if_depth = 0
        self._or_tainted = False
        self.trashed_targets = set()
        try:
            for seg in segments:
                over = self._bump_node()
                if over:
                    return stricter(decision, over)
                if seg.prev_op != "&&":
                    self.trashed_targets.clear()
                if seg.prev_op == "||":
                    self._or_tainted = True
                elif seg.prev_op != "&&":
                    self._or_tainted = False
                prev_seg = segments[seg.prev_seg_index] if seg.prev_seg_index is not None else None
                seg_dec, cwd = self._analyze_segment(seg, prev_seg, cwd, depth)
                if self.case_stack and not self.case_stack[-1] and seg.next_op in (";;", ";&", ";;&"):
                    self.case_stack[-1] = True
                decision = stricter(decision, seg_dec)
        finally:
            self.case_stack = saved_case
            self.for_stack = saved_for
            self.loop_vars = saved_loop
            self.if_depth = saved_if
            self._or_tainted = saved_or
            self.trashed_targets = saved_trashed

        return decision

    def _resolve_var_prefix(self, text: str) -> str:
        """Substitute $HOME/${HOME} and simple tracked literal $VAR/${VAR} references."""
        home = os.path.expanduser("~")

        def repl(m: re.Match[str]) -> str:
            name = m.group(1) or m.group(2)
            if name == "HOME":
                return home
            return self.env_vars.get(name, m.group(0))

        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", repl, text)

    def _is_empty_echo(self, words: list[Word]) -> bool:
        idx = 1
        while idx < len(words):
            v = words[idx].value
            if v == "--":
                idx += 1
                break
            if v.startswith("-") and len(v) > 1 and all(ch in "neE" for ch in v[1:]):
                idx += 1
                continue
            break
        rem = words[idx:]
        return all(w.value == "" and not w.has_cmd_subst for w in rem)

    def _is_empty_printf(self, words: list[Word]) -> bool:
        idx = 1
        if idx < len(words) and words[idx].value == "--":
            idx += 1
        rem = words[idx:]
        if not rem:
            return True
        if any(w.has_cmd_subst for w in rem):
            return False
        fmt = rem[0].value
        pargs = rem[1:]
        if fmt == "":
            return all(w.value == "" for w in pargs)
        # Pure %.0s / %.0b always emits 0 bytes regardless of argument values
        if re.fullmatch(r"(?:%\.0[sb])+", fmt):
            return True
        # Format containing only empty-capable string specifiers (%s, %b, %.0s) with empty/omitted args
        return bool(re.fullmatch(r"(?:%(?:\.0)?[sb])+", fmt)) and all(w.value == "" for w in pargs)

    def _check_write_redirs(self, seg: Segment, cmd_base: str, words: list[Word], cwd: str | None) -> Decision:
        dec: Decision = (ALLOW, "")
        has_devnull_in = any(r.op == "<" and r.target == "/dev/null" for r in seg.redirs)
        is_blank_cmd = (
            cmd_base in ("", ":", "true")
            or (cmd_base == "cat" and (has_devnull_in or any(w.value == "/dev/null" for w in words[1:])))
            or (cmd_base == "printf" and self._is_empty_printf(words))
            or (cmd_base == "echo" and self._is_empty_echo(words))
        )
        if is_blank_cmd:
            for r in seg.redirs:
                if r.op in (">", ">|"):
                    risk = self._truncation_risk(r.target, cwd)
                    if risk:
                        qt = _sh_quote(r.target)
                        dec = stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-TRUNC-CMD",
                                    f"redirection '{r.op} {r.target}' blanks {risk}",
                                    f"safe-trash -- {qt} && : > {qt}",
                                ),
                            ),
                        )
        if cmd_base == "tee" and has_devnull_in:
            after_dd = False
            is_append = False
            targets: list[str] = []
            for w in words[1:]:
                v = w.value
                if not after_dd and v == "--":
                    after_dd = True
                    continue
                if not after_dd and v == "--append":
                    is_append = True
                    continue
                if not after_dd and v.startswith("-") and not v.startswith("--") and v != "-":
                    if "a" in v[1:]:
                        is_append = True
                    continue
                targets.append(v)
            if not is_append:
                for tgt in targets:
                    risk = self._truncation_risk(tgt, cwd)
                    if risk:
                        qt = _sh_quote(tgt)
                        dec = stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-TRUNC-CMD",
                                    f"'tee {tgt} < /dev/null' blanks {risk}",
                                    f"safe-trash -- {qt} && : > {qt}",
                                ),
                            ),
                        )
        return dec

    def _check_truncate_cmd(self, args: list[Word], cwd: str | None) -> Decision:
        vals = [w.value for w in args]
        targets: list[str] = []
        i = 0
        after_dd = False
        while i < len(vals):
            v = vals[i]
            if not after_dd and v == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and v in ("-s", "--size", "-r", "--reference") and i + 1 < len(vals):
                i += 2
                continue
            if not after_dd and (
                v.startswith(("--size=", "--reference="))
                or (v.startswith(("-s", "-r")) and len(v) > 2)
            ):
                i += 1
                continue
            if not after_dd and v.startswith("-") and v != "-":
                i += 1
                continue
            targets.append(v)
            i += 1
        if not targets:
            return (
                DENY,
                _dg(
                    "DG-TRUNC-CMD",
                    "'truncate' irreversibly discards file contents",
                    "safe-trash -- <file> && : > <file>",
                ),
            )
        dec: Decision = (ALLOW, "")
        for tgt in targets:
            risk = self._truncation_risk(tgt, cwd)
            if risk:
                qt = _sh_quote(tgt)
                dec = stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-TRUNC-CMD",
                            f"'truncate' blanks {risk}",
                            f"safe-trash -- {qt} && : > {qt}",
                        ),
                    ),
                )
        return dec

    def _analyze_segment(
        self,
        seg: Segment,
        prev_seg: Segment | None,
        cwd: str | None,
        depth: int,
    ) -> tuple[Decision, str | None]:
        dec: Decision = (ALLOW, "")
        words = list(seg.words)

        if self.case_stack:
            if self.case_stack[-1]:
                if words and words[0].value == "esac":
                    self.case_stack.pop()
                    self.trashed_targets.clear()
                    words.pop(0)
                else:
                    if seg.next_op == ")":
                        self.case_stack[-1] = False
                    return stricter(dec, self._check_write_redirs(seg, "", words, cwd)), cwd
            elif words and words[0].value == "esac":
                self.case_stack.pop()
                self.trashed_targets.clear()
                words.pop(0)

        while words and words[0].value in ("then", "else", "do", "!", "coproc"):
            if words[0].value == "else":
                self.trashed_targets.clear()
            words.pop(0)

        if words and words[0].value in ("if", "elif", "fi"):
            kw = words.pop(0).value
            self.trashed_targets.clear()
            if kw == "if":
                self.if_depth += 1
            elif kw == "fi":
                self.if_depth = max(0, self.if_depth - 1)

        if words and words[0].value in ("for", "select") and len(words) >= 2 and _IDENT_RE.match(words[1].value):
            var_name = words[1].value
            self.for_stack.append(var_name)
            if len(words) >= 3 and words[2].value == "in":
                items = words[3:]
                if items and len(items) <= 64 and all(
                    not w.has_cmd_subst and not w.has_unquoted_glob and "$" not in w.value and "`" not in w.value
                    for w in items
                ):
                    self.loop_vars[var_name] = [w.value for w in items]
                else:
                    self.loop_vars.pop(var_name, None)
            else:
                self.loop_vars.pop(var_name, None)
            return stricter(dec, self._check_write_redirs(seg, "", words, cwd)), cwd

        if words and words[0].value in ("while", "until"):
            self.for_stack.append("")
            words.pop(0)

        if words and words[0].value == "done":
            if self.for_stack:
                popped_var = self.for_stack.pop()
                if popped_var:
                    self.loop_vars.pop(popped_var, None)
            words.pop(0)

        if words and words[0].value == "case" and len(words) >= 3:
            wvals = [w.value for w in words]
            if "in" in wvals[2:]:
                self.trashed_targets.clear()
                self.case_stack.append(seg.next_op != ")")
                return stricter(dec, self._check_write_redirs(seg, "", words, cwd)), cwd

        while words and words[0].value in _CONTROL_KEYWORDS:
            kw = words.pop(0).value
            if kw in ("if", "elif", "else", "fi", "case", "esac"):
                self.trashed_targets.clear()
            if kw == "if":
                self.if_depth += 1
            elif kw == "fi":
                self.if_depth = max(0, self.if_depth - 1)

        if not words:
            dec = stricter(dec, self._check_write_redirs(seg, "", words, cwd))
            return dec, cwd

        while words:
            m = _VAR_ASSIGN_RE.match(words[0].value)
            if not m or not words[0].assign_lhs_unquoted:
                break
            k, v = m.group(1), m.group(2)
            v_exp = _expand_user_path(self._resolve_var_prefix(v))
            if _SAFE_SH_ASSIGN_VAL_RE.match(v_exp) and "$" not in v_exp:
                self.env_vars[k] = v_exp
            words.pop(0)

        if not words:
            dec = stricter(dec, self._check_write_redirs(seg, "", words, cwd))
            self._record_write_targets(seg, prev_seg, "", [], cwd)
            return dec, cwd

        first_base = os.path.basename(words[0].value)
        if first_base in ("cd", "pushd") and len(words) >= 2:
            target = _expand_user_path(self._resolve_var_prefix(words[1].value))
            if "$" in target or "`" in target:
                return dec, None
            if os.path.isabs(target):
                new_cwd = target
            elif cwd:
                new_cwd = os.path.normpath(os.path.join(cwd, target))
            else:
                new_cwd = None
            return dec, new_cwd

        while words:
            w0 = words[0]
            cmd_val = w0.value
            base = os.path.basename(cmd_val) if "/" in cmd_val else cmd_val

            if base == "rtk":
                words.pop(0)
                if words and words[0].value in ("bypass", "proxy"):
                    words.pop(0)
                continue
            if base == "env":
                words.pop(0)
                while words:
                    w_val = words[0].value
                    if w_val in ("-i", "--ignore-environment", "-0", "--null", "-v"):
                        words.pop(0)
                    elif w_val in ("-u", "--unset", "-C", "--chdir", "-P") and len(words) >= 2:
                        words.pop(0)
                        words.pop(0)
                    elif w_val.startswith(("--unset=", "--chdir=")) or (w_val.startswith(("-u", "-C", "-P")) and len(w_val) > 2):
                        words.pop(0)
                    elif w_val in ("-S", "--split-string") and len(words) >= 2:
                        words.pop(0)
                        s_arg = words.pop(0).value
                        dec = stricter(dec, self.analyze(s_arg, depth + 1))
                    elif w_val.startswith("--split-string="):
                        s_arg = words.pop(0).value.split("=", 1)[1]
                        dec = stricter(dec, self.analyze(s_arg, depth + 1))
                    elif w_val.startswith("-S") and len(w_val) > 2:
                        s_arg = words.pop(0).value[2:]
                        dec = stricter(dec, self.analyze(s_arg, depth + 1))
                    elif _VAR_ASSIGN_RE.match(w_val) and words[0].assign_lhs_unquoted:
                        words.pop(0)
                    elif w_val == "--":
                        words.pop(0)
                        break
                    else:
                        break
                continue
            if base in ("sudo", "doas"):
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt in ("-u", "-g", "-p", "-C", "-D", "-r", "-t") and words:
                        words.pop(0)
                    if opt == "--":
                        break
                continue
            if base == "command":
                if len(words) >= 2 and words[1].value in ("-v", "-V"):
                    return dec, cwd
                words.pop(0)
                while words and words[0].value in ("-p", "--"):
                    if words.pop(0).value == "--":
                        break
                continue
            if base == "exec":
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt == "-a" and words:
                        words.pop(0)
                        continue
                    if opt.startswith("-a") and len(opt) > 2:
                        continue
                    if opt == "--":
                        break
                continue
            if base in ("builtin", "noglob", "nocorrect", "time", "nohup"):
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    if words.pop(0).value == "--":
                        break
                continue
            if base == "nice":
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt == "-n" and words:
                        words.pop(0)
                    elif re.match(r"^-n-?\d+$", opt) or re.match(r"^--?\d+$", opt):
                        continue
                    elif opt == "--":
                        break
                    else:
                        break
                continue
            if base == "caffeinate":
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt in ("-t", "-w") and words:
                        words.pop(0)
                    if opt == "--":
                        break
                continue
            if base == "arch":
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt in ("-d", "-e") and words:
                        words.pop(0)
                    elif opt.startswith(("-d", "-e")) and len(opt) > 2:
                        continue
                    elif opt == "--":
                        break
                continue
            if base in ("timeout", "gtimeout"):
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt in ("-s", "--signal", "-k", "--kill-after") and words:
                        words.pop(0)
                    if opt == "--":
                        break
                if words:
                    words.pop(0)
                continue
            if base == "stdbuf":
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    words.pop(0)
                continue
            if base == "repeat" and len(words) >= 3:
                words.pop(0)
                words.pop(0)
                continue
            if base in ("npx", "pnpx", "bunx"):
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt in ("-p", "--package", "-c", "--call") and words:
                        pkg = words.pop(0).value
                        if opt in ("-c", "--call"):
                            dec = stricter(dec, self.analyze(pkg, depth + 1))
                        elif "rimraf" in pkg or "del-cli" in pkg or "trash-empty" in pkg:
                            return (
                                stricter(
                                    dec,
                                    (
                                        DENY,
                                        _dg(
                                            "DG-DEL-CMD",
                                            f"'{base} -p {pkg}' permanently deletes files",
                                            "safe-trash -- <path>...",
                                        ),
                                    ),
                                ),
                                cwd,
                            )
                    if opt == "--":
                        break
                continue
            if base in ("pnpm", "npm", "yarn") and len(words) >= 2 and words[1].value in ("exec", "dlx"):
                words.pop(0)
                words.pop(0)
                while words and words[0].value == "--":
                    words.pop(0)
                continue
            if base in ("pnpm", "yarn") and len(words) >= 2 and words[1].value in (_DIRECT_DELETE_CMDS | _SYS_DESTRUCTIVE_CMDS | {"shx"}):
                words.pop(0)
                continue
            if base == "uv" and len(words) >= 2 and words[1].value == "run":
                words.pop(0)
                words.pop(0)
                rewrote_to_python = False
                while words and words[0].value.startswith("-"):
                    opt = words[0].value
                    if opt == "--":
                        words.pop(0)
                        break
                    if opt in ("-m", "--module"):
                        words[0] = Word("-m", "-m")
                        words.insert(0, Word("python3", "python3"))
                        rewrote_to_python = True
                        break
                    if opt.startswith("--module="):
                        mod = opt.split("=", 1)[1]
                        words[0] = Word("-m", "-m")
                        words.insert(1, Word(mod, mod))
                        words.insert(0, Word("python3", "python3"))
                        rewrote_to_python = True
                        break
                    if opt in _UV_RUN_ARG_TAKING and len(words) >= 2:
                        words.pop(0)
                        words.pop(0)
                        continue
                    if "=" in opt and opt.split("=", 1)[0] in _UV_RUN_ARG_TAKING:
                        words.pop(0)
                        continue
                    words.pop(0)
                if rewrote_to_python:
                    break
                continue
            if base == "uvx":
                words.pop(0)
                while words and words[0].value.startswith("-"):
                    opt = words.pop(0).value
                    if opt in ("--from", "--with", "-w", "--python", "-p") and words:
                        words.pop(0)
                continue
            if base in ("pipx", "poetry", "conda") and len(words) >= 2 and words[1].value == "run":
                words.pop(0)
                words.pop(0)
                if base == "conda" and words and words[0].value in ("-n", "-p") and len(words) >= 2:
                    words.pop(0)
                    words.pop(0)
                continue
            break

        if not words:
            dec = stricter(dec, self._check_write_redirs(seg, "", words, cwd))
            return dec, cwd

        cmd_word = words[0]
        raw_cmd_val = cmd_word.value
        if (
            raw_cmd_val.startswith("=")
            and not cmd_word.has_single_quote
            and not cmd_word.has_double_quote
            and not cmd_word.has_cmd_subst
            and len(raw_cmd_val) > 1
        ):
            raw_cmd_val = raw_cmd_val[1:]
        cmd_base_raw = raw_cmd_val.rsplit("/", 1)[-1] if "/" in raw_cmd_val else raw_cmd_val

        dec = stricter(dec, self._check_write_redirs(seg, cmd_base_raw, words, cwd))
        self._record_write_targets(seg, prev_seg, cmd_base_raw, words, cwd)

        resolved_val = self._resolve_var_prefix(raw_cmd_val)
        resolved_base = resolved_val.rsplit("/", 1)[-1] if "/" in resolved_val else resolved_val

        if cmd_word.has_ansi_c:
            if resolved_base in _DIRECT_DELETE_CMDS:
                return (
                    stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-CMD",
                                f"obfuscated delete command '{resolved_base}' is blocked",
                                "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>)",
                            ),
                        ),
                    ),
                    cwd,
                )
            if resolved_base in _SYS_DESTRUCTIVE_CMDS:
                return (
                    stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-SYS",
                                f"obfuscated destructive command '{resolved_base}' is blocked",
                                "manual user action only",
                            ),
                        ),
                    ),
                    cwd,
                )
            return dec, cwd

        if "$" in cmd_base_raw or "`" in cmd_base_raw:
            if resolved_base != cmd_base_raw and "$" not in resolved_base and "`" not in resolved_base:
                cmd_base = resolved_base
            else:
                lm = re.fullmatch(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", raw_cmd_val)
                lvar = (lm.group(1) or lm.group(2)) if lm else ""
                lit_items = self.loop_vars.get(lvar) if lvar else None
                if lit_items:
                    saved_items = self.loop_vars.pop(lvar, None)
                    try:
                        for lit in lit_items:
                            over = self._bump_node()
                            if over:
                                return stricter(dec, over), cwd
                            sub_seg = Segment(
                                pipe_from_prev=seg.pipe_from_prev,
                                prev_op=seg.prev_op,
                                prev_seg_index=seg.prev_seg_index,
                            )
                            sub_seg.words = [Word(raw=lit, value=lit)] + words[1:]
                            sub_seg.redirs = seg.redirs
                            sub_seg.pipe_to_next = seg.pipe_to_next
                            sub_seg.next_op = seg.next_op
                            sub_dec, _ = self._analyze_segment(sub_seg, prev_seg, cwd, depth)
                            dec = stricter(dec, sub_dec)
                    finally:
                        if saved_items is not None:
                            self.loop_vars[lvar] = saved_items
                    return dec, cwd
                # v3.0.0: unresolved command variables (e.g. "$BIN" --version) are allowed
                return dec, cwd
        else:
            cmd_base = cmd_base_raw

        if cmd_base == "ln":
            non_flags = [w.value for w in words[1:] if not w.value.startswith("-")]
            if len(non_flags) >= 2:
                tgt_path, link_path = non_flags[0], non_flags[1]
                abs_link = link_path if os.path.isabs(link_path) else os.path.join(cwd or os.getcwd(), link_path)
                self.symlinks[os.path.normpath(abs_link)] = tgt_path

        abs_cmd_cand = expanded_abs(resolved_val, cwd) if "/" in resolved_val else None
        if abs_cmd_cand and os.path.normpath(abs_cmd_cand) in self.symlinks:
            target = self.symlinks[os.path.normpath(abs_cmd_cand)]
            tbase = os.path.basename(target)
            if tbase in _DIRECT_DELETE_CMDS:
                return (
                    stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-CMD",
                                f"symlink '{resolved_val}' points to forbidden delete command '{tbase}'",
                                "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>)",
                            ),
                        ),
                    ),
                    cwd,
                )
        if resolved_val and cmd_base not in _NO_OP_CMDS and not any(c in cmd_base for c in _GLOB_CHARS):
            which_path = abs_cmd_cand if (abs_cmd_cand and os.path.lexists(abs_cmd_cand)) else _which(resolved_val)
            if which_path:
                real_bin = os.path.realpath(which_path)
                real_base = os.path.basename(real_bin)
                if real_base in _DIRECT_DELETE_CMDS and cmd_base not in ("safe-trash", "safe-restore"):
                    return (
                        stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-DEL-CMD",
                                    f"'{raw_cmd_val}' resolves to forbidden delete binary '{real_base}'",
                                    "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>)",
                                ),
                            ),
                        ),
                        cwd,
                    )

        # 1. Direct forbidden delete / sys-destructive commands
        if cmd_base in _DIRECT_DELETE_CMDS:
            return (
                stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-DEL-CMD",
                            f"'{cmd_base}' permanently deletes files",
                            "safe-trash -- <path>... (EXDEV: /usr/bin/trash <path>; undo: safe-restore --last)",
                        ),
                    ),
                ),
                cwd,
            )

        if cmd_base in _SYS_DESTRUCTIVE_CMDS:
            return (
                stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-DEL-SYS",
                            f"'{cmd_base}' permanently purges Trash",
                            "manual user action only",
                        ),
                    ),
                ),
                cwd,
            )

        if cmd_base == "zmodload" and any("zsh/files" in w.value for w in words[1:]):
            return (
                stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-DEL-CMD",
                            "'zmodload zsh/files' exposes built-in zf_rm/zf_rmdir",
                            "safe-trash -- <path>...",
                        ),
                    ),
                ),
                cwd,
            )

        if cmd_base in _MULTI_CALL_WRAPPERS and len(words) >= 2:
            sub = os.path.basename(words[1].value)
            if sub in _DIRECT_DELETE_CMDS:
                return (
                    stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-CMD",
                                f"'{cmd_base} {sub}' permanently deletes files",
                                "safe-trash -- <path>...",
                            ),
                        ),
                    ),
                    cwd,
                )

        if cmd_base == "shx" and len(words) >= 2 and words[1].value in ("rm", "rmdir", "unlink"):
            return (
                stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-DEL-CMD",
                            f"'shx {words[1].value}' permanently deletes files",
                            "safe-trash -- <path>...",
                        ),
                    ),
                ),
                cwd,
            )

        if cmd_base == "truncate":
            dec = stricter(dec, self._check_truncate_cmd(words[1:], cwd))
            return dec, cwd

        if cmd_base == "tmutil" and len(words) >= 2 and words[1].value == "delete":
            return (
                stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-DEL-SYS",
                            "'tmutil delete' permanently deletes backups",
                            "manual user action only",
                        ),
                    ),
                ),
                cwd,
            )

        if cmd_base == "diskutil" and len(words) >= 2 and words[1].value in ("eraseDisk", "eraseVolume", "apfs"):
            joined = " ".join(w.value for w in words[1:4])
            if words[1].value != "apfs" or "deleteVolume" in joined or "deleteContainer" in joined:
                return (
                    stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-SYS",
                                f"destructive 'diskutil {joined}' permanently erases volumes/data",
                                "manual user action only",
                            ),
                        ),
                    ),
                    cwd,
                )

        # 2. Shell launchers & nested evaluators (v3.0.0: no FORCE_ASK on dynamic eval/source/trap)
        if cmd_base in _SHELLS:
            dec = stricter(dec, self._check_shell_invocation(cmd_base, words[1:], seg, prev_seg, cwd, depth))
            return dec, cwd

        if cmd_base == "eval":
            if len(words) >= 2:
                eval_str = " ".join(w.value for w in words[1:])
                dec = stricter(dec, self.analyze(eval_str, depth + 1))
            return dec, cwd

        if cmd_base in ("source", "."):
            if len(words) >= 2:
                sp = words[1].value
                if "$" not in sp and "`" not in sp:
                    dec = stricter(dec, self._inspect_script_path(sp, cwd, "shell", depth))
            return dec, cwd

        if cmd_base == "trap":
            if len(words) >= 2 and not words[1].value.startswith("-"):
                trap_cmd = words[1].value
                dec = stricter(dec, self.analyze(trap_cmd, depth + 1))
            return dec, cwd

        if cmd_base == "alias":
            for w in words[1:]:
                if "=" in w.value:
                    _, rhs = w.value.split("=", 1)
                    dec = stricter(dec, self.analyze(rhs, depth + 1))
            return dec, cwd

        # 3. Batch / executor tools
        if cmd_base in ("find", "gfind"):
            dec = stricter(dec, self._check_find(words[1:], depth))
            return dec, cwd

        if cmd_base in ("fd", "fdfind"):
            dec = stricter(dec, self._check_fd(words[1:], depth))
            return dec, cwd

        if cmd_base in ("xargs", "gxargs"):
            dec = stricter(dec, self._check_xargs(words[1:], depth))
            return dec, cwd

        if cmd_base == "zargs":
            if "--" in [w.value for w in words[1:]]:
                idx_dd = [w.value for w in words[1:]].index("--")
                tail = words[1:][idx_dd + 1 :]
                if tail:
                    dec = stricter(dec, self.analyze(" ".join(_sh_quote(w.value) for w in tail), depth + 1))
            return dec, cwd

        if cmd_base == "parallel":
            tail = [w.value for w in words[1:] if not w.value.startswith("-") and w.value != ":::"]
            if tail:
                dec = stricter(dec, self.analyze(" ".join(tail), depth + 1))
            return dec, cwd

        # 4. Git
        if cmd_base == "git":
            dec = stricter(dec, self._check_git(words[1:], cwd))
            return dec, cwd

        # 5. Other destructive file flags & blanking commands
        if cmd_base == "rsync":
            for w in words[1:]:
                if w.value.startswith("--delete") or w.value in ("--del", "--remove-source-files"):
                    return (
                        stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-DEL-FLAG",
                                    f"'rsync {w.value}' permanently deletes files",
                                    "rsync --backup --backup-dir=<bak_dir> (or preview with -n and move via safe-trash)",
                                ),
                            ),
                        ),
                        cwd,
                    )

        if cmd_base == "tar" and any(w.value == "--remove-files" for w in words[1:]):
            return (
                stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-DEL-FLAG",
                            "'tar --remove-files' permanently deletes source files",
                            "archive with tar first, then safe-trash -- <source>",
                        ),
                    ),
                ),
                cwd,
            )

        if cmd_base == "zip":
            for w in words[1:]:
                if w.value == "--move" or (w.value.startswith("-") and not w.value.startswith("--") and "m" in w.value[1:]):
                    return (
                        stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-DEL-FLAG",
                                    "'zip -m/--move' permanently deletes source files",
                                    "archive with zip first, then safe-trash -- <source>",
                                ),
                            ),
                        ),
                        cwd,
                    )

        if cmd_base == "mv":
            non_flags = [w.value for w in words[1:] if not w.value.startswith("-")]
            if non_flags and non_flags[-1] == "/dev/null":
                return (
                    stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-CMD",
                                "'mv ... /dev/null' discards files irreversibly",
                                "safe-trash -- <path>...",
                            ),
                        ),
                    ),
                    cwd,
                )
            return dec, cwd

        if cmd_base == "cp":
            non_flags = [w.value for w in words[1:] if not w.value.startswith("-")]
            if len(non_flags) >= 2 and non_flags[0] == "/dev/null" and non_flags[-1] != "/dev/null":
                risk = self._truncation_risk(non_flags[-1], cwd)
                if risk:
                    qt = _sh_quote(non_flags[-1])
                    dec = stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-TRUNC-CMD",
                                f"'cp /dev/null {non_flags[-1]}' blanks {risk}",
                                f"safe-trash -- {qt} && : > {qt}",
                            ),
                        ),
                    )
            return dec, cwd

        if cmd_base in ("install", "ginstall"):
            pos: list[str] = []
            is_dir_mode = False
            target_dir: str | None = None
            after_dd = False
            idx = 1
            while idx < len(words):
                val = words[idx].value
                if after_dd:
                    pos.append(val)
                    idx += 1
                    continue
                if val == "--":
                    after_dd = True
                    idx += 1
                    continue
                if val == "--directory":
                    is_dir_mode = True
                    idx += 1
                    continue
                if val in ("--mode", "--owner", "--group", "--suffix", "--target-directory"):
                    if val == "--target-directory" and idx + 1 < len(words):
                        target_dir = words[idx + 1].value
                    idx += 2
                    continue
                if val.startswith("--target-directory="):
                    target_dir = val.split("=", 1)[1]
                    idx += 1
                    continue
                if val.startswith("--"):
                    idx += 1
                    continue
                if val.startswith("-") and val != "-":
                    flags = val[1:]
                    skip_next = False
                    fpos = 0
                    while fpos < len(flags):
                        ch = flags[fpos]
                        if ch == "d":
                            is_dir_mode = True
                        elif ch in ("m", "o", "g", "f", "B", "t"):
                            attached = flags[fpos + 1 :]
                            if ch == "t":
                                if attached:
                                    target_dir = attached
                                elif idx + 1 < len(words):
                                    target_dir = words[idx + 1].value
                            if not attached:
                                skip_next = True
                            break
                        fpos += 1
                    idx += 2 if skip_next else 1
                    continue
                pos.append(val)
                idx += 1

            if not is_dir_mode:
                dst: str | None = None
                if target_dir is not None and "/dev/null" in pos:
                    dst = os.path.join(target_dir, "null")
                elif len(pos) >= 2 and "/dev/null" in pos[:-1] and pos[-1] != "/dev/null":
                    dst = pos[-1]
                if dst is not None:
                    risk = self._truncation_risk(dst, cwd)
                    if risk:
                        qt = _sh_quote(dst)
                        dec = stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-TRUNC-CMD",
                                    f"'{cmd_base} /dev/null {dst}' blanks {risk}",
                                    f"safe-trash -- {qt} && : > {qt}",
                                ),
                            ),
                        )
            return dec, cwd

        if cmd_base == "dd":
            for w in words[1:]:
                if w.value.startswith("of="):
                    of_tgt = w.value[3:]
                    risk = self._truncation_risk(of_tgt, cwd)
                    if risk:
                        qt = _sh_quote(of_tgt)
                        dec = stricter(
                            dec,
                            (
                                DENY,
                                _dg(
                                    "DG-TRUNC-CMD",
                                    f"'dd of={of_tgt}' overwrites/truncates {risk}",
                                    f"safe-trash -- {qt} && dd ... (or cp -p {qt} {qt}.bak.$(date +%Y%m%d-%H%M%S))",
                                ),
                            ),
                        )
            return dec, cwd

        # 6. Safe trash tracking (for `safe-trash -- f && : > f`)
        if cmd_base == "safe-trash" or (abs_cmd_cand and os.path.realpath(abs_cmd_cand) == "/usr/bin/trash"):
            self._record_trashed_targets(cmd_base, words[1:], cwd)
            return dec, cwd

        if cmd_base == "safe-restore":
            return dec, cwd

        # 7. Interpreters & AppleScript / sqlite3
        if _PY_BIN_RE.match(cmd_base):
            dec = stricter(dec, self._check_python_invocation(cmd_base, words[1:], seg, prev_seg, cwd, depth))
            return dec, cwd

        if _JS_BIN_RE.match(cmd_base):
            dec = stricter(dec, self._check_js_invocation(cmd_base, words[1:], seg, prev_seg, cwd, depth))
            return dec, cwd

        if cmd_base in ("perl", "ruby", "php", "swift", "awk", "gawk", "osascript", "sqlite3"):
            dec = stricter(dec, self._check_other_interp(cmd_base, words[1:], seg, prev_seg, cwd, depth))
            return dec, cwd

        # 8. Direct execution of local script file (e.g., ./_del.py, /tmp/del.sh)
        if ("/" in resolved_val or resolved_val.startswith("./")) and "$" not in resolved_val:
            from script_inspector import (
                is_exempt_build_wrapper,
                is_native_or_system_binary,
            )

            abs_p = expanded_abs(resolved_val, cwd)
            taint_key = self._canon_norm_key(resolved_val, cwd)
            is_tainted = taint_key in self.written_targets
            if (
                not is_exempt_build_wrapper(raw_cmd_val, abs_p)
                and (os.path.lexists(abs_p) or is_tainted)
                and os.path.basename(abs_p) not in ("safe-trash", "safe-restore")
                and (is_tainted or not is_native_or_system_binary(abs_p))
            ):
                dec = stricter(dec, self._inspect_script_path(resolved_val, cwd, None, depth))

        return dec, cwd

    def _check_pipe_upstream(
        self,
        prev_seg: Segment | None,
        lang: str,
        depth: int,
        cwd: str | None = None,
    ) -> Decision:
        if prev_seg is None or not prev_seg.words:
            return (ALLOW, "")
        up_base = os.path.basename(prev_seg.words[0].value)
        if up_base in ("echo", "printf"):
            idx = 1
            while idx < len(prev_seg.words) and prev_seg.words[idx].value in ("-n", "-e", "-E"):
                idx += 1
            lit = " ".join(w.value for w in prev_seg.words[idx:])
            if lang == "shell":
                return self.analyze(lit, depth + 1)
            if lang == "python":
                from script_inspector import inspect_python

                eff_cwd = cwd or self.initial_cwd
                return inspect_python(
                    lit,
                    lambda s: self.analyze(s, depth + 1),
                    "piped python",
                    truncation_checker=lambda p: self._truncation_risk(p, eff_cwd),
                    allow_dynamic_open_trunc=True,
                )
            if lang == "js":
                from script_inspector import inspect_js

                return inspect_js(lit, lambda s: self.analyze(s, depth + 1), "piped js")
            from script_inspector import inspect_other_lang

            return inspect_other_lang(lang, lit, lambda s: self.analyze(s, depth + 1), f"piped {lang}")
        # v3.0.0: non-echo/printf pipes are allowed (no anti-jailbreak popup)
        return (ALLOW, "")

    def _check_shell_invocation(
        self,
        cmd_base: str,
        args: list[Word],
        seg: Segment,
        prev_seg: Segment | None,
        cwd: str | None,
        depth: int,
    ) -> Decision:
        dec: Decision = (ALLOW, "")
        vals = [w.value for w in args]

        i = 0
        saw_n = False
        while i < len(vals):
            v = vals[i]
            if v == "--":
                i += 1
                break
            if v in ("-o", "+o", "-O", "+O") and i + 1 < len(vals):
                i += 2
                continue
            if v.startswith(("+o", "+O")):
                i += 1
                continue
            if v.startswith("+"):
                if "n" in v[1:]:
                    saw_n = False
                i += 1
                continue
            if not v.startswith("-") or v == "-":
                break
            if v in ("--version", "--help"):
                i += 1
                continue
            if not v.startswith("--"):
                flags = v[1:]
                if "c" in flags:
                    if i + 1 < len(vals):
                        return self.analyze(vals[i + 1], depth + 1)
                    return (ALLOW, "")
                if "n" in flags:
                    saw_n = True
            i += 1

        if saw_n:
            return (ALLOW, "")

        for r in seg.redirs:
            if r.op == "<<<" and r.target is not None:
                dec = stricter(dec, self.analyze(r.target, depth + 1))
            elif r.op in ("<<", "<<-") and r.heredoc_body is not None:
                dec = stricter(dec, self.analyze(r.heredoc_body, depth + 1))

        if seg.pipe_from_prev:
            dec = stricter(dec, self._check_pipe_upstream(prev_seg, "shell", depth))

        if i < len(vals):
            script_arg = vals[i]
            if script_arg not in ("-", "/dev/stdin"):
                dec = stricter(dec, self._inspect_script_path(script_arg, cwd, "shell", depth))

        return dec

    def _check_python_invocation(
        self,
        cmd_base: str,
        args: list[Word],
        seg: Segment,
        prev_seg: Segment | None,
        cwd: str | None,
        depth: int,
    ) -> Decision:
        from script_inspector import inspect_python

        dec: Decision = (ALLOW, "")
        vals = [w.value for w in args]
        i = 0
        while i < len(vals):
            v = vals[i]
            if v == "--":
                i += 1
                break
            if v in ("-V", "-VV", "--version", "-h", "--help"):
                i += 1
                continue
            if v == "-c" or (v.startswith("-") and not v.startswith("--") and "c" in v[1:]):
                if v != "-c":
                    c_idx = v.index("c", 1)
                    attached = v[c_idx + 1 :]
                    if attached:
                        return stricter(
                            dec,
                            inspect_python(
                                attached,
                                lambda s: self.analyze(s, depth + 1),
                                f"{cmd_base} -c",
                                truncation_checker=lambda p: self._truncation_risk(p, cwd),
                                allow_dynamic_open_trunc=True,
                            ),
                        )
                if i + 1 < len(vals):
                    return stricter(
                        dec,
                        inspect_python(
                            vals[i + 1],
                            lambda s: self.analyze(s, depth + 1),
                            f"{cmd_base} -c",
                            truncation_checker=lambda p: self._truncation_risk(p, cwd),
                            allow_dynamic_open_trunc=True,
                        ),
                    )
                return dec
            if v == "-m" and i + 1 < len(vals):
                mod = vals[i + 1]
                mod_args = vals[i + 2 :]
                if mod == "timeit":
                    j = 0
                    while j < len(mod_args):
                        ma = mod_args[j]
                        if ma in ("-s", "--setup") and j + 1 < len(mod_args):
                            dec = stricter(
                                dec,
                                inspect_python(
                                    mod_args[j + 1],
                                    lambda s: self.analyze(s, depth + 1),
                                    "python -m timeit -s",
                                    truncation_checker=lambda p: self._truncation_risk(p, cwd),
                                    allow_dynamic_open_trunc=True,
                                ),
                            )
                            j += 2
                            continue
                        if ma.startswith("--setup="):
                            dec = stricter(
                                dec,
                                inspect_python(
                                    ma.split("=", 1)[1],
                                    lambda s: self.analyze(s, depth + 1),
                                    "python -m timeit --setup",
                                    truncation_checker=lambda p: self._truncation_risk(p, cwd),
                                    allow_dynamic_open_trunc=True,
                                ),
                            )
                            j += 1
                            continue
                        if ma in ("-n", "-r", "--number", "--repeat", "-u", "--unit") and j + 1 < len(mod_args):
                            j += 2
                            continue
                        if ma.startswith("-"):
                            j += 1
                            continue
                        dec = stricter(
                            dec,
                            inspect_python(
                                ma,
                                lambda s: self.analyze(s, depth + 1),
                                "python -m timeit",
                                truncation_checker=lambda p: self._truncation_risk(p, cwd),
                                allow_dynamic_open_trunc=True,
                            ),
                        )
                        j += 1
                    return dec
                if mod == "venv" and "--clear" in mod_args:
                    return stricter(
                        dec,
                        (
                            DENY,
                            _dg(
                                "DG-DEL-FLAG",
                                "'python -m venv --clear' wipes existing target directory",
                                "safe-trash -- <venv> && python3 -m venv <venv>",
                            ),
                        ),
                    )
                # v3.0.0: all other python -m modules (including pip) are allowed
                return dec
            if v.startswith("-"):
                if v in ("-W", "-X", "--check-hash-based-pycs"):
                    i += 2
                    continue
                i += 1
                continue
            break

        for r in seg.redirs:
            if r.op == "<<<" and r.target is not None:
                dec = stricter(
                    dec,
                    inspect_python(
                        r.target,
                        lambda s: self.analyze(s, depth + 1),
                        f"{cmd_base} <<<",
                        truncation_checker=lambda p: self._truncation_risk(p, cwd),
                        allow_dynamic_open_trunc=True,
                    ),
                )
            elif r.op in ("<<", "<<-") and r.heredoc_body is not None:
                dec = stricter(
                    dec,
                    inspect_python(
                        r.heredoc_body,
                        lambda s: self.analyze(s, depth + 1),
                        f"{cmd_base} heredoc",
                        truncation_checker=lambda p: self._truncation_risk(p, cwd),
                        allow_dynamic_open_trunc=True,
                    ),
                )

        if seg.pipe_from_prev:
            dec = stricter(dec, self._check_pipe_upstream(prev_seg, "python", depth, cwd=cwd))

        if i < len(vals):
            script_arg = vals[i]
            if script_arg != "-":
                dec = stricter(dec, self._inspect_script_path(script_arg, cwd, "python", depth))

        return dec

    def _check_js_invocation(
        self,
        cmd_base: str,
        args: list[Word],
        seg: Segment,
        prev_seg: Segment | None,
        cwd: str | None,
        depth: int,
    ) -> Decision:
        from script_inspector import inspect_js

        dec: Decision = (ALLOW, "")
        vals = [w.value for w in args]
        i = 0
        if cmd_base == "deno" and vals and vals[0] == "eval":
            eval_args = vals[1:]
            j = 0
            while j < len(eval_args) and eval_args[j].startswith("-"):
                j += 1
            if j < len(eval_args):
                return stricter(dec, inspect_js(eval_args[j], lambda s: self.analyze(s, depth + 1), "deno eval"))
            return dec

        while i < len(vals):
            v = vals[i]
            if v == "--":
                i += 1
                break
            if v in ("-v", "--version", "-h", "--help"):
                i += 1
                continue
            if v in ("-e", "--eval", "-p", "--print", "-pe") and i + 1 < len(vals):
                return stricter(dec, inspect_js(vals[i + 1], lambda s: self.analyze(s, depth + 1), f"{cmd_base} {v}"))
            if v.startswith(("--eval=", "--print=", "-e=", "-p=")):
                code = v.split("=", 1)[1]
                return stricter(dec, inspect_js(code, lambda s: self.analyze(s, depth + 1), f"{cmd_base} {v.split('=', 1)[0]}="))
            if v in ("-r", "--require", "--import") and i + 1 < len(vals):
                mod_arg = vals[i + 1]
                if "/" in mod_arg or mod_arg.startswith((".", "~")):
                    abs_m = expanded_abs(mod_arg, cwd)
                    if os.path.lexists(abs_m):
                        dec = stricter(dec, self._inspect_script_path(mod_arg, cwd, "js", depth))
                i += 2
                continue
            if v.startswith(("--require=", "--import=", "-r=")):
                mod_arg = v.split("=", 1)[1]
                if "/" in mod_arg or mod_arg.startswith((".", "~")):
                    abs_m = expanded_abs(mod_arg, cwd)
                    if os.path.lexists(abs_m):
                        dec = stricter(dec, self._inspect_script_path(mod_arg, cwd, "js", depth))
                i += 1
                continue
            if v.startswith("-"):
                i += 1
                continue
            break

        for r in seg.redirs:
            if r.op == "<<<" and r.target is not None:
                dec = stricter(dec, inspect_js(r.target, lambda s: self.analyze(s, depth + 1), f"{cmd_base} <<<"))
            elif r.op in ("<<", "<<-") and r.heredoc_body is not None:
                dec = stricter(dec, inspect_js(r.heredoc_body, lambda s: self.analyze(s, depth + 1), f"{cmd_base} heredoc"))

        if seg.pipe_from_prev:
            dec = stricter(dec, self._check_pipe_upstream(prev_seg, "js", depth))

        if i < len(vals):
            script_arg = vals[i]
            if script_arg != "-":
                dec = stricter(dec, self._inspect_script_path(script_arg, cwd, "js", depth))

        return dec

    def _check_other_interp(
        self,
        cmd_base: str,
        args: list[Word],
        seg: Segment,
        prev_seg: Segment | None,
        cwd: str | None,
        depth: int,
    ) -> Decision:
        lang = "awk" if cmd_base == "gawk" else cmd_base
        vals = [w.value for w in args]
        dec: Decision = (ALLOW, "")
        from script_inspector import inspect_other_lang

        if lang == "osascript":
            script_parts: list[str] = []
            pos_args: list[str] = []
            i = 0
            while i < len(vals):
                v = vals[i]
                if v == "--":
                    pos_args.extend(vals[i + 1 :])
                    break
                if v == "-e" and i + 1 < len(vals):
                    script_parts.append(vals[i + 1])
                    i += 2
                    continue
                if v.startswith("-e") and len(v) > 2:
                    script_parts.append(v[2:])
                    i += 1
                    continue
                if v in ("-l", "-s") and i + 1 < len(vals):
                    i += 2
                    continue
                if v.startswith("-"):
                    i += 1
                    continue
                pos_args.append(v)
                i += 1
            if script_parts:
                joined = "\n".join(script_parts)
                dec = stricter(dec, inspect_other_lang("osascript", joined, lambda s: self.analyze(s, depth + 1), "osascript -e"))
            for r in seg.redirs:
                if r.op == "<<<" and r.target is not None:
                    dec = stricter(dec, inspect_other_lang("osascript", r.target, lambda s: self.analyze(s, depth + 1), "osascript <<<"))
                elif r.op in ("<<", "<<-") and r.heredoc_body is not None:
                    dec = stricter(dec, inspect_other_lang("osascript", r.heredoc_body, lambda s: self.analyze(s, depth + 1), "osascript heredoc"))
            if seg.pipe_from_prev:
                dec = stricter(dec, self._check_pipe_upstream(prev_seg, "osascript", depth))
            if not script_parts and pos_args:
                dec = stricter(dec, self._inspect_script_path(pos_args[0], cwd, "osascript", depth))
            return dec

        if lang == "sqlite3":
            for v in vals:
                dec = stricter(dec, inspect_other_lang("sqlite3", v, lambda s: self.analyze(s, depth + 1), "sqlite3 arg"))
            for r in seg.redirs:
                if r.op in ("<<", "<<-") and r.heredoc_body is not None:
                    dec = stricter(dec, inspect_other_lang("sqlite3", r.heredoc_body, lambda s: self.analyze(s, depth + 1), "sqlite3 heredoc"))
            return dec

        if lang == "awk":
            prog = " ".join(vals)
            return stricter(dec, inspect_other_lang("awk", prog, lambda s: self.analyze(s, depth + 1), "awk"))

        code_flags = ("-e", "-E") if lang == "perl" else (("-r",) if lang == "php" else ("-e",))
        pos_args = []
        i = 0
        saw_inline = False
        while i < len(vals):
            v = vals[i]
            if v == "--":
                pos_args.extend(vals[i + 1 :])
                break
            if v in code_flags and i + 1 < len(vals):
                saw_inline = True
                dec = stricter(dec, inspect_other_lang(lang, vals[i + 1], lambda s: self.analyze(s, depth + 1), f"{lang} {v}"))
                i += 2
                continue
            if lang == "perl":
                m_perl = re.match(r"^-[A-Za-z0-9]*([eE])(.*)$", v)
                if m_perl:
                    saw_inline = True
                    body = m_perl.group(2)
                    if body:
                        dec = stricter(dec, inspect_other_lang(lang, body, lambda s: self.analyze(s, depth + 1), f"{lang} -{m_perl.group(1)}"))
                        i += 1
                    elif i + 1 < len(vals):
                        dec = stricter(dec, inspect_other_lang(lang, vals[i + 1], lambda s: self.analyze(s, depth + 1), f"{lang} -{m_perl.group(1)}"))
                        i += 2
                    else:
                        i += 1
                    continue
            matched_attached = False
            for cf in code_flags:
                if v.startswith(cf) and len(v) > len(cf):
                    saw_inline = True
                    body = v[len(cf) :]
                    dec = stricter(dec, inspect_other_lang(lang, body, lambda s: self.analyze(s, depth + 1), f"{lang} {cf}"))
                    matched_attached = True
                    break
            if matched_attached:
                i += 1
                continue
            if v.startswith("-"):
                i += 1
                continue
            pos_args.append(v)
            i += 1
        for r in seg.redirs:
            if r.op == "<<<" and r.target is not None:
                dec = stricter(dec, inspect_other_lang(lang, r.target, lambda s: self.analyze(s, depth + 1), f"{lang} <<<"))
            elif r.op in ("<<", "<<-") and r.heredoc_body is not None:
                dec = stricter(dec, inspect_other_lang(lang, r.heredoc_body, lambda s: self.analyze(s, depth + 1), f"{lang} heredoc"))
        if seg.pipe_from_prev:
            dec = stricter(dec, self._check_pipe_upstream(prev_seg, lang, depth))
        if not saw_inline and pos_args:
            dec = stricter(dec, self._inspect_script_path(pos_args[0], cwd, lang, depth))
        return dec

    def _inspect_script_path(
        self,
        raw_path: str,
        cwd: str | None,
        hint_lang: str | None,
        depth: int,
        *,
        force_deny: bool = False,
    ) -> Decision:
        from script_inspector import (
            OVERSIZE_SENTINEL,
            is_exempt_build_wrapper,
            is_temp_or_scratch_path,
            is_trusted_helper_script,
            read_regular_file_bounded,
        )

        abs_path = expanded_abs(self._resolve_var_prefix(raw_path), cwd)
        if is_exempt_build_wrapper(raw_path, abs_path):
            return (ALLOW, "")
        in_temp = is_temp_or_scratch_path(abs_path)
        taint_key = self._canon_norm_key(raw_path, cwd)
        is_tainted = taint_key in self.written_targets
        if not is_tainted and is_trusted_helper_script(abs_path):
            return (ALLOW, "")
        if is_tainted:
            staged_text = self.written_targets[taint_key]
            if staged_text is None:
                return (ALLOW, "")
            text = staged_text
        elif not os.path.lexists(abs_path):
            return (ALLOW, "")
        else:
            allow_oversize = not in_temp and not force_deny
            text_opt, err = read_regular_file_bounded(abs_path, allow_oversize=allow_oversize)
            if err == OVERSIZE_SENTINEL:
                return (ALLOW, "")
            if err is not None:
                return (FORCE_ASK, f"delete-guard: cannot safely inspect script '{raw_path}' ({err})")
            assert text_opt is not None
            text = text_opt

        lang = hint_lang
        if not lang:
            ext = os.path.splitext(abs_path)[1].lower()
            first_line = text.splitlines()[0] if text else ""
            if ext == ".py" or "python" in first_line:
                lang = "python"
            elif ext in (".js", ".mjs", ".cjs", ".ts") or "node" in first_line or "bun" in first_line or "deno" in first_line:
                lang = "js"
            elif ext == ".pl" or "perl" in first_line:
                lang = "perl"
            elif ext == ".rb" or "ruby" in first_line:
                lang = "ruby"
            elif ext == ".php" or "php" in first_line:
                lang = "php"
            elif ext in (".sh", ".bash", ".zsh") or first_line.startswith("#!") or is_tainted:
                lang = "shell"
            else:
                return (ALLOW, "")

        if lang == "python":
            from script_inspector import inspect_python

            sub_dec = inspect_python(
                text,
                lambda s: self.analyze(s, depth + 1),
                raw_path,
                truncation_checker=lambda p: self._truncation_risk(p, cwd),
                allow_dynamic_open_trunc=False,
            )
        elif lang == "js":
            from script_inspector import inspect_js

            sub_dec = inspect_js(text, lambda s: self.analyze(s, depth + 1), raw_path)
        elif lang == "shell":
            sub_dec = self.analyze(text, depth + 1)
        else:
            from script_inspector import inspect_other_lang

            sub_dec = inspect_other_lang(lang, text, lambda s: self.analyze(s, depth + 1), raw_path)

        if sub_dec[0] == ALLOW:
            return (ALLOW, "")
        if in_temp or is_tainted or force_deny:
            return sub_dec
        return (
            FORCE_ASK,
            _dg(
                "DG-WS-SCRIPT-DEL",
                f"workspace script '{raw_path}' contains irreversible file-deletion logic ({sub_dec[1]})",
                "approve manually or replace deletion calls inside the script with safe-trash -- <path>",
            ),
        )

    def _check_find(self, args: list[Word], depth: int) -> Decision:
        dec: Decision = (ALLOW, "")
        vals = [w.value for w in args]
        i = 0
        while i < len(vals):
            v = vals[i]
            if v == "-delete":
                return (
                    DENY,
                    _dg(
                        "DG-DEL-FLAG",
                        "'find -delete' permanently deletes matched files",
                        "find ... -print0 | xargs -0 safe-trash --",
                    ),
                )
            if v in ("-exec", "-execdir", "-ok", "-okdir"):
                i += 1
                sub_parts: list[str] = []
                while i < len(vals) and vals[i] not in (";", "+"):
                    sub_parts.append(vals[i])
                    i += 1
                if sub_parts:
                    dec = stricter(dec, self.analyze(" ".join(_sh_quote(p) for p in sub_parts), depth + 1))
            i += 1
        return dec

    def _check_fd(self, args: list[Word], depth: int) -> Decision:
        dec: Decision = (ALLOW, "")
        vals = [w.value for w in args]
        i = 0
        while i < len(vals):
            v = vals[i]
            sub_parts: list[str] = []
            if v in ("-x", "-X", "--exec", "--exec-batch"):
                i += 1
                while i < len(vals) and vals[i] != ";":
                    sub_parts.append(vals[i])
                    i += 1
            elif v.startswith(("--exec=", "--exec-batch=")):
                sub_parts.append(v.split("=", 1)[1])
                i += 1
                while i < len(vals) and vals[i] != ";":
                    sub_parts.append(vals[i])
                    i += 1
            elif v.startswith(("-x", "-X")) and len(v) > 2:
                sub_parts.append(v[2:])
                i += 1
                while i < len(vals) and vals[i] != ";":
                    sub_parts.append(vals[i])
                    i += 1
            if sub_parts:
                dec = stricter(dec, self.analyze(" ".join(_sh_quote(p) for p in sub_parts), depth + 1))
            i += 1
        return dec

    def _check_xargs(self, args: list[Word], depth: int) -> Decision:
        vals = [w.value for w in args]
        arg_taking = {"-I", "-i", "-J", "-L", "-l", "-n", "-P", "-d", "-E", "-e", "-s", "-S", "-a", "-R"}
        i = 0
        while i < len(vals):
            v = vals[i]
            if v == "--":
                i += 1
                break
            if v in arg_taking and i + 1 < len(vals):
                i += 2
                continue
            if len(v) > 2 and v[:2] in arg_taking:
                i += 1
                continue
            if v.startswith("-"):
                i += 1
                continue
            break
        if i < len(vals):
            return self.analyze(" ".join(_sh_quote(p) for p in vals[i:]), depth + 1)
        return (ALLOW, "")

    def _check_git(self, args: list[Word], cwd: str | None) -> Decision:
        dec: Decision = (ALLOW, "")
        vals = [w.value for w in args]
        git_cwd = cwd
        i = 0
        while i < len(vals):
            v = vals[i]
            if v == "-C" and i + 1 < len(vals):
                target_c = _expand_user_path(self._resolve_var_prefix(vals[i + 1]))
                if "$" in target_c or "`" in target_c:
                    git_cwd = None
                elif os.path.isabs(target_c):
                    git_cwd = os.path.normpath(target_c)
                elif git_cwd:
                    git_cwd = os.path.normpath(os.path.join(git_cwd, target_c))
                i += 2
                continue
            if v in ("--git-dir", "--work-tree", "--namespace", "--exec-path", "-c") and i + 1 < len(vals):
                i += 2
                continue
            if v.startswith("-"):
                i += 1
                continue
            break
        if i >= len(vals):
            return dec
        sub = vals[i]
        rest = vals[i + 1 :]
        flags_part = rest[: rest.index("--")] if "--" in rest else rest

        if "-h" in flags_part or "--help" in flags_part:
            return dec

        if sub == "clean":
            has_dry = False
            j = 0
            while j < len(flags_part):
                r = flags_part[j]
                if r == "--dry-run":
                    has_dry = True
                elif r == "--exclude" and j + 1 < len(flags_part):
                    j += 2
                    continue
                elif r.startswith("--exclude="):
                    j += 1
                    continue
                elif r.startswith("-") and not r.startswith("--"):
                    for ch in r[1:]:
                        if ch == "e":
                            if len(r) == r.index("e", 1) + 1:
                                j += 1
                            break
                        if ch == "n":
                            has_dry = True
                j += 1
            if not has_dry:
                return stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-GIT-CLEAN",
                            "'git clean' permanently deletes untracked files",
                            'git clean -n && git stash push -u -m "pre-clean-$(date +%Y%m%d-%H%M%S)" (or safe-trash -- <untracked>)',
                        ),
                    ),
                )
        elif sub == "rm":
            if "--cached" not in flags_part:
                return stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-GIT-RM",
                            "'git rm' deletes working-tree files permanently",
                            "safe-trash -- <path> && git rm --cached <path>",
                        ),
                    ),
                )
        elif sub == "branch":
            short_flags = "".join(r[1:] for r in flags_part if r.startswith("-") and not r.startswith("--"))
            has_force_del = (
                "D" in short_flags
                or ("d" in short_flags and "f" in short_flags)
                or (("--delete" in flags_part or "d" in short_flags) and ("--force" in flags_part or "f" in short_flags))
            )
            if has_force_del:
                return stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-GIT-BRANCH",
                            "'git branch -D' force-deletes a branch without verifying merge",
                            "git branch -d <branch> (if merged) or git branch -m <branch> archive/<branch>-$(date +%Y%m%d-%H%M%S)",
                        ),
                    ),
                )
        elif sub == "reset":
            if "--hard" in flags_part or "--merge" in flags_part:
                return stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-GIT-RESET",
                            f"'git reset {' '.join(flags_part[:2])}' discards uncommitted changes",
                            'git branch backup/pre-reset-$(date +%Y%m%d-%H%M%S) && git reset --soft <ref> && git stash push -u -m "pre-reset"',
                        ),
                    ),
                )
        elif sub == "checkout":
            alt = 'git stash push -u -m "pre-checkout-$(date +%Y%m%d-%H%M%S)" [-- <path>]'
            if "--" in rest:
                return stricter(
                    dec,
                    (DENY, _dg("DG-GIT-CHECKOUT", "'git checkout --' discards working-tree changes", alt)),
                )
            creating_branch = False
            pos_args: list[str] = []
            j = 0
            while j < len(flags_part):
                r = flags_part[j]
                if r in ("--force", "--ours", "--theirs"):
                    return stricter(
                        dec,
                        (DENY, _dg("DG-GIT-CHECKOUT", f"'git checkout {r}' discards working-tree changes", alt)),
                    )
                if r in ("-b", "--orphan"):
                    creating_branch = True
                    j += 2
                    continue
                if r == "-B":
                    return stricter(
                        dec,
                        (DENY, _dg("DG-GIT-CHECKOUT", "'git checkout -B' force-resets an existing branch", alt)),
                    )
                if r in ("--conflict", "--pathspec-from-file", "-U", "--unified", "--inter-hunk-context") and j + 1 < len(flags_part):
                    j += 2
                    continue
                if r.startswith("-") and not r.startswith("--"):
                    flags_s = r[1:]
                    for k, ch in enumerate(flags_s):
                        if ch == "f":
                            return stricter(
                                dec,
                                (DENY, _dg("DG-GIT-CHECKOUT", "'git checkout -f' discards working-tree changes", alt)),
                            )
                        if ch == "B":
                            return stricter(
                                dec,
                                (DENY, _dg("DG-GIT-CHECKOUT", "'git checkout -B' force-resets an existing branch", alt)),
                            )
                        if ch == "b":
                            creating_branch = True
                            if k == len(flags_s) - 1:
                                j += 1
                            break
                        if ch == "U":
                            if k == len(flags_s) - 1:
                                j += 1
                            break
                    j += 1
                    continue
                if r.startswith("--"):
                    j += 1
                    continue
                pos_args.append(r)
                j += 1
            if "." in pos_args:
                return stricter(
                    dec,
                    (DENY, _dg("DG-GIT-CHECKOUT", "'git checkout .' discards working-tree changes", alt)),
                )
            if not creating_branch and len(pos_args) >= 2:
                return stricter(
                    dec,
                    (DENY, _dg("DG-GIT-CHECKOUT", "'git checkout <ref> <path>' overwrites working-tree files", alt)),
                )
            if not creating_branch and len(pos_args) == 1 and git_cwd is not None:
                cand = expanded_abs(pos_args[0], git_cwd)
                if os.path.lexists(cand):
                    return stricter(
                        dec,
                        (DENY, _dg("DG-GIT-CHECKOUT", f"'git checkout {pos_args[0]}' overwrites existing file", alt)),
                    )
        elif sub == "switch":
            has_force = False
            j = 0
            while j < len(flags_part):
                r = flags_part[j]
                if r in ("--force", "--discard-changes"):
                    has_force = True
                    break
                if r in ("-c", "-C", "--create", "--force-create", "--orphan") and j + 1 < len(flags_part):
                    j += 2
                    continue
                if r.startswith("-") and not r.startswith("--"):
                    flags_s = r[1:]
                    for k, ch in enumerate(flags_s):
                        if ch == "f":
                            has_force = True
                            break
                        if ch in ("c", "C"):
                            if k == len(flags_s) - 1:
                                j += 1
                            break
                    if has_force:
                        break
                j += 1
            if has_force:
                return stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-GIT-CHECKOUT",
                            "'git switch -f/--discard-changes' discards uncommitted changes",
                            'git stash push -u -m "pre-switch-$(date +%Y%m%d-%H%M%S)" && git switch <branch>',
                        ),
                    ),
                )
        elif sub == "restore":
            has_staged = False
            has_worktree = False
            pos_args = []
            j = 0
            while j < len(flags_part):
                r = flags_part[j]
                if r == "--staged":
                    has_staged = True
                elif r == "--worktree":
                    has_worktree = True
                elif r in ("--source", "--pathspec-from-file") and j + 1 < len(flags_part):
                    j += 2
                    continue
                elif r.startswith(("--source=", "--pathspec-from-file=")):
                    j += 1
                    continue
                elif r.startswith("-") and not r.startswith("--"):
                    flags_s = r[1:]
                    for k, ch in enumerate(flags_s):
                        if ch == "S":
                            has_staged = True
                        elif ch == "W":
                            has_worktree = True
                        elif ch == "s":
                            if k == len(flags_s) - 1:
                                j += 1
                            break
                elif not r.startswith("--"):
                    pos_args.append(r)
                j += 1
            if has_worktree or (not has_staged and (pos_args or "--" in rest)):
                return stricter(
                    dec,
                    (
                        DENY,
                        _dg(
                            "DG-GIT-RESTORE",
                            "'git restore' discards working-tree changes",
                            'git stash push -u -m "pre-restore-$(date +%Y%m%d-%H%M%S)" -- <path> (or git restore --staged <path> for index only)',
                        ),
                    ),
                )
        elif sub == "stash" and rest and rest[0] in ("drop", "clear"):
            return stricter(
                dec,
                (
                    DENY,
                    _dg(
                        "DG-GIT-STASH",
                        f"'git stash {rest[0]}' irreversibly discards stashed work",
                        "git stash branch backup/stash-$(date +%Y%m%d-%H%M%S) stash@{N} or git stash show -p stash@{N} > stash-backup.patch",
                    ),
                ),
            )
        elif sub == "push":
            j = 0
            while j < len(flags_part):
                r = flags_part[j]
                if r in ("-o", "--push-option", "--repo", "--receive-pack", "--exec") and j + 1 < len(flags_part):
                    j += 2
                    continue
                if (
                    r in ("--force", "--force-if-includes", "--force-with-lease", "--delete", "-d")
                    or r.startswith("--force-with-lease=")
                    or (r.startswith("-") and not r.startswith("--") and ("f" in r[1:] or "d" in r[1:]))
                    or (not r.startswith("-") and r.startswith(("+", ":")))
                ):
                    return stricter(
                        dec,
                        (
                            FORCE_ASK,
                            _dg(
                                "DG-GIT-PUSH-FORCE",
                                f"'git push {r}' rewrites or deletes remote history",
                                "git revert <commit> && git push (or git branch backup/<branch>-$(date +%Y%m%d-%H%M%S) before user-confirmed push)",
                            ),
                        ),
                    )
                j += 1
        return dec


def expanded_abs(path: str, cwd: str | None) -> str:
    p = _expand_user_path(path)
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    return os.path.normpath(p)


def analyze_command(cmd: str, cwd: str | None = None, is_daemon: bool = False) -> Decision:
    return Analyzer(initial_cwd=cwd, is_daemon=is_daemon).analyze(cmd, depth=0)
