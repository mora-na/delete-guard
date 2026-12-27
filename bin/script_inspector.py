"""Static analyzers for explicit file deletion/truncation APIs (Python AST + JS/Perl/Ruby/PHP/Swift/Awk/osascript/sqlite3)."""

from __future__ import annotations

import ast
import os
import re
import stat
import sys
from collections.abc import Callable

if not os.environ.get("PYTHONPYCACHEPREFIX"):
    sys.dont_write_bytecode = True

ALLOW = 0
FORCE_ASK = 1
DENY = 2

Decision = tuple[int, str]
ShellChecker = object

MAX_SCRIPT_BYTES = 65536
OVERSIZE_SENTINEL = "OVERSIZE"

_DG_FORMAT_RE = re.compile(r"^\[DG-[A-Z0-9-]+\] .+ \| Safe alternative: .+$")


def stricter(a: Decision, b: Decision) -> Decision:
    if b[0] > a[0]:
        return b
    return a


def format_dg(code: str, message: str, safe_alt: str) -> str:
    return f"[{code}] {message} | Safe alternative: {safe_alt}"


def ensure_dg_alt(reason: str, default_code: str, default_alt: str) -> str:
    if _DG_FORMAT_RE.match(reason):
        return reason
    return format_dg(default_code, reason, default_alt)


def read_regular_file_bounded(
    path: str,
    max_bytes: int = MAX_SCRIPT_BYTES,
    *,
    allow_oversize: bool = False,
) -> tuple[str | None, str | None]:
    """Open file non-blocking (FIFO-safe), ensure regular file <= max_bytes, return (text, err)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"cannot open script ({exc.strerror or exc})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "non-regular file (FIFO/device/socket)"
        if st.st_size > max_bytes:
            if allow_oversize:
                return None, OVERSIZE_SENTINEL
            return None, f"script exceeds {max_bytes // 1024}KB inspection limit"
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            if allow_oversize:
                return None, OVERSIZE_SENTINEL
            return None, f"script exceeds {max_bytes // 1024}KB inspection limit"
        data = b"".join(chunks)
        return data.decode("utf-8", errors="replace"), None
    except OSError as exc:
        return None, f"cannot read script ({exc.strerror or exc})"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def is_temp_or_scratch_path(abs_path: str) -> bool:
    norm = abs_path.lower()
    prefixes = (
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
    )
    if norm.startswith(prefixes):
        return True
    if norm.startswith(("/var/folders/", "/private/var/folders/")) and "/t/" in norm:
        return True
    tmpdir = os.environ.get("TMPDIR", "").strip().lower()
    if tmpdir and norm.startswith(tmpdir.rstrip("/") + "/"):
        return True
    if "/.gemini/antigravity/brain/" in norm:
        return True
    return "/scratch/" in norm


_SYSTEM_BIN_PREFIXES = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/opt/homebrew/bin/",
    "/opt/homebrew/sbin/",
    "/usr/local/bin/",
)
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\x7fELF",
)


def is_native_or_system_binary(abs_path: str) -> bool:
    """Skip script-body scanning on standard OS/Homebrew binaries and Mach-O/ELF executables."""
    norm = abs_path.lower()
    if norm.startswith(_SYSTEM_BIN_PREFIXES):
        return True
    try:
        with open(abs_path, "rb") as fh:
            head = fh.read(4)
        return head in _MACHO_MAGICS
    except OSError:
        return False


def is_exempt_build_wrapper(raw_cmd: str, abs_path: str) -> bool:
    """Exempt standard build wrappers & package-manager shims outside temp/scratch/brain."""
    if is_temp_or_scratch_path(abs_path):
        return False
    base = os.path.basename(abs_path)
    if base in ("gradlew", "mvnw") or os.path.basename(raw_cmd) in ("gradlew", "mvnw"):
        return True
    norm = abs_path.replace("\\", "/")
    return any(seg in norm for seg in ("/node_modules/.bin/", "/.venv/bin/", "/venv/bin/"))


_TRUSTED_DOC_TOOLS_SCRIPTS = frozenset(
    {
        "ooxml_tool.py",
        "render_icon.cjs",
        "soffice_convert.py",
        "visual_qa.py",
        "xlsx_recalc.py",
    }
)


def is_trusted_helper_script(abs_path: str) -> bool:
    """Allow-list exact office-suite helper scripts (non-symlink canonical match)."""
    if not abs_path or os.path.islink(abs_path) or not os.path.isfile(abs_path):
        return False
    real_p = os.path.realpath(abs_path)
    trusted_dir = os.path.realpath(os.path.join(os.path.expanduser("~"), ".local", "share", "doc-tools", "scripts"))
    return os.path.dirname(real_p) == trusted_dir and os.path.basename(real_p) in _TRUSTED_DOC_TOOLS_SCRIPTS


_PY_SAFE_ALT = 'subprocess.run(["safe-trash", "--", path], check=True)'
_JS_SAFE_ALT = 'execFileSync("safe-trash", ["--", path])'

_PY_OS_DELETE_ATTRS = frozenset({"remove", "unlink", "rmdir", "removedirs", "truncate", "ftruncate"})
_PY_OS_EXEC_ATTRS = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
    }
)
_PY_SHUTIL_DELETE = frozenset({"rmtree"})
_PY_METHOD_DELETE = frozenset({"unlink", "rmdir"})
_PY_SUBPROCESS_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"})
_PY_ASYNCIO_EXEC = frozenset({"create_subprocess_shell", "create_subprocess_exec"})
_PY_CTYPES_DELETE = frozenset({"unlink", "remove", "rmdir", "system"})
_PY_FALLBACK_TOKEN_RE = re.compile(
    r"\b(os\.(remove|unlink|rmdir|removedirs|truncate|ftruncate)|"
    r"posix\.(remove|unlink|rmdir)|shutil\.rmtree|\.unlink\(|\.rmdir\()"
)


def _extract_static_cmd_from_call(node: ast.Call, leaf: str = "") -> str | None:
    if not node.args:
        return None
    if leaf.startswith("spawn") and len(node.args) >= 2:
        mode_arg = node.args[0]
        if not (isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str)):
            cmd_idx = 1
            if isinstance(node.args[cmd_idx], ast.Constant) and isinstance(node.args[cmd_idx].value, str):
                parts = [node.args[cmd_idx].value]
                if cmd_idx + 1 < len(node.args):
                    next_arg = node.args[cmd_idx + 1]
                    if isinstance(next_arg, (ast.List, ast.Tuple)) and all(
                        isinstance(e, ast.Constant) and isinstance(e.value, str) for e in next_arg.elts
                    ):
                        return " ".join(e.value for e in next_arg.elts)
                    for extra in node.args[cmd_idx + 1 :]:
                        if isinstance(extra, ast.Constant) and isinstance(extra.value, str):
                            parts.append(extra.value)
                return " ".join(parts)
            return None
    if leaf == "create_subprocess_exec" or leaf.startswith("exec"):
        parts = []
        for elt in node.args:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                parts.append(elt.value)
            elif isinstance(elt, (ast.List, ast.Tuple)) and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in elt.elts
            ):
                return " ".join(e.value for e in elt.elts)
            else:
                break
        if parts:
            return " ".join(parts)
    arg0 = node.args[0]
    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
        return arg0.value
    if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
        parts = []
        for elt in arg0.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                parts.append(elt.value)
            else:
                return None
        return " ".join(parts)
    return None


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def first_in(item: str, s: set[str]) -> bool:
    return item in s


def _is_path_constructor_call(node: ast.AST, resolve_ref: Callable[[str], str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    dotted = _dotted_name(node.func)
    if not dotted:
        return False
    return resolve_ref(dotted) in ("Path", "pathlib.Path", "pathlib.PosixPath", "PosixPath")


def _extract_str_literal(node: ast.AST, resolve_ref: Callable[[str], str] | None = None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if (
        resolve_ref is not None
        and _is_path_constructor_call(node, resolve_ref)
        and isinstance(node, ast.Call)
        and len(node.args) == 1
        and not node.keywords
    ):
        return _extract_str_literal(node.args[0], resolve_ref)
    return None


def _is_empty_write_arg(call: ast.Call) -> bool:
    if len(call.args) > 1:
        return False
    data_node: ast.AST | None = None
    if call.args:
        data_node = call.args[0]
    else:
        for kw in call.keywords:
            if kw.arg in ("data", "s", "b"):
                data_node = kw.value
                break
    if isinstance(data_node, ast.Constant):
        if isinstance(data_node.value, str):
            return data_node.value.strip() == ""
        if isinstance(data_node.value, (bytes, bytearray)):
            return len(data_node.value) == 0
    return False


def _parse_open_call(call: ast.Call, resolve_ref: Callable[[str], str]) -> tuple[bool, bool, str | None]:
    """Return (is_open_call, is_write_trunc_mode, literal_target)."""
    target_node: ast.AST | None = None
    mode_node: ast.AST | None = None

    dotted = _dotted_name(call.func)
    if dotted and resolve_ref(dotted) in ("open", "builtins.open", "io.open"):
        target_node = call.args[0] if len(call.args) >= 1 else None
        mode_node = call.args[1] if len(call.args) >= 2 else None
        for kw in call.keywords:
            if kw.arg == "file" and target_node is None:
                target_node = kw.value
            elif kw.arg == "mode" and mode_node is None:
                mode_node = kw.value
    elif (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "open"
        and _is_path_constructor_call(call.func.value, resolve_ref)
    ):
        path_call = call.func.value
        assert isinstance(path_call, ast.Call)
        if len(path_call.args) == 1 and not path_call.keywords:
            target_node = path_call.args[0]
        mode_node = call.args[0] if len(call.args) >= 1 else None
        for kw in call.keywords:
            if kw.arg == "mode" and mode_node is None:
                mode_node = kw.value
    else:
        return False, False, None

    mode_str = mode_node.value if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str) else None
    is_trunc_mode = mode_str is not None and ("w" in mode_str)
    lit_target = _extract_str_literal(target_node, resolve_ref) if target_node is not None else None
    return True, is_trunc_mode, lit_target


def _target_trunc_risk(
    lit_target: str | None,
    truncation_checker: Callable[[str], str | None] | None,
    allow_dynamic: bool,
) -> str | None:
    if lit_target is not None:
        if truncation_checker is not None:
            return truncation_checker(lit_target)
        return f"file '{lit_target}'"
    return "target path" if allow_dynamic else None


def _var_only_blanked(var_name: str, stmts: list[ast.stmt]) -> tuple[bool, bool]:
    """Return (only_blanked, saw_close_or_truncate) for file handle var_name in stmts."""
    saw_close = False
    for stmt in stmts:
        parent_map: dict[int, ast.AST] = {}
        reassigned_here = False
        for p in ast.walk(stmt):
            for child in ast.iter_child_nodes(p):
                parent_map[id(child)] = p
                if isinstance(child, ast.Name) and child.id == var_name and isinstance(child.ctx, ast.Store):
                    reassigned_here = True
        if isinstance(stmt, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == var_name for t in stmt.targets
        ):
            nodes_to_check: list[ast.AST] = list(ast.walk(stmt.value))
        else:
            nodes_to_check = list(ast.walk(stmt))
        for n in nodes_to_check:
            if isinstance(n, ast.Name) and n.id == var_name and isinstance(n.ctx, ast.Load):
                par = parent_map.get(id(n))
                gpar = parent_map.get(id(par)) if par is not None else None
                if (
                    isinstance(par, ast.Attribute)
                    and par.value is n
                    and isinstance(gpar, ast.Call)
                    and gpar.func is par
                ):
                    if par.attr in ("close", "truncate"):
                        saw_close = True
                        continue
                    if par.attr == "flush":
                        continue
                    if par.attr == "write" and _is_empty_write_arg(gpar):
                        continue
                return False, saw_close
        if reassigned_here:
            break
    return True, saw_close


def _iter_stmt_blocks(tree: ast.AST) -> list[tuple[list[ast.stmt], bool]]:
    """Return (stmt_list, is_top_or_func_scope) pairs across the AST."""
    blocks: list[tuple[list[ast.stmt], bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            blocks.append((node.body, True))
        elif isinstance(node, ast.ClassDef):
            blocks.append((node.body, False))
        elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            blocks.append((node.body, False))
            if node.orelse:
                blocks.append((node.orelse, False))
        elif isinstance(node, (ast.With, ast.AsyncWith, ast.ExceptHandler)):
            blocks.append((node.body, False))
        elif isinstance(node, ast.Try):
            blocks.append((node.body, False))
            if node.orelse:
                blocks.append((node.orelse, False))
            if node.finalbody:
                blocks.append((node.finalbody, False))
    return blocks


def inspect_python(
    code: str,
    shell_checker: ShellChecker,
    source_label: str,
    *,
    allow_syntax_fallback: bool = True,
    truncation_checker: Callable[[str], str | None] | None = None,
    allow_dynamic_open_trunc: bool = False,
) -> Decision:
    """Inspect Python source using stdlib ast.parse for explicit file deletion/truncation APIs only."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        if allow_syntax_fallback and _PY_FALLBACK_TOKEN_RE.search(code):
            return (
                FORCE_ASK,
                format_dg(
                    "DG-PY-DEL",
                    f"unparseable Python with delete/truncate tokens ({source_label})",
                    _PY_SAFE_ALT,
                ),
            )
        return (ALLOW, "")

    mod_aliases: dict[str, str] = {}
    name_aliases: dict[str, str] = {}
    delete_name_refs: set[str] = set()
    exec_name_refs: set[str] = set()

    decision: Decision = (ALLOW, "")

    # Pass 1: collect imports & aliases (wildcard imports do NOT warn unless a delete name is used)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mod_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    if mod in ("os", "posix", "nt"):
                        delete_name_refs.update(_PY_OS_DELETE_ATTRS)
                        exec_name_refs.update(_PY_OS_EXEC_ATTRS)
                    elif mod == "shutil":
                        delete_name_refs.update(_PY_SHUTIL_DELETE)
                    continue
                local = alias.asname or alias.name
                full = f"{mod}.{alias.name}" if mod else alias.name
                name_aliases[local] = full
                if (mod in ("os", "posix", "nt") and alias.name in _PY_OS_DELETE_ATTRS) or (
                    mod == "shutil" and alias.name in _PY_SHUTIL_DELETE
                ):
                    delete_name_refs.add(local)
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python imports {full} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                elif (
                    (mod in ("os", "posix") and alias.name in _PY_OS_EXEC_ATTRS)
                    or (mod == "subprocess" and alias.name in _PY_SUBPROCESS_CALLS)
                    or (mod == "asyncio" and alias.name in _PY_ASYNCIO_EXEC)
                    or (mod == "pty" and alias.name == "spawn")
                ):
                    exec_name_refs.add(local)

    def resolve_ref(dotted: str) -> str:
        parts = dotted.split(".")
        first = parts[0]
        if first in name_aliases:
            return ".".join([name_aliases[first]] + parts[1:])
        if first in mod_aliases:
            return ".".join([mod_aliases[first]] + parts[1:])
        return dotted

    open_var_targets: dict[str, str | None] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call):
                    is_op, is_trunc, lit = _parse_open_call(item.context_expr, resolve_ref)
                    if is_op:
                        if isinstance(item.optional_vars, ast.Name):
                            open_var_targets[item.optional_vars.id] = lit
                        if is_trunc:
                            blanked = (
                                True
                                if item.optional_vars is None
                                else (
                                    isinstance(item.optional_vars, ast.Name)
                                    and _var_only_blanked(item.optional_vars.id, node.body)[0]
                                )
                            )
                            if blanked:
                                risk = _target_trunc_risk(lit, truncation_checker, allow_dynamic_open_trunc)
                                if risk:
                                    ln = getattr(item.context_expr, "lineno", "?")
                                    decision = stricter(
                                        decision,
                                        (
                                            DENY,
                                            format_dg(
                                                "DG-PY-DEL",
                                                f"Python 'with open(..., w)' blanks {risk} at line {ln} ({source_label})",
                                                _PY_SAFE_ALT,
                                            ),
                                        ),
                                    )
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Call):
                is_op, _, lit = _parse_open_call(node.value, resolve_ref)
                if is_op:
                    open_var_targets[node.targets[0].id] = lit

    # Check bare `open(p, 'w')` and assigned `v = open(p, 'w'); v.close()` in statement blocks
    for stmts, is_outer_scope in _iter_stmt_blocks(tree):
        for idx, stmt in enumerate(stmts):
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                is_op, is_trunc, lit = _parse_open_call(stmt.value, resolve_ref)
                if is_op and is_trunc:
                    risk = _target_trunc_risk(lit, truncation_checker, allow_dynamic_open_trunc)
                    if risk:
                        ln = getattr(stmt.value, "lineno", "?")
                        decision = stricter(
                            decision,
                            (
                                DENY,
                                format_dg(
                                    "DG-PY-DEL",
                                    f"Python bare open(..., 'w') blanks {risk} at line {ln} ({source_label})",
                                    _PY_SAFE_ALT,
                                ),
                            ),
                        )
            elif (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and isinstance(stmt.value, ast.Call)
            ):
                is_op, is_trunc, lit = _parse_open_call(stmt.value, resolve_ref)
                if is_op and is_trunc:
                    only_blanked, saw_close = _var_only_blanked(stmt.targets[0].id, stmts[idx + 1 :])
                    if only_blanked and (is_outer_scope or saw_close):
                        risk = _target_trunc_risk(lit, truncation_checker, allow_dynamic_open_trunc)
                        if risk:
                            ln = getattr(stmt.value, "lineno", "?")
                            decision = stricter(
                                decision,
                                (
                                    DENY,
                                    format_dg(
                                        "DG-PY-DEL",
                                        f"Python open(..., 'w') without non-empty write blanks {risk} at line {ln} ({source_label})",
                                        _PY_SAFE_ALT,
                                    ),
                                ),
                            )

    # Pass 2: inspect explicit delete/truncate calls, references, and static subprocess commands
    for node in ast.walk(tree):
        line = getattr(node, "lineno", "?")
        if isinstance(node, ast.Call):
            fn = node.func
            # Check A: chained open(p, 'w').close() / .write('') / open(p, ...).truncate(...)
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Call):
                is_op, is_trunc, lit = _parse_open_call(fn.value, resolve_ref)
                if is_op:
                    if fn.attr == "truncate":
                        risk = _target_trunc_risk(lit, truncation_checker, allow_dynamic=True)
                        if risk:
                            decision = stricter(
                                decision,
                                (
                                    DENY,
                                    format_dg(
                                        "DG-PY-DEL",
                                        f"Python open().truncate() truncates {risk} at line {line} ({source_label})",
                                        _PY_SAFE_ALT,
                                    ),
                                ),
                            )
                            continue
                    elif is_trunc and (fn.attr == "close" or (fn.attr == "write" and _is_empty_write_arg(node))):
                        risk = _target_trunc_risk(lit, truncation_checker, allow_dynamic_open_trunc)
                        if risk:
                            decision = stricter(
                                decision,
                                (
                                    DENY,
                                    format_dg(
                                        "DG-PY-DEL",
                                        f"Python open(..., 'w').{fn.attr}() blanks {risk} at line {line} ({source_label})",
                                        _PY_SAFE_ALT,
                                    ),
                                ),
                            )
                            continue
            # Check E: file_handle.truncate(...)
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr == "truncate"
                and isinstance(fn.value, ast.Name)
                and fn.value.id in open_var_targets
            ):
                risk = _target_trunc_risk(open_var_targets[fn.value.id], truncation_checker, allow_dynamic=True)
                if risk:
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python {fn.value.id}.truncate() truncates {risk} at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue
            # Check F: Path("<literal>").write_text("") / write_bytes(b"")
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr in ("write_text", "write_bytes")
                and _is_path_constructor_call(fn.value, resolve_ref)
                and _is_empty_write_arg(node)
            ):
                lit = _extract_str_literal(fn.value, resolve_ref)
                risk = _target_trunc_risk(lit, truncation_checker, allow_dynamic=False)
                if risk:
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python Path.{fn.attr}() blanks {risk} at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue
            dotted = _dotted_name(fn)
            if dotted:
                resolved = resolve_ref(dotted)
                parts = resolved.split(".")
                leaf = parts[-1]
                parent = parts[-2] if len(parts) >= 2 else ""

                # Direct os/posix/nt deletion or truncation
                if parent in ("os", "posix", "nt") and leaf in _PY_OS_DELETE_ATTRS:
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python {resolved}() deletes/truncates local file at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue
                if parent == "shutil" and leaf in _PY_SHUTIL_DELETE:
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python {resolved}() deletes local directory at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue

                # ctypes calling C unlink/remove/rmdir/system
                if (
                    ("ctypes" in resolved or (len(parts) >= 2 and "cdll" in resolved.lower()))
                    and leaf in _PY_CTYPES_DELETE
                ):
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python ctypes {resolved}() at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue

                # Static exec / subprocess / spawn only (dynamic calls are allowed in v3.0.0)
                is_exec = (
                    (parent in ("os", "posix") and leaf in _PY_OS_EXEC_ATTRS)
                    or (parent == "subprocess" and leaf in _PY_SUBPROCESS_CALLS)
                    or (parent == "asyncio" and leaf in _PY_ASYNCIO_EXEC)
                    or (parent == "pty" and leaf == "spawn")
                    or (len(parts) == 1 and first_in(parts[0], exec_name_refs))
                )
                if is_exec:
                    static_cmd = _extract_static_cmd_from_call(node, leaf=leaf)
                    if static_cmd is not None:
                        sub_dec = shell_checker(static_cmd)
                        if sub_dec[0] == DENY:
                            decision = stricter(
                                decision,
                                (
                                    DENY,
                                    ensure_dg_alt(sub_dec[1], "DG-PY-DEL", _PY_SAFE_ALT),
                                ),
                            )
                        elif sub_dec[0] == FORCE_ASK:
                            decision = stricter(decision, sub_dec)
                    continue

            if isinstance(fn, ast.Attribute) and fn.attr in _PY_METHOD_DELETE:
                decision = stricter(
                    decision,
                    (
                        DENY,
                        format_dg(
                            "DG-PY-DEL",
                            f"Python .{fn.attr}() deletes local file at line {line} ({source_label})",
                            _PY_SAFE_ALT,
                        ),
                    ),
                )
            elif isinstance(fn, ast.Attribute) and fn.attr in _PY_CTYPES_DELETE:
                chain = _dotted_name(fn.value) or ""
                if "ctypes" in resolve_ref(chain).lower() or "cdll" in chain.lower() or "libc" in chain.lower():
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python ctypes .{fn.attr}() at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
            elif isinstance(fn, ast.Name) and fn.id in delete_name_refs:
                decision = stricter(
                    decision,
                    (
                        DENY,
                        format_dg(
                            "DG-PY-DEL",
                            f"Python aliased delete call {fn.id}() at line {line} ({source_label})",
                            _PY_SAFE_ALT,
                        ),
                    ),
                )

            # Nested ctypes.CDLL(...).unlink(...) where func.value is Call
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Call):
                inner_dotted = _dotted_name(fn.value.func) or ""
                inner_res = resolve_ref(inner_dotted).lower()
                if "ctypes" in inner_res and fn.attr in _PY_CTYPES_DELETE:
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python ctypes {fn.attr}() at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )

        elif isinstance(node, ast.Attribute):
            if node.attr in _PY_METHOD_DELETE:
                decision = stricter(
                    decision,
                    (
                        DENY,
                        format_dg(
                            "DG-PY-DEL",
                            f"Python .{node.attr} deletes local file at line {line} ({source_label})",
                            _PY_SAFE_ALT,
                        ),
                    ),
                )
                continue
            if isinstance(node.value, ast.Subscript):
                sub_target = _dotted_name(node.value.value) or ""
                if (sub_target == "sys.modules" or sub_target.endswith(".modules")) and node.attr in (
                    _PY_OS_DELETE_ATTRS | _PY_SHUTIL_DELETE | _PY_METHOD_DELETE
                ):
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python sys.modules.{node.attr} deletes/truncates local file at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue
            if isinstance(node.value, ast.Call):
                call_target = _dotted_name(node.value.func) or ""
                if (call_target == "sys.modules.get" or call_target.endswith(".modules.get")) and node.attr in (
                    _PY_OS_DELETE_ATTRS | _PY_SHUTIL_DELETE | _PY_METHOD_DELETE
                ):
                    decision = stricter(
                        decision,
                        (
                            DENY,
                            format_dg(
                                "DG-PY-DEL",
                                f"Python sys.modules.get().{node.attr} deletes/truncates local file at line {line} ({source_label})",
                                _PY_SAFE_ALT,
                            ),
                        ),
                    )
                    continue
            dotted = _dotted_name(node)
            if dotted:
                resolved = resolve_ref(dotted)
                parts = resolved.split(".")
                if len(parts) >= 2:
                    parent, leaf = parts[-2], parts[-1]
                    if (
                        (parent in ("os", "posix", "nt") and leaf in _PY_OS_DELETE_ATTRS)
                        or (parent == "shutil" and leaf in _PY_SHUTIL_DELETE)
                        or (parent == "ctypes" and leaf in _PY_CTYPES_DELETE)
                        or (parent == "Path" and leaf in _PY_METHOD_DELETE)
                    ):
                        decision = stricter(
                            decision,
                            (
                                DENY,
                                format_dg(
                                    "DG-PY-DEL",
                                    f"Python references {resolved} at line {line} ({source_label})",
                                    _PY_SAFE_ALT,
                                ),
                            ),
                        )
        elif isinstance(node, ast.Name) and node.id in delete_name_refs:
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-PY-DEL",
                        f"Python references delete alias '{node.id}' at line {line} ({source_label})",
                        _PY_SAFE_ALT,
                    ),
                ),
            )

    return decision


def _strip_js_comments(code: str) -> str:
    out: list[str] = []
    i = 0
    n = len(code)
    in_str: str | None = None
    while i < n:
        ch = code[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            nl = code.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            end = code.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_quoted_strings_simple(code: str) -> str:
    """Replace string literals with empty quotes so plain console.log("rmSync") won't trigger regex checks."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in ("'", '"'):
            q = ch
            out.append(q)
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if code[i] == q:
                    i += 1
                    break
                i += 1
            out.append(q)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_JS_RE_CACHE: tuple[re.Pattern[str], ...] | None = None

_JS_FS_OPS = r"rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync|remove|removeSync|emptyDir|emptyDirSync|truncate|truncateSync|ftruncate|ftruncateSync"
_JS_UNCOND_CALL_OPS = r"rmSync|unlinkSync|rmdirSync|rimraf|rimrafSync|removeSync|emptyDir|emptyDirSync|truncateSync|ftruncate|ftruncateSync"


def _get_js_res() -> tuple[re.Pattern[str], ...]:
    global _JS_RE_CACHE
    if _JS_RE_CACHE is None:
        _JS_RE_CACHE = (
            re.compile(
                rf"\b({_JS_UNCOND_CALL_OPS})\s*(?:\?\.)?\("
                rf"|\b(?:fs|fsPromises|promises|fse|fsExtra)\s*\.\s*(?:{_JS_FS_OPS})\s*(?:\?\.)?\("
                r"|['\"]fs/promises['\"]\s*\)\s*\.\s*(?:rm|unlink|rmdir|truncate)\s*(?:\?\.)?\("
                rf"|['\"](?:node:)?fs(?:-extra)?['\"]\s*\)\s*\.\s*(?:{_JS_FS_OPS})\s*(?:\?\.)?\("
                r"|\bDeno\s*\.\s*(?:remove|removeSync|truncate|truncateSync)\s*(?:\?\.)?\("
                r"|\b(?:unlink|rmdir|rm)\s*(?:\?\.)?\(\s*['\"`]"
            ),
            re.compile(
                r"\bchild_process\b|\b(?:execSync|execFileSync|spawnSync|execFile|fork)\s*(?:\?\.)?\(|\bBun\s*\.\s*(?:\$|spawn|spawnSync)\b"
            ),
            re.compile(
                r"\b(?:execSync|exec|spawn|spawnSync|execFile|execFileSync|fork)\s*(?:\?\.)?\(\s*(['\"`])((?:\\.|(?!\1).)*?)\1(?=\s*[,)])",
                re.DOTALL,
            ),
            re.compile(
                r"(?:require|import)\s*\(\s*['\"](?:node:)?fs(?:/promises|-extra)?['\"]\s*\)|\bfrom\s+['\"](?:node:)?fs(?:/promises|-extra)?['\"]"
            ),
            re.compile(
                r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['\"](?:node:)?fs(?:/promises|-extra)?['\"]"
                r"|\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['\"](?:node:)?fs(?:/promises|-extra)?['\"]"
                r"|\bimport\s*\(\s*['\"](?:node:)?fs(?:/promises|-extra)?['\"]\s*\)\s*\.then\s*\(\s*\(?\s*([A-Za-z_$][\w$]*)"
            ),
            re.compile(rf"\{{[^}}]*\b(?:{_JS_FS_OPS})\b[^}}]*\}}"),
            re.compile(rf"\.\s*(?:{_JS_FS_OPS})\b"),
            re.compile(
                r"(?:require|import)\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|\bfrom\s+['\"](?:node:)?child_process['\"]"
            ),
        )
    return _JS_RE_CACHE


def inspect_js(code: str, shell_checker: ShellChecker, source_label: str) -> Decision:
    (
        js_delete_re,
        js_exec_re,
        js_exec_static_call_re,
        js_fs_import_re,
        js_fs_alias_re,
        js_destructure_delete_re,
        js_fs_prop_ref_re,
        js_cp_import_re,
    ) = _get_js_res()
    cleaned = _strip_js_comments(code)
    no_strs = _strip_quoted_strings_simple(cleaned)
    decision: Decision = (ALLOW, "")

    has_fs = bool(js_fs_import_re.search(cleaned))
    if js_delete_re.search(cleaned):
        req_match = re.search(
            rf"(?:require|import)\s*\(\s*['\"](?:node:)?fs(?:/promises|-extra)?['\"]\s*\)\s*\.\s*(?:{_JS_FS_OPS})\s*(?:\?\.)?\(",
            cleaned,
        )
        bare_hit = js_delete_re.search(no_strs)
        if req_match or bare_hit or (
            has_fs and re.search(rf"\b(?:{_JS_UNCOND_CALL_OPS})\s*(?:\?\.)?\(", no_strs)
        ):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-JS-DEL",
                        f"JS/TS file deletion/truncation API detected ({source_label})",
                        _JS_SAFE_ALT,
                    ),
                ),
            )

    fs_aliases = {"fs", "fse", "fsPromises", "fsExtra"}
    if has_fs:
        for m_alias in js_fs_alias_re.finditer(cleaned):
            for grp in m_alias.groups():
                if grp:
                    fs_aliases.add(grp)
        alias_pat = "|".join(re.escape(a) for a in sorted(fs_aliases))

        if js_destructure_delete_re.search(no_strs):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-JS-DEL",
                        f"JS/TS aliased fs deletion/truncation API detected ({source_label})",
                        _JS_SAFE_ALT,
                    ),
                ),
            )

        if re.search(rf"\b(?:{alias_pat})\s*(?:\?\.)?\.\s*(?:{_JS_FS_OPS})\b", no_strs):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-JS-DEL",
                        f"JS/TS fs deletion/truncation API reference detected ({source_label})",
                        _JS_SAFE_ALT,
                    ),
                ),
            )

        if re.search(
            rf"(?:require|import)\s*\(\s*['\"](?:node:)?fs(?:/promises|-extra)?['\"]\s*\)\s*(?:\?\.)?\.\s*(?:{_JS_FS_OPS})\b",
            cleaned,
        ):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-JS-DEL",
                        f"JS/TS inline fs deletion/truncation API reference detected ({source_label})",
                        _JS_SAFE_ALT,
                    ),
                ),
            )

        if re.search(rf"\b(?:{alias_pat})\s*(?:\?\.)?\[[^\]]+\]\s*(?:\?\.)?\(", no_strs):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-JS-DEL",
                        f"JS/TS computed fs deletion call detected ({source_label})",
                        _JS_SAFE_ALT,
                    ),
                ),
            )

        if re.search(r"\bReflect\s*\.\s*apply\s*\(", no_strs) and js_fs_prop_ref_re.search(no_strs):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg(
                        "DG-JS-DEL",
                        f"JS/TS Reflect.apply fs deletion detected ({source_label})",
                        _JS_SAFE_ALT,
                    ),
                ),
            )

    # Static child_process / Bun exec/spawn only (dynamic calls are allowed in v3.0.0)
    if js_exec_re.search(no_strs) or js_cp_import_re.search(cleaned):
        for m in js_exec_static_call_re.finditer(cleaned):
            sub_dec = shell_checker(m.group(2))
            if sub_dec[0] == DENY:
                decision = stricter(
                    decision,
                    (
                        DENY,
                        ensure_dg_alt(sub_dec[1], "DG-JS-DEL", _JS_SAFE_ALT),
                    ),
                )
            elif sub_dec[0] == FORCE_ASK:
                decision = stricter(decision, sub_dec)

    return decision


def _extract_balanced_delim(code: str, start_idx: int, open_ch: str, close_ch: str) -> tuple[str | None, int]:
    depth = 1
    i = start_idx + 1
    n = len(code)
    while i < n and depth > 0:
        if code[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if open_ch != close_ch and code[i] == open_ch:
            depth += 1
        elif code[i] == close_ch:
            depth -= 1
            if depth == 0:
                return code[start_idx + 1 : i], i + 1
        i += 1
    return None, n


def _check_quote_exec(code: str, prefix_re: str, shell_checker: ShellChecker, default_alt: str) -> Decision:
    """Inspect Perl qx(...) or Ruby %x(...) constructs; allow when shell_checker returns ALLOW."""
    dec: Decision = (ALLOW, "")
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    for m in re.finditer(prefix_re, code):
        d = m.group(1)
        close_d = pairs.get(d, d)
        inner, _ = _extract_balanced_delim(code, m.end() - 1, d, close_d)
        if inner is not None:
            sub = shell_checker(inner)
            if sub[0] > ALLOW:
                dec = stricter(
                    dec,
                    (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", default_alt)),
                )
    return dec


def inspect_other_lang(lang: str, code: str, shell_checker: ShellChecker, source_label: str) -> Decision:
    decision: Decision = (ALLOW, "")
    if lang == "perl":
        alt = 'system("safe-trash", "--", $path)'
        if re.search(r"\b(unlink|rmdir|rmtree|remove_tree|truncate)\b", code):
            decision = stricter(
                decision,
                (DENY, format_dg("DG-LANG-DEL", f"Perl file deletion/truncation API detected ({source_label})", alt)),
            )
        decision = stricter(decision, _check_quote_exec(code, r"\bqx\s*([(\[{</|!#])", shell_checker, alt))
        for m in re.finditer(r"\b(?:system|exec)\s*\(?\s*(['\"])(.*?)\1|`([^`]+)`", code, re.DOTALL):
            inner = m.group(2) if m.group(2) is not None else (m.group(3) or "")
            sub = shell_checker(inner)
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
    elif lang == "ruby":
        alt = 'system("safe-trash", "--", path)'
        if re.search(r"\b(File\.(delete|unlink|truncate)|Dir\.(delete|rmdir|unlink)|FileUtils\.rm)", code):
            decision = stricter(
                decision,
                (DENY, format_dg("DG-LANG-DEL", f"Ruby file deletion/truncation API detected ({source_label})", alt)),
            )
        decision = stricter(decision, _check_quote_exec(code, r"%x([(\[{</|!#])", shell_checker, alt))
        for m in re.finditer(
            r"\b(?:system|exec|spawn|IO\.popen|Open3\.(?:capture\w*|popen\w*))\s*\(?\s*(['\"])(.*?)\1|`([^`]+)`",
            code,
            re.DOTALL,
        ):
            inner = m.group(2) if m.group(2) is not None else (m.group(3) or "")
            if re.match(r"^\s*,\s*['\"]", code[m.end() :]):
                rest = code[m.start() : m.start() + 200]
                args_str = " ".join(re.findall(r"['\"]([^'\"]*)['\"]", rest.split(")", 1)[0]))
                sub = shell_checker(args_str) if args_str else shell_checker(inner)
            else:
                sub = shell_checker(inner)
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
    elif lang == "php":
        alt = 'exec("safe-trash -- " . escapeshellarg($path))'
        if re.search(r"\b(unlink|rmdir|ftruncate)\s*\(", code):
            decision = stricter(
                decision,
                (DENY, format_dg("DG-LANG-DEL", f"PHP file deletion/truncation API detected ({source_label})", alt)),
            )
        for m in re.finditer(r"\b(?:shell_exec|exec|system|passthru)\s*\(\s*(['\"])(.*?)\1", code, re.DOTALL):
            sub = shell_checker(m.group(2))
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
    elif lang == "swift":
        if re.search(r"\bremoveItem\s*\(", code):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg("DG-LANG-DEL", f"Swift removeItem() detected ({source_label})", "safe-trash -- <path>"),
                ),
            )
    elif lang == "awk":
        alt = "safe-trash -- <path>"
        for m in re.finditer(r"\bsystem\s*\(\s*\"([^\"]*)\"", code):
            sub = shell_checker(m.group(1))
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
        for m in re.finditer(r"(?<!\|)\|(?!\|)\s*\"([^\"]+)\"", code):
            sub = shell_checker(m.group(1))
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
        for m in re.finditer(r"\"([^\"]+)\"\s*(?<!\|)\|(?!\|)\s*getline\b", code):
            sub = shell_checker(m.group(1))
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
    elif lang == "osascript":
        alt = 'do shell script "safe-trash -- " & quoted form of POSIX path of target'
        lower = code.lower()
        if re.search(r"\bempty\s+(the\s+)?trash\b", lower) or re.search(r"removeitemat(path|url)", lower):
            decision = stricter(
                decision,
                (
                    DENY,
                    format_dg("DG-LANG-DEL", f"osascript deletion/empty-trash blocked ({source_label})", alt),
                ),
            )
        elif re.search(r"\bdelete\b", lower) and re.search(r"\b(finder|file|folder|item|system events)\b", lower):
            decision = stricter(
                decision,
                (DENY, format_dg("DG-LANG-DEL", f"osascript delete blocked ({source_label})", alt)),
            )
        for m in re.finditer(r"(?:do\s+shell\s+script|doShellScript)\b", code, re.IGNORECASE):
            after = code[m.end() :]
            m_lit = re.match(r"^\s*(?:\(\s*)?(['\"])(.*?)\1", after, re.DOTALL)
            if m_lit:
                sub = shell_checker(m_lit.group(2))
                if sub[0] > ALLOW:
                    decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
    elif lang == "sqlite3":
        alt = "safe-trash -- <path>"
        for m in re.finditer(r"(?:^|\n)\s*\.(?:shell|system)\s+([^\n]+)", code):
            sub = shell_checker(m.group(1))
            if sub[0] > ALLOW:
                decision = stricter(decision, (sub[0], ensure_dg_alt(sub[1], "DG-LANG-DEL", alt)))
    return decision
