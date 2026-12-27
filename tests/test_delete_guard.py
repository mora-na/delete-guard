"""Comprehensive test suite for Layer 1 (safe-trash/safe-restore v2.1.0) and Layer 2 (delete-guard v3.0.0)."""

from __future__ import annotations

import ast
import concurrent.futures
import importlib.machinery
import importlib.util
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parent.parent
RUN_GUARD = str(PLUGIN_DIR / "bin" / "run_guard.sh")
_REPO_ST = PLUGIN_DIR / "cli" / "safe-trash"
_REPO_SR = PLUGIN_DIR / "cli" / "safe-restore"
SAFE_TRASH = str(_REPO_ST) if _REPO_ST.exists() else os.path.expanduser("~/.local/bin/safe-trash")
SAFE_RESTORE = str(_REPO_SR) if _REPO_SR.exists() else os.path.expanduser("~/.local/bin/safe-restore")
GUARD_BIN = str(PLUGIN_DIR / "bin")
if GUARD_BIN not in sys.path:
    sys.path.insert(0, GUARD_BIN)

from protected_paths import (
    check_restore_dir_protected,
    check_restore_target_protected,
    check_self_protected,
    check_trash_protected,
)

DG_DENY_RE = re.compile(r"^\[DG-[A-Z0-9-]+\] .+ \| Safe alternative: .+$")


def _load_script_module(name: str, path: str):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _invoke_guard(mode: str, payload: dict, extra_env: dict | None = None) -> tuple[int, dict, float]:
    env = os.environ.copy()
    env["SAFE_TRASH_STATE_DIR"] = "/tmp/dg-test-nonexistent-audit-state"
    if extra_env:
        env.update(extra_env)
    t0 = time.monotonic()
    proc = subprocess.run(
        ["/bin/sh", RUN_GUARD, mode],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        timeout=8,
        check=False,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    data = json.loads(proc.stdout.strip())
    assert set(data.keys()) <= {"decision", "reason"}, f"unexpected keys: {data}"
    if data["decision"] == "allow":
        assert "reason" not in data, f"allow should omit reason: {data}"
    return proc.returncode, data, elapsed_ms


class TestLayer1SafeTrashRestore(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="dg-l1-")
        self.state_dir = os.path.join(self.base, "state")
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        self.env = os.environ.copy()
        self.env["SAFE_TRASH_STATE_DIR"] = self.state_dir
        self.env["DELETE_GUARD_BIN_DIR"] = GUARD_BIN

    def _run_trash(self, *args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", SAFE_TRASH, *args],
            capture_output=True,
            text=True,
            env=self.env,
            cwd=cwd or self.base,
            check=False,
        )

    def _run_restore(self, *args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", SAFE_RESTORE, *args],
            capture_output=True,
            text=True,
            env=self.env,
            cwd=cwd or self.base,
            check=False,
        )

    def test_zero_unlink_in_layer1_sources(self) -> None:
        forbidden_attrs = {"unlink", "remove", "rmtree", "removedirs", "rmdir"}
        for path in (SAFE_TRASH, SAFE_RESTORE):
            src = Path(path).read_text(encoding="utf-8")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr in forbidden_attrs:
                    self.fail(f"{path} contains forbidden attribute '.{node.attr}' at line {node.lineno}")

    def test_file_dir_symlink_trailing_slash_cjk_and_dash(self) -> None:
        f_dash = os.path.join(self.base, "-weird file.txt")
        Path(f_dash).write_text("hello dash", encoding="utf-8")
        cjk_base = "测" * 80 + ".txt"
        f_cjk = os.path.join(self.base, cjk_base)
        Path(f_cjk).write_text("cjk content", encoding="utf-8")
        d_sub = os.path.join(self.base, "mydir")
        os.makedirs(os.path.join(d_sub, "nested"), exist_ok=True)
        Path(os.path.join(d_sub, "nested", "inner.txt")).write_text("inner", encoding="utf-8")
        real_tgt = os.path.join(self.base, "real_target")
        os.makedirs(real_tgt, exist_ok=True)
        Path(os.path.join(real_tgt, "keep.txt")).write_text("must survive", encoding="utf-8")
        link_path = os.path.join(self.base, "sym_dir")
        os.symlink(real_tgt, link_path)

        r = self._run_trash("--json", "--", f_dash, f_cjk, d_sub, link_path + "/")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        batch_id = data["batch_id"]
        self.assertEqual(len(data["items"]), 4)
        self.assertFalse(os.path.lexists(f_dash))
        self.assertFalse(os.path.lexists(f_cjk))
        self.assertFalse(os.path.lexists(d_sub))
        self.assertFalse(os.path.lexists(link_path))
        self.assertTrue(os.path.exists(os.path.join(real_tgt, "keep.txt")))
        self.assertEqual(data["items"][3]["kind"], "symlink")

        rd = self._run_restore(batch_id, "--dry-run")
        self.assertEqual(rd.returncode, 0, rd.stderr)
        self.assertIn("would restore", rd.stdout)

        rr = self._run_restore(batch_id)
        self.assertEqual(rr.returncode, 0, rr.stderr)
        self.assertEqual(Path(f_dash).read_text(encoding="utf-8"), "hello dash")
        self.assertEqual(Path(f_cjk).read_text(encoding="utf-8"), "cjk content")
        self.assertEqual(Path(os.path.join(d_sub, "nested", "inner.txt")).read_text(encoding="utf-8"), "inner")
        self.assertTrue(os.path.islink(link_path))

        rr2 = self._run_restore(batch_id)
        self.assertEqual(rr2.returncode, 1)
        self.assertIn("already restored", rr2.stderr)

    def test_ac5_minimal_floor_and_opened_dirs(self) -> None:
        r_flag = self._run_trash("-rf", "anything")
        self.assertEqual(r_flag.returncode, 64)
        self.assertIn("without -r/-f", r_flag.stderr)

        home = os.path.expanduser("~")
        # Minimal floor MUST remain protected
        for bad in (
            "/",
            "/Users",
            home,
            "/System",
            "/System/Library",
            "/usr",
            "/etc",
            "/private/etc",
            f"{home}/.Trash",
            f"{home}/.Trash/nonexistent-child",
            f"{home}/.TRASH/case-variant.txt",
            f"{home}/.local/state/safe-trash/journal.jsonl",
        ):
            self.assertIsNotNone(check_trash_protected(bad), f"expected minimal-floor protected: {bad}")

        # Runtime cwd refusal
        r_cwd = self._run_trash(self.base, cwd=self.base)
        self.assertEqual(r_cwd.returncode, 1)
        self.assertIn("current working directory", r_cwd.stderr)

        # All user config/data/dotfile/bin directories MUST be open
        for opened in (
            f"{home}/.gemini/config/AGENTS.md",
            f"{home}/.gemini/config/plugins/delete-guard/bin/protected_paths.py",
            f"{home}/.local/share/ag-memory/runtime.db",
            f"{home}/.local/share/doc-tools/scripts/visual_qa.py",
            f"{home}/.local/bin/safe-trash",
            f"{home}/.zshenv",
            f"{home}/.ssh/id_probe",
            f"{home}/.aws/config",
        ):
            self.assertIsNone(check_trash_protected(opened), f"expected open: {opened}")
            self.assertIsNone(check_restore_target_protected(opened), f"expected restore open: {opened}")
            self.assertIsNone(check_self_protected(opened))

        # Symlink pointing inside minimal floor (/etc) must still be refused on restore
        sym_etc = os.path.join(self.base, "link_to_etc")
        os.symlink("/etc", sym_etc)
        self.assertIsNotNone(check_restore_target_protected(os.path.join(sym_etc, "hosts")))
        self.assertIsNotNone(check_restore_dir_protected(sym_etc))

        # --to /tmp is allowed by dir check; --to ~/.Trash and --to /etc are refused
        self.assertIsNone(check_restore_dir_protected("/tmp"))
        self.assertIsNotNone(check_restore_dir_protected(f"{home}/.Trash"))
        self.assertIsNotNone(check_restore_dir_protected("/etc"))

    def test_ac5_fallback_when_protected_paths_missing(self) -> None:
        # Simulate ImportError on protected_paths (e.g. protected_paths.py itself was trashed)
        home = os.path.expanduser("~")
        saved_mod = sys.modules.pop("protected_paths", None)
        try:
            with mock.patch.dict(sys.modules, {"protected_paths": None}):
                st_mod = _load_script_module("safe_trash_fb_test", SAFE_TRASH)
                sr_mod = _load_script_module("safe_restore_fb_test", SAFE_RESTORE)
                self.assertIsNone(st_mod.check_trash_protected(f"{home}/.gemini/config/plugins/delete-guard/bin/protected_paths.py"))
                self.assertIsNone(sr_mod.check_restore_target_protected(f"{home}/.gemini/config/plugins/delete-guard/bin/protected_paths.py"))
                self.assertIsNone(st_mod.check_trash_protected(f"{home}/.zshenv"))
                self.assertIsNone(sr_mod.check_restore_dir_protected("/tmp"))
                self.assertIsNotNone(st_mod.check_trash_protected("/"))
                self.assertIsNotNone(st_mod.check_trash_protected("/System/Library"))
                self.assertIsNotNone(st_mod.check_trash_protected(f"{home}/.Trash/x"))
                self.assertIsNotNone(sr_mod.check_restore_dir_protected(f"{home}/.Trash"))
                self.assertIsNotNone(sr_mod.check_restore_dir_protected("/etc"))
        finally:
            if saved_mod is not None:
                sys.modules["protected_paths"] = saved_mod

    def test_overlapping_batch_moves_nothing(self) -> None:
        parent = os.path.join(self.base, "ov_parent")
        child = os.path.join(parent, "child.txt")
        os.makedirs(parent, exist_ok=True)
        Path(child).write_text("x", encoding="utf-8")
        r = self._run_trash(parent, child)
        self.assertEqual(r.returncode, 1)
        self.assertIn("overlapping parent and child", r.stderr)
        self.assertTrue(os.path.exists(parent))
        self.assertTrue(os.path.exists(child))

    def test_concurrent_collision_renamex_excl(self) -> None:
        dir1 = os.path.join(self.base, "c1")
        dir2 = os.path.join(self.base, "c2")
        os.makedirs(dir1, exist_ok=True)
        os.makedirs(dir2, exist_ok=True)
        f1 = os.path.join(dir1, f"collide-{os.getpid()}.txt")
        f2 = os.path.join(dir2, f"collide-{os.getpid()}.txt")
        Path(f1).write_text("one", encoding="utf-8")
        Path(f2).write_text("two", encoding="utf-8")

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            r1, r2 = list(ex.map(lambda p: self._run_trash("--json", p), (f1, f2)))
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        d1 = json.loads(r1.stdout)["items"][0]
        d2 = json.loads(r2.stdout)["items"][0]
        self.assertNotEqual(d1["trash_path"], d2["trash_path"])
        self.assertEqual(self._run_restore(d1["tx_id"]).returncode, 0)
        self.assertEqual(self._run_restore(d2["tx_id"]).returncode, 0)
        self.assertEqual(Path(f1).read_text(encoding="utf-8"), "one")
        self.assertEqual(Path(f2).read_text(encoding="utf-8"), "two")

    def test_restore_to_tmp_and_floor_refusal_and_corrupt_journal(self) -> None:
        f = os.path.join(self.base, "sample.txt")
        Path(f).write_text("payload", encoding="utf-8")
        r = self._run_trash("--json", f)
        self.assertEqual(r.returncode, 0, r.stderr)
        tx_id = json.loads(r.stdout)["items"][0]["tx_id"]

        jpath = os.path.join(self.state_dir, "journal.jsonl")
        with open(jpath, "a", encoding="utf-8") as fh:
            fh.write("{corrupted json line\n")

        home = os.path.expanduser("~")
        for bad_to in (f"{home}/.Trash", "/etc"):
            rb = self._run_restore(tx_id, "--to", bad_to, "--backup-existing")
            self.assertEqual(rb.returncode, 1)
            self.assertIn("refused", rb.stderr)

        # Restore directly to /tmp MUST succeed in v2.1.0
        tmp_dst_name = os.path.join("/tmp", "sample.txt")
        if os.path.lexists(tmp_dst_name):
            self._run_trash(tmp_dst_name)
        r_tmp = self._run_restore(tx_id, "--to", "/tmp")
        self.assertEqual(r_tmp.returncode, 0, r_tmp.stderr)
        self.assertEqual(Path(tmp_dst_name).read_text(encoding="utf-8"), "payload")
        # Clean up via safe-trash
        self._run_trash(tmp_dst_name)

    def test_restore_backup_existing_rollback_on_move_failure(self) -> None:
        f = os.path.join(self.base, "rb.txt")
        Path(f).write_text("orig-data", encoding="utf-8")
        r = self._run_trash("--json", f)
        self.assertEqual(r.returncode, 0, r.stderr)
        tx_id = json.loads(r.stdout)["items"][0]["tx_id"]
        Path(f).write_text("replacement-data", encoding="utf-8")

        mod = _load_script_module("safe_restore_mod", SAFE_RESTORE)
        real_rename = mod._rename_excl
        call_count = {"n": 0}

        def flaky_rename(src: str, dst: str):
            call_count["n"] += 1
            if call_count["n"] == 2:
                return -1, 5
            return real_rename(src, dst)

        with mock.patch.dict(os.environ, {"SAFE_TRASH_STATE_DIR": self.state_dir}), mock.patch.object(
            mod, "_rename_excl", side_effect=flaky_rename
        ):
            rc = mod.main([tx_id, "--backup-existing"])
        self.assertEqual(rc, 1)
        self.assertEqual(Path(f).read_text(encoding="utf-8"), "replacement-data")
        self.assertEqual(self._run_restore(tx_id, "--backup-existing").returncode, 0)
        self.assertEqual(Path(f).read_text(encoding="utf-8"), "orig-data")

    def test_list_purged_and_prune_missing(self) -> None:
        jpath = os.path.join(self.state_dir, "journal.jsonl")
        fake = {
            "v": 1,
            "event": "trash",
            "tx_id": "t-deadbeef",
            "batch_id": "b-20261225-000000-abcdef",
            "ts": 1700000000,
            "ts_iso": "2026-12-25T00:00:00+0800",
            "orig_path": "/tmp/gone.txt",
            "trash_path": os.path.join(os.path.expanduser("~"), ".Trash", "definitely-gone-xyz-12345"),
            "kind": "file",
        }
        Path(jpath).write_text(json.dumps(fake) + "\n", encoding="utf-8")
        rl = self._run_restore("--list", "--all", "--json")
        self.assertEqual(rl.returncode, 0, rl.stderr)
        items = json.loads(rl.stdout)["items"]
        self.assertEqual(items[0]["status"], "purged")

        rp = self._run_restore("--prune-missing", "--json")
        self.assertEqual(rp.returncode, 0, rp.stderr)
        self.assertEqual(json.loads(rp.stdout)["pruned"], 1)

    def test_inaccessible_state_dir_exit_2_names_dir(self) -> None:
        bad_state = os.path.join(self.base, "state_is_a_file")
        Path(bad_state).write_text("not a dir", encoding="utf-8")
        env = self.env.copy()
        env["SAFE_TRASH_STATE_DIR"] = bad_state
        r = subprocess.run([sys.executable, "-B", SAFE_TRASH, self.base], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn(bad_state, r.stderr)


class TestLayer2DeleteGuardV3(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="dg-l2-")

        self.tmp_del_pl = os.path.join(self.base, "d.pl")
        Path(self.tmp_del_pl).write_text("unlink 'a';\n", encoding="utf-8")
        self.tmp_del_rb = os.path.join(self.base, "d.rb")
        Path(self.tmp_del_rb).write_text("File.delete('a')\n", encoding="utf-8")
        self.tmp_del_php = os.path.join(self.base, "d.php")
        Path(self.tmp_del_php).write_text("<?php unlink('a');\n", encoding="utf-8")
        self.tmp_del_scpt = os.path.join(self.base, "d.scpt")
        Path(self.tmp_del_scpt).write_text('tell application "Finder" to empty trash\n', encoding="utf-8")

        self.tmp_del_py = os.path.join(self.base, "del.py")
        Path(self.tmp_del_py).write_text("import os\nos.remove('a')\n", encoding="utf-8")
        self.tmp_del_sh = os.path.join(self.base, "d.sh")
        Path(self.tmp_del_sh).write_text("rm -rf /tmp/nonexistent\n", encoding="utf-8")

        self.tmp_ok_py = os.path.join(self.base, "ok_wf.py")
        Path(self.tmp_ok_py).write_text("x = 1 + 1\n", encoding="utf-8")

        self.big_ws_js = os.path.join(self.base, "big.js")
        Path(self.big_ws_js).write_text("// " + "x" * 70000 + "\nconsole.log('ok');\n", encoding="utf-8")

        self.fifo_py = os.path.join(self.base, "fifo.py")
        os.mkfifo(self.fifo_py)

        self.nonempty = os.path.join(self.base, "existing.txt")
        Path(self.nonempty).write_text("important content", encoding="utf-8")
        self.empty_file = os.path.join(self.base, "empty.txt")
        Path(self.empty_file).write_text("", encoding="utf-8")
        self.sym_nonempty = os.path.join(self.base, "sym_existing.txt")
        os.symlink(self.nonempty, self.sym_nonempty)

    def _cmd(self, cmdline: str, cwd: str | None = None, is_daemon: bool = False) -> dict:
        _, data, _ = _invoke_guard(
            "cmd",
            {
                "cwd": cwd or self.base,
                "toolCall": {"name": "run_command", "args": {"CommandLine": cmdline, "IsDaemon": is_daemon}},
            },
        )
        return data

    def _assert_deny_format(self, res: dict, label: str) -> None:
        self.assertEqual(res["decision"], "deny", f"expected deny for {label}, got {res}")
        self.assertRegex(res.get("reason", ""), DG_DENY_RE, f"bad deny format for {label}: {res.get('reason')!r}")

    def test_ac1_ac4_deny_direct_wrapped_nested_and_inline(self) -> None:
        cases = [
            "rm a.txt",
            "/bin/rm -rf a",
            r"\rm a",
            'r""m a',
            "FOO=1 rm a",
            "A='1' rm a.txt",
            'A="1" rm -rf foo',
            "env -i FOO=1 rm a",
            "env -S\"rm a.txt\"",
            "env -P /bin rm a.txt",
            "env -uFOO rm a.txt",
            "env -C/tmp rm a.txt",
            "env A='1' rm a.txt",
            "arch -arm64 rm a",
            "arch -arm64 -d FOO /bin/rm a.txt",
            "sudo rm a",
            "nice -n10 rm a.txt",
            "nice -10 rm a.txt",
            "exec -a foo rm a.txt",
            "coproc rm a.txt",
            "=rm a.txt",
            "rmdir dir1",
            "unlink a",
            "shred a",
            "srm a",
            "grm a",
            "rimraf dist",
            "npx rimraf dist",
            "rtk npx rimraf dist",
            "pnpm exec rimraf dist",
            "rtk pnpm exec rimraf dist",
            "pnpm rimraf dist",
            "yarn rimraf dist",
            "zf_rm a",
            "zmodload zsh/files",
            "busybox rm a",
            "shx rm a",
            "trash-empty",
            "empty-trash",
            "find . -delete",
            "rtk find . -delete",
            "find . -exec rm {} +",
            "rtk find . -exec rm {} +",
            "fd -x rm",
            "fd --exec=rm",
            "fd -xrm",
            "xargs -I {} rm {}",
            "xargs -I {} -S 255 rm {}",
            "xargs -J % rm %",
            "zargs -- rm",
            "ln -s /bin/rm /tmp/myx && /tmp/myx a",
            "ln /bin/rm /tmp/myhl && /tmp/myhl a",
            "rsync --delete a/ b/",
            "tar --remove-files -cf a.tar f",
            "zip -m a.zip f",
            "mv a /dev/null",
            "python3 -m venv --clear /tmp/some-venv",
            'bash -lc "rm a"',
            'sh -ec "rm a"',
            "bash -o pipefail -c 'rm a'",
            "bash -n +n -c 'rm a'",
            f"bash -n +n {self.tmp_del_sh}",
            'eval "rm a"',
            'sh <<< "rm a"',
            "safe-trash $(rm a)",
            "trap 'rm a' EXIT",
            'trap \'rm "$f"\' EXIT',
            "cat =(rm a)",
            "CMD=rm; $CMD a",
            "$'\\x72\\x6d' a",
            "echo 'rm a.txt' > /tmp/dg-toctou-p1.sh && sh /tmp/dg-toctou-p1.sh",
            "echo 'rm a.txt' > /tmp/dg-toctou-p2.sh && sh /private/tmp/dg-toctou-p2.sh",
            "cat <<'EOF' > /tmp/dg-toctou-p3.py\nimport os; os.remove('a')\nEOF\npython3 /tmp/dg-toctou-p3.py",
            "echo '#!/bin/sh\nrm a' > /tmp/dg-toctou-p4.sh && chmod +x /tmp/dg-toctou-p4.sh && /tmp/dg-toctou-p4.sh",
            "echo 'rm a' > /tmp/dg-toctou-src.sh && cp /tmp/dg-toctou-src.sh /tmp/dg-toctou-dst.sh && sh /tmp/dg-toctou-dst.sh",
            "echo 'rm a' > /tmp/dg-toctou-msrc.sh && mv /tmp/dg-toctou-msrc.sh /tmp/dg-toctou-mdst.sh && sh /tmp/dg-toctou-mdst.sh",
            """osascript -e 'tell app "Finder" to empty trash'""",
            """osascript -l JavaScript -e '$.NSFileManager.defaultManager.removeItemAtPathError("a", $())'""",
            "tmutil delete /backups/x",
            "diskutil eraseVolume APFS X disk9s1",
            """python3.12 -Bc 'import os; os.remove("a")'""",
            """python3 -c'import os; os.remove("x")' dummy""",
            """python3 -m timeit 'import os; os.remove("x")'""",
            """uv run -m timeit 'import os; os.remove("x")'""",
            """uv run --module=timeit 'import os; os.remove("x")'""",
            """uv run --group dev rm a.txt""",
            """python3 -c 'from os import remove as r; r("a")'""",
            """python3 -c 'from os import *; remove("a")'""",
            """python3 -c 'import os; f = os.remove; f("a")'""",
            """python3 -c 'import os; list(map(os.remove, ["a"]))'""",
            """python3 -c 'import os; os.truncate("a", 0)'""",
            """python3 -c 'import posix; posix.unlink("a")'""",
            """python3 -c 'import sys, os; sys.modules["os"].remove("a")'""",
            """python3 -c 'import os; os.spawnvp(os.P_WAIT, "rm", ["rm", "a"])'""",
            """python3 -c 'import asyncio; asyncio.create_subprocess_exec("rm", "a")'""",
            """python3 -c 'import ctypes; ctypes.CDLL(None).unlink(b"a")'""",
            """doc-py -c 'import shutil; shutil.rmtree("a")'""",
            "python3 - <<'PY'\nfrom pathlib import Path\nPath('a').unlink()\nPY",
            """node -e 'require("fs").rmSync("a")'""",
            """node --eval="require('fs').rmSync('x')" /tmp/somefile.js""",
            """node -e 'const f=require("fs"); const d=f.rmSync; d("a")'""",
            """node -e 'require("fs").rmSync?.("a")'""",
            """node -e 'require("fs").truncateSync("a", 0)'""",
            """node -e 'require("fs").truncate("a", 0, ()=>{})'""",
            """node -e 'Reflect.apply(require("fs").rmSync,null,["a"])'""",
            """node -e 'const {unlink:u}=require("fs"); u("a",()=>{})'""",
            """node -e 'const f=require("fs"), k="unlinkSync"; f[k]("a")'""",
            """node -e 'const f=require("fs"), k="unlinkSync"; f[k]?.("a")'""",
            """node -e 'import("node:fs").then(f => { const k = "rmSync"; f[k]("a"); })'""",
            """node -p 'require("fs/promises").unlink("a")'""",
            """deno eval 'Deno.removeSync("a")'""",
            """doc-node -e 'require("child_process").execSync("rm a")'""",
            """perl -e 'unlink "a"'""",
            """perl -e 'truncate "a", 0'""",
            """perl -ne'unlink'""",
            """perl -e 'qx(rm a)'""",
            """ruby -e 'File.delete("a")'""",
            """ruby -e 'File.truncate("a", 0)'""",
            """ruby -e '%x(rm a)'""",
            """ruby -e 'spawn("rm","a")'""",
            """php -r 'unlink("a");'""",
            """php -r 'ftruncate($fh, 0);'""",
            """awk 'BEGIN{system("rm a")}'""",
            """awk 'BEGIN{print "" | "rm a"}'""",
            """sqlite3 :memory: '.shell rm a'""",
            """echo "import os; os.remove('a')" | python3""",
            """echo 'tell application "Finder" to empty trash' | osascript""",
            f"source {self.tmp_del_sh}",
            f"cd {self.base} && python3 del.py",
            f"perl {self.tmp_del_pl}",
            f"ruby {self.tmp_del_rb}",
            f"php {self.tmp_del_php}",
            f"osascript {self.tmp_del_scpt}",
            "sh -c 'rm a' -n",
            "sh -c 'rm a' -- -n",
            'for cmd in ls rm; do "$cmd" a.txt; done',
            "case x in a) rm a.txt ;; esac",
        ]
        for cmd in cases:
            with self.subTest(cmd=cmd):
                self._assert_deny_format(self._cmd(cmd), cmd)

    def test_ac2_truncation_and_trashed_chain_flow(self) -> None:
        deny_cases = [
            f"truncate -s 0 {self.nonempty}",
            f"truncate --size=0 {self.empty_file} {self.nonempty}",
            f"truncate -s 0 {self.sym_nonempty}",
            "truncate -s 0 *.log",
            f": > {self.nonempty}",
            f"true > {self.nonempty}",
            f"> {self.nonempty}",
            f": > {self.sym_nonempty}",
            ': > "$f"',
            f"cat /dev/null > {self.nonempty}",
            f"cat < /dev/null > {self.nonempty}",
            f"printf '' > {self.nonempty}",
            f"printf '%s' '' > {self.nonempty}",
            f"printf '%s%s' '' '' > {self.nonempty}",
            f"printf '%s' > {self.nonempty}",
            f"printf '%.0s' 'ignored' > {self.nonempty}",
            f"echo '' > {self.nonempty}",
            f"echo -n '' > {self.nonempty}",
            f"tee {self.nonempty} < /dev/null",
            f"cp /dev/null {self.nonempty}",
            f"install /dev/null {self.nonempty}",
            f"install -m 644 /dev/null {self.nonempty}",
            f"install -cm 0644 -- /dev/null {self.nonempty}",
            f"ginstall /dev/null {self.nonempty}",
            f"dd if=/dev/null of={self.nonempty}",
            # Python implicit truncation via open(..., 'w'), handle.truncate(), Path.write_text/bytes("")
            f'python3 -c "open({self.nonempty!r}, \'w\').close()"',
            f'python3 -c "open({self.nonempty!r}, mode=\'wb\').close()"',
            f'python3 -c "open({self.nonempty!r}, \'w\')"',
            f'python3 -c "open({self.nonempty!r}, \'w\').write(\'\')"',
            f'python3 -c "with open({self.nonempty!r}, \'w\'): pass"',
            f'python3 -c "with open({self.nonempty!r}, \'w\') as f: f.write(\'  \\n\')"',
            f'python3 -c "f = open({self.nonempty!r}, \'w\'); f.close()"',
            f'python3 -c "with open({self.nonempty!r}, \'r+\') as f: f.truncate(0)"',
            f'python3 -c "open({self.nonempty!r}, \'r+\').truncate(0)"',
            f'python3 -c "from pathlib import Path; Path({self.nonempty!r}).write_text(\'\')"',
            f'python3 -c "from pathlib import Path; Path({self.nonempty!r}).write_text(\' \\n\')"',
            f'python3 -c "from pathlib import Path; Path({self.nonempty!r}).write_bytes(b\'\')"',
            'python3 -c "import sys; open(sys.argv[1], \'w\').close()"',
            # Control-flow soundness: ; and || MUST NOT authorize truncation
            f"safe-trash -- {self.nonempty}; : > {self.nonempty}",
            f"true || safe-trash -- {self.nonempty} && : > {self.nonempty}",
        ]
        for cmd in deny_cases:
            with self.subTest(deny_trunc=cmd):
                self._assert_deny_format(self._cmd(cmd), cmd)

        allow_cases = [
            f"safe-trash -- {self.nonempty} && : > {self.nonempty}",
            f"safe-trash -- {self.nonempty} && install -m 644 /dev/null {self.nonempty}",
            f"safe-trash -- {self.nonempty} && python3 -c \"open({self.nonempty!r}, 'w').close()\"",
            f"safe-trash --json -- {self.nonempty} && printf '' > {self.nonempty}",
            f"tee -a {self.nonempty} < /dev/null",
            f": > {self.empty_file}",
            f": > {os.path.join(self.base, 'brand_new_empty.txt')}",
            f"truncate -s 0 {os.path.join(self.base, 'does_not_exist.txt')}",
            f"install /dev/null {os.path.join(self.base, 'does_not_exist.txt')}",
            f"install /dev/null {self.empty_file}",
            f"install -d {os.path.join(self.base, 'new_dir')}",
            f"install -m 755 {self.nonempty} {os.path.join(self.base, 'copied_bin')}",
            f'python3 -c "open({self.nonempty!r}, \'w\').write(\'x\')"',
            f'python3 -c "with open({self.nonempty!r}, \'w\') as f: f.write(\'hi\')"',
            f'python3 -c "import json; f = open({self.nonempty!r}, \'w\'); json.dump({{\'a\': 1}}, f); f.close()"',
            f'python3 -c "with open({self.nonempty!r}, \'w\') as f: print(\'ok\', file=f)"',
            f'python3 -c "from pathlib import Path; Path({self.nonempty!r}).write_text(\'ok\')"',
            f'python3 -c "open({os.path.join(self.base, "does_not_exist.txt")!r}, \'w\').close()"',
            f'python3 -c "open({self.empty_file!r}, \'w\').close()"',
            'python3 -c "obj.truncate(10)"',
            "dd if=/dev/zero of=/dev/null count=1",
        ]
        for cmd in allow_cases:
            with self.subTest(allow_trunc=cmd):
                res = self._cmd(cmd)
                self.assertEqual(res["decision"], "allow", f"expected allow for {cmd!r}, got {res}")

        # Python implicit truncation in send_input and run_workflow
        _, si_res, _ = _invoke_guard(
            "send_input",
            {
                "cwd": self.base,
                "toolCall": {
                    "name": "manage_task",
                    "args": {"Action": "send_input", "Input": f"open({self.nonempty!r}, 'w').close()"},
                },
            },
        )
        self._assert_deny_format(si_res, "send_input open('w').close()")
        _, wf_res, _ = _invoke_guard(
            "workflow",
            {
                "cwd": self.base,
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": f"with open({self.nonempty!r}, 'w'):\n    pass\n"},
                },
            },
        )
        self._assert_deny_format(wf_res, "workflow with open('w'): pass")

        # write_file / edit_file blanking checks
        for tname, args in (
            ("write_file", {"Path": self.nonempty, "Content": ""}),  # omitted Overwrite defaults to overwriting!
            ("write_file", {"Path": self.nonempty, "Content": "   \n", "Overwrite": True}),
            ("write_file", {"Path": self.sym_nonempty, "Content": "", "Overwrite": True}),
            ("edit_file", {"Path": self.nonempty, "Target": "important content", "Replacement": ""}),
            ("edit_file", {"Path": self.nonempty, "Edits": [{"Target": "important content", "Replacement": "   "}]}),
        ):
            with self.subTest(write_deny=args):
                _, res, _ = _invoke_guard("write", {"cwd": self.base, "toolCall": {"name": tname, "args": args}})
                self._assert_deny_format(res, f"{tname} {args}")

        # Non-blanking write_file / edit_file (incl. Append, Overwrite=False, empty file, config dirs) MUST allow
        home = os.path.expanduser("~")
        for tname, args in (
            ("write_file", {"Path": self.nonempty, "Content": "", "Append": True}),
            ("write_file", {"Path": self.nonempty, "Content": "", "Overwrite": False}),
            ("write_file", {"Path": os.path.join(self.base, "__init__.py"), "Content": "", "Overwrite": True}),
            ("write_file", {"Path": f"{home}/.gemini/config/AGENTS.md", "Content": "updated"}),
            ("edit_file", {"Path": f"{home}/.zshenv", "Target": "a", "Replacement": "b"}),
        ):
            with self.subTest(write_allow=args):
                _, res, _ = _invoke_guard("write", {"cwd": self.base, "toolCall": {"name": tname, "args": args}})
                self.assertEqual(res["decision"], "allow", f"expected allow for {tname} {args}, got {res}")

    def test_ac3_ac4_git_edges(self) -> None:
        deny_cases = [
            "git clean -fd",
            "git clean -fd -en",
            "git clean -fd -e*.png",
            "git clean -fe-n",
            "git clean -fd -- -n",
            "git -C repo clean -fd",
            "git -c x=y clean -fd",
            "A='1' git clean -fd",
            "git rm a.txt",
            "git rm a -- --cached",
            "git reset --hard",
            "git reset --merge HEAD~1",
            "git checkout -- .",
            "git checkout -f",
            "git checkout -B main",
            "git checkout -Bfix/1 main",
            "git checkout --ours a.txt",
            "git checkout HEAD existing.txt",
            f"git checkout {os.path.basename(self.nonempty)}",
            f"git -C {self.base} checkout existing.txt",
            "git switch -f main",
            "git switch --discard-changes main",
            "git restore a.txt",
            "git restore -SW a.txt",
            "git stash drop",
            "git stash clear",
            "git branch -D feature",
            "git branch -Df feature",
            "rtk git checkout -- .",
        ]
        for cmd in deny_cases:
            with self.subTest(git_deny=cmd):
                self._assert_deny_format(self._cmd(cmd), cmd)

        force_ask_cases = [
            "git push -f origin main",
            "git push --force origin main",
            "git push --force-with-lease origin main",
            "git push --force-if-includes origin main",
            "git push origin +main",
            "git push origin --delete old-branch",
            "git push origin -d old-branch",
            "git push origin :old-branch",
        ]
        for cmd in force_ask_cases:
            with self.subTest(git_ask=cmd):
                res = self._cmd(cmd)
                self.assertEqual(res["decision"], "force_ask", f"expected force_ask for {cmd!r}, got {res}")

        allow_cases = [
            "git clean -n",
            "git clean -fdn",
            "git clean -h",
            "git rm -h",
            "git rm --cached a.txt",
            "git reset --soft HEAD~1",
            "git checkout main",
            "git checkout -b feat/new main",
            "git checkout -bfeat/test main",
            "git checkout -bfix/1 main",
            "git switch main",
            "git switch -cfeat/x",
            "git restore --staged a.txt",
            "git restore -S -s HEAD a.txt",
            "git restore -SsHEAD a.txt",
            "git stash push -u -m backup",
            "git branch -d merged-branch",
            "git -c color.ui=never status",
            "git -c 'credential.https://github.com.helper=!/opt/homebrew/bin/gh auth git-credential' push origin main",
        ]
        for cmd in allow_cases:
            with self.subTest(git_allow=cmd):
                res = self._cmd(cmd)
                self.assertEqual(res["decision"], "allow", f"expected allow for {cmd!r}, got {res}")

    def test_ac1_send_input_and_workflow_mode(self) -> None:
        _, r1, _ = _invoke_guard(
            "send_input",
            {"toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "rm -rf a\n"}}},
        )
        self._assert_deny_format(r1, "send_input rm")
        _, r2, _ = _invoke_guard(
            "send_input",
            {"toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "sh -c 'rm a' -n\n"}}},
        )
        self._assert_deny_format(r2, "send_input sh -c rm")

        home = os.path.expanduser("~")
        wf_cases = [
            ({"Script": "import os\nos.remove('a')\n"}, "deny"),
            ({"Script": "import shutil\nshutil.rmtree('/tmp/foo')\n"}, "deny"),
            ({"Script": f"open('{home}/.gemini/config/AGENTS.md', 'w').write('x')\n"}, "allow"),
            ({"Script": "eval('1+1')\n"}, "allow"),
            ({"ScriptPath": self.tmp_del_py}, "deny"),
            ({"ScriptPath": "/tmp/dg-nonexistent-workflow-script.py"}, "force_ask"),
            ({}, "force_ask"),
            ({"Script": 123}, "force_ask"),
            ({"Script": "log('hello world')\n"}, "allow"),
            ({"ScriptPath": self.tmp_ok_py}, "allow"),
        ]
        for args, expected in wf_cases:
            with self.subTest(wf_args=args):
                _, res, _ = _invoke_guard(
                    "workflow",
                    {"cwd": self.base, "toolCall": {"name": "run_workflow", "args": args}},
                )
                if expected == "deny":
                    self._assert_deny_format(res, f"workflow {args}")
                else:
                    self.assertEqual(res["decision"], expected, f"expected {expected} for {args}, got {res}")

    def test_ac6_continuity_zero_false_positives(self) -> None:
        home = os.path.expanduser("~")
        cases = [
            "safe-trash a.txt",
            "safe-restore --list",
            "safe-restore --last",
            "/usr/bin/trash a.txt",
            "mvn clean",
            "rtk gradlew clean",
            "pnpm run clean",
            "cargo clean",
            "make clean",
            "pytest",
            'eval "$(brew shellenv)"',
            'source "$NVM_DIR/nvm.sh"',
            'trap \'safe-trash -- "$f"\' EXIT',
            "node -r dotenv/config app.js",
            "node --import tsx a.ts",
            "node -v",
            "python3 --version",
            "python3 -m pip list",
            "python3 -m pip install requests",
            "python3 -m venv /tmp/ok-venv",
            """python3 -c 'import subprocess; cmd=["echo","ok"]; subprocess.run(cmd)'""",
            """python3 -c 'print(getattr(str, "upper"))'""",
            """python3 -c 'eval("1+1")'""",
            """node -e 'console.log(str.truncate(80))'""",
            """node -e 'const fs = require("fs"); const h = [() => 1]; h[0]()'""",
            """perl -e 'system("ls")'""",
            """awk 'BEGIN{system("echo ok")}'""",
            'BIN=/usr/bin/true; "$BIN" --version',
            "$UNKNOWN --version",
            "sh",
            "python3",
            "node",
            f"{home}/.gemini/config/plugins/ag-memory/bin/ag-memory doctor",
            f"ruff check {home}/.gemini/config/AGENTS.md",
            f"cat {home}/.gemini/config/AGENTS.md",
            f"echo hi > {home}/.gemini/config/AGENTS.md",
            f"safe-restore --last --to {home}/.gemini/config",
            "base64 -d <<< cm0gYQo= | sh",
            f"doc-py {home}/.local/share/doc-tools/scripts/visual_qa.py /tmp/a.pdf /tmp/out",
            'rg "rm -rf" .',
            'git commit -m "ban rm and os.remove"',
            "cat <<'EOF' > /tmp/note.md\nrm -rf /\nos.remove('x')\nEOF",
            'for cmd in rg fd jq; do "$cmd" --version; done',
            'case "$ws" in / | "$HOME" | "$HOME/") echo ok ;; esac',
        ]
        for cmd in cases:
            with self.subTest(allow_cmd=cmd):
                res = self._cmd(cmd)
                self.assertEqual(res["decision"], "allow", f"expected allow for {cmd!r}, got {res}")

        # Oversized (>64KB) non-temp regular workspace script MUST be allowed
        import script_inspector
        import shell_parser

        with mock.patch.object(script_inspector, "is_temp_or_scratch_path", return_value=False):
            dec_big = shell_parser.analyze_command(f"node {self.big_ws_js}", cwd=self.base)
            self.assertEqual(dec_big[0], 0, f"expected ALLOW for >64KB workspace script, got {dec_big}")
            dec_del = shell_parser.analyze_command(f"python3 {self.tmp_del_py}", cwd=self.base)
            self.assertEqual(dec_del[0], 1, f"expected FORCE_ASK for workspace delete script, got {dec_del}")
            self.assertRegex(dec_del[1], DG_DENY_RE)

        # FIFO still fails closed with force_ask
        res_fifo = self._cmd(f"python3 {self.fifo_py}")
        self.assertEqual(res_fifo["decision"], "force_ask")

        # Build wrappers in real workspace allowed
        for cmd in ("./gradlew clean", "./mvnw test", "./node_modules/.bin/eslint src/a.ts"):
            res = self._cmd(cmd, cwd=str(PLUGIN_DIR))
            self.assertEqual(res["decision"], "allow", f"expected allow for {cmd!r}, got {res}")

        # Tainted /tmp/gradlew still denied
        tainted_gw = self._cmd("echo 'rm -rf /tmp/x' > /tmp/gradlew && /tmp/gradlew")
        self._assert_deny_format(tainted_gw, "tainted /tmp/gradlew")

    def test_ac7_fail_closed_and_warm_latency(self) -> None:
        _, fb, _ = _invoke_guard(
            "cmd",
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}},
            extra_env={"AG_DELETE_GUARD_PYTHON": "/nonexistent/python"},
        )
        self.assertEqual(fb["decision"], "force_ask")

        proc = subprocess.run(
            ["/bin/sh", RUN_GUARD, "cmd"],
            input="{malformed json",
            capture_output=True,
            text=True,
            env={**os.environ, "SAFE_TRASH_STATE_DIR": "/tmp/dg-test-nonexistent-audit-state"},
            timeout=5,
            check=False,
        )
        self.assertEqual(json.loads(proc.stdout.strip())["decision"], "force_ask")

        payloads = {
            "cmd": {"cwd": self.base, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status -sb"}}},
            "write": {"cwd": self.base, "toolCall": {"name": "write_file", "args": {"Path": os.path.join(self.base, "ok.txt"), "Content": "hi"}}},
            "send_input": {"toolCall": {"name": "manage_task", "args": {"Action": "status"}}},
            "workflow": {"cwd": self.base, "toolCall": {"name": "run_workflow", "args": {"Script": "log('hi')"}}},
        }
        for mode, payload in payloads.items():
            _invoke_guard(mode, payload)
            samples = [_invoke_guard(mode, payload)[2] for _ in range(20)]
            med = statistics.median(samples)
            p95 = sorted(samples)[18]
            self.assertLess(p95, 100.0, f"{mode} p95={p95:.1f}ms >= 100ms")
            self.assertLess(med, 50.0, f"{mode} median={med:.1f}ms >= 50ms")


if __name__ == "__main__":
    unittest.main()
