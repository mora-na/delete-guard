"""Tests for scripts/install.sh and scripts/doctor.sh."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
INSTALL_SH = str(REPO_DIR / "scripts" / "install.sh")
DOCTOR_SH = str(REPO_DIR / "scripts" / "doctor.sh")
SAFE_TRASH = str(REPO_DIR / "cli" / "safe-trash")


class TestInstallAndDoctorScripts(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="dg-inst-test-")
        self.plugin_dir = os.path.join(self.base, "plugin")
        self.bin_dir = os.path.join(self.base, "bin")
        self.bak1 = os.path.join(self.base, "bak1")
        self.bak2 = os.path.join(self.base, "bak2")

    def tearDown(self) -> None:
        # Clean up isolated temp dir via safe-trash (never rm/rmtree)
        state_dir = tempfile.mkdtemp(prefix="dg-inst-state-")
        env = os.environ.copy()
        env["SAFE_TRASH_STATE_DIR"] = state_dir
        env["DELETE_GUARD_BIN_DIR"] = str(REPO_DIR / "bin")
        subprocess.run(
            ["/bin/sh", "-c", 'exec "$0" -B "$1" -- "$2"', "python3", SAFE_TRASH, self.base],
            env=env,
            capture_output=True,
            check=False,
        )

    def test_scripts_contain_no_irreversible_delete_commands(self) -> None:
        # Ensure install.sh and doctor.sh have zero rm/rmdir/unlink commands outside comments
        bad_re = re.compile(r"(?:^|[;&|]\s*|\$\(\s*)(?:rm|rmdir|unlink|shred|srm)(?:\s|$)")
        for path in (INSTALL_SH, DOCTOR_SH):
            for lineno, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                self.assertIsNone(bad_re.search(line), f"{path}:{lineno} contains delete command: {line!r}")

    def test_install_dry_run_creates_nothing(self) -> None:
        r = subprocess.run(
            ["/bin/sh", INSTALL_SH, "--dry-run", "--plugin-dir", self.plugin_dir, "--bin-dir", self.bin_dir],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[dry-run]", r.stdout)
        self.assertFalse(os.path.exists(self.plugin_dir))
        self.assertFalse(os.path.exists(self.bin_dir))

    def test_install_backup_doctor_and_drift_detection(self) -> None:
        # First install (no pre-existing targets)
        r1 = subprocess.run(
            [
                "/bin/sh",
                INSTALL_SH,
                "--plugin-dir",
                self.plugin_dir,
                "--bin-dir",
                self.bin_dir,
                "--backup-dir",
                self.bak1,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        for exe in (
            os.path.join(self.plugin_dir, "bin", "run_guard.sh"),
            os.path.join(self.plugin_dir, "bin", "delete_guard.py"),
            os.path.join(self.bin_dir, "safe-trash"),
            os.path.join(self.bin_dir, "safe-restore"),
        ):
            self.assertTrue(os.path.isfile(exe), f"missing {exe}")
            self.assertTrue(os.access(exe, os.X_OK), f"not executable {exe}")

        # Doctor passes against freshly installed target
        rd_ok = subprocess.run(
            ["/bin/sh", DOCTOR_SH, "--plugin-dir", self.plugin_dir, "--bin-dir", self.bin_dir],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rd_ok.returncode, 0, rd_ok.stdout + rd_ok.stderr)
        self.assertIn("all checks passed", rd_ok.stdout)

        # Second install creates backup directory with previous files
        r2 = subprocess.run(
            [
                "/bin/sh",
                INSTALL_SH,
                "--plugin-dir",
                self.plugin_dir,
                "--bin-dir",
                self.bin_dir,
                "--backup-dir",
                self.bak2,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.bak2, "delete-guard", "plugin.json")))
        self.assertTrue(os.path.isfile(os.path.join(self.bak2, "safe-trash")))
        self.assertTrue(os.path.isfile(os.path.join(self.bak2, "safe-restore")))

        # Introduce drift and confirm doctor.sh detects it
        pj = Path(self.plugin_dir) / "plugin.json"
        pj.write_text(pj.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        rd_drift = subprocess.run(
            ["/bin/sh", DOCTOR_SH, "--plugin-dir", self.plugin_dir, "--bin-dir", self.bin_dir],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(rd_drift.returncode, 0)
        self.assertIn("DRIFT plugin/plugin.json", rd_drift.stdout)

    def test_doctor_repo_only(self) -> None:
        r = subprocess.run(
            ["/bin/sh", DOCTOR_SH, "--repo-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all checks passed", r.stdout)


if __name__ == "__main__":
    unittest.main()
