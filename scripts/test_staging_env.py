#!/usr/bin/env python3
"""Regression tests using only disposable credential directories."""
import base64
import contextlib
import io
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from staging_env import UnsafeState, prepare, values


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(__file__).absolute().parent.parent
        self.temp_parent = self.base / ".tmp"
        self.temp_parent.mkdir(mode=0o700, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="test-env-", dir=self.temp_parent))
        for folder, filename in (("register", "pocket-id.env.example"), ("trial/oauth2-proxy", "oauth2-proxy.env.example")):
            (self.root / folder).mkdir(mode=0o700, parents=True)
            shutil.copyfile(self.base / folder / filename, self.root / folder / filename)
        self.pocket = self.root / "register/pocket-id.env"
        self.proxy = self.root / "trial/oauth2-proxy/oauth2-proxy.env"

    def tearDown(self):
        # Only delete this test's verified, uniquely-created directory.
        expected_parent = self.temp_parent.resolve()
        actual = self.root.resolve()
        if actual.parent != expected_parent or not actual.name.startswith("test-env-") or self.root.is_symlink():
            raise RuntimeError("refusing cleanup outside the verified test directory")
        shutil.rmtree(actual)

    def test_generation_mode_and_key_length(self):
        prepare(self.root)
        for path in (self.pocket, self.proxy):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        key = values(self.proxy.read_text())["OAUTH2_PROXY_COOKIE_SECRET"]
        self.assertEqual(len(base64.urlsafe_b64decode(key)), 32)

    def test_repeated_runs_preserve_all_bytes(self):
        prepare(self.root)
        before = [p.read_bytes() for p in (self.pocket, self.proxy)]
        prepare(self.root)
        self.assertEqual(before, [p.read_bytes() for p in (self.pocket, self.proxy)])

    def test_empty_key_file_is_not_regenerated(self):
        self.pocket.touch(mode=0o600)
        with self.assertRaises(UnsafeState):
            prepare(self.root)
        self.assertEqual(self.pocket.stat().st_size, 0)
        self.assertFalse(self.proxy.exists())

    def test_missing_key_with_database_refuses_before_any_creation(self):
        data = self.root / "data/pocket-id"
        data.mkdir(parents=True)
        (data / "pocket-id.db").write_bytes(b"not-a-real-database")
        with self.assertRaises(UnsafeState):
            prepare(self.root)
        self.assertFalse(self.pocket.exists())
        self.assertFalse(self.proxy.exists())

    def test_symlink_secret_cannot_overwrite_other_file(self):
        victim = self.root / "victim"
        victim.write_bytes(b"unchanged")
        self.pocket.symlink_to(victim)
        with self.assertRaises(UnsafeState):
            prepare(self.root)
        self.assertEqual(victim.read_bytes(), b"unchanged")
        self.assertFalse(self.proxy.exists())

    def test_parent_symlink_is_rejected(self):
        outside = self.root / "outside"
        outside.mkdir()
        shutil.rmtree(self.root / "register")
        (self.root / "register").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(UnsafeState):
            prepare(self.root)
        self.assertEqual(list(outside.iterdir()), [])

    def test_unsafe_permissions_do_not_trigger_rotation(self):
        prepare(self.root)
        original = self.pocket.read_bytes()
        self.pocket.chmod(0o644)
        with self.assertRaises(UnsafeState):
            prepare(self.root)
        self.assertEqual(self.pocket.read_bytes(), original)

    def test_no_secret_is_printed(self):
        output = subprocess.run([sys.executable, str(self.base / "scripts/staging_env.py"), "--root", str(self.root)], capture_output=True, text=True, check=False)
        self.assertEqual(output.returncode, 0)
        again = subprocess.run([sys.executable, str(self.base / "scripts/staging_env.py"), "--root", str(self.root)], capture_output=True, text=True, check=False)
        self.assertEqual(again.returncode, 0)
        captured = output.stdout + output.stderr + again.stdout + again.stderr
        for value in (values(self.pocket.read_text())["ENCRYPTION_KEY"], values(self.proxy.read_text())["OAUTH2_PROXY_COOKIE_SECRET"]):
            self.assertNotIn(value, captured)


if __name__ == "__main__":
    unittest.main(verbosity=2)
