"""Target allowlist parsing and matching."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from strix_acp.scope import TargetAllowlist, authorization_mode, refusal_message, targets_file  # noqa: E402

ALLOW = """
# comment
demo.example            # exact host
*.corp.example
192.0.2.10
198.51.100.0/24
https://github.com/acme/app
git@github.com:acme/tool.git
"""


class AllowlistTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work"
        (self.work / "sub").mkdir(parents=True)
        self.other = self.root / "elsewhere"
        self.other.mkdir()
        self.allow = TargetAllowlist.parse(ALLOW + f"\n{self.other}\n")

    def tearDown(self):
        self._tmp.cleanup()

    def check(self, target):
        return self.allow.permits(target, str(self.work))

    def test_hosts_are_exact_unless_wildcarded(self):
        for target in ("demo.example", "https://demo.example/login", "demo.example:8443", "http://DEMO.example"):
            self.assertTrue(self.check(target), target)
        for target in ("api.demo.example", "www.demo.example", "demo.example.evil.test", "evil-demo.example"):
            self.assertFalse(self.check(target), target)
        self.assertTrue(self.check("https://vpn.corp.example/"))
        self.assertTrue(self.check("a.b.corp.example"))
        self.assertFalse(self.check("corp.example"))
        self.assertFalse(self.check("notcorp.example"))

    def test_addresses_and_networks(self):
        self.assertTrue(self.check("192.0.2.10"))
        self.assertTrue(self.check("http://192.0.2.10:8080/x"))
        self.assertFalse(self.check("192.0.2.11"))
        self.assertTrue(self.check("198.51.100.77"))
        self.assertFalse(self.check("198.51.101.1"))
        # Names are never resolved: an address entry does not authorize a host name.
        self.assertFalse(self.check("localhost"))

    def test_repository_prefixes(self):
        self.assertTrue(self.check("https://github.com/acme/app"))
        self.assertTrue(self.check("https://github.com/acme/app.git"))
        self.assertTrue(self.check("https://github.com/acme/app/tree/main"))
        self.assertFalse(self.check("https://github.com/acme/application"))
        self.assertFalse(self.check("https://github.com/other/app"))
        self.assertTrue(self.check("git@github.com:acme/tool.git"))

    def test_local_paths(self):
        self.assertTrue(self.check(str(self.work)))
        self.assertTrue(self.check(str(self.work / "sub")))
        self.assertTrue(self.check("."))
        self.assertTrue(self.check(str(self.other)))
        self.assertFalse(self.check(str(self.root)))
        self.assertFalse(self.check("/etc"))
        self.assertFalse(self.check(str(self.work / ".." / "elsewhere-not")))

    def test_empty_allowlist_permits_only_the_workspace(self):
        empty = TargetAllowlist()
        self.assertTrue(empty.permits(str(self.work), str(self.work)))
        self.assertFalse(empty.permits("demo.example", str(self.work)))
        self.assertFalse(empty.permits("127.0.0.1", str(self.work)))

    def test_file_writable_by_others_is_ignored(self):
        path = self.root / "targets"
        path.write_text("demo.example\n")
        path.chmod(0o666)
        loaded = TargetAllowlist.load(path)
        self.assertFalse(loaded.permits("demo.example", str(self.work)))
        self.assertIn("chmod 600", loaded.problem)
        path.chmod(0o600)
        self.assertTrue(TargetAllowlist.load(path).permits("demo.example", str(self.work)))
        self.assertIsNone(TargetAllowlist.load(self.root / "missing").problem)

    def test_settings_and_message(self):
        with mock.patch.dict(os.environ, {"STRIX_ACP_TARGETS": "/x/targets", "STRIX_ACP_AUTHORIZATION": "ASK"}):
            self.assertEqual(targets_file(), Path("/x/targets"))
            self.assertEqual(authorization_mode(), "ask")
        with mock.patch.dict(os.environ, {"STRIX_ACP_AUTHORIZATION": "yolo"}):
            self.assertEqual(authorization_mode(), "allowlist")
        message = refusal_message(["https://shop.example/cart", "10.0.0.5"], TargetAllowlist(source=Path("/x/t")), "allowlist")
        self.assertIn("Nothing was started", message)
        self.assertIn("shop.example\n", message)
        self.assertIn("`/x/t`", message)


if __name__ == "__main__":
    unittest.main()
