"""API keys stay out of worker argv and out of text forwarded to the client."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from strix_acp.redact import redact, secret_values  # noqa: E402


class RedactTest(unittest.TestCase):
    def test_known_values_and_shapes(self):
        secrets = secret_values({"OPENCODE_GO_API_KEY": "abcdef123456", "PATH": "/usr/bin"}, ["zyxwvu987"])
        self.assertEqual(secrets, ["abcdef123456", "zyxwvu987"])
        text = (
            "auth failed for key abcdef123456 and zyxwvu987; "
            "Authorization: Bearer qwertyuiop12; api_key=hunter2hunter; "
            "https://user:pa55word@llm.example/v1 sk-" + "a" * 24
        )
        out = redact(text, secrets)
        for secret in ("abcdef123456", "zyxwvu987", "qwertyuiop12", "hunter2hunter", "pa55word", "sk-aaaa"):
            self.assertNotIn(secret, out)
        self.assertIn("https://user:[redacted]@llm.example/v1", out)
        self.assertEqual(redact("scan of https://demo.example/login finished"), "scan of https://demo.example/login finished")

    def test_short_values_are_not_used_as_needles(self):
        self.assertEqual(secret_values({"TOKEN": "abc"}), [])


if __name__ == "__main__":
    unittest.main()
