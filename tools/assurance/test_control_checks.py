#!/usr/bin/env python3
"""Unit tests for the forbidden-name guard (M9 m4). Synthetic names only.

  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/assurance -p 'test_*.py'
"""
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import control_checks as cc  # noqa: E402

KEY = b"synthetic-test-key-0123456789abcdef-not-a-secret"
NAME = "zorblax"


def v1_line(name):
    return f"{len(name)}:{hashlib.sha256((cc.PREFIX_V1 + name).encode()).hexdigest()}"


def v2_line(name, key=KEY):
    return f"hmac:{len(name)}:{cc.keyed_digest(key, name)}"


DIFF = (
    "diff --git a/docs/a.md b/docs/a.md\n"
    "--- a/docs/a.md\n"
    "+++ b/docs/a.md\n"
    "@@ -3,0 +4,2 @@\n"
    "+clean line\n"
    "+mentions Zorblax Ltd here\n"
    "diff --git a/zorblax-notes.txt b/zorblax-notes.txt\n"
    "--- /dev/null\n"
    "+++ b/zorblax-notes.txt\n"
    "@@ -0,0 +1 @@\n"
    "+nothing listed\n"
)


class NameGuardTests(unittest.TestCase):
    def test_keyed_list_matches_with_key_only(self):
        m = cc.NameMatcher(v2_line(NAME), "", KEY)
        self.assertEqual(m.hits("hello ZORBLAX!"), 1)
        self.assertEqual(m.hits("nothing here"), 0)
        # a different key cannot match the committed keyed digest
        other = cc.NameMatcher(v2_line(NAME), "", b"another-synthetic-key-0123456789abcdef")
        self.assertEqual(other.hits("zorblax"), 0)
        # without the key, keyed entries are counted as unchecked, never matched
        nokey = cc.NameMatcher(v2_line(NAME), "", None)
        self.assertEqual(nokey.unchecked, 1)
        self.assertEqual(nokey.hits("zorblax"), 0)

    def test_keyed_digest_is_not_the_unkeyed_digest(self):
        unkeyed = hashlib.sha256((cc.PREFIX_V1 + NAME).encode()).hexdigest()
        self.assertNotEqual(cc.keyed_digest(KEY, NAME), unkeyed)
        self.assertNotIn(unkeyed, v2_line(NAME))

    def test_secret_names_hmac_in_keyed_mode_and_legacy_without(self):
        keyed = cc.NameMatcher("", "Zorblax\n", KEY)
        self.assertEqual(keyed.v1, {})
        self.assertEqual(keyed.hits("a zorblax b"), 1)
        fallback = cc.NameMatcher("", "Zorblax\n", None)
        self.assertEqual(fallback.v2, {})
        self.assertEqual(fallback.hits("a zorblax b"), 1)

    def test_legacy_lines_still_checked_in_both_modes(self):
        for key in (KEY, None):
            m = cc.NameMatcher(v1_line(NAME), "", key)
            self.assertEqual(m.hits("xzorblaxy"), 1, key)

    def test_diff_report_never_prints_the_name(self):
        for key, listed in ((KEY, v2_line(NAME)), (None, v1_line(NAME))):
            m = cc.NameMatcher(listed, "", key)
            hits, where = cc.scan_diff(DIFF, m)
            self.assertEqual(hits, 2)
            self.assertIn("docs/a.md:5", where)
            self.assertIn("<redacted path #2> (file path)", where)
            self.assertNotIn(NAME, " ".join(where).lower())

    def test_short_key_is_refused(self):
        old = os.environ.get("AXIOM_FORBIDDEN_NAMES_KEY")
        try:
            os.environ["AXIOM_FORBIDDEN_NAMES_KEY"] = "short"
            key, problem = cc.names_key()
            self.assertIsNone(key)
            self.assertIn("shorter", problem)
            os.environ["AXIOM_FORBIDDEN_NAMES_KEY"] = KEY.decode()
            key, problem = cc.names_key()
            self.assertEqual(key, KEY)
            self.assertIsNone(problem)
        finally:
            if old is None:
                os.environ.pop("AXIOM_FORBIDDEN_NAMES_KEY", None)
            else:
                os.environ["AXIOM_FORBIDDEN_NAMES_KEY"] = old


if __name__ == "__main__":
    unittest.main()
