# -*- coding: utf-8 -*-
"""Unit tests for scripts/check_public_boundary.py."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


def _load_guard():
    guard_path = Path(__file__).resolve().parent.parent / "scripts" / "check_public_boundary.py"
    spec = importlib.util.spec_from_file_location("check_public_boundary", guard_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPublicBoundaryGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = _load_guard()
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_guard_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_clean_public_file_passes(self) -> None:
        clean = self.root / "docs" / "GUIDE.md"
        clean.parent.mkdir(parents=True)
        clean.write_text("# Clean Public Guide\nExample path: C:\\Users\\<user>\\app\n", encoding="utf-8")
        self.assertEqual(self.guard.scan_paths([clean], self.root), [])

    def test_blocks_internal_markers_paths_lockfiles_and_secrets(self) -> None:
        f_lock = self.root / "docs" / "~$draft.docx"
        f_lock.parent.mkdir(parents=True)
        f_lock.write_bytes(b"lock")

        f_key = self.root / "keys" / "dev.priv.pem"
        f_key.parent.mkdir(parents=True)
        f_key.write_text("-----BEGIN " + "PRIVATE KEY-----\nabc\n", encoding="utf-8")

        f_leak = self.root / "notes.md"
        f_leak.write_text("INTERNAL" + "_ONLY path C:\\" + "Users\\alice\\secret\n", encoding="utf-8")

        f_tok = self.root / "cfg.txt"
        f_tok.write_text("token=" + "sk-ant-" + "A" * 24 + "\n", encoding="utf-8")

        findings = self.guard.scan_paths([f_lock, f_key, f_leak, f_tok], self.root)
        joined = "\n".join(f"{r}:{m}" for r, m in findings)
        self.assertIn("~$*", joined)
        self.assertIn("*.priv.pem", joined)
        self.assertIn("private_key_header", joined)
        self.assertIn("internal_marker", joined)
        self.assertIn("local_windows_user_path", joined)
        self.assertIn("api_token_anthropic", joined)


if __name__ == "__main__":
    unittest.main()