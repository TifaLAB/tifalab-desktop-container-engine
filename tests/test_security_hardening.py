# -*- coding: utf-8 -*-
"""Regression tests verifying security hardening fixes F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-11, F-12."""
from __future__ import annotations

import io
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from tifalab_container_engine.adapter import _WinJobObject, generate_linux_oci_config
from tifalab_container_engine.backup import restore_encrypted_backup
from tifalab_container_engine.crypto_trust import encrypt_aes256_gcm, generate_ed25519_keypair, sha256_bytes, sign_bundle_manifest
from tifalab_container_engine.host_shell import spawn_host_shell
from tifalab_container_engine.io_broker import IOBroker, validate_vault_key
from tifalab_container_engine.licensing import issue_license_token, verify_license_for_app
from tifalab_container_engine.mcp_mesh import MCPMeshRouter, _NoRedirectHandler
from tifalab_container_engine.registry_poc import LocalOCIRegistryServer, _manifest_path, issue_publish_token, push_bundle_to_registry
from tifalab_container_engine.schemas import load_json_file, validate_tifalab_manifest


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSecurityHardeningFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_sec_fix_")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_f03_job_memory_limit_flag_and_f12_oci_masked_paths(self) -> None:
        self.assertEqual(_WinJobObject.JOB_OBJECT_LIMIT_JOB_MEMORY, 0x00000200)
        if sys.platform == "win32":
            j = _WinJobObject(64, 4)
            self.assertIsNotNone(j.handle)
            j.terminate_and_close()

        mf = load_json_file(REPO_ROOT / "examples" / "hello-gui-app" / "tifalab.json")
        oci = generate_linux_oci_config(mf)
        self.assertIn("/proc/kcore", oci["linux"]["maskedPaths"])
        self.assertIn("/sys/firmware", oci["linux"]["maskedPaths"])
        self.assertIn("/proc/sys", oci["linux"]["readonlyPaths"])

    def test_f04_spawn_host_shell_uses_stdin_not_argv_token(self) -> None:
        secret_tok = "SUPER_SECRET_TOKEN_987654"
        url = f"http://127.0.0.1:5955/?t={secret_tok}"
        captured: dict = {}

        class _FakeStdin:
            def __init__(self) -> None:
                self.buf = b""
                self.closed = False

            def write(self, data: bytes) -> None:
                self.buf += data

            def flush(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

        class _FakeProc:
            def __init__(self) -> None:
                self.stdin = _FakeStdin()

        fake_proc = _FakeProc()

        def _fake_popen(cmd, **kwargs):  # noqa: ANN001
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return fake_proc

        with patch("tifalab_container_engine.host_shell.subprocess.Popen", side_effect=_fake_popen):
            spawn_host_shell("Test", url, 800, 600)

        self.assertIn("--stdin-url", captured["cmd"])
        self.assertNotIn(secret_tok, " ".join(captured["cmd"]))
        self.assertEqual(captured["kwargs"]["stdin"], subprocess.PIPE)
        self.assertEqual(fake_proc.stdin.buf.decode("utf-8").strip(), url)
        self.assertTrue(fake_proc.stdin.closed)

    def test_f05_registry_requires_put_auth_protects_paid_blobs_and_blocks_traversal(self) -> None:
        priv, pub = generate_ed25519_keypair(self.tmp / "keys", "rk")
        bundle = self.tmp / "paid-app"
        shutil.copytree(REPO_ROOT / "examples" / "hello-gui-app", bundle)
        mf = load_json_file(bundle / "tifalab.json")
        mf["id"] = "paid-sec-app"
        (bundle / "tifalab.json").write_text(json.dumps(mf, indent=2), encoding="utf-8")
        sign_bundle_manifest(bundle, priv, "rk")

        srv = LocalOCIRegistryServer(self.tmp / "reg", pub, port=0)
        srv.start()
        try:
            # Unauthenticated PUT blob must fail with 401
            blob = b"poison-data"
            dig = "sha256:" + sha256_bytes(blob)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(urllib.request.Request(f"{srv.base_url}/v2/apps/paid-sec-app/blobs/{dig}", data=blob, method="PUT"))
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # Wrong repo publish token must fail with 401
            bad_pub_tok = issue_publish_token(priv, ["apps/other-app"])
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                push_bundle_to_registry(srv.base_url, bundle, "apps/paid-sec-app", paid=True, publish_token=bad_pub_tok)
            self.assertEqual(ctx2.exception.code, 401)
            ctx2.exception.close()

            # Valid publish token succeeds
            good_pub_tok = issue_publish_token(priv, ["apps/paid-sec-app"])
            push_bundle_to_registry(srv.base_url, bundle, "apps/paid-sec-app", paid=True, publish_token=good_pub_tok)

            # Attempting direct paid blob GET without license must return 403!
            sample_raw = (bundle / "rootfs" / "app.py").read_bytes()
            sample_dig = "sha256:" + sha256_bytes(sample_raw)
            with self.assertRaises(urllib.error.HTTPError) as ctx3:
                urllib.request.urlopen(f"{srv.base_url}/v2/apps/paid-sec-app/blobs/{sample_dig}")
            self.assertEqual(ctx3.exception.code, 403)
            ctx3.exception.close()

            # Traversal in manifest path blocked
            with self.assertRaises(PermissionError):
                _manifest_path(self.tmp / "reg", "apps/../evil", "1.0.0")
            with self.assertRaises(PermissionError):
                _manifest_path(self.tmp / "reg", "apps\\evil", "1.0.0")
        finally:
            srv.stop()

    def test_f06_devices_schema_fail_closed(self) -> None:
        base = load_json_file(REPO_ROOT / "examples" / "hello-gui-app" / "tifalab.json")
        base["devices"] = {"microphone": "on-click", "camera": False, "screen_capture": "picker-only", "allow_background": False, "max_session_sec": 600}
        self.assertEqual(validate_tifalab_manifest(base), [])

        bad = dict(base)
        bad["devices"] = {"microphone": "on-click", "allow_background": True}
        self.assertTrue(any("allow_background" in e for e in validate_tifalab_manifest(bad)))

        bad2 = dict(base)
        bad2["devices"] = {"screen_capture": "always-on"}
        self.assertTrue(any("screen_capture" in e for e in validate_tifalab_manifest(bad2)))

    def test_f07_vault_key_strict_validation(self) -> None:
        self.assertEqual(validate_vault_key("apps/media-1", "clip_01.mp4"), "apps/media-1")
        for bad_prefix, bad_name in (
            ("apps\\media", "a.mp4"),
            ("/apps/media", "a.mp4"),
            ("apps/../evil", "a.mp4"),
            ("apps/media", "file:ads"),
            ("apps/media", "a\\b.mp4"),
            ("apps/media", "a\x00b.mp4"),
        ):
            with self.assertRaises(PermissionError, msg=f"{bad_prefix} / {bad_name}"):
                validate_vault_key(bad_prefix, bad_name)

        broker = IOBroker(self.tmp / "v", self.tmp / "db")
        f = self.tmp / "x.txt"
        f.write_text("ok", encoding="utf-8")
        with self.assertRaises(PermissionError):
            broker.put_file(f, "apps/a1", "x.txt:hidden", "a1")

    def test_f08_mcp_mesh_blocks_ssrf_and_redirects(self) -> None:
        for bad_url in (
            "http://127.0.0.1:5955/api/health",
            "http://[::1]:5955/api/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://2130706433/secret",
            "http://localhost/admin",
            "http://printer.local/",
            "http://192.168.1.1/",
        ):
            with self.assertRaises(PermissionError, msg=bad_url):
                MCPMeshRouter._validate_args_safe({"url": bad_url}, {"allowed_args": ["url"]}, resolve_dns=False)

        handler = _NoRedirectHandler()
        with self.assertRaises(PermissionError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1:5955/")

    def test_f09_license_clock_rollback_detection(self) -> None:
        priv, pub = generate_ed25519_keypair(self.tmp / "lk", "lk1")
        tok = issue_license_token(priv, "acct", "pro", ["hello-gui-app"], ttl_days=30)
        wm = self.tmp / "license.watermark.json"

        # Normal verify advances watermark
        ok, msg, _ = verify_license_for_app(tok, pub, "hello-gui-app", watermark_path=wm)
        self.assertTrue(ok, msg)
        self.assertTrue(wm.is_file())

        # Simulate clock rolled back 1 hour behind stored watermark
        wm.write_text(json.dumps({"last_seen_ts": int(time.time()) + 3600}), encoding="utf-8")
        ok2, msg2, _ = verify_license_for_app(tok, pub, "hello-gui-app", watermark_path=wm)
        self.assertFalse(ok2)
        self.assertIn("rollback", msg2.lower())

    def test_f11_backup_blocks_zip_bomb_and_symlink(self) -> None:
        # 1. Zip bomb exceeding max_extracted_bytes
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("db/broker.sqlite", b"A" * 10000)
            zf.writestr("manifest.json", "{}")
        enc = encrypt_aes256_gcm(zbuf.getvalue(), "secret123")
        bp = self.tmp / "bomb.tflbak"
        bp.write_bytes(enc)
        with self.assertRaises(PermissionError):
            restore_encrypted_backup(bp, self.tmp / "rv", self.tmp / "rd", "secret123", max_extracted_bytes=1024)

        # 2. Symlink entry blocked
        sbuf = io.BytesIO()
        with zipfile.ZipFile(sbuf, "w") as zf:
            zi = zipfile.ZipInfo("objects/link")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        sbp = self.tmp / "sym.tflbak"
        sbp.write_bytes(encrypt_aes256_gcm(sbuf.getvalue(), "secret123"))
        with self.assertRaises(PermissionError):
            restore_encrypted_backup(sbp, self.tmp / "rv2", self.tmp / "rd2", "secret123")


if __name__ == "__main__":
    unittest.main(verbosity=2)
