# -*- coding: utf-8 -*-
"""Comprehensive end-to-end verification suite for the tifalab-container-engine prototype."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from tifalab_container_engine.adapter import generate_linux_oci_config
from tifalab_container_engine.backup import create_encrypted_backup, restore_encrypted_backup
from tifalab_container_engine.crypto_trust import generate_ed25519_keypair, sign_bundle_manifest, verify_bundle_signature
from tifalab_container_engine.disk_profile import detect_disk_profile
from tifalab_container_engine.engine import TifaLabEngine
from tifalab_container_engine.host_shell import build_recovery_html
from tifalab_container_engine.licensing import issue_license_token, verify_license_for_app
from tifalab_container_engine.mcp_mesh import MCPMeshRouter
from tifalab_container_engine.scheduler import ResourceGovernor
from tifalab_container_engine.schemas import load_json_file, validate_tifalab_manifest


REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_APP_SRC = REPO_ROOT / "examples" / "hello-gui-app"


class TestTifaLabContainerEnginePrototype(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_eng_test_")
        self.tmp = Path(self._tmp.name)
        self.engine_root = self.tmp / "engine"
        self.keys_dir = self.tmp / "keys"
        self.priv, self.pub = generate_ed25519_keypair(self.keys_dir, "test-k1")
        # Work on a copy of the sample bundle so the repo copy stays unsigned/clean
        self.bundle = self.tmp / "hello-gui-app"
        shutil.copytree(SAMPLE_APP_SRC, self.bundle)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_manifest_schema_blocks_x11_and_unsafe_eval(self) -> None:
        m = load_json_file(self.bundle / "tifalab.json")
        self.assertEqual(validate_tifalab_manifest(m), [])
        m["security"]["allow_x11"] = True
        m["gui"]["csp"] = "default-src 'self' 'unsafe-eval'"
        errs = validate_tifalab_manifest(m)
        self.assertTrue(any("allow_x11" in e for e in errs))
        self.assertTrue(any("unsafe-eval" in e for e in errs))

    def test_02_ed25519_signing_and_tamper_detection(self) -> None:
        sign_bundle_manifest(self.bundle, self.priv, "test-k1")
        ok, digest = verify_bundle_signature(self.bundle, self.pub)
        self.assertTrue(ok)
        self.assertEqual(len(digest), 64)

        # Tamper with rootfs/app.py
        app_py = self.bundle / "rootfs" / "app.py"
        app_py.write_text(app_py.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
        ok2, err = verify_bundle_signature(self.bundle, self.pub)
        self.assertFalse(ok2)
        self.assertIn("tampered", err.lower())

    def test_03_common_abi_lock_and_licensing(self) -> None:
        eng = TifaLabEngine(self.engine_root, force_disk_mode="ssd")
        fake_wheel = self.tmp / "tifalab_demo-1.0.0.whl"
        fake_wheel.write_bytes(b"wheel-bytes-v1")
        reg = eng.store.register_common_lib(fake_wheel, "tifalab_demo", "1.0.0", abi="win-amd64-py314")
        self.assertEqual(len(reg["sha256"]), 64)
        ok, missing = eng.store.check_common_deps({"common_deps": [{"lib": "tifalab_demo", "version": "1.0.0", "abi": "win-amd64-py314"}]})
        self.assertTrue(ok)
        self.assertEqual(missing, [])

        # License check
        lic = issue_license_token(self.priv, "acct_1", "pro", ["hello-gui-app"], ttl_days=10)
        lok, _, _ = verify_license_for_app(lic, self.pub, "hello-gui-app")
        self.assertTrue(lok)
        lok2, msg2, _ = verify_license_for_app(lic, self.pub, "other-app")
        self.assertFalse(lok2)
        self.assertIn("not entitled", msg2)

    def test_04_end_to_end_boot_token_csp_mcp_and_reconcile(self) -> None:
        sign_bundle_manifest(self.bundle, self.priv, "test-k1")
        eng = TifaLabEngine(self.engine_root, force_disk_mode="ssd")
        eng.store.install_bundle(self.bundle, self.pub)

        # Healthy reconcile
        rec = eng.reconcile(self.pub)
        self.assertEqual(rec[0]["status"], "healthy")

        # Missing license must refuse launch
        with self.assertRaises(PermissionError):
            eng.start_app("hello-gui-app", self.pub, license_token=None)

        lic = issue_license_token(self.priv, "acct_1", "pro", ["hello-gui-app"])
        info = eng.start_app("hello-gui-app", self.pub, license_token=lic)
        try:
            # Unauthenticated request MUST get 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{info['url']}/api/health", timeout=2.0)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # Root page includes strict CSP header
            with urllib.request.urlopen(f"{info['url']}/", timeout=2.0) as resp:
                self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

            # MCP Mesh tests: scoped token, allowlist, traversal block, confirmation gate
            assert eng.mcp_mesh is not None
            tok = MCPMeshRouter.issue_scoped_token(self.priv, "chat_s1", allowed_apps=["hello"])
            res = eng.mcp_mesh.execute(tok, "hello.ping", {"message": "salam"})
            self.assertTrue(res["success"])
            self.assertEqual(res["echo"], "salam")

            # Wrong app scope blocked
            tok_other = MCPMeshRouter.issue_scoped_token(self.priv, "chat_s2", allowed_apps=["other-app"])
            with self.assertRaises(PermissionError):
                eng.mcp_mesh.execute(tok_other, "hello.ping", {})

            # Path traversal / shell injection blocked
            with self.assertRaises(PermissionError):
                eng.mcp_mesh.execute(tok, "hello.ping", {"message": "../etc/passwd;rm -rf"})

            # Write tool blocked without human confirmation, succeeds with confirmation
            with self.assertRaises(PermissionError):
                eng.mcp_mesh.execute(tok, "hello.stage_note", {"title": "t", "body": "b"})
            res_ok = eng.mcp_mesh.execute(tok, "hello.stage_note", {"title": "t", "body": "b"}, confirm_cb=lambda tool, a: True)
            self.assertTrue(res_ok["success"])

            # Audit log recorded
            audit_lines = (eng.store.logs_dir / "mcp_audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(audit_lines), 4)

            # Running status
            ps = eng.ps()
            self.assertEqual(len(ps), 1)
            self.assertTrue(ps[0]["alive"])
        finally:
            stop_info = eng.stop_app("hello-gui-app")
            self.assertEqual(stop_info["status"], "stopped")
            self.assertEqual(stop_info["scratch_residual_bytes"], 0)

        # Drift / tamper detected after modifying installed bundle
        installed_app = eng.store.get_bundle_path("hello-gui-app", "1.0.0") / "rootfs" / "app.py"
        installed_app.write_text("# evil\n", encoding="utf-8")
        rec2 = eng.reconcile(self.pub)
        self.assertEqual(rec2[0]["status"], "tampered")

    def test_05_vault_dedup_acl_import_export_and_encrypted_backup(self) -> None:
        eng = TifaLabEngine(self.engine_root, force_disk_mode="ssd")
        src1 = self.tmp / "file1.bin"
        src2 = self.tmp / "file2.bin"
        src1.write_bytes(b"TIFALAB-DATA-" * 1000)
        src2.write_bytes(b"TIFALAB-DATA-" * 1000)  # identical content -> dedup!

        imp1 = eng.broker.import_host_file(src1, "app-a", "apps/app-a", "a.bin")
        self.assertEqual(imp1["tier"], "tier1-staged-copy")
        imp2 = eng.broker.import_host_file(src2, "app-a", "apps/app-a", "b.bin")
        self.assertTrue(imp2["dedup_hit"])
        st = eng.broker.stats()
        self.assertGreater(st["dedup_saved_bytes"], 0)
        self.assertEqual(st["staging_residual_bytes"], 0)
        self.assertEqual(st["sqlite_busy_count"], 0)

        # Tier 2 zero-copy single-file RO capability for files > threshold
        imp_big = eng.broker.import_host_file(src1, "app-a", "apps/app-a", large_threshold_bytes=10)
        self.assertEqual(imp_big["tier"], "tier2-capability-ro")
        eng.broker.revoke_import_cap(imp_big["cap_id"])

        # Prefix ACL blocks app-b from reading app-a!
        with self.assertRaises(PermissionError):
            eng.broker.export_to_host("apps/app-a/imports", "a.bin", self.tmp / "steal.bin", "app-b", "apps/app-b")

        # Legitimate Tier 3 streaming export succeeds
        exp_dest = self.tmp / "exports" / "out.bin"
        exp = eng.broker.export_to_host("apps/app-a/imports", "a.bin", exp_dest, "app-a", "apps/app-a")
        self.assertEqual(exp_dest.read_bytes(), src1.read_bytes())
        self.assertEqual(exp["sha256"], imp1["sha256"])

        # Checkpoint/resume ledger
        eng.broker.record_checkpoint("job_1", "chunk_000", imp1["sha256"])
        self.assertEqual(eng.broker.get_checkpoints("job_1"), ["chunk_000"])

        # Encrypted .tflbak backup & restore
        bak = self.tmp / "backup.tflbak"
        bk_info = create_encrypted_backup(eng.broker, bak, "StrongPass!123")
        self.assertEqual(bk_info["blob_count"], 1)

        with self.assertRaises(Exception):
            restore_encrypted_backup(bak, self.tmp / "r_bad_v", self.tmp / "r_bad_d", "WrongPass")

        res = restore_encrypted_backup(bak, self.tmp / "r_vault", self.tmp / "r_db", "StrongPass!123")
        self.assertEqual(res["integrity_check"], "ok")
        self.assertEqual(res["restored_blobs"], 1)

    def test_06_hdd_profile_governor_oci_spec_and_recovery_html(self) -> None:
        hdd = detect_disk_profile(self.tmp, force_mode="hdd")
        self.assertEqual(hdd.disk_class, "hdd")
        self.assertEqual(hdd.max_concurrent_heavy_io, 1)
        self.assertEqual(hdd.stream_buffer_bytes, 8 * 1024 * 1024)

        gov = ResourceGovernor(total_budget_mb=4000.0, disk_profile=hdd)
        with gov.acquire_lease("j1", 0.5, 1000.0):
            # HDD mode strictly rejects second concurrent heavy job
            with self.assertRaises(RuntimeError):
                with gov.acquire_lease("j2", 0.2, 200.0):
                    pass

        oci = generate_linux_oci_config(load_json_file(self.bundle / "tifalab.json"))
        self.assertTrue(oci["root"]["readonly"])
        self.assertTrue(oci["process"]["noNewPrivileges"])
        self.assertEqual(oci["process"]["capabilities"]["bounding"], [])
        self.assertIn({"type": "network"}, oci["linux"]["namespaces"])
        self.assertEqual(oci["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO")

        html_page = build_recovery_html("hello-gui-app", "<script>alert(1)</script>")
        self.assertNotIn("<script>alert(1)</script>", html_page)


if __name__ == "__main__":
    unittest.main(verbosity=2)
