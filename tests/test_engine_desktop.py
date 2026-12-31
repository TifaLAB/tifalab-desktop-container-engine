# -*- coding: utf-8 -*-
"""Tests for TifaLAB Engine Desktop backend, CSP, auth, and URL validation fix."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tifalab_container_engine.crypto_trust import generate_ed25519_keypair, sign_bundle_manifest
from tifalab_container_engine.desktop.server import create_desktop_app
from tifalab_container_engine.mcp_mesh import MCPMeshRouter
from tifalab_container_engine.store import EngineStore


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestEngineDesktopAndFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_desk_test_")
        self.tmp = Path(self._tmp.name)
        self.engine_root = self.tmp / "engine"
        store = EngineStore(self.engine_root)
        store.init_layout()
        self.priv, self.pub = generate_ed25519_keypair(store.keys_dir, "desk-k1")
        bundle = self.tmp / "hello-gui-app"
        shutil.copytree(REPO_ROOT / "examples" / "hello-gui-app", bundle)
        sign_bundle_manifest(bundle, self.priv, "desk-k1")
        store.install_bundle(bundle, self.pub)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_desktop_auth_csp_and_all_tabs(self) -> None:
        app, token, eng = create_desktop_app(self.engine_root, pub_key=self.pub, priv_key=self.priv, disk_mode="ssd")
        client = app.test_client()

        # Unauth /api/overview must be 401
        r0 = client.get("/api/overview")
        self.assertEqual(r0.status_code, 401)

        # HTML page has strict CSP
        rh = client.get("/")
        self.assertEqual(rh.status_code, 200)
        self.assertIn("default-src 'self'", rh.headers.get("Content-Security-Policy", ""))
        self.assertNotIn("unsafe-inline", rh.headers.get("Content-Security-Policy", ""))

        # Query token exchanges into HttpOnly cookie and redirects cleanly
        rc = client.get(f"/?t={token}", follow_redirects=False)
        self.assertEqual(rc.status_code, 302)
        self.assertIn("HttpOnly", rc.headers.get("Set-Cookie", ""))

        # All read tabs return 200 via cookie auth
        for ep in ("/api/overview", "/api/containers", "/api/images", "/api/vault", "/api/mcp", "/api/telemetry"):
            r = client.get(ep)
            self.assertEqual(r.status_code, 200, ep)
            self.assertTrue(r.get_json()["success"], ep)

        # Reconcile reports healthy
        rec = client.post("/api/reconcile", json={})
        self.assertEqual(rec.status_code, 200)
        self.assertEqual(rec.get_json()["results"][0]["status"], "healthy")

        # Disk mode switch to HDD works live
        dm = client.post("/api/settings/disk-mode", json={"mode": "hdd"})
        self.assertEqual(dm.get_json()["disk_profile"]["disk_class"], "hdd")

        # Dev license issue + verify works
        li = client.post("/api/license/issue-dev", json={"apps": "hello-gui-app", "plan": "pro"})
        tok = li.get_json()["token"]
        lv = client.post("/api/license/verify", json={"app_id": "hello-gui-app", "token": tok})
        self.assertTrue(lv.get_json()["valid"])

        # Cached engine self stats works
        st = eng.engine_self_stats()
        self.assertGreater(st["uss_mb"], 0.0)

        # Stopped verified app must NOT report health_status == "healthy"
        ov = client.get("/api/overview?include_containers=1").get_json()
        self.assertEqual(ov["counts"]["apps_running"], 0)
        self.assertEqual(ov["counts"]["apps_verified"], 1)
        self.assertEqual(ov["counts"]["apps_healthy"], 0)
        c0 = ov["containers"][0]
        self.assertFalse(c0["running"])
        self.assertEqual(c0["integrity_status"], "verified")
        self.assertEqual(c0["health_status"], "stopped")

        # Register a dummy UI shell process and confirm stop_app closes it (no orphaned windows!)
        dummy_shell = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        eng.register_ui_shell("hello-gui-app", dummy_shell)
        self.assertEqual(eng.count_open_ui_shells("hello-gui-app"), 1)
        stop_res = client.post("/api/containers/hello-gui-app/stop", json={}).get_json()
        self.assertTrue(stop_res["success"])
        self.assertEqual(stop_res["closed_ui_shells"], 1)
        self.assertIsNotNone(dummy_shell.poll())
        self.assertEqual(eng.count_open_ui_shells("hello-gui-app"), 0)

        # Image details endpoint returns real layers, pipeline, SBOM, audit, and Dockerfile
        det_r = client.get("/api/images/hello-gui-app/1.0.0/details")
        self.assertEqual(det_r.status_code, 200)
        det = det_r.get_json()
        self.assertTrue(det["success"])
        self.assertEqual(det["image"]["id"], "hello-gui-app")
        self.assertTrue(det["image"]["verified"])
        insts = [l["instruction"] for l in det["layers"]]
        self.assertIn("BASE", insts)
        self.assertIn("COPY", insts)
        self.assertIn("SIGN", insts)
        self.assertGreaterEqual(len(det["pipeline"]), 5)
        self.assertGreaterEqual(len(det["security_audit"]), 6)
        self.assertIsNotNone(det["dockerfile"])

        # Missing image & path traversal rejected cleanly
        self.assertEqual(client.get("/api/images/nonexistent/1.0.0/details").status_code, 404)
        self.assertIn(client.get("/api/images/../secret/details").status_code, (400, 404))

    def test_mcp_mesh_allows_https_playlist_ampersand_and_blocks_bad_scheme(self) -> None:
        MCPMeshRouter._validate_args_safe(
            {"url": "https://www.youtube.com/watch?v=jNQXAC9IVRw&list=PL123"},
            {"allowed_args": ["url"]},
        )
        with self.assertRaises(PermissionError):
            MCPMeshRouter._validate_args_safe({"url": "file:///C:/Windows/win.ini"}, {"allowed_args": ["url"]})
        with self.assertRaises(PermissionError):
            MCPMeshRouter._validate_args_safe({"url": "https://example.com/?a=1;rm"}, {"allowed_args": ["url"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
