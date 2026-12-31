# -*- coding: utf-8 -*-
"""
Comprehensive tests for the Container Studio GUI backend:
  - EngineSettingsStore persistence & validation
  - Local folder image build + real Ed25519 signature verification (incl. tamper fail!)
  - Multi-instance container creation with Min/Max RAM, CPU Cores, Volume & Dedicated Vaults
  - Intra-namespace networks + explicit peer links (Claude -> companion inside ai-agents)
  - Hard fail-closed block on cross-namespace peer links
  - Hardlink deduplication dry-run & real reclaim
  - Safe Push-In (excluding .env, .ssh, *.key, node_modules) & read-only SHA-256 diff
  - Namespace scanning priority (namespaced copy beats legacy flat copy!)
  - Desktop API routes end-to-end (incl. ACL/FW script with overlay Low-IL command!)
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from tifalab_container_engine.container_studio import (
    EngineSettingsStore,
    NetworkManager,
    diff_vault_to_host,
    hardlink_dedup_container,
    safe_push_workspace_files,
)
from tifalab_container_engine.crypto_trust import generate_ed25519_keypair
from tifalab_container_engine.desktop.server import create_desktop_app
from tifalab_container_engine.namespaces import NamespaceManager
from tifalab_container_engine.remote_image_builder import (
    build_image_from_local_folder,
    create_container_instance,
    verify_universal_image_signature,
)
from tifalab_container_engine.store import EngineStore


class TestContainerStudio(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_studio_")
        self.root = Path(self._tmp.name)
        self.engine_root = self.root / "engine"
        self.store = EngineStore(self.engine_root)
        self.store.init_layout()
        self.priv, self.pub = generate_ed25519_keypair(self.store.keys_dir, "engine-local")
        self.nm = NamespaceManager(self.engine_root)
        self.nm.init_default_namespaces()
        # Copy engine keypair into ai-agents namespace root as well
        ai_keys = self.nm.ns_root("ai-agents") / "keys"
        ai_keys.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.priv, ai_keys / "engine-local.priv.pem")
        shutil.copy2(self.pub, ai_keys / "engine-local.pub.pem")

        # Build a tiny fake app folder (no PE execution!) using a real dummy file >= 128 KB for dedup testing
        self.app_src = self.root / "fake_claude_src"
        self.app_src.mkdir()
        (self.app_src / "claude.exe").write_bytes(b"MZ" + b"X" * (140 * 1024))
        (self.app_src / ".env").write_text("SECRET=should_be_skipped", encoding="utf-8")

        self.helper_src = self.root / "fake_helper_src"
        self.helper_src.mkdir()
        (self.helper_src / "helper.exe").write_bytes(b"MZ" + b"Y" * (80 * 1024))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_settings_store_validation_and_persistence(self) -> None:
        ss = EngineSettingsStore(self.engine_root)
        s = ss.save({
            "poll_interval_ms": 500,  # clamped to >= 1000
            "scan_namespaces": True,
            "verify_sig_on_launch": True,
            "env_allowlist_keys": "PATH\nTEMP, HOME",
            "default_resources": {"ram_min_mb": 512, "ram_max_mb": 256, "cpu_cores_min": 2, "cpu_cores_max": 1},
        })
        self.assertEqual(s["poll_interval_ms"], 1000)
        self.assertEqual(s["env_allowlist_keys"], ["PATH", "TEMP", "HOME"])
        self.assertEqual(s["default_resources"]["ram_max_mb"], 512)
        self.assertEqual(s["default_resources"]["cpu_cores_max"], 2)
        self.assertEqual(ss.load()["env_allowlist_keys"], ["PATH", "TEMP", "HOME"])

    def test_folder_image_signature_tamper_and_multi_instance(self) -> None:
        ai_root = self.nm.ns_root("ai-agents")
        built = build_image_from_local_folder(
            self.app_src, "claude-cli", "2.1.358", ai_root, display_name="Claude Test", app_kind="cli", create_container=False
        )
        idir = Path(built["image_dir"])
        # .env must have been ignored during folder build!
        self.assertFalse((idir / "rootfs" / ".env").exists())
        sig = verify_universal_image_signature(idir)
        self.assertTrue(sig["valid"])
        self.assertTrue(sig["entry_sha256_match"])

        work_v = self.root / "work_vault"
        out_v = self.root / "out_vault"
        c1 = create_container_instance(
            idir,
            ai_root,
            instance_id="claude-work-1",
            namespace_id="ai-agents",
            ram_min_mb=256,
            ram_max_mb=1024,
            cpu_cores_min=1,
            cpu_cores_max=2,
            pids_limit=20,
            volume_min_mb=64,
            volume_max_mb=1500,
            work_vault_dir=str(work_v),
            work_vault_mode="rw",
            output_vault_dir=str(out_v),
            use_hardlink=False,
        )
        meta = json.loads((Path(c1["container_dir"]) / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["resources"]["ram_min_mb"], 256)
        self.assertEqual(meta["resources"]["ram_mb"], 1024)
        self.assertEqual(meta["resources"]["cpu_cores_max"], 2)
        self.assertEqual(meta["resources"]["volume_max_mb"], 1500)
        self.assertEqual(meta["dedicated_vault"]["work_dir"], str(work_v.resolve()))
        self.assertEqual(meta["dedicated_vault"]["output_dir"], str(out_v.resolve()))

        # Deduplication dry-run detects the 140 KB duplicate, real apply reclaims it via hardlink!
        dry = hardlink_dedup_container(idir, Path(c1["container_dir"]), dry_run=True)
        self.assertGreater(dry["reclaimed_bytes"], 100 * 1024)
        real = hardlink_dedup_container(idir, Path(c1["container_dir"]), dry_run=False)
        self.assertEqual(real["linked_count"], 1)
        after = hardlink_dedup_container(idir, Path(c1["container_dir"]), dry_run=True)
        self.assertEqual(after["linked_count"], 0)

        # Tampering rootfs/ fails real Ed25519/SHA-256 verification!
        (idir / "rootfs" / "claude.exe").write_bytes(b"TAMPERED")
        bad_sig = verify_universal_image_signature(idir)
        self.assertFalse(bad_sig["valid"])

    def test_intra_ns_network_peer_links_and_cross_ns_block(self) -> None:
        ai_root = self.nm.ns_root("ai-agents")
        ext_root = self.nm.ns_root("external-tools")
        b1 = build_image_from_local_folder(self.app_src, "claude-code", "1.0.0", ai_root, create_container=True, namespace_id="ai-agents")
        b2 = build_image_from_local_folder(self.helper_src, "local-rag", "1.0.0", ai_root, create_container=True, namespace_id="ai-agents")
        b3 = build_image_from_local_folder(self.helper_src, "ext-tool", "1.0.0", ext_root, create_container=True, namespace_id="external-tools")
        self.assertTrue(
            Path(b1["container"]["container_dir"]).is_dir()
            and Path(b2["container"]["container_dir"]).is_dir()
            and Path(b3["container"]["container_dir"]).is_dir()
        )

        net_mgr = NetworkManager(self.engine_root)
        net = net_mgr.create_network("ai-agents", "ai-mesh", mode="internal-mesh", members=["claude-code", "local-rag"])
        link = net_mgr.add_peer_link(
            "ai-agents", net["id"], "claude-code", "local-rag",
            ports=[8080, 9000], protocol="HTTP", allow_mcp=True, exchange_folder=True,
        )
        self.assertTrue(Path(link["exchange_dir"]).is_dir())

        env = net_mgr.get_peer_env_for_container("ai-agents", "claude-code")
        self.assertEqual(env["TIFALAB_ALLOWED_PEERS"], "local-rag")
        self.assertIn("8080", env["TIFALAB_PEER_LINKS_JSON"])

        # Cross-namespace peer link MUST be denied!
        with self.assertRaises(PermissionError):
            net_mgr.add_peer_link("ai-agents", net["id"], "claude-code", "ext-tool", ports=[8080])

    def test_safe_push_excludes_secrets_and_dry_run_diff(self) -> None:
        proj = self.root / "my_project"
        (proj / "src").mkdir(parents=True)
        (proj / ".ssh").mkdir()
        (proj / "node_modules" / "pkg").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("print('hi')", encoding="utf-8")
        (proj / ".env").write_text("API_KEY=secret", encoding="utf-8")
        (proj / ".ssh" / "id_rsa").write_text("PRIVATE", encoding="utf-8")
        (proj / "node_modules" / "pkg" / "index.js").write_text("junk", encoding="utf-8")

        vault_work = self.root / "vault_work"
        dry = safe_push_workspace_files(proj, vault_work, dry_run=True)
        self.assertEqual(dry["copied_count"], 1)
        self.assertGreaterEqual(dry["skipped_count"], 3)
        self.assertFalse(vault_work.exists())

        real = safe_push_workspace_files(proj, vault_work, dry_run=False)
        self.assertEqual(real["copied_count"], 1)
        self.assertTrue((vault_work / "my_project" / "src" / "main.py").is_file())
        self.assertFalse((vault_work / "my_project" / ".env").exists())

        host_cmp = self.root / "host_cmp"
        (host_cmp / "my_project" / "src").mkdir(parents=True)
        (host_cmp / "my_project" / "src" / "main.py").write_text("print('old')", encoding="utf-8")
        diff = diff_vault_to_host(vault_work, host_cmp)
        self.assertEqual(diff["modified_count"], 1)

    def test_desktop_api_studio_end_to_end_and_ns_priority(self) -> None:
        # Place legacy flat copy AND namespaced copy with same id -> namespaced copy MUST win!
        build_image_from_local_folder(self.app_src, "claude-code", "2.1.358", self.engine_root, create_container=True, namespace_id="")
        ai_root = self.nm.ns_root("ai-agents")
        build_image_from_local_folder(self.app_src, "claude-code", "2.1.358", ai_root, create_container=True, namespace_id="ai-agents")
        build_image_from_local_folder(self.helper_src, "rag-box", "1.0.0", ai_root, create_container=True, namespace_id="ai-agents")

        app, token, _eng = create_desktop_app(self.engine_root, pub_key=self.pub, priv_key=self.priv, disk_mode="ssd")
        client = app.test_client()
        client.get(f"/?t={token}")

        # Settings API
        r_set = client.post("/api/settings/engine", json={"poll_interval_ms": 3000, "scan_namespaces": True})
        self.assertEqual(r_set.status_code, 200)
        self.assertEqual(r_set.get_json()["settings"]["poll_interval_ms"], 3000)

        # Universal list prefers namespaced copy & tracks legacy backup
        ru = client.get("/api/universal/containers")
        self.assertEqual(ru.status_code, 200)
        ujson = ru.get_json()
        cc = next(c for c in ujson["containers"] if c["id"] == "claude-code")
        self.assertEqual(cc["namespace"], "ai-agents")
        self.assertTrue(cc["signed"])
        self.assertFalse(cc["is_legacy_flat"])
        self.assertEqual(len(ujson["legacy_backups_found"]), 1)

        # Create Network + Peer Link via REST
        rn = client.post("/api/networks", json={"namespace_id": "ai-agents", "name": "ai-bus", "mode": "internal-mesh", "members": ["claude-code", "rag-box"]})
        self.assertEqual(rn.status_code, 200)
        rp = client.post("/api/networks/ai-agents/ai-bus/peers", json={"source": "claude-code", "target": "rag-box", "ports": "8123", "allow_mcp": True, "exchange_folder": True})
        self.assertEqual(rp.status_code, 200)

        # Update container Min/Max RAM/Cores/Volume + Dedicated Vaults
        rc = client.post("/api/universal/containers/claude-code/config", json={
            "resources": {"ram_min_mb": 256, "ram_mb": 1024, "cpu_cores_min": 1, "cpu_cores_max": 2, "volume_min_mb": 64, "volume_max_mb": 2048, "pids_limit": 24},
            "dedicated_vault": {"work_dir": str(self.root / "cc_work"), "work_mode": "rw", "output_dir": str(self.root / "cc_out")},
        })
        self.assertEqual(rc.status_code, 200)
        self.assertEqual(rc.get_json()["meta"]["resources"]["ram_mb"], 1024)

        # Dedicated vaults summary endpoint
        rv = client.get("/api/vault/dedicated")
        self.assertEqual(rv.status_code, 200)
        self.assertTrue(any(v["id"] == "claude-code" for v in rv.get_json()["vaults"]))

        # ACL/FW script includes overlay Low-IL command for INV-05!
        ra = client.get("/api/namespaces/ai-agents/acl-plan")
        self.assertEqual(ra.status_code, 200)
        script = ra.get_json()["combined_ps1_script"]
        self.assertIn("/setintegritylevel", script)
        self.assertIn("TFL-PEER-ai-agents-ai-bus-claude-code-to-rag-box", script)

        # Overview includes universal + network counts
        ov = client.get("/api/overview").get_json()
        self.assertEqual(ov["counts"]["universal_total"], 2)
        self.assertEqual(ov["counts"]["networks_total"], 1)

        # Containment probes endpoint works cleanly
        pr = client.post("/api/universal/containers/claude-code/probes", json={})
        self.assertEqual(pr.status_code, 200)
        self.assertEqual(len(pr.get_json()["report"]["probes"]), 10)

        # HTML includes new tabs & studio script with strict CSP intact
        rh = client.get("/")
        self.assertEqual(rh.status_code, 200)
        self.assertIn("default-src 'self'", rh.headers.get("Content-Security-Policy", ""))
        self.assertIn("engine_desktop_studio.js", rh.get_data(as_text=True))
        self.assertIn("panel-networks", rh.get_data(as_text=True))

    def test_custom_namespace_hash_id_readonly_contract(self) -> None:
        import re
        from tifalab_container_engine.namespaces import is_hash_namespace_id

        app, token, _eng = create_desktop_app(self.root, disk_mode="auto")
        client = app.test_client()
        client.get(f"/?t={token}")

        r1 = client.get("/api/namespaces/new-id")
        r2 = client.get("/api/namespaces/new-id")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        nid1 = r1.get_json()["id"]
        nid2 = r2.get_json()["id"]
        self.assertRegex(nid1, r"^ns-[0-9a-f]{16}$")
        self.assertTrue(is_hash_namespace_id(nid1))
        self.assertNotEqual(nid1, nid2)

        # Reject manual/non-hash custom IDs
        r_bad = client.post("/api/namespaces/create", json={"id": "my-team-ns", "display_name": "Manual"})
        self.assertEqual(r_bad.status_code, 400)
        self.assertFalse(r_bad.get_json()["success"])

        # Accept the server-issued hash ID verbatim (matches what Copy button copied)
        r_ok = client.post("/api/namespaces/create", json={"id": nid1, "display_name": "My Team Workspace"})
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.get_json()["namespace"]["id"], nid1)

        # Auto-generate hash ID when omitted
        r_auto = client.post("/api/namespaces/create", json={"display_name": "Auto Team"})
        self.assertEqual(r_auto.status_code, 200)
        auto_id = r_auto.get_json()["namespace"]["id"]
        self.assertRegex(auto_id, r"^ns-[0-9a-f]{16}$")
        self.assertNotEqual(auto_id, nid1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
