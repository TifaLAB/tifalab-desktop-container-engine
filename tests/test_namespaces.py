# -*- coding: utf-8 -*-
"""
Red-Team & Contract Verification Suite for Namespace (Group) Isolation (NS01-NS08).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from tifalab_container_engine.desktop.server import create_desktop_app
from tifalab_container_engine.crypto_trust import generate_ed25519_keypair
from tifalab_container_engine.mcp_mesh import MCPMeshRouter
from tifalab_container_engine.namespaces import (
    NamespaceManager,
    default_namespace_presets,
    validate_namespace_policy,
)
from tifalab_container_engine.win_hardening import build_namespace_acl_plan, build_namespace_firewall_plan


class TestNamespaceIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_ns_test_")
        self.root = Path(self._tmp.name)
        self.nm = NamespaceManager(self.root)
        self.nm.init_default_namespaces()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_presets_valid_and_fail_closed_untrusted_shared_volumes(self) -> None:
        for preset in default_namespace_presets():
            self.assertEqual(validate_namespace_policy(preset), [], preset["id"])
        bad = json.loads(json.dumps(default_namespace_presets()[2]))  # ai-agents
        bad["shared_volumes"] = [{"name": "leak", "mode": "rw", "host_rel": "shared/leak"}]
        self.assertTrue(len(validate_namespace_policy(bad)) > 0)

    def test_ns01_intra_namespace_shared_volumes_and_vault(self) -> None:
        # NS01: Two TifaLAB apps inside tifalab-eco share common-ro, eco-input, eco-output & Vault!
        common_ro = self.nm.resolve_shared_volume("tifalab-eco", "common-ro", require_write=False)
        with self.assertRaises(PermissionError):
            self.nm.resolve_shared_volume("tifalab-eco", "common-ro", require_write=True)
        eco_in = self.nm.resolve_shared_volume("tifalab-eco", "eco-input", require_write=True)
        eco_out = self.nm.resolve_shared_volume("tifalab-eco", "eco-output", require_write=True)
        sample = eco_in / "job1.txt"
        sample.write_text("shared payload", encoding="utf-8")
        (eco_out / "job1.out").write_text("done", encoding="utf-8")
        self.assertTrue(common_ro.is_dir())

        eco_broker = self.nm.get_broker("tifalab-eco")
        ext_broker = self.nm.get_broker("external-tools")
        eco_broker.put_file(sample, "ns/tifalab-eco/shared/eco-input", "job1.txt", "pdf-editor")
        # Physical DB/Vault split: external-tools broker CANNOT find tifalab-eco blob!
        self.assertEqual(eco_broker.stats()["object_count"], 1)
        self.assertEqual(ext_broker.stats()["object_count"], 0)
        with self.assertRaises(FileNotFoundError):
            ext_broker.get_object_path("ns/tifalab-eco/shared/eco-input", "job1.txt", "notepad-plus-plus", "ns/tifalab-eco/shared/eco-input")

    def test_ns02_ns03_ns04_explicit_ntfs_deny_acl_plans(self) -> None:
        all_ids = [p["id"] for p in self.nm.list_namespaces()]
        for ns_id in ("ai-agents", "external-tools"):
            pol = self.nm.load_namespace(ns_id)
            acl = build_namespace_acl_plan(pol, self.nm.namespaces_dir, all_ids)
            eco_dir = str((self.nm.namespaces_dir / "tifalab-eco").resolve())
            self.assertIn(eco_dir, acl["explicit_denies"])
            self.assertTrue(any("/deny" in c and "tifalab-eco" in c for c in acl["icacls_commands"]))
            # ai-agents also explicitly denied external-tools & vice versa!
            other = "external-tools" if ns_id == "ai-agents" else "ai-agents"
            other_dir = str((self.nm.namespaces_dir / other).resolve())
            self.assertIn(other_dir, acl["explicit_denies"])

    def test_ns05_mcp_mesh_blocks_cross_namespace_token(self) -> None:
        priv, pub = generate_ed25519_keypair(self.root / "keys", "ns-k1")
        router = MCPMeshRouter(self.root / "logs" / "mcp.jsonl", pub, resolve_dns=False)
        eco_manifest = {
            "id": "pdf-editor",
            "mcp": {
                "namespace": "pdf",
                "tools": [{"name": "info", "risk_level": "read", "requires_confirmation": False}],
            },
        }
        router.register_app(eco_manifest, "http://127.0.0.1:9999", "tok", group_ns="tifalab-eco")
        ai_tok = MCPMeshRouter.issue_scoped_token(priv, "sess_ai", allowed_apps=["*"], group_ns="ai-agents")
        with self.assertRaises(PermissionError) as ctx:
            router.execute(ai_tok, "pdf.info", {})
        self.assertIn("cross_namespace_denied", str(ctx.exception))

    def test_ns06_firewall_blocks_loopback_for_ai_agents_and_all_for_external(self) -> None:
        ai_fw = build_namespace_firewall_plan(self.nm.load_namespace("ai-agents"), [r"C:\fake\claude.exe"])
        self.assertEqual(ai_fw["network_mode"], "controlled-http")
        self.assertTrue(any("127.0.0.0/8" in str(r.get("remote", "")) for r in ai_fw["rules"]))
        self.assertTrue(any("::1/128" in str(r.get("remote", "")) for r in ai_fw["rules"]))
        self.assertTrue(any(r.get("ports") == [443] for r in ai_fw["rules"]))

        ext_fw = build_namespace_firewall_plan(self.nm.load_namespace("external-tools"), [r"C:\fake\notepad++.exe"])
        self.assertEqual(ext_fw["network_mode"], "deny-all")
        self.assertEqual(ext_fw["rules"][0]["action"], "Block")
        self.assertEqual(ext_fw["rules"][0]["remote"], "Any")

    def test_ns07_cross_namespace_bridge_requires_approval_and_quarantines_return(self) -> None:
        eco_out = self.nm.resolve_shared_volume("tifalab-eco", "eco-output", require_write=True)
        src_file = eco_out / "report.txt"
        src_file.write_text("validated report", encoding="utf-8")

        # Denied when no confirm_cb provided (fail-closed!)
        with self.assertRaises(PermissionError):
            self.nm.bridge_file_between_namespaces("tifalab-eco", src_file, "external-tools")

        # Approved copy into external-tools/inbox/ (zero live mount!)
        rec = self.nm.bridge_file_between_namespaces(
            "tifalab-eco", src_file, "external-tools", confirm_cb=lambda info: True, job_id="j1"
        )
        self.assertTrue(rec["verified"])
        self.assertFalse(rec["quarantined"])
        dst = Path(rec["dest_path"])
        self.assertTrue(dst.is_file())
        self.assertIn("inbox", str(dst))
        self.assertFalse(dst.is_symlink())

        # Return direction (external-tools -> tifalab-eco) ALWAYS lands in quarantine_imports/!
        ret = self.nm.bridge_file_between_namespaces(
            "external-tools", dst, "tifalab-eco", confirm_cb=lambda info: True, job_id="r1"
        )
        self.assertTrue(ret["quarantined"])
        self.assertIn("quarantine_imports", ret["dest_path"])

        # Source outside declared namespace rejected!
        outside = self.root / "outside_secret.txt"
        outside.write_text("nope", encoding="utf-8")
        with self.assertRaises(PermissionError):
            self.nm.bridge_file_between_namespaces("external-tools", outside, "tifalab-eco", confirm_cb=lambda _: True)

    def test_ns08_ram_quota_and_non_destructive_migration(self) -> None:
        ok1, _ = self.nm.check_ram_quota("ai-agents", 900, 200)
        ok2, msg = self.nm.check_ram_quota("ai-agents", 900, 400)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertIn("quota exceeded", msg)

        flat = self.root / "flat_legacy"
        (flat / "containers" / "notepad-plus-plus" / "overlay" / "fs" / "ProgramFiles" / "notepad-plus-plus").mkdir(parents=True)
        (flat / "containers" / "notepad-plus-plus" / "meta.json").write_text(
            json.dumps({"id": "notepad-plus-plus", "version": "8.9.9.1", "entry_exe": "notepad++.exe"}),
            encoding="utf-8",
        )
        (flat / "images" / "notepad-plus-plus" / "8.9.9.1").mkdir(parents=True)
        mig = self.nm.migrate_flat_root_non_destructive(flat, copy_instead_of_move=True)
        self.assertEqual(len(mig["migrated"]), 1)
        # Original flat copy untouched for rollback safety!
        self.assertTrue((flat / "containers" / "notepad-plus-plus" / "meta.json").is_file())
        grouped = self.nm.list_containers_grouped()
        self.assertEqual(grouped["external-tools"][0]["meta"]["id"], "notepad-plus-plus")
        self.assertEqual(grouped["tifalab-eco"], [])


if __name__ == "__main__":
    unittest.main()
