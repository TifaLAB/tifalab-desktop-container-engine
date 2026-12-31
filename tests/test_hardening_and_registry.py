# -*- coding: utf-8 -*-
"""End-to-end tests for win_hardening (AppContainer/Firewall) + entitlement-gated OCI Registry POC."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from tifalab_container_engine.crypto_trust import generate_ed25519_keypair, sign_bundle_manifest
from tifalab_container_engine.engine import TifaLabEngine
from tifalab_container_engine.licensing import issue_license_token
from tifalab_container_engine.registry_poc import LocalOCIRegistryServer, issue_publish_token, pull_bundle_from_registry, push_bundle_to_registry
from tifalab_container_engine.schemas import load_json_file
from tifalab_container_engine.win_hardening import apply_firewall_plan, generate_hardening_plan


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestHardeningAndRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_reg_test_")
        self.tmp = Path(self._tmp.name)
        self.engine_root = self.tmp / "client_engine"
        self.reg_dir = self.tmp / "oci_registry"
        self.keys_dir = self.tmp / "keys"
        self.priv, self.pub = generate_ed25519_keypair(self.keys_dir, "reg-k1")

        # Prepare a FREE signed bundle and a PAID signed bundle
        self.free_bundle = self.tmp / "free-app"
        shutil.copytree(REPO_ROOT / "examples" / "hello-gui-app", self.free_bundle)
        mf = load_json_file(self.free_bundle / "tifalab.json")
        mf["id"] = "free-demo-app"
        mf["license"]["required"] = False
        (self.free_bundle / "tifalab.json").write_text(json.dumps(mf, indent=2), encoding="utf-8")
        sign_bundle_manifest(self.free_bundle, self.priv, "reg-k1")

        self.paid_bundle = self.tmp / "paid-app"
        shutil.copytree(REPO_ROOT / "examples" / "hello-gui-app", self.paid_bundle)
        mp = load_json_file(self.paid_bundle / "tifalab.json")
        mp["id"] = "paid-pro-app"
        mp["security"]["egress_mode"] = "controlled-http"
        mp["security"]["block_rfc1918"] = True
        (self.paid_bundle / "tifalab.json").write_text(json.dumps(mp, indent=2), encoding="utf-8")
        sign_bundle_manifest(self.paid_bundle, self.priv, "reg-k1")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_firewall_and_appcontainer_plans(self) -> None:
        # deny-all plan
        m_deny = load_json_file(self.free_bundle / "tifalab.json")
        p_deny = generate_hardening_plan(m_deny, self.free_bundle, self.tmp / "common", self.tmp / "scratch")
        self.assertEqual(p_deny["firewall"]["rules"][0]["action"], "Block")
        self.assertEqual(p_deny["firewall"]["rules"][0]["remote"], "Any")
        self.assertTrue(any(".ssh" in x for x in p_deny["appcontainer"]["implicitly_blocked_host_paths"]))
        dry = apply_firewall_plan(p_deny, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertFalse(dry["applied"])

        # controlled-http plan blocks RFC1918 & allows only 80/443
        m_http = load_json_file(self.paid_bundle / "tifalab.json")
        p_http = generate_hardening_plan(m_http, self.paid_bundle, self.tmp / "common", self.tmp / "scratch")
        self.assertTrue(any("192.168.0.0/16" in str(r.get("remote", "")) for r in p_http["firewall"]["rules"]))
        self.assertTrue(any(r.get("ports") == [80, 443] for r in p_http["firewall"]["rules"]))

    def test_oci_registry_purchase_entitlement_and_delta_pull(self) -> None:
        srv = LocalOCIRegistryServer(self.reg_dir, self.pub, port=0)
        srv.start()
        try:
            # Spec check
            with urllib.request.urlopen(f"{srv.base_url}/v2/", timeout=2.0) as r:
                self.assertEqual(r.status, 200)

            # Publish free + paid (requires signed Ed25519 publisher token!)
            pub_tok = issue_publish_token(self.priv, ["apps/free-demo-app", "apps/paid-pro-app"])
            pf = push_bundle_to_registry(srv.base_url, self.free_bundle, "apps/free-demo-app", paid=False, publish_token=pub_tok)
            pp = push_bundle_to_registry(srv.base_url, self.paid_bundle, "apps/paid-pro-app", paid=True, publish_token=pub_tok)
            self.assertFalse(pf["paid"])
            self.assertTrue(pp["paid"])

            with urllib.request.urlopen(f"{srv.base_url}/v2/_catalog", timeout=2.0) as r:
                cat = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(cat["repositories"]), 2)

            eng = TifaLabEngine(self.engine_root, force_disk_mode="ssd")

            # Free app pulls anonymously
            pulled_free = pull_bundle_from_registry(srv.base_url, "apps/free-demo-app", "1.0.0", eng.store, self.pub)
            self.assertEqual(pulled_free["installed"]["id"], "free-demo-app")
            self.assertGreater(pulled_free["downloaded_bytes"], 0)

            # Paid app WITHOUT license -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                pull_bundle_from_registry(srv.base_url, "apps/paid-pro-app", "1.0.0", eng.store, self.pub, license_token=None)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # Paid app with WRONG entitlement -> 403
            wrong_lic = issue_license_token(self.priv, "acct_1", "basic", ["free-demo-app"])
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                pull_bundle_from_registry(srv.base_url, "apps/paid-pro-app", "1.0.0", eng.store, self.pub, license_token=wrong_lic)
            self.assertEqual(ctx2.exception.code, 403)
            ctx2.exception.close()

            # Paid app with VALID license -> 200 + verifies + installs!
            valid_lic = issue_license_token(self.priv, "acct_1", "pro", ["paid-pro-app"])
            pulled_paid = pull_bundle_from_registry(srv.base_url, "apps/paid-pro-app", "1.0.0", eng.store, self.pub, license_token=valid_lic)
            self.assertEqual(pulled_paid["installed"]["id"], "paid-pro-app")

            # Second pull reuses 100% of cached SHA-256 blobs -> 0 downloaded bytes!
            repull = pull_bundle_from_registry(srv.base_url, "apps/paid-pro-app", "1.0.0", eng.store, self.pub, license_token=valid_lic)
            self.assertEqual(repull["downloaded_bytes"], 0)
            self.assertGreater(repull["cache_hits"], 0)

            # Reconcile confirms both apps healthy
            rec = eng.reconcile(self.pub)
            self.assertEqual(len(rec), 2)
            self.assertTrue(all(x["status"] == "healthy" for x in rec))
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
