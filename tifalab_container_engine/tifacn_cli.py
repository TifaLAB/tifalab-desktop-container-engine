# -*- coding: utf-8 -*-
"""
`tifacn` — Docker-style CLI for TifaLAB Container Engine.

Commands:
  tifacn init | login | pull | push | images | ps | harden | reconcile | stats | registry-serve | desktop
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import TifaLabEngine
from .registry_poc import LocalOCIRegistryServer, pull_bundle_from_registry, push_bundle_to_registry
from .schemas import load_json_file
from .win_hardening import apply_firewall_plan, generate_hardening_plan


def _dump(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def _saved_token_path(root: Path) -> Path:
    return root / "keys" / "active_license.token"


def _load_saved_token(root: Path, explicit: str | None) -> str | None:
    if explicit:
        return explicit
    p = _saved_token_path(root)
    return p.read_text(encoding="utf-8").strip() if p.is_file() else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tifacn", description="TifaLAB Container CLI (Docker-style)")
    parser.add_argument("--root", default=".tifalab_engine_state", help="Engine state directory")
    parser.add_argument("--registry", default="http://127.0.0.1:5970", help="TifaLAB OCI Registry URL")
    parser.add_argument("--pub-key", default=None, help="Ed25519 trust public key (auto-detected from <root>/keys)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize engine store & directories")

    p_login = sub.add_parser("login", help="Save a signed offline license token for pulling paid apps")
    p_login.add_argument("--token", required=True)

    p_push = sub.add_parser("push", help="Push a signed .tflc bundle to the OCI Registry")
    p_push.add_argument("bundle")
    p_push.add_argument("--repo", required=True, help="e.g. apps/hello-gui-app")
    p_push.add_argument("--paid", action="store_true", help="Require license/entitlement token to pull")
    p_push.add_argument("--publish-token", default=None, help="Signed Ed25519 publisher token (tifalab.publish_token.v1)")

    p_pull = sub.add_parser("pull", help="Pull a signed image from the OCI Registry & install (delta-cached)")
    p_pull.add_argument("image", help="Format: <repo>:<version>, e.g. apps/hello-gui-app:1.0.0")
    p_pull.add_argument("--token", default=None)

    sub.add_parser("images", help="List installed .tflc images & .common libs")
    sub.add_parser("reconcile", help="Verify desired-state.json integrity")
    sub.add_parser("stats", help="Show Vault, DB, disk profile, and RAM stats")

    p_hard = sub.add_parser("harden", help="Generate (or apply as Admin) Windows Firewall + AppContainer plan")
    p_hard.add_argument("app_id")
    p_hard.add_argument("--apply-firewall", action="store_true", help="Actually apply Defender Firewall rules (requires Admin)")

    p_reg = sub.add_parser("registry-serve", help="Run local OCI Registry POC (Zot/R2 compatible)")
    p_reg.add_argument("--dir", required=True)
    p_reg.add_argument("--port", type=int, default=5970)

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.cmd == "registry-serve":
        pub = Path(args.pub_key) if args.pub_key else next(iter(sorted((root / "keys").glob("*.pub.pem"))), None)
        if not pub or not pub.is_file():
            _dump({"error": "No public key found for entitlement verification"})
            return 1
        srv = LocalOCIRegistryServer(Path(args.dir), pub, port=args.port)
        srv.start()
        print(f"TifaLAB OCI Registry POC listening on {srv.base_url}", flush=True)
        try:
            import time
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            srv.stop()
        return 0

    eng = TifaLabEngine(root)
    pub = Path(args.pub_key) if args.pub_key else next(iter(sorted(eng.store.keys_dir.glob("*.pub.pem"))), None)
    if pub and pub.is_file():
        eng.attach_trust_key(pub)

    if args.cmd == "init":
        _dump({"root": str(eng.store.root), "disk_profile": eng.disk_profile.to_dict()})
        return 0
    if args.cmd == "login":
        tp = _saved_token_path(eng.store.root)
        tp.parent.mkdir(parents=True, exist_ok=True)
        tp.write_text(args.token.strip(), encoding="utf-8")
        _dump({"saved": str(tp)})
        return 0
    if args.cmd == "push":
        pub_tok = args.publish_token
        if not pub_tok:
            saved_pub = eng.store.keys_dir / "publish.token"
            pub_tok = saved_pub.read_text(encoding="utf-8").strip() if saved_pub.is_file() else None
        _dump(push_bundle_to_registry(args.registry, Path(args.bundle), args.repo, paid=args.paid, publish_token=pub_tok))
        return 0
    if args.cmd == "pull":
        if ":" not in args.image:
            _dump({"error": "Image must be '<repo>:<version>'"})
            return 1
        if not pub or not pub.is_file():
            _dump({"error": "No trust public key found"})
            return 1
        repo, ref = args.image.rsplit(":", 1)
        tok = _load_saved_token(eng.store.root, args.token)
        _dump(pull_bundle_from_registry(args.registry, repo, ref, eng.store, pub, license_token=tok))
        return 0
    if args.cmd == "images":
        state = eng.store.load_desired_state()
        _dump({"apps": state.get("apps", []), "common_dir": str(eng.store.common_dir)})
        return 0
    if args.cmd == "reconcile":
        if not pub or not pub.is_file():
            _dump({"error": "No trust public key found"})
            return 1
        _dump(eng.reconcile(pub))
        return 0
    if args.cmd == "stats":
        _dump({"disk_profile": eng.disk_profile.to_dict(), "vault": eng.broker.stats(), "governor": eng.governor.status()})
        return 0
    if args.cmd == "harden":
        state = eng.store.load_desired_state()
        desired = next((a for a in state.get("apps", []) if a["id"] == args.app_id), None)
        if not desired:
            _dump({"error": f"App '{args.app_id}' not installed"})
            return 1
        bpath = eng.store.get_bundle_path(args.app_id, desired["version"])
        manifest = load_json_file(bpath / "tifalab.json")
        plan = generate_hardening_plan(manifest, bpath, eng.store.common_dir, eng.store.scratch_dir / args.app_id)
        if args.apply_firewall:
            plan["firewall_apply"] = apply_firewall_plan(plan, dry_run=False)
        else:
            plan["firewall_apply"] = apply_firewall_plan(plan, dry_run=True)
        _dump(plan)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
