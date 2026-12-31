# -*- coding: utf-8 -*-
"""Engine store: signed .tflc bundle cache, ABI-versioned .common layers, and desired-state ledger."""
from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .crypto_trust import compute_policy_hash, sha256_file, verify_bundle_signature
from .schemas import assert_valid_tifalab_manifest, load_json_file, validate_desired_state


def current_host_abi() -> str:
    """Return canonical ABI tag matching .common/<os>-<arch>-py<XY>/ layout."""
    os_tag = "win" if sys.platform == "win32" else ("darwin" if sys.platform == "darwin" else "linux")
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        arch = "amd64"
    elif arch in ("arm64", "aarch64"):
        arch = "arm64"
    return f"{os_tag}-{arch}-py{sys.version_info.major}{sys.version_info.minor}"


class EngineStore:
    """Manages ~/.tifalab/engine style directory layout cleanly inside any root folder."""

    def __init__(self, root_dir: Path) -> None:
        self.root = Path(root_dir).resolve()
        self.bundles_dir = self.root / "store" / "bundles"
        self.common_dir = self.root / ".common"
        self.vault_dir = self.root / "vault"
        self.db_dir = self.root / "db"
        self.scratch_dir = self.root / "scratch"
        self.logs_dir = self.root / "logs"
        self.keys_dir = self.root / "keys"
        self.backups_dir = self.root / "backups"
        self.runtime_dir = self.root / "runtime"
        self.desired_state_path = self.root / "desired-state.json"

    def init_layout(self, profile: str = "low-mem-8gb") -> Dict[str, str]:
        for d in (
            self.bundles_dir,
            self.common_dir / current_host_abi(),
            self.vault_dir / "objects",
            self.vault_dir / ".staging",
            self.db_dir,
            self.scratch_dir,
            self.logs_dir,
            self.keys_dir,
            self.backups_dir,
            self.runtime_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        if not self.desired_state_path.is_file():
            self.save_desired_state(
                {
                    "schema_version": "1.0",
                    "stack_id": "tifalab-local-eco",
                    "revision": 1,
                    "profile": profile,
                    "apps": [],
                }
            )
        return {"root": str(self.root), "abi": current_host_abi(), "profile": profile}

    def load_desired_state(self) -> Dict[str, Any]:
        if not self.desired_state_path.is_file():
            raise FileNotFoundError(f"desired-state.json not initialized at {self.desired_state_path}")
        return load_json_file(self.desired_state_path)

    def save_desired_state(self, state: Dict[str, Any]) -> None:
        errs = validate_desired_state(state)
        if errs:
            raise ValueError("Invalid desired-state.json: " + "; ".join(errs))
        tmp = self.desired_state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.desired_state_path)

    def register_common_lib(self, src_path: Path, lib_name: str, version: str, abi: Optional[str] = None) -> Dict[str, Any]:
        """Store an immutable ABI-versioned .common library artifact with SHA-256 lock metadata."""
        abi = abi or current_host_abi()
        dest_dir = self.common_dir / abi / f"{lib_name}-{version}"
        dest_dir.mkdir(parents=True, exist_ok=True)
        src_path = Path(src_path).resolve()
        dest_file = dest_dir / src_path.name
        if not dest_file.exists():
            shutil.copy2(src_path, dest_file)
        digest = sha256_file(dest_file)
        lock_path = self.common_dir / "manifest.lock.json"
        lock: Dict[str, Any] = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.is_file() else {"libs": {}}
        key = f"{abi}/{lib_name}=={version}"
        lock["libs"][key] = {"file": str(dest_file.relative_to(self.common_dir)), "sha256": digest, "bytes": dest_file.stat().st_size}
        lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True), encoding="utf-8")
        return {"key": key, "path": str(dest_file), "sha256": digest}

    def check_common_deps(self, manifest: Dict[str, Any]) -> Tuple[bool, List[str]]:
        deps = manifest.get("common_deps") or []
        if not deps:
            return True, []
        lock_path = self.common_dir / "manifest.lock.json"
        if not lock_path.is_file():
            return False, [f"Missing .common lib: {d['abi']}/{d['lib']}=={d['version']}" for d in deps]
        lock = json.loads(lock_path.read_text(encoding="utf-8")).get("libs", {})
        missing: List[str] = []
        for d in deps:
            key = f"{d['abi']}/{d['lib']}=={d['version']}"
            entry = lock.get(key)
            if not entry:
                missing.append(f"Missing .common dep {key}")
                continue
            fpath = self.common_dir / entry["file"]
            if not fpath.is_file() or sha256_file(fpath) != entry["sha256"]:
                missing.append(f"Corrupted .common dep {key}")
        return (len(missing) == 0), missing

    def install_bundle(self, bundle_dir: Path, public_key_path: Path, enable: bool = True) -> Dict[str, Any]:
        """Validate schema + Ed25519 signature + .common ABI, copy into immutable store, update desired-state."""
        bundle_dir = Path(bundle_dir).resolve()
        manifest = load_json_file(bundle_dir / "tifalab.json")
        assert_valid_tifalab_manifest(manifest)

        ok, digest_or_err = verify_bundle_signature(bundle_dir, public_key_path)
        if not ok:
            raise PermissionError(f"Bundle signature check failed: {digest_or_err}")

        abi_ok, abi_errs = self.check_common_deps(manifest)
        if not abi_ok:
            raise RuntimeError("Incompatible .common deps: " + "; ".join(abi_errs))

        app_id = manifest["id"]
        version = manifest["version"]
        dest = self.bundles_dir / app_id / version
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(bundle_dir, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

        policy_hash = compute_policy_hash(manifest)
        state = self.load_desired_state()
        existing = next((a for a in state["apps"] if a["id"] == app_id), None)
        rollback_ver = existing["version"] if existing and existing["version"] != version else (existing or {}).get("rollback_version")
        record = {
            "id": app_id,
            "version": version,
            "digest_sha256": digest_or_err,
            "policy_hash": policy_hash,
            "enabled": enable,
            "rollback_version": rollback_ver,
        }
        state["apps"] = [a for a in state["apps"] if a["id"] != app_id] + [record]
        state["revision"] = int(state.get("revision", 1)) + 1
        self.save_desired_state(state)
        return {**record, "installed_path": str(dest)}

    def get_bundle_path(self, app_id: str, version: str) -> Path:
        return self.bundles_dir / app_id / version
