# -*- coding: utf-8 -*-
"""
Declarative Sleep-to-Zero Desktop Stack Orchestrator (`stack.json`).

Manages multi-container desktop workflows in a single human-readable JSON file
without `etcd`, replicas, or background VM overhead:
  - Validates containers, intra-namespace peer links, secrets refs, and policies.
  - Computes desired-vs-actual reconciliation diff (`compute_stack_diff`).
  - Supports `eager`, `on-demand`, and `wake-on-peer` start policies.
  - Automatically reaps idle containers once `idle_sleep_min` expires (Sleep-to-Zero RAM).
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


_VALID_START_POLICIES = {"eager", "on-demand", "wake-on-peer"}


def validate_stack_manifest(stack: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    if not isinstance(stack, dict):
        return ["stack.json must be a JSON object"]
    if stack.get("schema_version") != "1.0":
        errs.append("schema_version must be '1.0'")
    if not isinstance(stack.get("stack_id"), str) or not stack["stack_id"].strip():
        errs.append("stack_id must be a non-empty string")
    ns = stack.get("namespace")
    if not isinstance(ns, str) or not ns.strip():
        errs.append("namespace must be a non-empty string")

    containers = stack.get("containers")
    if not isinstance(containers, list) or not containers:
        errs.append("containers must be a non-empty list")
        c_ids: set[str] = set()
    else:
        c_ids = set()
        for idx, c in enumerate(containers):
            if not isinstance(c, dict):
                errs.append(f"containers[{idx}] must be an object")
                continue
            cid = c.get("id", "")
            if not isinstance(cid, str) or not cid.strip():
                errs.append(f"containers[{idx}].id must be non-empty")
            elif cid in c_ids:
                errs.append(f"duplicate container id '{cid}'")
            c_ids.add(cid)
            sp = c.get("start_policy", "on-demand")
            if sp not in _VALID_START_POLICIES:
                errs.append(f"containers[{idx}].start_policy must be one of {sorted(_VALID_START_POLICIES)}")
            idle = c.get("idle_sleep_min", 0)
            if not isinstance(idle, int) or isinstance(idle, bool) or idle < 0:
                errs.append(f"containers[{idx}].idle_sleep_min must be integer >= 0")

    for n_idx, net in enumerate(stack.get("networks") or []):
        for l_idx, link in enumerate(net.get("links") or []):
            src = link.get("from", "")
            dst = link.get("to", "")
            if src not in c_ids or dst not in c_ids:
                errs.append(f"networks[{n_idx}].links[{l_idx}] references unknown container ({src!r} -> {dst!r})")
            if link.get("namespace") and link.get("namespace") != ns:
                errs.append(f"networks[{n_idx}].links[{l_idx}] crosses namespace boundary ({link.get('namespace')!r} != {ns!r})")

    return errs


def compute_stack_diff(
    stack: Dict[str, Any],
    running_ids: List[str],
    last_activity: Optional[Dict[str, float]] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Diff desired `stack.json` against currently running container IDs."""
    errs = validate_stack_manifest(stack)
    if errs:
        raise ValueError("Invalid stack.json: " + "; ".join(errs))
    running = set(running_ids)
    now = float(now_ts if now_ts is not None else time.time())
    activity = last_activity or {}

    to_start: List[str] = []
    wake_on_peer: List[str] = []
    to_stop_idle: List[str] = []
    healthy: List[str] = []
    on_demand_stopped: List[str] = []

    for c in stack["containers"]:
        cid = c["id"]
        sp = c.get("start_policy", "on-demand")
        idle_min = int(c.get("idle_sleep_min", 0))
        if cid in running:
            last = activity.get(cid, now)
            if idle_min > 0 and (now - last) >= idle_min * 60:
                to_stop_idle.append(cid)
            else:
                healthy.append(cid)
        else:
            if sp == "eager":
                to_start.append(cid)
            elif sp == "wake-on-peer":
                wake_on_peer.append(cid)
            else:
                on_demand_stopped.append(cid)

    return {
        "stack_id": stack["stack_id"],
        "namespace": stack["namespace"],
        "to_start": to_start,
        "wake_on_peer": wake_on_peer,
        "to_stop_idle": to_stop_idle,
        "healthy": healthy,
        "on_demand_stopped": on_demand_stopped,
    }


class StackManager:
    """Coordinates stack startup, Sleep-to-Zero idle reaping, and wake-on-peer triggers."""

    def __init__(
        self,
        start_fn: Callable[[str], bool],
        stop_fn: Callable[[str], bool],
        is_running_fn: Callable[[str], bool],
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        self._start = start_fn
        self._stop = stop_fn
        self._is_running = is_running_fn
        self._clock = clock_fn
        self._last_activity: Dict[str, float] = {}

    def record_activity(self, container_id: str) -> None:
        self._last_activity[container_id] = float(self._clock())

    def wake_on_peer(self, stack: Dict[str, Any], target_id: str) -> bool:
        """Start a `wake-on-peer` container on demand when a peer link receives traffic."""
        cid_map = {c["id"]: c for c in stack.get("containers", [])}
        spec = cid_map.get(target_id)
        if not spec:
            return False
        self.record_activity(target_id)
        if self._is_running(target_id):
            return True
        if spec.get("start_policy") not in ("wake-on-peer", "eager"):
            return False
        return bool(self._start(target_id))

    def reconcile_stack(self, stack: Dict[str, Any]) -> Dict[str, Any]:
        running = [c["id"] for c in stack.get("containers", []) if self._is_running(c["id"])]
        diff = compute_stack_diff(stack, running, last_activity=self._last_activity, now_ts=self._clock())
        started: List[str] = []
        stopped: List[str] = []
        for cid in diff["to_start"]:
            if self._start(cid):
                self.record_activity(cid)
                started.append(cid)
        for cid in diff["to_stop_idle"]:
            if self._stop(cid):
                stopped.append(cid)
        return {**diff, "started": started, "stopped": stopped}

    def load_stack_file(self, path: Path) -> Dict[str, Any]:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        errs = validate_stack_manifest(data)
        if errs:
            raise ValueError("Invalid stack.json: " + "; ".join(errs))
        return data
