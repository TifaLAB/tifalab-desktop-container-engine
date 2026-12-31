# -*- coding: utf-8 -*-
"""tifalab-container-engine — version sourced dynamically from version.txt."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def get_engine_version() -> str:
    """Resolve active build version from version.txt (frozen _MEIPASS first, then repo root)."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = Path(sys._MEIPASS).resolve()
        candidates.extend([meipass / "version.txt", meipass / "app-contract.json"])
    repo_root = Path(__file__).resolve().parent.parent
    candidates.extend([repo_root / "version.txt", repo_root / "app-contract.json"])

    for cand in candidates:
        if not cand.is_file():
            continue
        try:
            if cand.name == "version.txt":
                txt = cand.read_text(encoding="utf-8", errors="ignore").strip()
                if txt:
                    return txt
            else:
                ver = str(json.loads(cand.read_text(encoding="utf-8")).get("version", "")).strip()
                if ver:
                    return ver
        except Exception:
            continue
    return "v_1.0_000"


__version__ = get_engine_version()
