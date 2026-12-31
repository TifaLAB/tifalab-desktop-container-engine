#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Public Repository Publish-Boundary Guard for tifalab-desktop-container-engine.

Prevents committing private keys, API tokens, credentials, runtime state,
Office lock files, local workstation paths, or internal-only markers into
the public repository.

Usage:
  python scripts/check_public_boundary.py            # Scan full working tree (non-gitignored)
  python scripts/check_public_boundary.py --staged   # Scan only git-staged files (pre-commit hook)
  python scripts/check_public_boundary.py --tracked  # Scan only git-tracked files (CI / release check)
"""
from __future__ import annotations

import argparse
import fnmatch
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent

# Self-files that intentionally contain generic deny-list patterns
SELF_ALLOWLIST = {
    "scripts/check_public_boundary.py",
    ".github/workflows/public-boundary-guard.yml",
    "tests/test_public_boundary_guard.py",
}

FORBIDDEN_DIR_NAMES = {
    "public_repo_pack",
    "engine_state",
    ".tifalab_engine_state",
    ".quarantine",
    "private_docs",
    "internal_docs",
}

FORBIDDEN_FILE_GLOBS = (
    "~$*",
    "*.bkp",
    "*.priv.pem",
    "*.pfx",
    "*.p12",
    "*.key",
    "*.tflbak",
    ".env",
    ".env.*",
    "license.watermark.json",
    "universal_roots.json",
    "*INTERNAL_ONLY*",
    "*PRIVATE_TRIAL*",
    "*DO_NOT_PUBLISH*",
)

FORBIDDEN_CONTENT_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("internal_marker", re.compile(r"\bINTERNAL[_ ]ONLY\b|\bDO[_ ]NOT[_ ]PUBLISH\b", re.IGNORECASE)),
    ("local_windows_user_path", re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+(?!WDAGUtilityAccount\b|\.\.\.|<)[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("local_macos_user_path", re.compile(r"/Users/(?!<|\.\.\.)[A-Za-z0-9._-]+/")),
    ("local_linux_home_path", re.compile(r"/home/(?!<|\.\.\.)[A-Za-z0-9._-]+/")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("api_token_anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("api_token_openai", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("api_token_github", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[bpars]-[A-Za-z0-9-]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\b")),
]

TEXT_SUFFIXES = {
    ".py", ".rs", ".cs", ".js", ".mjs", ".css", ".html", ".htm", ".json", ".toml",
    ".yml", ".yaml", ".md", ".txt", ".bat", ".sh", ".ps1", ".ini", ".cfg", ".xml",
    ".sql", ".pem", ".key", ".gitignore", ".gitattributes", "",
}


def _git_files(mode: str) -> List[Path]:
    if mode == "staged":
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"]
    elif mode == "tracked":
        cmd = ["git", "ls-files"]
    else:
        cmd = ["git", "ls-files", "--cached", "--others", "--exclude-standard"]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git command failed: {' '.join(cmd)}\n{proc.stderr}")
    paths: List[Path] = []
    for raw in proc.stdout.splitlines():
        rel = raw.strip().replace("\\", "/")
        if rel:
            paths.append(REPO_ROOT / rel)
    return paths


def _check_path_name(rel_posix: str) -> List[str]:
    issues: List[str] = []
    parts = rel_posix.split("/")
    for d in parts[:-1]:
        if d in FORBIDDEN_DIR_NAMES:
            issues.append(f"forbidden directory '{d}'")
    fname = parts[-1]
    for pat in FORBIDDEN_FILE_GLOBS:
        if fnmatch.fnmatch(fname, pat) or fnmatch.fnmatch(fname.lower(), pat.lower()):
            issues.append(f"forbidden filename pattern '{pat}'")
    return issues


def _check_text_content(path: Path, rel_posix: str) -> List[str]:
    if path.suffix.lower() not in TEXT_SUFFIXES:
        return []
    try:
        if path.stat().st_size > 4 * 1024 * 1024:
            return []
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    issues: List[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, rx in FORBIDDEN_CONTENT_RULES:
            if rx.search(line):
                issues.append(f"{rule_id} at line {lineno}")
    return issues


def scan_paths(paths: Iterable[Path], root: Path = REPO_ROOT) -> List[Tuple[str, str]]:
    findings: List[Tuple[str, str]] = []
    root_resolved = root.resolve()
    for p in sorted(set(paths)):
        if not p.is_file():
            continue
        try:
            rel = p.resolve().relative_to(root_resolved).as_posix()
        except ValueError:
            continue
        if rel in SELF_ALLOWLIST:
            continue
        for reason in _check_path_name(rel):
            findings.append((rel, reason))
        for reason in _check_text_content(p, rel):
            findings.append((rel, reason))
    return findings


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Guard public repo against internal docs, paths, and secrets.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--staged", action="store_true", help="Scan only git-staged files (pre-commit hook)")
    group.add_argument("--tracked", action="store_true", help="Scan only git-tracked files (CI)")
    args = parser.parse_args(argv)

    mode = "staged" if args.staged else ("tracked" if args.tracked else "all")
    paths = _git_files(mode)
    findings = scan_paths(paths, REPO_ROOT)
    if not findings:
        print(f"[PASS] Public boundary guard clean ({len(paths)} files scanned, mode={mode}).")
        return 0

    print(f"[BLOCKED] Public boundary guard found {len(findings)} violation(s) (mode={mode}):", file=sys.stderr)
    for rel, reason in findings:
        print(f"  - {rel}: {reason}", file=sys.stderr)
    print(
        "\nRemove internal markers, personal paths, lock files, or secrets before publishing.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())