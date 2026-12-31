# Contributing to TifaLAB Desktop Container Engine

Thank you for your interest in improving TifaLAB Desktop Container Engine. Contributions—bug reports, documentation improvements, tests, and code changes—are welcome under the repository's [PolyForm Noncommercial 1.0.0 License](LICENSE) and dual-licensing terms ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

---

## Before You Start

- Review [SECURITY.md](SECURITY.md) before reporting vulnerabilities. Do **not** open public issues for security bugs or sandbox escapes; use GitHub Private Vulnerability Reporting instead.
- Read [docs/LATEST_STATUS.md](docs/LATEST_STATUS.md) and [docs/DOCKER_VS_TIFALAB_COMPARISON.md](docs/DOCKER_VS_TIFALAB_COMPARISON.md) to avoid duplicating planned roadmap work or misrepresenting partial features as enforced controls.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

---

## Local Development Setup

### Prerequisites
- Python 3.10 or newer
- Git
- Optional (for building portable Windows launchers): .NET Framework `csc.exe` and `pyinstaller`
- Optional (for the annotated Rust reference): Rust toolchain (`cargo`)

### Setup
```bash
git clone https://github.com/TifaLAB/tifalab-desktop-container-engine.git
cd tifalab-desktop-container-engine
pip install -r requirements.txt
git config core.hooksPath .githooks
```

Enabling `.githooks` activates the local pre-commit guard (`scripts/check_public_boundary.py --staged`).

---

## Verification Checklist

Run these checks before opening a pull request:

```bash
# Unit test suite
python -m unittest discover -s tests -v

# Public-boundary scanner (blocks secrets, private paths, and internal references)
python scripts/check_public_boundary.py --tracked
```

For build-script changes, also run the dry-run and syntax checks:

```powershell
# Windows
.\build_portable.bat --check-only
.\in_container_build.bat --check-only
```

```bash
# Linux / macOS
bash -n build.sh build_portable_linux.sh build_portable_mac.sh
```

---

## Repository Standards

1. **No hardcoded paths or private shared libraries:** Build scripts and runtime code must stay self-contained using relative paths or environment variables (`PYTHON`, `TIFALAB_OUT_BASE`, `CSC`, `TIFALAB_BUILD_VENV`).
2. **Test with synthetic files only:** Never commit personal credentials, private signing keys (`*.priv.pem`), live malware, or internal machine screenshots.
3. **Keep documentation accurate:** Distinguish **Supported**, **Partial**, and **Planned** behavior explicitly. Update relevant Markdown files when behavior, CLI flags, schemas, or UI screens change.
4. **Preserve license boundaries:** Core code uses `PolyForm-Noncommercial-1.0.0` for noncommercial use (`LICENSE`, `NOTICE`, and `LICENSE-COMMERCIAL.md` for commercial/enterprise contracts). Do not copy GPLv3 code (such as `Sandboxie-Plus` internals) into the core package; integrate external GPLv3 tools only via configuration files and CLI invocations.

---

## Pull Request Process

1. Create a focused branch from `main` describing one change.
2. Keep diffs minimal and well tested. Add or update unit tests under `tests/` for behavioral changes.
3. Ensure both GitHub Actions workflows pass (`Public Boundary Guard` and `Tests and Build Checks`).
4. Write a concise PR summary describing what changed, why, and how it was tested.

By submitting a contribution, you grant TifaLAB / Dr. Mostafa Eltayeb a perpetual, worldwide, non-exclusive, royalty-free copyright and patent license to use, modify, distribute, and relicense your contribution under both [PolyForm Noncommercial 1.0.0](LICENSE) and commercial/enterprise agreements described in [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
