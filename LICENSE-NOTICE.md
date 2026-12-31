# Licensing and Boundary Notice

## Core Architecture and Reference Code
- **License (Private / Noncommercial Use):** **PolyForm Noncommercial License 1.0.0** (`SPDX: PolyForm-Noncommercial-1.0.0`, see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
- **Commercial / Enterprise Use:** **Not permitted without a separate written contract** with **TifaLAB / Dr. Mostafa Eltayeb** (see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).
- **Summary:** Individuals and eligible noncommercial organizations may use, study, modify, and share this software for noncommercial purposes while retaining `LICENSE`, `NOTICE`, and the `Required Notice:` line. Any commercial, business, or enterprise use requires a signed commercial agreement.
- **Note on Prior Distributions:** Any copy distributed prior to this release remains governed by the license text bundled with that copy. The current release is governed by `PolyForm-Noncommercial-1.0.0` plus `LICENSE-COMMERCIAL.md`.
- **Trademark and Attribution:** *TifaLAB Desktop Container Engine*, *TifaLAB Universal Desktop Container*, and *Mesh of TifaLAB MCP* architecture concepts originate from **TifaLAB / Dr. Mostafa Eltayeb**. Modified forks must not claim to be official TifaLAB releases without written permission.

## Optional Third-Party Companion Boundary (`Sandboxie-Plus`)
- **Sandboxie-Plus** (`SbieDrv` kernel minifilter + `SbieSvc`) is licensed under **GPLv3**.
- Do not copy or statically link GPLv3 Sandboxie source code into the TifaLAB core.
- Integrate Sandboxie-Plus strictly as an optional, separately installed external companion driven via generated `Sandboxie.ini` configuration files and CLI invocations (`Start.exe`).

## Cryptographic and Dependency Hygiene
- Audit dependencies with `pip-audit`, `cargo audit`, and `trivy fs .`.
- Sign distributed Windows launcher stub EXEs and native helper DLLs with Authenticode (OV/EV certificate or Microsoft Trusted Signing) to reduce false-positive antivirus alerts.
- Never commit private Ed25519 signing keys (`*.priv.pem`), customer license secrets, or test canary credentials.
