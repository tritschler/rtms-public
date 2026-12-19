# Mitel MiCollab & MiVB SVI Multi-CVE Critical Compliance Audit (`CVE-2026-155120` / `CVE-2026-155121` / `CVE-2026-146868` / `CVE-2026-155119` / `CVE-2026-155114` / `CVE-2026-146888`)

Passive version compliance audit plugin for **Mitel MiCollab** and **Mitel MiVoice Business Solution Virtual Instance (MiVB SVI)** unified communications servers.

## Covered Vulnerabilities (Fixed in MiCollab `10.3.0.105` / `10.3 HF1` and MiVB SVI `R2.1.0.9-6`)

| CVE | CVSS v3.1 | Affected Component / Versions | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-155120** | **10.0 (Critical)** | Mitel MiCollab `<= 10.3` (`10.3.0.18`) | Unauthenticated OS command injection in NuPoint Unified Messaging (NPM). |
| **CVE-2026-155121** | **10.0 (Critical)** | Mitel MiCollab `<= 10.3` (`10.3.0.18`) | Unauthenticated OS command injection in NPM user and mailbox management. |
| **CVE-2026-146868** | **9.9 (Critical)** | Mitel MiCollab & MiVB SVI (`< R2.1.0.9-6`) | Arbitrary file upload in MiCollab Client Service component. |
| **CVE-2026-155119** | **9.8 (Critical)** | Mitel MiCollab `<= 10.3` (`10.3.0.18`) | Unauthenticated OS command injection in NPM user-directory search. |
| **CVE-2026-155114** | **9.1 (Critical)** | Mitel MiCollab `<= 10.3` (`10.3.0.18`) | Authenticated OS command injection in AWV conferencing component. |
| **CVE-2026-146888** | **9.0 (Critical)** | Mitel MiCollab `<= 10.3` (`10.3.0.18`) | Unauthenticated command injection in AWV conferencing (actively exploited in Dec 2026). |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied version string (`--version`, e.g., `10.3.0.18` or `R2.1.0.9-5`).
2. Scans local configuration/inventory manifests (`--project-dir`: `version.json`, `micollab.conf`, `msl-version`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Sends non-intrusive HTTP/HTTPS `GET` requests to standard passive paths (`/ucs/micollab/version.json`, `/ucs/micollab/`, `/awc/`, `/portal/`, `/`).

## Usage

```bash
python3 plugins/mitel_micollab/mitel_micollab_cve_2026_155120_audit.py --target https://micollab.example.local
python3 plugins/mitel_micollab/mitel_micollab_cve_2026_155120_audit.py --target micollab.example.local --version 10.3.0.18
python3 plugins/mitel_micollab/mitel_micollab_cve_2026_155120_audit.py --target mivb.example.local --product mivb_svi --version R2.1.0.9-5
```
