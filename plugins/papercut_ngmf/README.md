# PaperCut NG/MF & Print Deploy — CVE-2026-94182 / CVE-2026-85099 / CVE-2026-6894 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **PaperCut NG/MF** application server or **Print Deploy** component is affected by three critical vulnerabilities:
- **CVE-2026-94182** (`CVSS v4.0: 9.3`, Critical): Weak authentication in PaperCut NG/MF's XML-RPC system (`< 25.0.14`, `26.0.0` to `< 26.0.7`).
- **CVE-2026-85099** (`CVSS v4.0: 9.2`, Critical): Authentication bypass in PaperCut NG/MF multi-server synchronization components (`< 24.1.10`, `25.0.0` to `< 25.0.13`, `26.0.0` to `< 26.0.5`).
- **CVE-2026-6894** (`CVSS v4.0: 9.0`, Critical): Missing cryptographic signature verification in Print Deploy update synchronization (Print Deploy Server `< 1.10.4437`, Print Deploy Client `< 3104`).

## Affected & Fixed Versions
| Component | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| PaperCut NG/MF (26.x) | `26.0.0` to `< 26.0.7` (`< 26.0.5` for CVE-2026-85099) | `>= 26.0.7` |
| PaperCut NG/MF (25.x & earlier) | `< 25.0.14` (`25.0.0` to `< 25.0.13` & `< 24.1.10` for CVE-2026-85099) | `>= 25.0.14` (or `26.0.7+`) |
| Print Deploy Server | `< 1.10.4437` | `>= 1.10.4437` |
| Print Deploy Client | `< 3104` | `>= 3104` |

## Usage
```bash
python3 plugins/papercut_ngmf/papercut_ngmf_cve_2026_94182_audit.py --target https://print.example.local:9192
python3 plugins/papercut_ngmf/papercut_ngmf_cve_2026_94182_audit.py --target print.example.local --version 26.0.6
python3 plugins/papercut_ngmf/papercut_ngmf_cve_2026_94182_audit.py --target print.example.local --print-deploy-version 1.10.4436 --print-deploy-client-version 3103
```
