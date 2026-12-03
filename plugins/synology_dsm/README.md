# Synology DSM, CMS & MailPlus Server Multi-CVE Version Compliance Auditor (CVE-2026-13136 / CVE-2026-18919 / CVE-2026-120382 / CVE-2026-76954)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)
[![CVSS Score](https://img.shields.io/badge/CVSS_v3.1-10.0_CRITICAL-red.svg)](https://nvd.nist.gov/)
[![Python Version](https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg)]()
[![Target](https://img.shields.io/badge/Vulnerability-CVE--2026--13136_%2F_CVE--2026--18919-orange.svg)]()

A passive, read-only version compliance tool and official plugin for **[RTMS Suite](https://3ts.ai)** to verify **Synology DiskStation Manager (DSM)**, **Central Management System (CMS)**, and **MailPlus Server** deployments against **9 critical CVEs** (`CVSS 9.6`–`10.0`).

---

## 🔍 Advisory Overview

* **CVE-2026-13136** (`CVSS 10.0 Critical`): Incorrect authorization in the remote service of Synology MailPlus Server (`< 4.0.1-21663`, `< 4.0.1-31663`).
* **CVE-2025-15660** (`CVSS 9.6 Critical`): Use of cryptographically weak PRNG in Redis of Synology MailPlus Server (`< 4.0.0-21657`, `< 4.0.0-31657`).
* **CVE-2026-18919**, **CVE-2026-19214**, **CVE-2026-19215**, **CVE-2026-19216** (`CVSS 9.9 Critical`): SQL injection vulnerabilities in Synology DSM Central Management System package (`< 2.1.5-0744`, `< 3.1.2-1025`, `< 3.2.1-1259`).
* **CVE-2026-13660** (`CVSS 9.6 Critical`): Missing authorization in Synology DSM Central Management System package (`< 3.2.0-1257`).
* **CVE-2026-120382** (`CVSS 9.8 Critical`): Improper neutralization of argument delimiters in a command in the Synology DSM OAuth API.
* **CVE-2026-76954** (`CVSS 9.8 Critical`): Improper neutralization of special elements used in an SQL command (SQL Injection) in the Synology DSM Auth API.

---

## 📋 Affected Versions & Remediation Matrix

| Component / Branch | Affected Versions | Patched Version |
|:---|:---:|:---:|
| **Synology MailPlus Server (2xxxx train)** | `< 4.0.1-21663` | `>= 4.0.1-21663` |
| **Synology MailPlus Server (3xxxx train)** | `< 4.0.1-31663` | `>= 4.0.1-31663` |
| **Synology Central Management System (CMS)** | `< 2.1.5-0744`, `< 3.1.2-1025`, `< 3.2.1-1259` | `>= 3.2.1-1259` |
| **Synology DSM 7.4** | `< 7.4.1-90080-2` | `>= 7.4.1-90080-2` |
| **Synology DSM 7.3** | `< 7.3.2-86009-6` | `>= 7.3.2-86009-6` |
| **Synology DSM 7.2.2** | `< 7.2.2-72806-11` | `>= 7.2.2-72806-11` |
| **Synology DSM 7.2.1** | `< 7.2.1-69057-14` | `>= 7.2.1-69057-14` |
| **Synology DSM 7.1.1** | `< 7.1.1-42962-10` | `>= 7.1.1-42962-10` |

---

## 🚀 Usage (Standalone CLI)

```bash
python plugins/synology_dsm/synology_dsm_cve_2026_76954_audit.py nas.internal.corp -p 5000 5001 443
python plugins/synology_dsm/synology_dsm_cve_2026_76954_audit.py --target nas.internal.corp --version 4.0.0-21656
python plugins/synology_dsm/synology_dsm_cve_2026_76954_audit.py --target nas.internal.corp --cms-version 3.2.0-1256
python plugins/synology_dsm/synology_dsm_cve_2026_76954_audit.py --target nas.internal.corp --mailplus-version 4.0.1-31662
```

---

## 💡 Remediation
1. **Update DSM**: Upgrade Synology DiskStation Manager to `7.1.1-42962-10+`, `7.2.1-69057-14+`, `7.2.2-72806-11+`, `7.3.2-86009-6+`, or `7.4.1-90080-2+`.
2. **Update Packages**: Upgrade Central Management System to `3.2.1-1259+` and MailPlus Server to `4.0.1-21663+` or `4.0.1-31663+`.
3. **Restrict Management Access**: Limit external network exposure of DSM administrative ports (`5000/TCP` and `5001/TCP`).
