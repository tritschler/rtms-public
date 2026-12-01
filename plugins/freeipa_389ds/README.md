# FreeIPA & 389 Directory Server — Multi-CVE Passive Version Audit

## Overview
Passive compliance plugin verifying whether **FreeIPA** (Red Hat IdM) or **389 Directory Server** (Red Hat Directory Server) instances are affected by four Critical vulnerabilities published in the NVD:

- **CVE-2026-108122** (CVSS 9.8, Critical): FreeIPA predictable `ipaNTHash` validation flaw when NT hash generation is disabled.
- **CVE-2026-115422** (CVSS 9.8, Critical): 389 Directory Server VLV attribute access control bypass.
- **CVE-2026-90958** (CVSS 9.1, Critical): FreeIPA SMB/NTLM account-lockout counter bypass when AD-trust/SMB is enabled.
- **CVE-2026-107934** (CVSS 9.1, Critical): FreeIPA Kerberos principal matching rule whitespace normalization flaw.

## Affected Products & Baselines
| Product | CVEs | Affected Scope | Remediation |
| :--- | :--- | :--- | :--- |
| FreeIPA / RHEL IdM | `CVE-2026-108122`, `CVE-2026-90958`, `CVE-2026-107934`, `CVE-2026-115422` | FreeIPA `< 4.13.0` / RHEL 6–10 prior to RHSA errata | `4.13.0+` or vendor errata |
| 389 Directory Server (`389-ds-base`) | `CVE-2026-115422` | `389-Directory < 3.2.0` prior to vendor errata | `3.2.0+` or vendor errata |
| Red Hat Directory Server (RHDS) | `CVE-2026-115422` | RHDS `11`, `12`, `13` prior to RHSA errata | Apply official Red Hat errata |

## Usage
```bash
python3 plugins/freeipa_389ds/freeipa_389ds_cve_2026_108122_audit.py --target idm.example.local --version "FreeIPA 4.12.2"
python3 plugins/freeipa_389ds/freeipa_389ds_cve_2026_108122_audit.py --target ldap.example.local --version "389-Directory/2.4.5"
```
