# Shibboleth Service Provider / OpenSAML C++ — CVE-2026-145755 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **OpenSAML C++** or **Shibboleth Service Provider** instance is affected by **CVE-2026-145755** (`CVSS v4.0: 9.1`, Critical, SAML message validation weakness affecting ECP and SOAP endpoints).

## Affected & Fixed Versions
| Product | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| OpenSAML C++ (`libopensaml`) | `< 3.3.2` | `3.3.2+` |
| Shibboleth Service Provider (Windows / bundled) | `< 3.6.1` | `3.6.1+` |

## Usage
```bash
python3 plugins/shibboleth_sp/shibboleth_sp_cve_2026_145755_audit.py --target https://sp.example.local
python3 plugins/shibboleth_sp/shibboleth_sp_cve_2026_145755_audit.py --target sp.example.local --version 3.6.0
python3 plugins/shibboleth_sp/shibboleth_sp_cve_2026_145755_audit.py --target sp.example.local --version "OpenSAML/3.3.1"
```
