# BerriAI LiteLLM — CVE-2026-145672 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **BerriAI LiteLLM** proxy instance is affected by **CVE-2026-145672** (`CVSS v4.0: 10.0`, Critical, unauthenticated file read on Enterprise-licensed proxies via callback path parameter handling).

## Affected & Fixed Versions
| Product | Branch | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| BerriAI LiteLLM | `<= 1.103.x` | `< 1.103.10` | `1.103.10+` |
| BerriAI LiteLLM | `1.104.x` | `1.104.0` to `< 1.104.8` | `1.104.8+` |
| BerriAI LiteLLM | `1.105.x` | `1.105.0` to `< 1.105.6` | `1.105.6+` |
| BerriAI LiteLLM | `1.106.x` | `1.106.0` to `< 1.106.5` | `1.106.5+` |

## Usage
```bash
python3 plugins/litellm/litellm_cve_2026_145672_audit.py --target http://litellm.example.local:4000
python3 plugins/litellm/litellm_cve_2026_145672_audit.py --target litellm.example.local --version 1.106.4
```
