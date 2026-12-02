# Google Gemini CLI & `run-gemini-cli` GitHub Action — CVE-2026-85259 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying **Google Gemini CLI** and **`run-gemini-cli` GitHub Action** automated triage workflows against **CVE-2026-85259** (`CVSS v4.0: 10.0`, Critical, code injection in automated triage workflows prior to `2026-05-12`).

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Baseline |
| :--- | :--- | :--- | :--- |
| Google Gemini CLI / `run-gemini-cli` GitHub Action | `CVE-2026-85259` | `< 2026-05-12` | `>= 2026-05-12` |

## Usage
```bash
python3 plugins/google_gemini_cli/google_gemini_cli_cve_2026_85259_audit.py --target org/repo --version 2026-05-10
python3 plugins/google_gemini_cli/google_gemini_cli_cve_2026_85259_audit.py --target /path/to/local/repo
```
