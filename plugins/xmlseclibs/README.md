# xmlseclibs XML Signature Verification Audit (`CVE-2026-160417`)

Passive, strictly read-only version compliance audit plugin for **`robrichards/xmlseclibs`**, the foundational PHP XML Digital Signature & SAML cryptographic library.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160417** | **9.1 (Critical)** | `xmlseclibs < 3.2.1`, `4.0.0`–`< 5.0.3` | `3.2.1`, `5.0.3` | `XMLSecurityKey::verifySignature()` accepts empty or unset HMAC-SHA1 keys, allowing unauthenticated attackers to forge signed XML/SAML assertions. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied `xmlseclibs` SemVer version string (`--version`, e.g., `3.2.0` or `5.0.2`).
2. Scans local PHP Composer manifests and SBOMs (`--project-dir`: `composer.lock`, `vendor/composer/installed.json`, `vendor/robrichards/xmlseclibs/composer.json`, `composer.json`, `sbom.json`, `cyclonedx.json`, `spdx.json`) in strictly read-only mode.
3. Optionally performs non-intrusive HTTP/HTTPS `GET` inspection of `/composer.lock`, `/vendor/composer/installed.json`, `/sbom.json`, and `/version` (default ports `443`, `8080`, `80`, `8443`).

## Usage

```bash
python3 plugins/xmlseclibs/xmlseclibs_cve_2026_160417_audit.py --target /var/www/saml-app --project-dir /var/www/saml-app
python3 plugins/xmlseclibs/xmlseclibs_cve_2026_160417_audit.py --target sso.example.local --version 5.0.2
python3 plugins/xmlseclibs/xmlseclibs_cve_2026_160417_audit.py --target https://sso.example.local
```

## Remediation

1. Upgrade **`robrichards/xmlseclibs`** to **`3.2.1`** (for `3.x` branches) or **`5.0.3+`** (for `4.x`/`5.x` branches) via Composer and redeploy affected SAML/PHP applications.
2. Verify that SAML Identity Providers and Service Providers enforce explicit asymmetric signature algorithms (`RSA-SHA256` / `ECDSA`) rather than fallback HMAC keys.
