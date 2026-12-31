# Kroki Server TikZ Rendering RCE Compliance Audit (`CVE-2026-162920`)

Passive, strictly read-only version compliance audit plugin for **Kroki Server** deployments (`CVE-2026-162920`, `CVSS v3.1: 9.8`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-162920` (`CVSS v3.1: 9.8`, Critical)
- **Affected Versions:** Kroki Server `< 0.37.1`
- **Patched Version:** `0.37.1+`
- **Flaw Category:** Unauthenticated remote command execution in the default TikZ rendering pipeline during DVI-to-SVG conversion.

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Kroki Server version (`--version`, e.g. `0.37.0` or `yuzutech/kroki:0.37.0`).
2. Scans local deployment/manifest files (`--project-dir`: `VERSION`, `pom.xml`, `gradle.properties`, `docker-compose.yml`, `Dockerfile`, `Chart.yaml`, `values.yaml`, `sbom.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/health`, `/`, and `/info` (default ports `8000`, `8080`, `443`, `80`, `8443`) to read `version.kroki.number`.

## Usage

```bash
python3 plugins/kroki/kroki_cve_2026_162920_audit.py --target http://kroki.example.local:8000
python3 plugins/kroki/kroki_cve_2026_162920_audit.py --target kroki.example.local --version 0.37.0
python3 plugins/kroki/kroki_cve_2026_162920_audit.py --target /opt/kroki --project-dir /opt/kroki
```

## Remediation

Upgrade **Kroki Server** immediately to **`0.37.1`** or later.
