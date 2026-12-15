# Apache CXF — CVE-2026-135912 Passive Compliance Audit

## Overview
Passive version compliance audit for **Apache CXF** covering **CVE-2026-135912** (`CVSS v3.1: 9.8 Critical`), an unsafe Java deserialization vulnerability in Apache CXF's JMS transport when reading inbound `StreamMessage` payloads with providers capable of decoding serialized Java objects.

## Affected & Patched Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Apache CXF (3.x) | `CVE-2026-135912` | `< 3.6.14` | `3.6.14+` |
| Apache CXF (4.0 / 4.1) | `CVE-2026-135912` | `4.0.0` to `< 4.1.10` | `4.1.10+` |
| Apache CXF (4.2) | `CVE-2026-135912` | `4.2.0` to `< 4.2.5` | `4.2.5+` |

## Usage
```bash
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target https://cxf-app.example.local
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target /path/to/java-project
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target cxf-app.example.local --version 4.2.4
```

## Notes
- Strictly read-only: inspects supplied versions, local Maven/Gradle manifests (`pom.xml`, `build.gradle`, `gradle.lockfile`, `pom.properties`, `MANIFEST.MF`), `cxf-*.jar` filenames, or public HTTP GET metadata (`/actuator/info`, `/services`, `/cxf`, `/`).
- Does not connect to JMS brokers, transmit SOAP/JMS messages, or modify any files.
