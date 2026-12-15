# Eclipse Mojarra — CVE-2026-147453 Passive Compliance Audit

## Overview
Passive version compliance audit for **Eclipse Mojarra** (`org.glassfish:jakarta.faces` / `org.glassfish.mojarra:mojarra`) covering **CVE-2026-147453** (`CVSS v4.0: 9.2 Critical`), a double Expression Language (EL) evaluation flaw in the Facelets `c:set` tag.

## Affected & Patched Versions
| Product / Branch | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Eclipse Mojarra (2.3.x / 3.0.x / 4.0.x) | `CVE-2026-147453` | `2.3.3.102` through `4.0.31` (`< 4.0.32`) | `4.0.32+` |
| Eclipse Mojarra (4.1.x) | `CVE-2026-147453` | `4.1.0` through `4.1.22` (`< 4.1.23`) | `4.1.23+` |
| Eclipse Mojarra (5.0.0-Mx) | `CVE-2026-147453` | `5.0.0-M1` through `5.0.0-M14` (`< 5.0.0-M15`) | `5.0.0-M15+` |

## Usage
```bash
python3 plugins/eclipse_mojarra/eclipse_mojarra_cve_2026_147453_audit.py --target https://app.example.local
python3 plugins/eclipse_mojarra/eclipse_mojarra_cve_2026_147453_audit.py --target /opt/payara/glassfish
python3 plugins/eclipse_mojarra/eclipse_mojarra_cve_2026_147453_audit.py --target app.example.local --version 4.0.31
```

## Notes
- Strictly read-only: inspects supplied versions, local Maven/Gradle manifests (`pom.xml`, `build.gradle`, `gradle.lockfile`, `pom.properties`, `MANIFEST.MF`), `jakarta.faces-*.jar` / `javax.faces-*.jar` / `mojarra-*.jar` filenames, or public HTTP GET headers/metadata.
- Does not invoke Facelets tags, inject expressions, or modify any files.
