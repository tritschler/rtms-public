# Apache CXF — CVE-2026-135912 Passive Compliance Audit

## Overview
Passive version compliance audit for **Apache CXF** covering **CVE-2026-135912** (`CVSS v3.1: 9.8 Critical`), an unsafe Java deserialization vulnerability in Apache CXF's JMS transport (`cxf-rt-transports-jms`) when reading inbound `StreamMessage` payloads with providers capable of decoding serialized Java objects.

## Affected & Patched Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Apache CXF (3.x) | `CVE-2026-135912` | `< 3.6.14` | `3.6.14+` |
| Apache CXF (4.0 / 4.1) | `CVE-2026-135912` | `4.0.0` to `< 4.1.10` | `4.1.10+` |
| Apache CXF (4.2) | `CVE-2026-135912` | `4.2.0` to `< 4.2.5` | `4.2.5+` |

## Usage
```bash
# Recursive host/directory audit across all Java applications (.jar/.war/.ear, SBOMs, manifests)
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target /opt --recursive
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target /srv --recursive --require-jms --max-depth 8 --max-archives 1000

# Local Java project / exploded deployment directory (pom.xml, build.gradle, SBOM, JAR/WAR/EAR)
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target /path/to/java-project

# Read-only inspection of a Spring Boot fat-JAR, WAR, or EAR archive
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target /opt/app/service.jar

# Read-only CycloneDX or SPDX JSON SBOM inspection (with optional JMS-only filter)
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target /path/to/sbom.json --require-jms

# Version override or passive HTTP metadata probe
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target cxf-app.example.local --version 4.2.4
python3 plugins/apache_cxf/apache_cxf_cve_2026_135912_audit.py --target https://cxf-app.example.local
```

## Notes
- Strictly read-only: inspects supplied versions, CycloneDX/SPDX JSON SBOMs, local Maven/Gradle manifests (`pom.xml` including property variants such as `<cxf.version>`, `<org.apache.cxf.version>`, `<version-org.apache.cxf>`, `build.gradle`, `gradle.lockfile`, `gradle.properties`, `gradle/libs.versions.toml`, `pom.properties`, `MANIFEST.MF`), packaged `.jar`/`.war`/`.ear` archives (without extracting to disk), and optional public HTTP GET metadata.
- With `--recursive`, walks subdirectories without following symlinks, skips virtual/irrelevant trees (`/proc`, `/sys`, `/dev`, `.git`, `node_modules`), aggregates **all** discovered Apache CXF instances, and reports `Vulnerable` if any single application is affected.
- Explicitly reports `jms_transport_detected` (`cxf-rt-transports-jms`) and passive `jms_usage_indicators` (`soapjms`, `jms:queue:`/`jms:jndi:`, `JMSConfiguration`/`JMSDestination`, `rabbitmq-jms-client`) when scanning local directories; pass `--require-jms` to only report `Vulnerable` when the JMS transport artifact is present.
