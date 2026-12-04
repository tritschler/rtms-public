# Apache Camel (`camel-netty-http`) — CVE-2026-115689 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **Apache Camel** application using `camel-netty-http` is affected by **CVE-2026-115689** (`CVSS v3.1: 9.1`, Critical), where shared `NettyHttpSecurityConfiguration` objects can be mutated across routes and weaken authentication enforcement.

## Affected & Fixed Versions
| Apache Camel Series | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| **4.0.x–4.18.x (LTS)** | `CVE-2026-115689` | `4.0.0` to `< 4.18.6` | `4.18.6+` |
| **4.19.x–4.22.x (LTS)** | `CVE-2026-115689` | `4.19.0` to `< 4.22.3` | `4.22.3+` |
| **4.23.x** | `CVE-2026-115689` | `4.23.0` to `< 4.24.0` | `4.24.0+` |

## Usage
```bash
python3 plugins/apache_camel/apache_camel_cve_2026_115689_audit.py --target http://camel.example.local:8080
python3 plugins/apache_camel/apache_camel_cve_2026_115689_audit.py --target http://camel.example.local:8080 --version 4.22.2
python3 plugins/apache_camel/apache_camel_cve_2026_115689_audit.py --target /path/to/maven/project
```
