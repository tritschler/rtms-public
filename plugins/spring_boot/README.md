# Spring Boot — CVE-2026-59411 & CVE-2026-59414 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Spring Boot** application is affected by:
* **CVE-2026-59411** (`CVSS v3.1: 9.1`, Critical): Default web security disabled for Servlet-based applications using Actuator deployed on Cloud Foundry.
* **CVE-2026-59414** (`CVSS v3.1: 9.1`, Critical): Trailing slash handling issue in `EndpointRequest` and `PathRequest` security matchers.

## Affected & Fixed Versions
| Spring Boot Branch | Affected CVEs | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| **4.1.x** | `CVE-2026-59411`, `CVE-2026-59414` | `4.1.0` to `< 4.1.2.1` / `< 4.1.3` | `4.1.3+` (`4.1.2.1` commercial) |
| **4.0.x** | `CVE-2026-59411`, `CVE-2026-59414` | `4.0.0` to `< 4.0.9.1` / `< 4.0.10` | `4.0.10+` (`4.0.9.1` commercial) |
| **3.5.x** | `CVE-2026-59411`, `CVE-2026-59414` | `3.5.0` to `< 3.5.18` | `3.5.18+` |
| **3.0.x – 3.4.x** | `CVE-2026-59414` | `3.0.0` to `< 3.4.19` | `3.4.19+` |
| **<= 2.7.x** | `CVE-2026-59414` | `< 2.7.36` | `2.7.36+` |

## Usage
```bash
python3 plugins/spring_boot/spring_boot_cve_2026_59411_audit.py --target https://app.example.com
python3 plugins/spring_boot/spring_boot_cve_2026_59411_audit.py --target https://app.example.com --version 3.5.17
```
