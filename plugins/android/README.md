# Android 17 QPR2 — 8-CVE Critical Security Patch Compliance Audit

## Overview
Passive, strictly read-only release and security patch level compliance plugin verifying **Android** devices (from MDM inventory or local read-only `/system/build.prop`) against 8 Critical (`CVSS v3.1: 9.8`) vulnerabilities affecting **Android `17-qpr2`**:

* `CVE-2026-58983` / `CVE-2026-58982` (`EapSessionConfig.java` permission bypass)
* `CVE-2026-58897` / `CVE-2026-58896` (`p_256_multprecision.cc` and framework permission bypass)
* `CVE-2026-58888` / `CVE-2026-58831` (`wpa_bss_update` / framework use-after-free)
* `CVE-2026-49929` / `CVE-2026-59024` (`ieee802_11_eht.c` / `impeg2d_i_pic.c` out-of-bounds write)

## Affected & Patched Versions
| Product | Affected Versions / Patch Level | Patched Baseline |
| :--- | :--- | :--- |
| Android | `17-qpr2` / Security Patch Level `< 2026-12-05` | Security Patch Level `>= 2026-12-05` (`17-qpr3+`) |

## Usage
```bash
python3 plugins/android/android_cve_2026_58983_audit.py --target mdm-device-01 --version 17-qpr2
python3 plugins/android/android_cve_2026_58983_audit.py --target mdm-device-01 --version 2026-12-05
```
