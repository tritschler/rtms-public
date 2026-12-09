# Google Chrome & Headless Chromium Sandbox Escape Auditor (90 Critical CVEs)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)
[![CVSS Score](https://img.shields.io/badge/CVSS_v3.1-9.6_CRITICAL-red.svg)](https://nvd.nist.gov/)
[![Python Version](https://img.shields.io/badge/Python-3.9%2B-brightgreen.svg)]()
[![Target](https://img.shields.io/badge/Vulnerability-90_Critical_CVEs-orange.svg)]()

A passive, read-only version compliance tool and official plugin for **[RTMS Suite](https://3ts.ai)** to verify **Google Chrome**, **Headless Chromium**, **Chrome DevTools Protocol (CDP)**, and **Selenium / WebDriver** endpoints against the November–December 2026 Chrome security bulletins (`< 159.0.8154.58`, `< 158.0.8127.107`, `< 158.0.8127.88`, `< 158.0.8127.36`, and `< 157.0.8103.78`, covering 90 critical CVEs).

---

## 🔍 Advisory Overview

### Chrome 159 Security Update (`< 159.0.8154.58` — 31 CVEs, `CVSS 9.6 Critical`)
* **Use-After-Free & Buffer Overflow across Network, Notifications, Google Lens, Images, Chromoting, WebView, Device, Extensions, Media, Cast, Core, Safebrowsing, FileSystem, Proxy, Browser, USB, DNS, Mobile, Views, Permissions, ANGLE, Payments, Contextual Tasks, WebGL, GPU, ShapeDetection, and Dawn:**
  `CVE-2026-147870`, `CVE-2026-147875`, `CVE-2026-147880`, `CVE-2026-147890`, `CVE-2026-147891`, `CVE-2026-147896`, `CVE-2026-147897`, `CVE-2026-147905`, `CVE-2026-147911`, `CVE-2026-147913`, `CVE-2026-147933`, `CVE-2026-147939`, `CVE-2026-147950`, `CVE-2026-147954`, `CVE-2026-147956`, `CVE-2026-147962`, `CVE-2026-147970`, `CVE-2026-147982`, `CVE-2026-147998`, `CVE-2026-148023`, `CVE-2026-148031`, `CVE-2026-148036`, `CVE-2026-148044`, `CVE-2026-148045`, `CVE-2026-148049`, `CVE-2026-148058`, `CVE-2026-148079`, `CVE-2026-148083`, `CVE-2026-148106`, `CVE-2026-148114`, `CVE-2026-148121`.

### Chrome 158 Security Update (`< 158.0.8127.107` — 40 CVEs, `CVSS 9.6 Critical`)
* **Use-After-Free & Buffer Overflow across Payments, Autofill, Input, Browser, Ozone, PageInfo, FileSystem, SurfaceCapture, Views, Linux Toolkit Theming, Skia, Cast, FedCM, Accessibility, PictureInPicture, Chromoting, Plugins, ANGLE, QUIC, WebRTC, Network, Extensions, Bluetooth, Blink AI, Selection, Preload, Navigation, Auth, and Web Authentication:**
  `CVE-2026-141685`, `CVE-2026-141691`, `CVE-2026-141700`, `CVE-2026-141701`, `CVE-2026-141702`, `CVE-2026-141707`, `CVE-2026-141710`, `CVE-2026-141711`, `CVE-2026-141714`, `CVE-2026-141719`, `CVE-2026-141722`, `CVE-2026-141725`, `CVE-2026-141729`, `CVE-2026-141736`, `CVE-2026-141742`, `CVE-2026-141766`, `CVE-2026-141778`, `CVE-2026-141782`, `CVE-2026-141783`, `CVE-2026-141785`, `CVE-2026-141796`, `CVE-2026-141805`, `CVE-2026-141823`, `CVE-2026-141830`, `CVE-2026-141837`, `CVE-2026-141840`, `CVE-2026-141844`, `CVE-2026-141847`, `CVE-2026-141857`, `CVE-2026-141858`, `CVE-2026-141859`, `CVE-2026-141861`, `CVE-2026-141869`, `CVE-2026-141870`, `CVE-2026-141874`, `CVE-2026-141884`, `CVE-2026-141885`, `CVE-2026-141889`, `CVE-2026-141898`, `CVE-2026-141908`.

### Chrome 158 Security Update (`< 158.0.8127.88`)
* **CVE-2026-134401** (`CVSS 9.6 Critical`): Improper input validation in `Variations`.

### Chrome 158 Security Update (`< 158.0.8127.36` — 11 CVEs)
* **CVE-2026-131088**, **CVE-2026-131077**, **CVE-2026-131061**, **CVE-2026-131057**, **CVE-2026-131054**, **CVE-2026-131031**, **CVE-2026-131025**, **CVE-2026-130994**, **CVE-2026-130996**, **CVE-2026-130971**, **CVE-2026-130910** (`CVSS 9.6 Critical`).

### Chrome 157 Security Update (`< 157.0.8103.78` — 7 CVEs)
* **CVE-2026-126885**, **CVE-2026-126846**, **CVE-2026-126872**, **CVE-2026-126842**, **CVE-2026-126909**, **CVE-2026-126912**, **CVE-2026-126859** (`CVSS 9.6 Critical`).

---

## 📋 Affected Versions & Remediation Matrix

| Component | Affected Versions | Patched Version |
|:---|:---:|:---:|
| **Google Chrome / Headless Chromium** | `< 159.0.8154.58` (and 158.x `< 158.0.8127.107`) | `>= 159.0.8154.58` |

---

## 🚀 Usage (Standalone CLI)

```bash
python plugins/google_chrome/google_chrome_cve_2026_126885_audit.py browserless.internal.corp -p 9222 4444 3000
```
