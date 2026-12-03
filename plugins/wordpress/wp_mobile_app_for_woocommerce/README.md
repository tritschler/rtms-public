# WordPress Mobile App for WooCommerce — CVE-2026-136043 Passive Version Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a WordPress site runs a vulnerable version of **ShopApper Mobile App for WooCommerce** (`mobile-app-for-woocommerce`) affected by **CVE-2026-136043** (`CVSS v3.1: 9.8`, Critical).

## Affected & Fixed Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Mobile App for WooCommerce (`mobile-app-for-woocommerce`) | `CVE-2026-136043` | `<= 0.5.1` | `0.5.2+` |

## Usage
```bash
python3 plugins/wordpress/wp_mobile_app_for_woocommerce/wp_mobile_app_for_woocommerce_cve_2026_136043_audit.py --target https://shop.example.com
python3 plugins/wordpress/wp_mobile_app_for_woocommerce/wp_mobile_app_for_woocommerce_cve_2026_136043_audit.py --target https://shop.example.com --version 0.5.1
```
