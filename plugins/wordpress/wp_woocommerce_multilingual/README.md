# WordPress WooCommerce Multilingual & Multicurrency — CVE-2026-141060 Passive Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a WordPress site runs a version of **OnTheGoSystems WooCommerce Multilingual & Multicurrency** (`woocommerce-multilingual`) affected by **CVE-2026-141060** (`CVSS v3.1: 9.4`, Critical, code injection).

## Affected & Fixed Versions
| Plugin | Slug | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| WooCommerce Multilingual & Multicurrency | `woocommerce-multilingual` | `< 5.9.2` (`<= 5.9.1`) | `5.9.2+` |

## Usage
```bash
python3 plugins/wordpress/wp_woocommerce_multilingual/wp_woocommerce_multilingual_cve_2026_141060_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_woocommerce_multilingual/wp_woocommerce_multilingual_cve_2026_141060_audit.py --target wp.example.local --version 5.9.1
```
