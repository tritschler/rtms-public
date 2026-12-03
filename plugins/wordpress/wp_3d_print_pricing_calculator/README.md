# WordPress 3D Print Pricing Calculator — CVE-2026-119231 Passive Version Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a WordPress site runs a vulnerable version of **3D Print Pricing Calculator** (`3d-print-pricing-calculator`) affected by **CVE-2026-119231** (`CVSS v3.1: 9.1`, Critical).

## Affected & Fixed Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| 3D Print Pricing Calculator (`3d-print-pricing-calculator`) | `CVE-2026-119231` | `<= 1.4.8.9` | `1.4.8.10+` |

## Usage
```bash
python3 plugins/wordpress/wp_3d_print_pricing_calculator/wp_3d_print_pricing_calculator_cve_2026_119231_audit.py --target https://wp.example.com
python3 plugins/wordpress/wp_3d_print_pricing_calculator/wp_3d_print_pricing_calculator_cve_2026_119231_audit.py --target https://wp.example.com --version 1.4.8.9
```
