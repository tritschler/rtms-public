# WordPress VikAppointments Compliance Audit (`CVE-2026-125284`)

Passive version compliance audit for **VikAppointments Services Booking Calendar** (`vikappointments`).

* **CVE:** `CVE-2026-125284`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 1.2.23`
* **Patched Version:** `1.2.24+`
* **Flaw Category:** Arbitrary file upload due to missing executable-extension validation.

## Usage

```bash
python3 plugins/wordpress/wp_vikappointments/wp_vikappointments_cve_2026_125284_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_vikappointments/wp_vikappointments_cve_2026_125284_audit.py --target https://wp.example.local --version 1.2.23
```
