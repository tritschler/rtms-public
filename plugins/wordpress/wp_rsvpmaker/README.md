# WordPress RSVPMaker Compliance Audit (`CVE-2026-110683`)

Passive version compliance audit for **RSVPMaker** (`rsvpmaker`).

* **CVE:** `CVE-2026-110683`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 12.3.7`
* **Patched Version:** `12.3.8+`
* **Flaw Category:** Missing capability check enabling unauthorized option modification and privilege escalation.

## Usage

```bash
python3 plugins/wordpress/wp_rsvpmaker/wp_rsvpmaker_cve_2026_110683_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_rsvpmaker/wp_rsvpmaker_cve_2026_110683_audit.py --target https://wp.example.local --version 12.3.7
```
