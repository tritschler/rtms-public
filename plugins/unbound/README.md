# NLnet Labs Unbound — CVE-2026-133569 / CVE-2026-133557 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **NLnet Labs Unbound** DNS resolver is affected by two critical DNS-over-QUIC (DoQ) memory management vulnerabilities fixed in **1.26.3**:
- **CVE-2026-133569** (`CVSS v4.0: 9.3`, Critical): Use-after-free on DoQ stream lookup during mesh query jostling (`1.22.0` through `1.26.2`).
- **CVE-2026-133557** (`CVSS v4.0: 9.3`, Critical): Premature free of DoQ client answer buffer (`1.22.0` through `1.26.2`).

Both flaws require Unbound to be compiled with DoQ support (`--with-libngtcp2`) and configured with `quic-port`.

## Affected & Fixed Versions
| Product | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| NLnet Labs Unbound | `1.22.0` through `1.26.2` (`< 1.26.3`, with DoQ enabled) | `>= 1.26.3` |

## Usage
```bash
python3 plugins/unbound/unbound_cve_2026_133569_audit.py --target 192.0.2.53
python3 plugins/unbound/unbound_cve_2026_133569_audit.py --target dns.example.local --version 1.26.2
python3 plugins/unbound/unbound_cve_2026_133569_audit.py --target dns.example.local --version 1.26.2 --doq-enabled false
python3 plugins/unbound/unbound_cve_2026_133569_audit.py --target dns.example.local --version 1.26.2 --config-path /etc/unbound/unbound.conf
```
