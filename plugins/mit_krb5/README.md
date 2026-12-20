# MIT Kerberos 5 (`krb5` / `kadmind`) Compliance Audit (`CVE-2026-155441`)

Passive, strictly read-only version compliance audit plugin for **MIT Kerberos 5 (`krb5`)** deployments.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Version | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-155441** | **9.9 (Critical)** | MIT krb5 `1.22.4` | `1.22.5` | Invalid pointer deallocation in `kadmind` during authenticated password-change requests (`kpasswd`), causing service crash / denial of service. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied MIT krb5 version string (`--version`, e.g., `1.22.4`, `krb5-1.22.5`).
2. Scans local configuration/package inventory files (`--project-dir`: `krb5.json`, `inventory.json`, `inventory.yml`, `sbom.json`, `dpkg-query.txt`, `rpm-qa.txt`, `kdc.conf`, `kadm5.acl`) in read-only mode.
3. Performs a passive TCP connect-and-close reachability check on Kerberos/kadmind ports (`749`, `464`, `88`) without sending Kerberos or RPC payloads.

## Usage

```bash
python3 plugins/mit_krb5/mit_krb5_cve_2026_155441_audit.py --target kdc.example.local --version 1.22.4
python3 plugins/mit_krb5/mit_krb5_cve_2026_155441_audit.py --target ./krb5-inventory --project-dir ./krb5-inventory
python3 plugins/mit_krb5/mit_krb5_cve_2026_155441_audit.py --target kdc.example.local
```

## Remediation

1. Upgrade **MIT krb5** from `1.22.4` to **`1.22.5`** or apply the corresponding OS vendor security patch.
2. Restart `kadmind` after upgrading and restrict access to TCP/UDP ports `749` and `464` to authorized networks.
