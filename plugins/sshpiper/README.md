# sshpiper Authentication Bypass Audit (`CVE-2026-160651`)

Passive, strictly read-only version compliance audit plugin for **`sshpiper`** SSH reverse proxy / bastion deployments.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160651** | **10.0 (Critical)** | `sshpiper` `< 1.6.4` | `1.6.4+` | Authentication bypass in the `kubernetes` and `yaml` plugins where `TestPassword()` returns `true` when `htpasswd` or `authorized_keys` are not configured. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied `sshpiper` SemVer version string (`--version`, e.g., `1.6.3` or `v1.6.4`).
2. Scans local deployment and dependency manifests (`--project-dir`: `VERSION`, `go.mod`, `Chart.yaml`, `values.yaml`, `docker-compose.yml`, `sshpiperd.yaml`, `sbom.json`, `.env`) in strictly read-only mode.
3. Performs passive SSH greeting banner inspection (ports `2222`, `22`) and non-intrusive HTTP/HTTPS `GET` inspection of `/metrics`, `/healthz`, `/version`, and `/sbom.json` (ports `8080`, `9090`, `443`, `80`).

## Usage

```bash
python3 plugins/sshpiper/sshpiper_cve_2026_160651_audit.py --target ssh-bastion.example.local
python3 plugins/sshpiper/sshpiper_cve_2026_160651_audit.py --target ssh-bastion.example.local --version 1.6.3
python3 plugins/sshpiper/sshpiper_cve_2026_160651_audit.py --target /opt/sshpiper --project-dir /opt/sshpiper
```

## Remediation

1. Upgrade **`sshpiper`** to **`1.6.4`** or later across all bastion/proxy instances and container images.
2. Audit `kubernetes` and `yaml` plugin configurations to ensure explicit `htpasswd` or `authorized_keys` enforcement is enabled.
