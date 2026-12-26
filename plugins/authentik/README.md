# authentik OAuth2 Federated JWT & Proxy Outpost Auth Bypass Audit (`CVE-2026-160087` / `CVE-2026-160086`)

Passive, strictly read-only version compliance audit plugin for **authentik** identity providers and proxy outposts.

## Covered Vulnerabilities

| CVE | CVSS v4.0 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160087** | **9.4 (Critical)** | authentik `< 2026.5.9`, `2026.8.0`–`2026.8.6` (`< 2026.8.7`) | `2026.5.9`, `2026.8.7` | OAuth2 federated JWT handling matches users solely by username, allowing authentication bypass across federated OIDC sources. |
| **CVE-2026-160086** | **9.3 (Critical)** | authentik `< 2026.5.9`, `2026.8.0`–`2026.8.6` (`< 2026.8.7`) | `2026.5.9`, `2026.8.7` | The proxy outpost's nginx forward-auth handler fails to enforce session checks on crafted `/outpost.goauthentik.io` paths. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied authentik CalVer version string (`--version`, e.g., `2026.8.6`).
2. Scans local authentik deployment manifests (`--project-dir`: `VERSION`, `.env`, `docker-compose.yml`, `Chart.yaml`, `values.yaml`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/v3/root/config/`, `/api/v3/admin/version/`, `/`, and `/if/flow/default-authentication-flow/` (default ports `443`, `9443`, `9000`, `80`, `8080`, `8443`).

## Usage

```bash
python3 plugins/authentik/authentik_cve_2026_160087_audit.py --target https://sso.example.local
python3 plugins/authentik/authentik_cve_2026_160087_audit.py --target sso.example.local --version 2026.8.6
python3 plugins/authentik/authentik_cve_2026_160087_audit.py --target /opt/authentik --project-dir /opt/authentik
```

## Remediation

1. Upgrade **authentik** server and all deployed **proxy outposts** immediately to **`2026.5.9`**, **`2026.8.7`**, or later.
2. Audit federated OIDC/OAuth2 source username-matching settings and nginx forward-auth proxy configurations.
