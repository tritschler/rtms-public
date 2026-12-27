# MySqlConnector TLS Certificate Validation Audit (`CVE-2026-160212`)

Passive, strictly read-only version compliance audit plugin for **`MySqlConnector`**, the widely adopted open-source ADO.NET MySQL/MariaDB driver for .NET applications.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160212** | **9.1 (Critical)** | `MySqlConnector` `2.4.0`–`< 3.1.0` | `3.1.0` | Improper TLS certificate validation in `ServerSession` accepts any certificate prior to authentication under `SslMode=VerifyCA` or `VerifyFull`, allowing MitM session relay. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied `MySqlConnector` SemVer version string (`--version`, e.g., `2.4.0` or `3.0.1`).
2. Scans local .NET dependency manifests and SBOMs (`--project-dir`: `*.csproj`, `*.deps.json`, `Directory.Packages.props`, `packages.lock.json`, `packages.config`, `sbom.json`, `cyclonedx.json`, `spdx.json`, `appsettings.json`, `.env`) in strictly read-only mode.
3. Optionally performs non-intrusive HTTP/HTTPS `GET` inspection of `/sbom.json`, `/version`, `/health`, and `/metrics` (default ports `443`, `5000`, `5001`, `8080`, `80`, `8443`).

## Usage

```bash
python3 plugins/mysqlconnector/mysqlconnector_cve_2026_160212_audit.py --target /opt/my-dotnet-api --project-dir /opt/my-dotnet-api
python3 plugins/mysqlconnector/mysqlconnector_cve_2026_160212_audit.py --target dotnet-api.example.local --version 2.4.0
python3 plugins/mysqlconnector/mysqlconnector_cve_2026_160212_audit.py --target https://dotnet-api.example.local
```

## Remediation

1. Upgrade the **`MySqlConnector`** NuGet package to **`3.1.0`** or later and rebuild/redeploy affected .NET services.
2. Audit database connection logs for unexpected session activity coinciding with TLS authentication errors while updating.
