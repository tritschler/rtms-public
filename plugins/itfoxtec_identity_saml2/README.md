# ITfoxtec.Identity.Saml2 Signature Verification Audit (`CVE-2026-160694`)

Passive, strictly read-only version compliance audit plugin for **`ITfoxtec.Identity.Saml2`** (including `ITfoxtec.Identity.Saml2.MvcCore` and `ITfoxtec.Identity.Saml2.Mvc`), the widely adopted SAML 2.0 library for ASP.NET Core and .NET Framework applications.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160694** | **9.1 (Critical)** | `ITfoxtec.Identity.Saml2` `< 4.23.1` | `4.23.1+` | Signature verification of an HTTP-Redirect binding message is checked over a query string rebuilt by a custom regex parser while the SAML message itself is read from the web framework's parsed query collection, allowing authentication bypass on GET-enabled assertion consumer services. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied `ITfoxtec.Identity.Saml2` SemVer version string (`--version`, e.g., `4.23.0` or `4.23.1`).
2. Scans local .NET dependency manifests and SBOMs (`--project-dir`: `*.csproj`, `*.deps.json`, `Directory.Packages.props`, `packages.lock.json`, `packages.config`, `sbom.json`, `cyclonedx.json`, `spdx.json`, `appsettings.json`, `.env`) in strictly read-only mode.
3. Optionally performs non-intrusive HTTP/HTTPS `GET` inspection of `/sbom.json`, `/version`, `/health`, `/metrics`, `/Saml/Metadata`, `/Auth/Metadata`, and `/Metadata` (default ports `443`, `5000`, `5001`, `8080`, `80`, `8443`).

## Usage

```bash
python3 plugins/itfoxtec_identity_saml2/itfoxtec_identity_saml2_cve_2026_160694_audit.py --target /opt/my-saml-sp --project-dir /opt/my-saml-sp
python3 plugins/itfoxtec_identity_saml2/itfoxtec_identity_saml2_cve_2026_160694_audit.py --target sso.example.local --version 4.23.0
python3 plugins/itfoxtec_identity_saml2/itfoxtec_identity_saml2_cve_2026_160694_audit.py --target https://sso.example.local
```

## Remediation

1. Upgrade **`ITfoxtec.Identity.Saml2`** (including `ITfoxtec.Identity.Saml2.MvcCore` and `ITfoxtec.Identity.Saml2.Mvc`) NuGet packages to **`4.23.1`** or later and rebuild/redeploy affected .NET services.
2. Review SAML assertion consumer service endpoints and restrict `HTTP-Redirect` binding where `HTTP-POST` is expected.
