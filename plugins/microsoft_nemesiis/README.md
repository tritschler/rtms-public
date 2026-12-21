# Microsoft .NET Framework / IIS "NemesIIS" Compliance Audit (`CVE-2026-142748`)

Passive, strictly read-only version and header compliance audit plugin for **Microsoft .NET Framework** hosted on **Internet Information Services (IIS)** against **CVE-2026-142748** (*NemesIIS*).

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Remediation Baseline | Summary |
| :--- | :---: | :--- | :--- | :--- |
| **CVE-2026-142748** (*NemesIIS*) | **9.8 (Critical)** | Microsoft `.NET Framework` `3.5`, `4.6.2`, `4.7`, `4.7.1`, `4.7.2`, `4.8`, `4.8.1` hosted on IIS (`.NET Core` / `.NET 5+` **not** affected) | Microsoft December 2026 `.NET Framework` Security Updates (`>= 2026-12-08`) + full reboot | Pre-authentication code injection / RCE in the ASP.NET runtime compilation pipeline (`System.Web`). Actively exploited by self-propagating worms in December 2026 (`CERTFR-2026-ALE-020`). |

## Detection Methodology (Strictly Passive)

1. Evaluates supplied `.NET Framework` version and patch date (`--version`, `--patch-date`).
2. Inspects local inventory/configuration manifests (`--project-dir`: `dotnet-info.json`, `windows-updates.json`, `inventory.json`, `sbom.json`, `systeminfo.txt`, `hotfixes.txt`, `web.config`) in read-only mode (flags `<machineKey>` presence without printing secrets).
3. Performs a single non-intrusive HTTP/HTTPS `GET /` header check (`Server`, `X-Powered-By`, `X-AspNet-Version`). Because `X-AspNet-Version: 4.0.30319` cannot distinguish patched vs. unpatched builds, header-only detections report **`Inconclusive`** (`HIGH`) prompting host patch verification rather than raising false positives.

## Usage

```bash
python3 plugins/microsoft_nemesiis/microsoft_nemesiis_cve_2026_142748_audit.py --target https://iis.example.local
python3 plugins/microsoft_nemesiis/microsoft_nemesiis_cve_2026_142748_audit.py --target iis.example.local --version ".NET Framework 4.8.1" --patch-date 2026-11-12
python3 plugins/microsoft_nemesiis/microsoft_nemesiis_cve_2026_142748_audit.py --target iis.example.local --version ".NET Framework 4.8.1" --patch-date 2026-12-08
python3 plugins/microsoft_nemesiis/microsoft_nemesiis_cve_2026_142748_audit.py --target ./iis-inventory --project-dir ./iis-inventory
```

## Remediation

1. Apply the **Microsoft December 2026 `.NET Framework` security updates** (`2026-12-08`) via Windows Update / WSUS / Microsoft Update Catalog.
2. **Reboot** the Windows Server host so updated `System.Web.dll` binaries load into memory.
3. If the server was internet-facing prior to patching, inspect for unauthorized webshells, accounts, or anomalous `w3wp.exe` child processes.
4. **Rotate ASP.NET machine keys** to invalidate any potential persistence.
