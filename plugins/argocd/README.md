# Argo CD Repo-Server Symlink Traversal Compliance Audit (`CVE-2026-159562`)

Passive, strictly read-only version compliance audit plugin for **Argo CD** GitOps continuous delivery servers.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-159562** | **9.4 (Critical)** | Argo CD `1.8.0`–`3.4.18` (`< 3.4.19`), `3.5.0`–`3.5.12` (`< 3.5.13`), `3.6.0`–`3.6.6` (`< 3.6.7`) | `3.4.19`, `3.5.13`, `3.6.7` | The Argo CD `repo-server` (and `commit-server` when Source Hydrator is enabled) may follow committed symbolic links into a repository clone's `.git` directory because symlink validation did not reject links targeting `.git`. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Argo CD version string (`--version`, e.g., `3.5.12`).
2. Scans local Argo CD manifests or deployment files (`--project-dir`: `VERSION`, `Chart.yaml`, `values.yaml`, `install.yaml`, `docker-compose.yml`, `argocd-cmd-params-cm.yaml`, `go.mod`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/version`, `/`, and `/login` (default ports `443`, `8080`, `80`, `8443`) to extract Argo CD `Version` metadata.

## Usage

```bash
python3 plugins/argocd/argocd_cve_2026_159562_audit.py --target https://argocd.example.local
python3 plugins/argocd/argocd_cve_2026_159562_audit.py --target argocd.example.local --version 3.5.12
python3 plugins/argocd/argocd_cve_2026_159562_audit.py --target /opt/argocd --project-dir /opt/argocd
```

## Remediation

1. Upgrade **Argo CD** immediately to **`3.4.19`**, **`3.5.13`**, **`3.6.7`**, or later.
2. Audit tracked Git repositories and hydrated branches for unexpected symbolic links targeting `.git` directories.
