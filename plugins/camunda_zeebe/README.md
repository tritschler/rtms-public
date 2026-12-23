# Camunda 8 Zeebe Cluster Transport Deserialization Audit (`CVE-2026-77229`)

Passive, strictly read-only version compliance audit plugin for **Camunda 8 / Zeebe** orchestration clusters.

## Covered Vulnerability (Fixed in `8.9.18` / `8.10.0`)

| CVE | CVSS v4.0 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-77229** | **9.2 (Critical)** | Camunda `8.9.0` – `8.9.17` (`< 8.9.18`), `8.10.0-alpha4` – `8.10.0-alpha5` | `8.9.18`, `8.10.0` | Insecure deserialization in Zeebe cluster transport (`Namespaces.BASIC` Kryo `JavaSerializer` for `Maps.immutableEntry`), bypassing registration allowlists on cluster gossip/Raft paths. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Camunda 8 version string (`--version`, e.g., `8.9.17` or `8.10.0-alpha5`).
2. Scans local project or deployment files (`--project-dir`: `pom.xml`, `build.gradle`, `application.yaml`, `docker-compose.yml`, `version.txt`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/actuator/info`, `/v2/status`, `/v2/topology`, `/login`, and `/` (default ports `8080`, `9600`) to extract passive Camunda/Zeebe version metadata.

## Usage

```bash
python3 plugins/camunda_zeebe/camunda_zeebe_cve_2026_77229_audit.py --target https://camunda.example.local:8080
python3 plugins/camunda_zeebe/camunda_zeebe_cve_2026_77229_audit.py --target camunda.example.local --version 8.9.17
python3 plugins/camunda_zeebe/camunda_zeebe_cve_2026_77229_audit.py --target /opt/camunda --project-dir /opt/camunda
```

## Remediation

1. Upgrade **Camunda 8** immediately to **`8.9.18`** or later (or **`8.10.0`** / **`8.10.0-alpha6`**+ for 8.10 alpha deployments).
2. Restrict access to Zeebe internal cluster transport, gossip, and Raft ports via network segmentation and firewalls.
