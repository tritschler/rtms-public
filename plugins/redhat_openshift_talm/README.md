# Red Hat OpenShift 4.16 TALM (`cluster-group-upgrades-operator`) Compliance Audit (`CVE-2026-155150`)

Passive, strictly read-only version and errata compliance audit plugin for **Red Hat OpenShift Container Platform 4.16** CNF vRAN extras `topology-aware-lifecycle-manager` (`cluster-group-upgrades-operator`).

## Covered Vulnerability (`RHSA-2026:119742`)

| CVE | CVSS v3.1 | Affected Product & Component | Advisory | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-155150** | **9.9 (Critical)** | Red Hat OpenShift Container Platform `4.16` (`topology-aware-lifecycle-manager` / `cluster-group-upgrades-operator`) | `RHSA-2026:119742` | Potential privilege escalation due to OLMv0 RBAC role aggregation in `topology-aware-lifecycle-manager`. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied OpenShift/TALM version or advisory marker (`--version`, e.g., `4.16.12` or `RHSA-2026:119742`).
2. Inspects local cluster/operator manifests (`--project-dir`: `clusterversion.json`, `csv.json`, `clusterserviceversion.yaml`, `inventory.json`, `sbom.json`, `rpm-qa.txt`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/version` and `/` on the OpenShift API endpoint without authenticating or modifying RBAC/OLM objects.

## Usage

```bash
python3 plugins/redhat_openshift_talm/redhat_openshift_talm_cve_2026_155150_audit.py --target https://api.ocp.example.local:6443
python3 plugins/redhat_openshift_talm/redhat_openshift_talm_cve_2026_155150_audit.py --target api.ocp.example.local --version 4.16.12
python3 plugins/redhat_openshift_talm/redhat_openshift_talm_cve_2026_155150_audit.py --target ./ocp-export --project-dir ./ocp-export
```

## Remediation

Apply **Red Hat Security Advisory [`RHSA-2026:119742`](https://access.redhat.com/errata/RHSA-2026:119742)** to update all `topology-aware-lifecycle-manager` (`cluster-group-upgrades-operator`) packages and container images on Red Hat OpenShift Container Platform `4.16`.
