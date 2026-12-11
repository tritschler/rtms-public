# Red Hat OpenShift (`openshift-apiserver` & OLM) — CVE-2026-140094 / CVE-2026-141373 Passive Version Audit

## Overview
Passive compliance plugin verifying whether a **Red Hat OpenShift Container Platform** cluster is affected by:
* **CVE-2026-140094** (`CVSS v3.1: 9.9 Critical`): Incomplete authorization checks in `openshift-apiserver` `TemplateInstance` instantiation (OpenShift 4 and 5).
* **CVE-2026-141373** (`CVSS v3.1: 9.9 Critical`): Inadequate path segment validation in Operator Lifecycle Manager (`catalog-operator`) resource references, risking privileged service account token disclosure (OpenShift 4).

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Remediation |
| :--- | :---: | :--- | :--- |
| Red Hat OpenShift Container Platform (`openshift-apiserver`) | `CVE-2026-140094` | OpenShift `4.x` (`< 4.21.0`) and `5.0.0` prior to Red Hat errata | Apply official Red Hat OpenShift RHSA errata |
| Red Hat OpenShift Container Platform 4 (`Operator Lifecycle Manager`) | `CVE-2026-141373` | OpenShift `4.x` (`< 4.21.0`) prior to Red Hat errata | Apply official Red Hat OpenShift 4 RHSA errata |

## Usage
```bash
python3 plugins/redhat_openshift/redhat_openshift_cve_2026_140094_audit.py --target https://api.ocp.example.local:6443 --version 4.16.12
```
