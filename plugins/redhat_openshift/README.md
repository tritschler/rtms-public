# Red Hat OpenShift (`openshift-apiserver`) — CVE-2026-140094 Passive Version Audit

## Overview
Passive compliance plugin verifying whether a **Red Hat OpenShift Container Platform** (`openshift-apiserver`) cluster is affected by **CVE-2026-140094** (CVSS 9.9, Critical), an incomplete authorization check in `TemplateInstance` instantiation affecting OpenShift 4 and 5.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Remediation |
| :--- | :--- | :--- | :--- |
| Red Hat OpenShift Container Platform (`openshift-apiserver`) | `CVE-2026-140094` | OpenShift `4.x` (`< 4.21.0`) and `5.0.0` prior to Red Hat errata | Apply official Red Hat OpenShift RHSA errata |

## Usage
```bash
python3 plugins/redhat_openshift/redhat_openshift_cve_2026_140094_audit.py --target https://api.ocp.example.local:6443 --version 4.16.12
```
