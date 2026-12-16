# Keycloak / Red Hat Build of Keycloak — IdP Broker Auth Bypass Audit (`CVE-2026-127227`)

## Overview
Passive, strictly read-only version compliance plugin for **Keycloak**, **Red Hat Build of Keycloak**, and **Red Hat Single Sign-On (RH-SSO)** covering **CVE-2026-127227** (`CVSS v3.1: 9.6 Critical`), an authentication bypass flaw in identity provider (IdP) brokering session tracking.

## Vulnerability Context
Keycloak is a widely deployed open-source identity and access management (IAM/SSO) server. Under **CVE-2026-127227**, insufficient tracking of the authenticated user within an IdP broker authentication session can permit authentication bypass on realms configured with Identity Provider brokering. Passive version compliance auditing allows security teams to prioritize patching of affected Keycloak / RH-SSO deployments.

## Affected & Patched Scope
| Product / Distribution | CVE | CVSS v3.1 | Affected Scope | Remediation Baseline |
| :--- | :---: | :---: | :--- | :--- |
| Red Hat Build of Keycloak / Keycloak | `CVE-2026-127227` | `9.6` | `26.4` (`< 26.5.0` prior to vendor errata) | `26.5.0+` or Red Hat RHSA errata (`--fixed-version`) |
| Red Hat Single Sign-On (RH-SSO) | `CVE-2026-127227` | `9.6` | `7.x` (`7.6` on RHEL 7/8/9) | Red Hat RHSA errata or migration to patched Keycloak |

## Passive Audit Methodology
This plugin performs strictly read-only HTTP/HTTPS `GET` checks against standard Keycloak public endpoints (`/admin/master/console/`, `/realms/master/.well-known/openid-configuration`, `/`) to read disclosed version markers or evaluates an inventory-supplied `--version` value. It never initiates login flows or interacts with IdP brokers.

## Usage
```bash
python3 plugins/keycloak_idp_broker/keycloak_idp_broker_cve_2026_127227_audit.py --target https://sso.example.local
python3 plugins/keycloak_idp_broker/keycloak_idp_broker_cve_2026_127227_audit.py --target https://sso.example.local --version 26.4.0
python3 plugins/keycloak_idp_broker/keycloak_idp_broker_cve_2026_127227_audit.py --target https://sso.example.local --version 26.4.5 --fixed-version 26.4.5
```
