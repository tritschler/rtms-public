# RTMS Community Security Plugins & Fast-Response Auditors

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python Version](https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/Platform-RTMS_Suite-blue.svg)](https://3ts.ai)
[![Plugins](https://img.shields.io/badge/Plugins-297-brightgreen.svg)](CATALOG.md)
[![CVEs Covered](https://img.shields.io/badge/Critical_CVEs-737%2B-red.svg)](CATALOG.md)

Welcome to the official **RTMS Community Plugins** repository. This open-source hub currently provides **297 standalone security audit plugins** covering **737 critical CVEs** (`CVSS 9.0–10.0`), engineered for the **[RTMS Cybersecurity Suite](https://3ts.ai)** (Real-Time Monitoring & Security).

Each plugin is developed to provide rapid, reliable, and strictly non-destructive detection of critical emerging vulnerabilities (`CVSS >= 9.0`) across enterprise networks.

---

## 📚 Security Plugins Catalog (297 Plugins | 737 Critical CVEs)

> 💡 **Full Searchable Index:** Browse **[`CATALOG.md`](CATALOG.md)** for the single-page master table, or expand a domain below.

| Technology Domain | Modules | Representative Targets | Sub-Catalog / Reference |
|:---|:---:|:---|:---|
| **🛡️ Network, Firewalls & VPN Appliances** | `28` | WGDashboard (`CVE-2026-163768`), Ubiquiti UniFi OS (3 CVEs), TP-Link Omada Controller (`CVE-2026-126502`), DrayTek VigorAP DrayOS5 (2 CVEs), Cloudflare `1.1.1.1` DNS Readiness (`RTMS-DNS-CF-2027`), Linksys Velop LN1100 (7 CVEs), DrayTek Vigor2960 (4 CVEs), HPE Integrated Lights-Out iLO 5/6/7 (`CVE-2026-155706`), Cisco Secure Firewall ASA & FTD (`CVE-2026-131524`), FortiWeb, D-Link Routers (DI-8100 / R18 / R95 / DSL-2640B / DIR-X1860Z), D-Link DIR-629, D-Link R15, Tenda AC10U, TRENDnet TEW, SEPPmail, HPE ArubaOS, HPE Aruba AirWave, FortiMail, FortiAnalyzer, F5 BIG-IP, Citrix NetScaler, FortiOS, FortiManager, WatchGuard, SonicWall, Barracuda, Synology DSM / CMS / MailPlus (9 CVEs) | [View in `CATALOG.md`](CATALOG.md#-1-network-appliances-firewalls--vpn-gateways) |
| **🔑 Identity, IAM, SSO & PKI** | `25` | OAuth2 Proxy (`CVE-2026-162896`), `ITfoxtec.Identity.Saml2` (`CVE-2026-160694`), `xmlseclibs` (`CVE-2026-160417`), authentik (`CVE-2026-160087` / `CVE-2026-160086`), RSA Authentication Manager (`CVE-2026-103052`), MIT Kerberos 5 `krb5` (`CVE-2026-155441`), Keycloak IdP Broker (`CVE-2026-127227`), Better Auth & `@better-auth/electron` (2 CVEs), Mbed TLS, FortiAuthenticator, NSA PP-26-4956 PQC / CNSA 2.0 Readiness (TLS/X.509/SSH), OpenBao, Shibboleth SP / OpenSAML C++, Python `certifi`, ZITADEL, FreeIPA & 389 Directory Server, Mendix OIDC Provider, Direk Tech Smart Portal, Oracle Access Manager (OAM), Keycloak, OpenAM, IBM API Connect, Cyrus SASL, eMudhra Weak CA | [View in `CATALOG.md`](CATALOG.md#-2-identity-iam-sso--pki-infrastructure) |
| **⚙️ Web Servers, Runtimes, DevOps & Containers** | `97` | Kroki Server (`CVE-2026-162920`), LibreChat (`CVE-2026-162891`), ArangoDB (`CVE-2026-161268` / 5 CVEs), `sshpiper` (`CVE-2026-160651`), `MySqlConnector` (`CVE-2026-160212`), `jackc/pgx` (`CVE-2026-160082`), Argo CD (`CVE-2026-159562`), Dell System Update (`CVE-2026-128955`), Forgejo (`CVE-2026-159194`), Open WebUI (`CVE-2026-154786`), Milvus (`CVE-2026-158813`), Camunda 8 Zeebe Transport (`CVE-2026-77229`), Proxmox VE SDN (`CVE-2026-158251`), Grafana SQL Expressions (`CVE-2026-142621`), Webmin MiniServ PAM Auth (`CVE-2026-156569`), Sonatype Nexus Repository 3 Token Invalidation (`CVE-2026-154392`), Microsoft .NET Framework / IIS NemesIIS (`CVE-2026-142748`), Red Hat OpenShift 4.16 TALM (`CVE-2026-155150`), Canonical LXD Host Escape (9 CVEs), PHP Dec 2026 (5 CVEs), Apache Traffic Server (6 CVEs), PgBouncer (4 CVEs), Oracle Fusion Middleware CPU (11 CVEs), Oracle Database & ADBS CPU (3 CVEs), Atlassian MCP Server (`mcp-atlassian`, 2 CVEs), Apple macOS (Sequoia / Tahoe / Golden Gate, 2 CVEs), Apache CXF, Eclipse Mojarra, YurunHttp (2 CVEs), Incus (20 CVEs), Apache HTTP Server (`mod_http2`), NLnet Labs Unbound (2 CVEs), Froxlor (3 CVEs), Google Chrome & Headless Chromium (90 CVEs), SAP Cloud SDK for JS OpenAPI Generator, NebulaGraph, Memphis, BerriAI LiteLLM, RabbitMQ, Apache Camel, Spring Boot, Docker MCP Gateway, Django, Google Gemini CLI, Android 17 QPR2 (8 CVEs), ARTEX (3 CVEs), Red Hat OpenShift (2 CVEs), Linux Kernel (21 CVEs), Jupyter MCP Server, Vite & `vite-plus`, Umami, David-Crty Databasement, Google Cloud (GKE Fleet / Vertex AI / App Integration), Canonical LXD & pylxd, Coder, Pulp `pulp_python`, `llama.cpp`, Eclipse Ditto, Parse Server, HKUDS `nanobot`, LaraDashboard, Oracle Database, Azure DevOps Server, Eclipse Mosquitto, Xen Orchestra, ArangoDB, Camunda 8, Webmin, Wing FTP Server, Rclone, Jenkins, Mozilla Firefox & Thunderbird, FFmpeg, Cribl Stream, Fastify, SurrealDB, Apache Tomcat, PEM, PHP-FPM, NGINX, TeamCity (6 CVEs), MySQL, WebLogic, TomEE, AdminNeo, Arize Phoenix, FrankenPHP, Dokploy, GitLab, Red Hat Quay, Rancher, Nexus, pgAdmin 4 | [View in `CATALOG.md`](CATALOG.md#%EF%B8%8F-3-web-servers-runtimes-devops--containers) |
| **🏢 Enterprise Apps, ERP, ITSM & Healthcare** | `73` | NocoBase (`CVE-2026-163905`), Dolibarr ERP CRM LDAP (`CVE-2026-163740`), Craft CMS GraphQL (`CVE-2026-163604`), PaperCut NG/MF (`CVE-2026-160620` / `CVE-2026-160619`), Rapid7 Velociraptor (`CVE-2026-156984`), Pexip Infinity (`CVE-2026-138599`), OpenSign (`CVE-2026-160414`), facileManager (`CVE-2026-159443`), Quantum CatDV Server (`CVE-2026-156441`), Snipe-IT Auth Bypass & CSS Sanitizer (`CVE-2026-156125` / `CVE-2026-156144`), Mitel MiCollab & MiVB SVI (6 CVEs), Tenable Security Center & Nessus (4 CVEs), Oracle Hyperion / OBIEE / OPERA 5 CPU (3 CVEs), GLPI Server-Variable Auth (`CVE-2026-133468`), XWiki Platform & Pro Macros (4 CVEs), FusionPBX, Question2Answer, SolarWinds Web Help Desk (2 CVEs), Joomla! Extensions (VikAppointments / JoomGrabber / Dropfiles, 4 CVEs), PaperCut NG/MF & Print Deploy (3 CVEs), HCL Commerce, Microsoft Exchange Server, ONLYOFFICE Workspace (2 CVEs), SAP HANA & Web Dispatcher EPP (2 CVEs), SAP Commerce Cloud yForms, Snipe-IT (2 CVEs), dotCMS (8 CVEs), ManageEngine Applications Manager, ZKTeco BioTime Pro (2 CVEs), Zimbra Collaboration Suite (6 CVEs), Veeam B&R & Veeam ONE (8 CVEs), Dolibarr ERP CRM, Ghost CMS, Drupal Core, MONEO ERP, POSTAL 2, VMware ESXi, RealVNC Server, Mitel OpenScape 4000, Budibase, ToolJet, Frappe Framework, Twenty CRM, SiYuan, Adobe AEM, Adobe Campaign, Oracle EBS & APEX, TYPO3 CMS, mailcow, FleetDM, N-able N-central, NocoDB, SolarWinds Serv-U, Joomla!, MediaWiki, Poste.io, Splunk, VMware vCenter, OpenCTI, phpMyFAQ, SAP NetWeaver, SharePoint, OpenEMR, GLPI, ManageEngine, Ivanti EPM, OFBiz, Craft CMS, SOGo, Payara, FreeSWITCH, NoMachine | [View in `CATALOG.md`](CATALOG.md#-4-enterprise-apps-erp-itsm-groupware--healthcare) |
| **🌐 WordPress & WooCommerce Ecosystem** | `74` | Contest Gallery (`CVE-2026-160013`), TranslatePress (`CVE-2026-156503`), Bricksforge (`CVE-2026-147724`), Master Addons for Elementor, Gravity Forms RCE, RSVPMaker, VikAppointments, LocalFonts, WP Steam Auth, Front End Users, Zombify, LocateAndFilter, Infocob CRM Forms, WooCommerce Multilingual & Multicurrency, Quiz And Survey Master, Booknetic, Nik Voice Ticketing AI, WP Event Aggregator, ActivityPub, Listdom, Mobile App for WooCommerce, 3D Print Pricing Calculator, WP Remote Users Sync, WPMasterToolKit, MemberPress Discord Addon, Revertix, WebinarIgnition, Hello Clever Gateway, Media Library Assistant, Amelia, Ultimate Member, FunnelKit Automations, Simple Membership, WordPress File Upload, WP Job Portal, Sneeit Framework, WP Rocket, Simple Shopping Cart, Nexter Blocks Pro, miniOrange OTP Verification, Tribulant Newsletters, WP Duplicate, WP Photo Album Plus, Custom Block Builder, Auth Armor, Gravity Forms, Contact Form 7 & 27 more | 👉 **[`plugins/wordpress/README.md`](plugins/wordpress/README.md)** |
| **📊 Total Public Repository** | **`297`** | **737 Critical CVEs Covered (`CVSS 9.0–10.0`)** | **[Full Master Index (`CATALOG.md`)](CATALOG.md)** |

<details>
<summary><b>🛡️ 1. Network Appliances, Firewalls & VPN Gateways (Click to expand — 28 plugins)</b></summary>

<br>

| Plugin Name | Target CVE | Severity | Affected Systems | Plugin Directory |
|:---|:---:|:---:|:---|:---:|
| **WGDashboard Client Reset Token Brute-Force Audit** | **CVE-2026-163768** | `CRITICAL 9.3` | WGDashboard `4.3.0` to `< 4.3.5` | [`plugins/wgdashboard/`](plugins/wgdashboard/) |
| **Ubiquiti UniFi OS Security Compliance Audit** | **CVE-2026-162355** / **CVE-2026-162356** / **CVE-2026-162357** | `CRITICAL 9.6` | UniFi OS `< 6.1.13`, UniFi OS Server `< 6.0.27`, Express 7 `< 5.2.18` (3 CVEs) | [`plugins/unifi_os/`](plugins/unifi_os/) |
| **TP-Link Omada Controller RCE Compliance Audit** | **CVE-2026-126502** | `CRITICAL 9.3` | Omada Software `< 6.4.0.53` (Linux) / `< 6.3.0.111` (Win), OC220/OC300/OC400 | [`plugins/omada_controller/`](plugins/omada_controller/) |
| **DrayTek VigorAP (DrayOS5) Firmware Compliance Audit** | **CVE-2026-89014** / **CVE-2026-89015** | `CRITICAL 9.3` | DrayTek VigorAP 805 / 905 / 962C (DrayOS5 `< 5.1.2`) (2 CVEs) | [`plugins/draytek_vigorap/`](plugins/draytek_vigorap/) |
| **Cloudflare `1.1.1.1` DNS Dependency & Readiness Audit** | **RTMS-DNS-CF-2027** | `MEDIUM` | LAN/IoT `.pcap` captures & `resolv.conf` (`1.1.1.1` / `1.0.0.1` IPv4/IPv6, DNS `53` / DoT `853` / DoH `443`) | [`plugins/cloudflare_dns_readiness/`](plugins/cloudflare_dns_readiness/) |
| **Linksys Velop LN1100 Firmware Multi-CVE Compliance Audit** | **CVE-2026-156256** / **CVE-2026-156255** / **CVE-2026-156254** / **CVE-2026-156241** / **CVE-2026-156240** | `CRITICAL 10.0` | Linksys Velop LN1100 `<= 1.0.9.216616` (`1.0.1.213146`, `1.0.8.216033`, `1.0.9.216616`) (7 CVEs) | [`plugins/linksys_velop_ln1100/`](plugins/linksys_velop_ln1100/) |
| **DrayTek Vigor2960 Firmware Command Injection Compliance Audit** | **CVE-2026-155969** / **CVE-2026-155968** / **CVE-2026-155967** / **CVE-2026-155966** | `CRITICAL 9.4` | DrayTek Vigor2960 `<= 1.5.1.6` (`< 1.5.1.7`) (4 CVEs) | [`plugins/draytek_vigor2960/`](plugins/draytek_vigor2960/) |
| **HPE Integrated Lights-Out (iLO 5 / iLO 6 / iLO 7) IPMI-over-LAN Audit** | **CVE-2026-155706** | `CRITICAL 9.2` | HPE iLO 5 `1.35`–`3.22` (`< 3.23`), iLO 6 `1.10`–`1.79` (`< 1.80`), iLO 7 `1.19.00`–`1.25.02` (`< 1.27`) | [`plugins/hpe_ilo/`](plugins/hpe_ilo/) |
| **Cisco Secure Firewall ASA & FTD VPN Web Server Compliance Audit** | **CVE-2026-131524** | `CRITICAL 10.0` | Cisco ASA `9.16.x`–`9.24.x` (`<= 9.24.1.155`) & Cisco FTD `7.0.x`–`7.7.x`, `10.0.0` | [`plugins/cisco_asa_ftd/`](plugins/cisco_asa_ftd/) |
| **Fortinet FortiWeb Path Traversal & Auth Bypass Compliance Audit** | **CVE-2026-142383** | `CRITICAL 9.8` | FortiWeb `7.2.12`, `7.4.10`–`7.4.12`, `7.6.5`–`7.6.9`, `8.0.2`–`8.0.5` | [`plugins/fortiweb/`](plugins/fortiweb/) |
| **D-Link Multi-Model Routers (DI-8100 / R18 / R95 / DSL-2640B / DIR-X1860Z) Firmware Compliance Audit** | **CVE-2026-138391** / **CVE-2026-138366** / **CVE-2026-138355** | `CRITICAL 10.0` | D-Link DI-8100 `<= 16.07.26A1`, R18 `<= 1.20.B01`, R95 `<= 1.04B04Beta`, DSL-2640B `<= 3.0.6.0.41`, DIR-X1860Z `<= 1.0.7.260821.161908` (14 CVEs) | [`plugins/dlink_routers/`](plugins/dlink_routers/) |
| **D-Link DIR-629 DHCP Server Firmware Compliance Audit** | **CVE-2026-138199** | `CRITICAL 9.4` | D-Link DIR-629 `<= 1.03.B01` (`1.03.B01 CN`) | [`plugins/dlink_dir629/`](plugins/dlink_dir629/) |
| **D-Link R15 Upload Handler Firmware Compliance Audit** | **CVE-2026-138165** | `CRITICAL 9.3` | D-Link R15 `<= 1.22` | [`plugins/dlink_r15/`](plugins/dlink_r15/) |
| **Tenda AC10U Web UI & ATE Service Firmware Compliance Audit** | **CVE-2026-138091** / **CVE-2026-138090** / **CVE-2026-138082** | `CRITICAL 9.3` | Tenda AC10U `<= 15.03.06.48` (3 CVEs) | [`plugins/tenda_ac10u/`](plugins/tenda_ac10u/) |
| **TRENDnet TEW-751DR & TEW-733GR UPnP Firmware Compliance Audit** | **CVE-2026-138005** / **CVE-2026-138004** / **CVE-2026-138003** | `CRITICAL 9.3` | TRENDnet TEW-751DR & TEW-733GR `<= 1.03B01` (3 CVEs) | [`plugins/trendnet_tew/`](plugins/trendnet_tew/) |
| **SEPPmail Secure E-Mail Gateway Pre-Auth SSTI & GINA Audit** | **CVE-2026-130637** / **CVE-2026-124843** | `CRITICAL 9.3` | SEPPmail Secure E-Mail Gateway `< 15.1.2` (3 CVEs) | [`plugins/seppmail/`](plugins/seppmail/) |
| **HPE ArubaOS Wireless Controller & Gateway RCE Audit** | **CVE-2026-95787** | `CRITICAL 10.0` | HPE ArubaOS `10.4.0.0`–`10.4.1.13`, `10.7.0.0`–`10.7.2.6`, `10.8.0.0`–`10.8.1.1` | [`plugins/hpe_arubaos/`](plugins/hpe_arubaos/) |
| **Fortinet FortiMail Heap Overflow RCE Compliance Audit** | **CVE-2026-126263** | `CRITICAL 9.8` | FortiMail `7.4.0`–`7.4.6`, `7.6.0`–`7.6.4`, `8.0.0`–`8.0.1` | [`plugins/fortimail/`](plugins/fortimail/) |
| **Fortinet FortiAnalyzer Authorization Bypass Audit** | **CVE-2026-126229** | `CRITICAL 9.1` | FortiAnalyzer `7.2.0`–`7.2.12`, `7.4.0`–`7.4.11`, `7.6.0`–`7.6.7`, `8.0.0`–`8.0.1` | [`plugins/fortianalyzer/`](plugins/fortianalyzer/) |
| **HPE Aruba AirWave Management Platform Compliance Audit** | **CVE-2026-133973** / **CVE-2026-133971** | `CRITICAL 9.8` | HPE Networking Management Software (AirWave) `8.3.0.0`–`8.3.0.7` (`< 8.3.0.8`) (3 CVEs) | [`plugins/hpe_airwave/`](plugins/hpe_airwave/) |
| **F5 BIG-IP TMOS & APM Version Compliance Audit** | **CVE-2026-123637** | `CRITICAL 9.3` | F5 BIG-IP `17.1.x < 17.1.3.6`, `17.5.x < 17.5.1.10`, `21.1.x < 21.1.0.2` (7 CVEs) | [`plugins/f5_bigip/`](plugins/f5_bigip/) |
| **Citrix NetScaler Console & ADC Gateway Audit** | **CVE-2026-120869** / **CVE-2026-120864** | `CRITICAL 9.5` | NetScaler ADC/Gateway `< 14.1-73.57`, `< 13.1-64.39` | [`plugins/citrix_netscaler/`](plugins/citrix_netscaler/) |
| **Fortinet FortiOS Version Compliance Audit** | **CVE-2026-126259** | `CRITICAL 9.8` | FortiOS `7.0.0`–`7.0.19`, `7.2.0`–`7.2.13`, `7.4.0`–`7.4.12`, `7.6.0`–`7.6.7`, `8.0.0`–`8.0.1` | [`plugins/fortios/`](plugins/fortios/) |
| **Fortinet FortiManager Version Compliance Audit** | **CVE-2026-126261** | `CRITICAL 9.8` | FortiManager `7.2.0`–`7.2.8`, `7.4.0`–`7.4.5`, `7.6.0`–`7.6.7`, `8.0.0` | [`plugins/fortimanager/`](plugins/fortimanager/) |
| **WatchGuard Fireware OS & SonicWall SMA1000 Audit** | **CVE-2026-93866** | `CRITICAL 10.0` | Fireware OS `< 12.11.9` / `< 2026.2.1`, SonicWall SMA1000 `< 12.4.3-03312` | [`plugins/watchguard_fireware/`](plugins/watchguard_fireware/) |
| **SonicWall GMS Internal File Read Audit** | **CVE-2026-109593** | `CRITICAL 9.1` | SonicWall Global Management System `<= 9.5.2` | [`plugins/sonicwall_gms/`](plugins/sonicwall_gms/) |
| **Barracuda Email Security Gateway Auth Bypass Audit** | **CVE-2026-116606** | `CRITICAL 9.3` | Barracuda Email Security Gateway `< 9.4.0.030` | [`plugins/barracuda_esg/`](plugins/barracuda_esg/) |
| **Synology DSM, CMS & MailPlus Server Multi-CVE Audit** | **CVE-2026-13136** / **CVE-2026-18919** / **CVE-2026-120382** / **CVE-2026-76954** | `CRITICAL 10.0` | Synology DSM `< 7.1.1-42962-10`–`7.4.1-90080-2`, CMS `< 3.2.1-1259`, MailPlus `< 4.0.1-21663`/`31663` (9 CVEs) | [`plugins/synology_dsm/`](plugins/synology_dsm/) |

</details>

<details>
<summary><b>🔑 2. Identity, IAM, SSO & PKI Infrastructure (Click to expand — 25 plugins)</b></summary>

<br>

| Plugin Name | Target CVE | Severity | Affected Systems | Plugin Directory |
|:---|:---:|:---:|:---|:---:|
| **OAuth2 Proxy Skip-Auth Path Normalization Audit** | **CVE-2026-162896** | `CRITICAL 9.3` | OAuth2 Proxy `7.5.1` to `< 7.15.5` | [`plugins/oauth2_proxy/`](plugins/oauth2_proxy/) |
| **ITfoxtec.Identity.Saml2 Signature Verification Audit** | **CVE-2026-160694** | `CRITICAL 9.1` | `ITfoxtec.Identity.Saml2` (`MvcCore` / `Mvc`) `< 4.23.1` | [`plugins/itfoxtec_identity_saml2/`](plugins/itfoxtec_identity_saml2/) |
| **xmlseclibs XML Signature Verification Audit** | **CVE-2026-160417** | `CRITICAL 9.1` | `robrichards/xmlseclibs` `< 3.2.1`, `4.0.0`–`< 5.0.3` | [`plugins/xmlseclibs/`](plugins/xmlseclibs/) |
| **authentik OAuth2 JWT & Proxy Outpost Auth Bypass Audit** | **CVE-2026-160087** / **CVE-2026-160086** | `CRITICAL 9.4` | authentik `< 2026.5.9`, `2026.8.0`–`2026.8.6` (`< 2026.8.7`) (2 CVEs) | [`plugins/authentik/`](plugins/authentik/) |
| **RSA Authentication Manager CT-KIP RCE Compliance Audit** | **CVE-2026-103052** | `CRITICAL 9.8` | RSA Authentication Manager `< 8.7 SP2 P8`, `8.8 < 8.8 P5`, `8.9 < 8.9 P4` | [`plugins/rsa_auth_manager/`](plugins/rsa_auth_manager/) |
| **MIT Kerberos 5 (`krb5` / `kadmind`) Password-Change Compliance Audit** | **CVE-2026-155441** | `CRITICAL 9.9` | MIT krb5 `1.22.4` (`< 1.22.5`) | [`plugins/mit_krb5/`](plugins/mit_krb5/) |
| **Keycloak / Red Hat Build of Keycloak IdP Broker Auth Bypass Audit** | **CVE-2026-127227** | `CRITICAL 9.6` | Keycloak / Red Hat Build of Keycloak `26.4` (`< 26.5.0`), RH-SSO `7.x` (`7.6`) | [`plugins/keycloak_idp_broker/`](plugins/keycloak_idp_broker/) |
| **Better Auth & `@better-auth/electron` Auth Bypass Compliance Audit** | **CVE-2026-150674** / **CVE-2026-150675** | `CRITICAL 9.1` | `better-auth` `1.3.7`–`< 1.7.16` & `1.8.0-beta.0`–`< 1.8.0-beta.5`; `@better-auth/electron` `1.5.0-beta.12`–`< 1.7.16` & `1.8.0-beta.0`–`< 1.8.0-beta.5` (2 CVEs) | [`plugins/better_auth/`](plugins/better_auth/) |
| **Mbed TLS X.509 BasicConstraints Compliance Audit** | **CVE-2026-10728** | `CRITICAL 9.1` | Mbed TLS `<= 3.6.6`, `4.0.0`–`4.1.0` | [`plugins/mbed_tls/`](plugins/mbed_tls/) |
| **Fortinet FortiAuthenticator Password Recovery Compliance Audit** | **CVE-2026-149138** | `CRITICAL 9.1` | FortiAuthenticator `6.6.0`–`6.6.11`, `8.0.0`–`8.0.4` | [`plugins/fortiauthenticator/`](plugins/fortiauthenticator/) |
| **NSA PP-26-4956 Post-Quantum Cryptography (CNSA 2.0 / 1.0) Readiness Audit** | **NSA-PP-26-4956** | `HIGH` | TLS 1.3/1.2/1.1/1.0, X.509 Chains, SSH KEXINIT (CNSA 2.0 / RFC 10024 / CNSA 1.0) | [`plugins/nsa_pqc_cnsa_readiness/`](plugins/nsa_pqc_cnsa_readiness/) |
| **OpenBao Inline Auth & Workflow Operation Validation Audit** | **CVE-2026-104088** | `CRITICAL 9.2` | OpenBao `< 2.6.2` | [`plugins/openbao/`](plugins/openbao/) |
| **Shibboleth Service Provider / OpenSAML C++ SAML Validation Audit** | **CVE-2026-145755** | `CRITICAL 9.1` | OpenSAML C++ `< 3.3.2` / Shibboleth SP `< 3.6.1` (Windows) | [`plugins/shibboleth_sp/`](plugins/shibboleth_sp/) |
| **Python `certifi` Revoked emSign Root CA Store Audit** | **CVE-2026-144304** | `CRITICAL 9.1` | Python `certifi` `2019.03.09` to `< 2026.10.18` | [`plugins/python_certifi/`](plugins/python_certifi/) |
| **ZITADEL IAM Login V2 Auth & OIDC/SAML Session Audit** | **CVE-2026-140409** / **CVE-2026-140412** | `CRITICAL 9.1` | ZITADEL `4.0.0` to `< 4.20.3` (2 CVEs) | [`plugins/zitadel/`](plugins/zitadel/) |
| **FreeIPA & 389 Directory Server Multi-CVE Compliance Audit** | **CVE-2026-108122** / **CVE-2026-115422** / **CVE-2026-90958** / **CVE-2026-107934** | `CRITICAL 9.8` | FreeIPA `< 4.13.0` (RHEL 6–10), 389 Directory Server `< 3.2.0`, RHDS 11–13 (4 CVEs) | [`plugins/freeipa_389ds/`](plugins/freeipa_389ds/) |
| **Mendix OIDC Provider JWT Integrity Validation Bypass Audit** | **CVE-2026-124981** | `CRITICAL 9.4` | Mendix OIDC Provider `< V4.3.0` (Mendix 9), `< V6.0.0` (Mendix 10/11) | [`plugins/mendix_oidc/`](plugins/mendix_oidc/) |
| **Direk Tech Smart Portal AD Domain Admins Authorization Audit** | **CVE-2026-137706** | `CRITICAL 9.4` | Direk Tech Smart Portal `< 2026.12.0` | [`plugins/direk_smart_portal/`](plugins/direk_smart_portal/) |
| **Oracle Access Manager (OAM) SSO Engine Compliance Audit** | **CVE-2026-91510** | `CRITICAL 10.0` | Oracle Access Manager `12.2.1.4.0`, `14.1.2.1.0` | [`plugins/oracle_access_manager/`](plugins/oracle_access_manager/) |
| **OpenAM Live Session Token & Auth Bypass Audit** | **CVE-2026-123551** | `CRITICAL 10.0` | OpenAM `< 16.1.4` (`14.0.0`–`16.1.3`) | [`plugins/openam/`](plugins/openam/) |
| **Keycloak SAML HTTP-Redirect Signature Audit** | **CVE-2026-117691** | `CRITICAL 9.1` | Keycloak / RH-SSO `< 26.2.0` | [`plugins/keycloak/`](plugins/keycloak/) |
| **Keycloak Client Management JS Policy RCE Audit** | **CVE-2026-120984** | `CRITICAL 9.1` | Keycloak / RH-SSO `< 26.2.5` | [`plugins/keycloak_client_mgmt/`](plugins/keycloak_client_mgmt/) |
| **IBM API Connect Auth Bypass & RCE Audit** | **CVE-2026-17301** / **CVE-2026-17410** | `CRITICAL 9.9` | IBM API Connect `10.0.8.0`–`10.0.8.12`, `12.1.0.0`–`12.1.1.2` | [`plugins/ibm_api_connect/`](plugins/ibm_api_connect/) |
| **eMudhra Weak Intermediate CA Audit** | **CVE-2026-91403** | `CRITICAL 9.1` | WebPKI, Java JSSE, TLS endpoints | [`plugins/emudhra_weak_ca/`](plugins/emudhra_weak_ca/) |
| **Cyrus SASL SRP Authentication Bypass Audit** | **CVE-2026-129483** | `CRITICAL 9.3` | Cyrus SASL (`libsasl2`) `<= 2.1.28` | [`plugins/cyrus_sasl/`](plugins/cyrus_sasl/) |

</details>

<details>
<summary><b>⚙️ 3. Web Servers, Runtimes, DevOps & Containers (Click to expand — 97 plugins)</b></summary>

<br>

| Plugin Name | Target CVE | Severity | Affected Systems | Plugin Directory |
|:---|:---:|:---:|:---|:---:|
| **Kroki Server TikZ Rendering RCE Compliance Audit** | **CVE-2026-162920** | `CRITICAL 9.8` | Kroki Server `< 0.37.1` | [`plugins/kroki/`](plugins/kroki/) |
| **LibreChat OAuth/OpenID Email Verification Auth Bypass Audit** | **CVE-2026-162891** | `CRITICAL 9.3` | LibreChat `< 0.9.0` | [`plugins/librechat/`](plugins/librechat/) |
| **ArangoDB Foxx, Tasks & JWT Security Compliance Audit** | **CVE-2026-161268** / **CVE-2026-161281** / **CVE-2026-161273** / **CVE-2026-161262** / **CVE-2026-161269** | `CRITICAL 9.9` | ArangoDB `< 3.12.12` (incl. EOL `3.10`/`3.11`) (5 CVEs) | [`plugins/arangodb_foxx_tasks_jwt/`](plugins/arangodb_foxx_tasks_jwt/) |
| **sshpiper Authentication Bypass Audit** | **CVE-2026-160651** | `CRITICAL 10.0` | `sshpiper` `< 1.6.4` (`kubernetes` / `yaml` plugins) | [`plugins/sshpiper/`](plugins/sshpiper/) |
| **MySqlConnector TLS Certificate Validation Audit** | **CVE-2026-160212** | `CRITICAL 9.1` | `MySqlConnector` `2.4.0`–`< 3.1.0` | [`plugins/mysqlconnector/`](plugins/mysqlconnector/) |
| **`jackc/pgx` PostgreSQL Driver TLS Validation Audit** | **CVE-2026-160082** | `CRITICAL 9.1` | `jackc/pgx` `5.0.0`–`5.13.x` (`< 5.14.0`) | [`plugins/pgx/`](plugins/pgx/) |
| **Argo CD Repo-Server Symlink Traversal Compliance Audit** | **CVE-2026-159562** | `CRITICAL 9.4` | Argo CD `1.8.0`–`3.4.18`, `3.5.0`–`3.5.12`, `3.6.0`–`3.6.6` (`< 3.4.19` / `< 3.5.13` / `< 3.6.7`) | [`plugins/argocd/`](plugins/argocd/) |
| **Dell System Update Stack-Based Buffer Overflow Audit** | **CVE-2026-128955** | `CRITICAL 9.8` | Dell System Update `< 2.3.0.2` | [`plugins/dell_system_update/`](plugins/dell_system_update/) |
| **Forgejo Pull Request Base-Ref Workflow Execution Audit** | **CVE-2026-159194** | `CRITICAL 9.9` | Forgejo `< 15.0.15`, `16.x`, `17.x < 17.0.5` | [`plugins/forgejo/`](plugins/forgejo/) |
| **Open WebUI Terminal Preview Proxy Path Normalization Audit** | **CVE-2026-154786** | `CRITICAL 9.6` | Open WebUI `0.13.0`–`0.13.4` (`< 0.13.5`) | [`plugins/open_webui/`](plugins/open_webui/) |
| **Milvus Management Config Alteration Auth Audit** | **CVE-2026-158813** | `CRITICAL 9.3` | Milvus `2.6.16`–`2.6.24` (`< 2.6.25`), `3.0.0`–`3.0.2` (`< 3.0.3`) | [`plugins/milvus/`](plugins/milvus/) |
| **Camunda 8 Zeebe Cluster Transport Deserialization Audit** | **CVE-2026-77229** | `CRITICAL 9.2` | Camunda `8.9.0`–`8.9.17` (`< 8.9.18`), `8.10.0-alpha4`–`8.10.0-alpha5` | [`plugins/camunda_zeebe/`](plugins/camunda_zeebe/) |
| **Proxmox VE SDN `libpve-network-api-perl` Command Injection Audit** | **CVE-2026-158251** | `CRITICAL 9.4` | Proxmox VE `libpve-network-api-perl < 1.6.16` | [`plugins/proxmox_ve/`](plugins/proxmox_ve/) |
| **Grafana SQL Expressions Memory Corruption RCE Audit** | **CVE-2026-142621** | `CRITICAL 9.2` | Grafana `12.0.0`–`12.4.17`, `13.0.x < 13.0.16`, `13.1.x < 13.1.13`, `13.2.x < 13.2.9`, `13.3.x < 13.3.4`, `13.4.0` | [`plugins/grafana/`](plugins/grafana/) |
| **Webmin MiniServ PAM Conversation Auth Bypass Audit** | **CVE-2026-156569** | `CRITICAL 9.3` | Webmin `<= 2.680` (`< 2.681`) | [`plugins/webmin_pam_auth/`](plugins/webmin_pam_auth/) |
| **Sonatype Nexus Repository 3 Token Invalidation Audit** | **CVE-2026-154392** | `CRITICAL 9.1` | Sonatype Nexus Repository 3 `3.0.0`–`3.98.x` (`< 3.99.0`) | [`plugins/nexus_repository_token_invalidation/`](plugins/nexus_repository_token_invalidation/) |
| **Microsoft .NET Framework / IIS "NemesIIS" RCE Compliance Audit** | **CVE-2026-142748** | `CRITICAL 9.8` | Microsoft `.NET Framework` `3.5`, `4.6.2`–`4.8.1` on IIS (Dec 2026 Security Update) | [`plugins/microsoft_nemesiis/`](plugins/microsoft_nemesiis/) |
| **Red Hat OpenShift 4.16 TALM (`cluster-group-upgrades-operator`) Audit** | **CVE-2026-155150** | `CRITICAL 9.9` | Red Hat OpenShift Container Platform `4.16` CNF vRAN extras TALM (`RHSA-2026:119742`) | [`plugins/redhat_openshift_talm/`](plugins/redhat_openshift_talm/) |
| **Canonical LXD 9-CVE Host Escape & Isolation Bypass Compliance Audit** | **CVE-2026-153047** / **CVE-2026-153056** / **CVE-2026-153034** / **CVE-2026-127164** / **CVE-2026-153054** | `CRITICAL 9.9` | Canonical LXD `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` (9 CVEs) | [`plugins/canonical_lxd_host_escape/`](plugins/canonical_lxd_host_escape/) |
| **Apache Traffic Server Multi-CVE Request Smuggling & Memory Safety Audit** | **CVE-2026-150536** / **CVE-2026-150531** / **CVE-2026-150537** / **CVE-2026-150549** / **CVE-2026-150532** / **CVE-2026-150523** | `CRITICAL 9.2` | Apache Traffic Server `9.0.0`–`9.2.16` (`< 9.2.17`), `10.0.0`–`10.1.5` & `10.2.0`–`10.2.1` (`< 10.2.2`) (6 CVEs) | [`plugins/apache_traffic_server/`](plugins/apache_traffic_server/) |
| **PHP December 2026 Multi-CVE (`apache2handler` / JIT / `mysqlnd`) Compliance Audit** | **CVE-2026-151070** / **CVE-2026-150630** / **CVE-2026-151113** / **CVE-2026-150691** / **CVE-2026-128988** | `CRITICAL 9.3` | PHP `< 8.2.37`, `< 8.3.38`, `< 8.4.29`, `< 8.5.14`, `< 8.6.1` (5 CVEs) | [`plugins/php_core/`](plugins/php_core/) |
| **PgBouncer Multi-CVE Pooling & Auth Compliance Audit** | **CVE-2026-145683** / **CVE-2026-145680** / **CVE-2026-145679** / **CVE-2026-145678** | `CRITICAL 9.9` | PgBouncer `< 1.26.2` (`1.6.0`–`1.26.1` / `1.25.0`–`1.26.1`) (4 CVEs) | [`plugins/pgbouncer/`](plugins/pgbouncer/) |
| **Oracle Fusion Middleware 11-CVE Critical CPU Compliance Audit** | **CVE-2026-127470** / **CVE-2026-127468** / **CVE-2026-127463** / **CVE-2026-127438** / **CVE-2026-127430** | `CRITICAL 9.9` | Oracle Forms, OID, MFT, BPM Suite & SDP `12.2.1.4.0`/`12.2.1.19.0`, `14.1.2.0.0`/`14.1.2.1.0` (11 CVEs) | [`plugins/oracle_fusion_middleware/`](plugins/oracle_fusion_middleware/) |
| **Oracle Database Server & ADBS Critical CPU Compliance Audit** | **CVE-2026-127507** / **CVE-2026-127506** / **CVE-2026-127505** | `CRITICAL 9.9` | Oracle Database `19.3`–`19.33`, `21.3`–`21.24`, `23.4.0`–`23.26.4` & ADBS `26.9.4.1`–`26.9.4.2` (3 CVEs) | [`plugins/oracle_database_cpu/`](plugins/oracle_database_cpu/) |
| **Atlassian MCP Server (`mcp-atlassian`) Auth Bypass & SSRF Audit** | **CVE-2026-152979** / **CVE-2026-152952** | `CRITICAL 10.0` | `mcp-atlassian` `0.22.0`–`< 0.23.1` & `< 0.24.1` (2 CVEs) | [`plugins/mcp_atlassian/`](plugins/mcp_atlassian/) |
| **Apple macOS Sequoia, Tahoe & Golden Gate Critical Compliance Audit** | **CVE-2026-145393** / **CVE-2026-132473** | `CRITICAL 9.8` | Apple macOS Sequoia `< 15.8.4`, Tahoe `< 26.7.4`, Golden Gate `< 27.3` (2 CVEs) | [`plugins/apple_macos/`](plugins/apple_macos/) |
| **Apache CXF JMS Transport Deserialization Compliance Audit** | **CVE-2026-135912** | `CRITICAL 9.8` | Apache CXF `< 3.6.14`, `4.0.0`–`< 4.1.10`, `4.2.0`–`< 4.2.5` | [`plugins/apache_cxf/`](plugins/apache_cxf/) |
| **Eclipse Mojarra Facelets `c:set` Double EL Evaluation Audit** | **CVE-2026-147453** | `CRITICAL 9.2` | Eclipse Mojarra `2.3.3.102`–`4.0.31`, `4.1.0`–`4.1.22`, `5.0.0-M1`–`5.0.0-M14` | [`plugins/eclipse_mojarra/`](plugins/eclipse_mojarra/) |
| **YurunHttp TLS Certificate Validation Multi-CVE Audit** | **CVE-2026-151181** / **CVE-2026-151184** | `CRITICAL 9.1` | YurunHttp (`yurunsoft/yurun-http`) `< 5.2.0` (`< 5.1.1` Swoole HTTP/2) (2 CVEs) | [`plugins/yurunhttp/`](plugins/yurunhttp/) |
| **Incus Daemon 20-CVE Critical Compliance Audit** | **CVE-2026-150314** / **CVE-2026-150315** / **CVE-2026-150683** / **CVE-2026-150684** | `CRITICAL 9.4` | Incus `< 7.7.0` & `6.0.0`–`< 6.0.8` LTS (20 CVEs) | [`plugins/incus/`](plugins/incus/) |
| **Apache HTTP Server (`mod_http2`) Race Condition Compliance Audit** | **CVE-2026-137827** | `CRITICAL 9.8` | Apache HTTP Server `2.4.17` through `2.4.71` (`< 2.4.72`) | [`plugins/apache_httpd/`](plugins/apache_httpd/) |
| **NLnet Labs Unbound DNS-over-QUIC (DoQ) Multi-CVE Compliance Audit** | **CVE-2026-133569** / **CVE-2026-133557** | `CRITICAL 9.3` | NLnet Labs Unbound `1.22.0` through `1.26.2` (`< 1.26.3`, DoQ) (2 CVEs) | [`plugins/unbound/`](plugins/unbound/) |
| **Froxlor Server Management Panel Multi-CVE Compliance Audit** | **CVE-2026-147650** / **CVE-2026-147652** / **CVE-2026-147653** | `CRITICAL 9.4` | Froxlor `2.0.24` to `< 2.3.17` (3 CVEs) | [`plugins/froxlor/`](plugins/froxlor/) |
| **SAP Cloud SDK for JavaScript OpenAPI Generator Code Injection Audit** | **CVE-2026-120166** | `CRITICAL 9.6` | `@sap-cloud-sdk/openapi-generator` `>= 1.41.0, < 4.9.2` | [`plugins/sap_cloud_sdk_js/`](plugins/sap_cloud_sdk_js/) |
| **Memphis Broker Default Root Credential Compliance Audit** | **CVE-2026-145825** | `CRITICAL 9.3` | Memphis `<= 1.4.4` | [`plugins/memphis/`](plugins/memphis/) |
| **NebulaGraph MetaService Authentication Compliance Audit** | **CVE-2026-145810** | `CRITICAL 9.3` | NebulaGraph `<= 3.8.0` | [`plugins/nebulagraph/`](plugins/nebulagraph/) |
| **BerriAI LiteLLM Proxy File Read Compliance Audit** | **CVE-2026-145672** | `CRITICAL 10.0` | BerriAI LiteLLM `< 1.103.10`, `1.104.x < 1.104.8`, `1.105.x < 1.105.6`, `1.106.x < 1.106.5` | [`plugins/litellm/`](plugins/litellm/) |
| **RabbitMQ Management OIDC Token Proxy Auth Audit** | **CVE-2026-144233** | `CRITICAL 9.1` | RabbitMQ `rabbitmq-server` `4.2.9–<4.2.13`, `4.3.3–<4.3.8`, `4.4.0` | [`plugins/rabbitmq/`](plugins/rabbitmq/) |
| **Apache Camel (`camel-netty-http`) Auth Compliance Audit** | **CVE-2026-115689** | `CRITICAL 9.1` | Apache Camel `4.0.0–<4.18.6`, `4.19.0–<4.22.3`, `4.23.0–<4.24.0` | [`plugins/apache_camel/`](plugins/apache_camel/) |
| **Spring Boot Actuator & Request Matcher Compliance Audit** | **CVE-2026-59411** / **CVE-2026-59414** | `CRITICAL 9.1` | Spring Boot `< 2.7.36`, `3.0–3.4 < 3.4.19`, `3.5 < 3.5.18`, `4.0 < 4.0.9.1/4.0.10`, `4.1 < 4.1.2.1/4.1.3` (2 CVEs) | [`plugins/spring_boot/`](plugins/spring_boot/) |
| **Docker MCP Gateway Auth & Dynamic Tool Authorization Audit** | **CVE-2026-76092** / **CVE-2026-76099** | `CRITICAL 9.2` | Docker MCP Gateway `0.9.3` to `< 0.43.1` (2 CVEs) | [`plugins/mcp_gateway/`](plugins/mcp_gateway/) |
| **Django ORM Lookup SQL Injection Compliance Audit** | **CVE-2026-132092** | `CRITICAL 9.3` | Django `5.2 < 5.2.20`, `6.0 < 6.0.11`, `6.1 < 6.1.4` (and EOL `< 5.2.0`) | [`plugins/django/`](plugins/django/) |
| **Google Gemini CLI & `run-gemini-cli` GitHub Action Workflow Audit** | **CVE-2026-85259** | `CRITICAL 10.0` | Google Gemini CLI & `run-gemini-cli` GitHub Action `< 2026-05-12` | [`plugins/google_gemini_cli/`](plugins/google_gemini_cli/) |
| **Android 17 QPR2 8-CVE Security Patch Level Compliance Audit** | **CVE-2026-58983** / **CVE-2026-58982** / **CVE-2026-49929** / **CVE-2026-59024** | `CRITICAL 9.8` | Android `17-qpr2` / Security Patch Level `< 2026-12-05` (8 CVEs) | [`plugins/android/`](plugins/android/) |
| **ARTEX Auth Rate-Limiting, First-Run Setup & IP Pinning Audit** | **CVE-2026-145659** / **CVE-2026-140365** / **CVE-2026-140422** | `CRITICAL 9.3` | ARTEX `0.4.0` to `< 0.5.1` & `0.6.0` to `< 0.7.0` (3 CVEs) | [`plugins/artex/`](plugins/artex/) |
| **Red Hat OpenShift (`openshift-apiserver` & OLM) Multi-CVE Compliance Audit** | **CVE-2026-140094** / **CVE-2026-141373** | `CRITICAL 9.9` | Red Hat OpenShift Container Platform `4.x` (`< 4.21.0`) & `5.0.0` (2 CVEs) | [`plugins/redhat_openshift/`](plugins/redhat_openshift/) |
| **Linux Kernel 21-CVE Critical Compliance Audit** | **CVE-2026-143754** / **CVE-2026-143551** / **CVE-2026-143522** / **CVE-2026-139768** | `CRITICAL 9.8` | Linux Kernel `< 6.12.121`, `< 6.18.67`, `< 7.3.8` across net/decapsulation, RDMA/srpt, bcm4908_enet, tcp/ktls, xprtrdma, ptp/kvm, dlm, blk-mq, rnbd-srv, nvme/nvmet, ceph, rds, nilfs2, netfilter (21 CVEs) | [`plugins/linux_kernel/`](plugins/linux_kernel/) |
| **Jupyter MCP Server Management Middleware Compliance Audit** | **CVE-2026-137189** | `CRITICAL 9.3` | Datalayer Jupyter MCP Server `< 2.1.3` | [`plugins/jupyter_mcp_server/`](plugins/jupyter_mcp_server/) |
| **Vite & `vite-plus` Dev Server Virtual Module Escaping Audit** | **CVE-2026-140097** | `CRITICAL 9.1` | Vite `4.0.0`–`< 6.4.6`, `7.0.0`–`< 7.3.8`, `8.0.0`–`< 8.1.7`, `8.2.0`–`< 8.2.5`, `8.3.0`–`< 8.3.7` & `vite-plus < 1.5.1` | [`plugins/vite/`](plugins/vite/) |
| **Umami Reports API Filter SQL Injection Compliance Audit** | **CVE-2026-138445** | `CRITICAL 9.4` | Umami `<= 3.5.0` | [`plugins/umami/`](plugins/umami/) |
| **David-Crty Databasement Toast Template Neutralization Compliance Audit** | **CVE-2026-138223** | `CRITICAL 10.0` | David-Crty Databasement `<= 1.7.12` (`< 1.7.13`) | [`plugins/databasement/`](plugins/databasement/) |
| **Google Cloud Managed Services Revision Compliance Audit** | **CVE-2026-106169** / **CVE-2026-85258** / **CVE-2026-110739** | `CRITICAL 9.4` | GCP Application Integration `< 2026-09-22`, Vertex AI `< 2026-04-13`, GKE Fleet `< 2026-09-25` (3 CVEs) | [`plugins/gcp_managed_services/`](plugins/gcp_managed_services/) |
| **Canonical LXD OIDC Auth Bypass & pylxd TLS Validation Audit** | **CVE-2026-135384** / **CVE-2026-127163** | `CRITICAL 9.2` | Canonical LXD `< 5.0.12`, `< 5.21.10`, `< 6.10.2` & `pylxd < 2.4.3` (2 CVEs) | [`plugins/canonical_lxd/`](plugins/canonical_lxd/) |
| **Coder AWS IAM Database Password Disclosure Audit** | **CVE-2026-137547** | `CRITICAL 9.2` | Coder `< 2.29.27`, `< 2.34.19`, `< 2.37.11`, `< 2.38.7`, `< 2.39.1` | [`plugins/coder/`](plugins/coder/) |
| **Pulp `pulp_python` Pull-Through Caching SSRF Audit** | **CVE-2026-126984** | `CRITICAL 10.0` | `pulp_python` `3.6 < 3.11.10`, `3.12 < 3.12.11`, `3.13 < 3.13.9`, `3.14 < 3.19.8`, `3.20 < 3.27.10`, `3.28 < 3.36.7`, `3.37 < 3.38.2` | [`plugins/pulp_python/`](plugins/pulp_python/) |
| **`llama.cpp` ggml RPC Server Heap Out-of-Bounds Write Audit** | **CVE-2026-137567** | `CRITICAL 9.3` | `llama.cpp` `b11450` to `< b12658` | [`plugins/llama_cpp/`](plugins/llama_cpp/) |
| **Eclipse Ditto Mozilla Rhino Sandbox Escape Audit** | **CVE-2026-135203** | `CRITICAL 9.4` | Eclipse Ditto `0.3.0-M1`–`3.8.15` (`< 3.8.16`), `3.9.0`–`3.9.9` (`< 3.9.10`) | [`plugins/eclipse_ditto/`](plugins/eclipse_ditto/) |
| **Parse Server Google Play Games Auth Bypass Audit** | **CVE-2026-137465** | `CRITICAL 9.1` | Parse Server `3.10.0`–`< 8.6.123`, `9.0.0`–`< 9.11.1-alpha.4` | [`plugins/parse_server/`](plugins/parse_server/) |
| **HKUDS `nanobot` TLS Certificate Validation Bypass Audit** | **CVE-2026-137463** | `CRITICAL 9.1` | HKUDS `nanobot` `0.1.4` to `< 0.4.1` | [`plugins/hkuds_nanobot/`](plugins/hkuds_nanobot/) |
| **LaraDashboard Module Namespace Path Traversal Audit** | **CVE-2026-137544** | `CRITICAL 9.4` | LaraDashboard `< 1.5.0` | [`plugins/laradashboard/`](plugins/laradashboard/) |
| **Oracle Database Server (DBMS_AQ / AQAdm) Compliance Audit** | **CVE-2026-114848** | `CRITICAL 9.9` | Oracle Database `19.3`–`19.33`, `21.3`–`21.24`, `23.4.0`–`23.26.3` | [`plugins/oracle_database/`](plugins/oracle_database/) |
| **Microsoft Azure DevOps Server 2025 RCE Compliance Audit** | **CVE-2026-109467** | `CRITICAL 9.9` | Azure DevOps Server 2025 `< Patch 9` | [`plugins/azure_devops_server/`](plugins/azure_devops_server/) |
| **Eclipse Mosquitto MQTT Broker Auth Bypass & RCE Audit** | **CVE-2026-110486** | `CRITICAL 9.8` | Eclipse Mosquitto `2.1.0`–`2.1.2` (`< 2.1.3`) | [`plugins/eclipse_mosquitto/`](plugins/eclipse_mosquitto/) |
| **Xen Orchestra & xo-server API Command Injection Audit** | **CVE-2026-133469** | `CRITICAL 9.8` | Xen Orchestra `< 6.9.2`, `6.10.0` & `xo-server` `< 5.211.2`, `5.213.0` | [`plugins/xen_orchestra/`](plugins/xen_orchestra/) |
| **ArangoDB Foxx Microservice Sandbox Escape Audit** | **CVE-2026-126755** | `CRITICAL 9.3` | ArangoDB `< 3.12.11` | [`plugins/arangodb/`](plugins/arangodb/) |
| **Camunda 8 Persistent Web Session Deserialization Audit** | **CVE-2026-77230** | `CRITICAL 9.2` | Camunda `8.8 < 8.8.47`, `8.9 < 8.9.29`, `8.10 < 8.10.10`, `8.11.0-alpha1` | [`plugins/camunda/`](plugins/camunda/) |
| **Webmin Insecure Default Admin Provisioning Audit** | **CVE-2026-134639** | `CRITICAL 9.2` | Webmin `<= 2.670` (`< 2.671`) | [`plugins/webmin/`](plugins/webmin/) |
| **Wing FTP Server Predictable Admin Session Token Audit** | **CVE-2026-135171** | `CRITICAL 9.2` | Wing FTP Server `< 8.2.8` (`<= 8.2.7`) | [`plugins/wing_ftp_server/`](plugins/wing_ftp_server/) |
| **Rclone `serve sftp --auth-proxy` Auth Bypass Audit** | **CVE-2026-134352** | `CRITICAL 9.2` | Rclone `1.51.0`–`1.75.x` (`< 1.76.0`) | [`plugins/rclone/`](plugins/rclone/) |
| **Jenkins Script Security Plugin Sandbox Bypass Audit** | **CVE-2026-136835** | `CRITICAL 9.9` | Jenkins Script Security Plugin (`script-security`) `<= 1436.v1082791135e4` | [`plugins/jenkins/`](plugins/jenkins/) |
| **Mozilla Firefox, Firefox ESR & Thunderbird Sandbox Audit** | **CVE-2026-135597** | `CRITICAL 9.6` | Firefox / Thunderbird `< 161.0`, ESR `< 153.8`, ESR `< 115.46` (18 CVEs) | [`plugins/mozilla_firefox/`](plugins/mozilla_firefox/) |
| **FFmpeg libavfilter Heap Out-of-Bounds Compliance Audit** | **CVE-2026-135736** / **CVE-2026-135743** | `CRITICAL 9.2` | FFmpeg `4.3` / `4.4` to `< 9.1` | [`plugins/ffmpeg/`](plugins/ffmpeg/) |
| **Cribl Stream REST Collector Pagination Compliance Audit** | **CVE-2026-115899** | `CRITICAL 9.3` | Cribl Stream `<= 4.20.4` (`< 4.20.5`) | [`plugins/cribl_stream/`](plugins/cribl_stream/) |
| **Fastify Middleware (`@fastify/express` & `@fastify/middie`) Audit** | **CVE-2026-135279** / **CVE-2026-133120** | `CRITICAL 9.1` | `@fastify/express < 4.0.14`, `@fastify/middie <= 9.3.7` (6 CVEs) | [`plugins/fastify/`](plugins/fastify/) |
| **SurrealDB Embedded JS Capability Bypass Audit** | **CVE-2026-134292** | `CRITICAL 9.3` | SurrealDB `>= 1.0.0, < 4.0.0` | [`plugins/surrealdb/`](plugins/surrealdb/) |
| **Apache Tomcat Multi-CVE Version Compliance Audit** | **CVE-2026-133325** | `CRITICAL 9.8` | Apache Tomcat `< 11.0.30`, `< 10.1.63`, `< 9.0.125`, EOL `<= 8.5.100` (4 CVEs) | [`plugins/apache_tomcat/`](plugins/apache_tomcat/) |
| **Postgres Enterprise Manager (PEM) Multi-CVE Audit** | **CVE-2026-132660** | `CRITICAL 9.4` | EDB Postgres Enterprise Manager (PEM) `< 10.6.1` (3 CVEs) | [`plugins/postgres_enterprise_manager/`](plugins/postgres_enterprise_manager/) |
| **PHP & PHP-FPM Multi-CVE Version Compliance Audit** | **CVE-2026-129289** | `CRITICAL 9.2` | PHP / PHP-FPM `8.2 < 8.2.36`, `8.3 < 8.3.37`, `8.4 < 8.4.28`, `8.5 < 8.5.13` (7 CVEs) | [`plugins/php_fpm/`](plugins/php_fpm/) |
| **NGINX Open Source & NGINX Plus Version Compliance Audit** | **CVE-2026-121810** | `CRITICAL 9.2` | NGINX Open Source `< 1.30.7`, `1.31.0`–`1.31.8` (`< 1.31.9`) & NGINX Plus (5 CVEs) | [`plugins/nginx/`](plugins/nginx/) |
| **JetBrains TeamCity Version Compliance Audit** | **CVE-2026-136858** / **CVE-2026-132234** / **CVE-2026-132891** | `CRITICAL 9.9` | JetBrains TeamCity `< 2026.1.7`, `2026.2.x < 2026.2.3`, `< 2026.3` (6 CVEs) | [`plugins/jetbrains_teamcity/`](plugins/jetbrains_teamcity/) |
| **Oracle MySQL Server & Cluster Compliance Audit** | **CVE-2026-114952** | `CRITICAL 9.1` | MySQL Server `8.4.0`–`8.4.13`, `9.7.0`–`9.7.4`, `26.10` & Cluster `8.0.0`–`8.0.50` | [`plugins/mysql/`](plugins/mysql/) |
| **Oracle WebLogic Server Version Compliance Audit** | **CVE-2026-91569** | `CRITICAL 10.0` | Oracle WebLogic Server `12.2.1.4.0`, `14.1.1.0.0`, `14.1.2.0.0`, `15.1.1.0.0` (7 CVEs) | [`plugins/oracle_weblogic/`](plugins/oracle_weblogic/) |
| **Apache TomEE & OpenEJB Version Compliance Audit** | **CVE-2026-87756** | `CRITICAL 9.8` | Apache TomEE / OpenEJB `< 10.3.0`, `11.0.0-M1` (9 CVEs) | [`plugins/apache_tomee/`](plugins/apache_tomee/) |
| **AdminNeo Database Manager Compliance Audit** | **CVE-2026-130366** / **CVE-2026-130380** | `CRITICAL 9.2` | AdminNeo `< 5.9.1` | [`plugins/adminneo/`](plugins/adminneo/) |
| **Arize AI Phoenix Version Compliance Audit** | **CVE-2026-53998** | `CRITICAL 10.0` | Arize AI Phoenix `>= 13.0.0, < 15.7.0` | [`plugins/arize_phoenix/`](plugins/arize_phoenix/) |
| **FrankenPHP Application Server Compliance Audit** | **CVE-2026-128014** / **CVE-2026-128023** | `CRITICAL 9.3` | FrankenPHP `< 1.13.2` (`< 1.13.0`, `< 1.1.11`) | [`plugins/frankenphp/`](plugins/frankenphp/) |
| **Dokploy PaaS Version Compliance Audit** | **CVE-2026-129433** | `CRITICAL 9.4` | Dokploy `< 0.31.1` (`<= 0.31.0`) | [`plugins/dokploy/`](plugins/dokploy/) |
| **PHP Core Stale Global State RCE Audit (PHP2Shell)** | **CVE-2026-109619** | `CRITICAL 9.2` | PHP 5.4 to 8.5.11, FastCGI, PAN-OS | [`plugins/php2shell/`](plugins/php2shell/) |
| **GitLab CE/EE Version Compliance Audit** | **CVE-2026-110264** | `CRITICAL 10.0` | GitLab CE/EE `< 19.2.6`, `< 19.3.4`, `< 19.4.2` | [`plugins/gitlab/`](plugins/gitlab/) |
| **Red Hat Quay Version Compliance Audit** | **CVE-2026-110697** | `CRITICAL 9.9` | Red Hat Quay `3.12`–`3.18` (`< 3.12.11` to `< 3.18.2`) | [`plugins/redhat_quay/`](plugins/redhat_quay/) |
| **SUSE Rancher Manager Meta-Proxy & Fleet Audit** | **CVE-2026-88811** | `CRITICAL 9.1` | SUSE Rancher `2.13`–`2.15` (`< 2.13.12`/`2.14.8`/`2.15.4`) | [`plugins/rancher/`](plugins/rancher/) |
| **Sonatype Nexus Repository 3 SAML/OIDC Bypass Audit** | **CVE-2026-113373** | `CRITICAL 9.1` | Sonatype Nexus Repository 3 `3.86.0`–`3.97.1` (`< 3.98.0`) | [`plugins/nexus_repository/`](plugins/nexus_repository/) |
| **pgAdmin 4 psql \copy RCE & Lockout Bypass Audit** | **CVE-2026-116241** | `CRITICAL 9.4` | pgAdmin 4 Server Mode `< 9.19` | [`plugins/pgadmin4/`](plugins/pgadmin4/) |
| **Redpanda Connect Version Compliance Audit** | **CVE-2026-123270** | `CRITICAL 9.8` | Redpanda Connect `4.39`–`4.110` (`< 4.111.0`) | [`plugins/redpanda_connect/`](plugins/redpanda_connect/) |
| **imgproxy ICO Loader Version Compliance Audit** | **CVE-2026-123614** | `CRITICAL 9.3` | imgproxy `4.0.0`–`4.0.15` (`< 4.0.16`) | [`plugins/imgproxy/`](plugins/imgproxy/) |
| **vsftpd FTPS Data Channel Hijacking Audit** | **CVE-2026-119568** | `CRITICAL 9.1` | vsftpd `<= 3.0.5` (Ubuntu, Debian, RHEL) | [`plugins/vsftpd/`](plugins/vsftpd/) |
| **Google Chrome & Headless Chromium Sandbox Audit** | **CVE-2026-148058** / **CVE-2026-141830** / **CVE-2026-134401** / **CVE-2026-126885** | `CRITICAL 9.6` | Google Chrome / Headless Chromium `< 159.0.8154.58` & `< 158.0.8127.107` (90 CVEs) | [`plugins/google_chrome/`](plugins/google_chrome/) |

</details>

<details>
<summary><b>🏢 4. Enterprise Apps, ERP, ITSM, Groupware & Healthcare (Click to expand — 73 plugins)</b></summary>

<br>

| Plugin Name | Target CVE | Severity | Affected Systems | Plugin Directory |
|:---|:---:|:---:|:---|:---:|
| **NocoBase Repository Collection Authorization Bypass Audit** | **CVE-2026-163905** | `CRITICAL 9.3` | NocoBase `< 2.2.59` | [`plugins/nocobase/`](plugins/nocobase/) |
| **Dolibarr ERP CRM LDAP Authentication Bypass Audit** | **CVE-2026-163740** | `CRITICAL 9.3` | Dolibarr ERP CRM `8.0.0` through `24.0.4` (`< 24.0.5`) | [`plugins/dolibarr_ldap_auth/`](plugins/dolibarr_ldap_auth/) |
| **Craft CMS GraphQL RelationArgumentHandler Audit** | **CVE-2026-163604** | `CRITICAL 9.3` | Craft CMS `5.0.0`–`< 5.12.9` & `6.0.0-beta.1`–`< 6.0.0-beta.7` | [`plugins/craft_cms_graphql/`](plugins/craft_cms_graphql/) |
| **PaperCut NG/MF Auth Normalization & Deserialization Audit** | **CVE-2026-160620** / **CVE-2026-160619** | `CRITICAL 9.2` | PaperCut NG/MF `< 25.0.15`, `26.0.0`–`< 26.0.8` (2 CVEs) | [`plugins/papercut_ngmf_auth_deser/`](plugins/papercut_ngmf_auth_deser/) |
| **Rapid7 Velociraptor Debug Log Ring XSS Compliance Audit** | **CVE-2026-156984** | `CRITICAL 9.6` | Rapid7 Velociraptor `< 0.77.6` | [`plugins/velociraptor/`](plugins/velociraptor/) |
| **Pexip Infinity RCE Compliance Audit** | **CVE-2026-138599** | `CRITICAL 9.8` | Pexip Infinity `< 41.2` and `42.0` | [`plugins/pexip_infinity/`](plugins/pexip_infinity/) |
| **OpenSign Authentication Bypass Audit** | **CVE-2026-160414** | `CRITICAL 9.3` | OpenSign `<= 3.3.3` (`< 3.3.4`) | [`plugins/opensign/`](plugins/opensign/) |
| **facileManager Client Registration SQL Injection Audit** | **CVE-2026-159443** | `CRITICAL 10.0` | facileManager `< 6.0.11` | [`plugins/facilemanager/`](plugins/facilemanager/) |
| **Quantum CatDV Server Account Creation Restriction Audit** | **CVE-2026-156441** | `CRITICAL 9.1` | Quantum CatDV Server `< 10.8.1` | [`plugins/quantum_catdv/`](plugins/quantum_catdv/) |
| **Snipe-IT Remote-User Auth Bypass & CSS Sanitizer Compliance Audit** | **CVE-2026-156125** / **CVE-2026-156144** | `CRITICAL 9.3` | Grokability Snipe-IT `< 8.8.1` (2 CVEs) | [`plugins/snipe_it_auth_bypass/`](plugins/snipe_it_auth_bypass/) |
| **Mitel MiCollab & MiVB SVI Multi-CVE Critical Compliance Audit** | **CVE-2026-155120** / **CVE-2026-155121** / **CVE-2026-146868** / **CVE-2026-155119** / **CVE-2026-146888** | `CRITICAL 10.0` | Mitel MiCollab `<= 10.3.0.18` (`< 10.3.0.105` / `10.3 HF1`) & MiVB SVI `< R2.1.0.9-6` (6 CVEs) | [`plugins/mitel_micollab/`](plugins/mitel_micollab/) |
| **Tenable Security Center & Nessus Multi-CVE Critical Compliance Audit** | **CVE-2026-131888** / **CVE-2026-131889** / **CVE-2026-131897** / **CVE-2026-103947** | `CRITICAL 9.9` | Tenable Security Center `< 6.10.0` & Tenable Nessus `< 10.12.5` (4 CVEs) | [`plugins/tenable_sc_nessus/`](plugins/tenable_sc_nessus/) |
| **Oracle Hyperion, OBIEE & Hospitality OPERA 5 CPU Compliance Audit** | **CVE-2026-127583** / **CVE-2026-127566** / **CVE-2026-127581** | `CRITICAL 9.9` | Hyperion `11.2.26`, OBIEE `8.2.0.0.0`/`12.2.1.4.0`/`26.01.0.0.0`, OPERA 5 `5.6.27.0`–`5.6.27.9` & `5.6.28.0`–`5.6.28.3` (3 CVEs) | [`plugins/oracle_analytics_enterprise/`](plugins/oracle_analytics_enterprise/) |
| **GLPI Server-Variable Authentication Bypass Compliance Audit** | **CVE-2026-133468** | `CRITICAL 9.2` | GLPI `0.71`–`< 11.0.12` & `12.0.0` | [`plugins/glpi_server_var_auth/`](plugins/glpi_server_var_auth/) |
| **FusionPBX Inbound Fax Hook OS Command Injection Audit** | **CVE-2026-151154** | `CRITICAL 9.3` | FusionPBX `<= 5.6.5` | [`plugins/fusionpbx/`](plugins/fusionpbx/) |
| **Question2Answer Password Recovery Compliance Audit** | **CVE-2026-151064** | `CRITICAL 9.1` | Question2Answer `<= 1.8.8` | [`plugins/question2answer/`](plugins/question2answer/) |
| **SolarWinds Web Help Desk RCE Compliance Audit** | **CVE-2026-28333** / **CVE-2026-28334** | `CRITICAL 9.9` | SolarWinds Web Help Desk `<= 2026.2.1` (2 CVEs) | [`plugins/solarwinds_web_help_desk/`](plugins/solarwinds_web_help_desk/) |
| **XWiki Platform & Pro Macros Multi-CVE RCE Compliance Audit** | **CVE-2026-149710** / **CVE-2026-152679** / **CVE-2026-152762** / **CVE-2026-151668** | `CRITICAL 9.3` | XWiki Platform `< 16.10.18`, `< 17.10.10`, `< 18.4.1`, `< 18.5.0RC1` & Pro Macros `1.31.0`–`< 1.31.3` (4 CVEs) | [`plugins/xwiki/`](plugins/xwiki/) |
| **Joomla! Extensions (VikAppointments / JoomGrabber / Dropfiles) Multi-CVE Audit** | **CVE-2026-141957** / **CVE-2026-141960** / **CVE-2026-136772** / **CVE-2026-141215** | `CRITICAL 9.5` | VikAppointments `1.0.0`–`1.7.11`, JoomGrabber `1.0.0`–`6.1.7`, Dropfiles `1.0.0`–`6.5.15` (4 CVEs) | [`plugins/joomla_extensions/`](plugins/joomla_extensions/) |
| **PaperCut NG/MF & Print Deploy Multi-CVE Compliance Audit** | **CVE-2026-94182** / **CVE-2026-85099** / **CVE-2026-6894** | `CRITICAL 9.3` | PaperCut NG/MF `< 25.0.14`, `26.0.0`–`< 26.0.7` & Print Deploy `< 1.10.4437` / Client `< 3104` (3 CVEs) | [`plugins/papercut_ngmf/`](plugins/papercut_ngmf/) |
| **HCL Commerce Critical Security Compliance Audit** | **CVE-2026-140900** | `CRITICAL 9.8` | HCL Commerce `8.0.0.0` through `8.0.4.30` | [`plugins/hcl_commerce/`](plugins/hcl_commerce/) |
| **SAP Commerce Cloud yForms External Access Configuration Audit** | **CVE-2026-120171** | `CRITICAL 10.0` | SAP Commerce Cloud `COM_CLOUD 2211-JDK21` | [`plugins/sap_commerce_cloud/`](plugins/sap_commerce_cloud/) |
| **SAP HANA & Web Dispatcher EPP Memory Corruption Audit** | **CVE-2026-120172** / **CVE-2026-120161** | `CRITICAL 9.1` | SAP HANA `HDB 2.00`, Web Dispatcher `7.22_EXT`/`7.53`/`7.54`/`7.77`/`7.93`, CONTSERV, XSA (2 CVEs) | [`plugins/sap_hana/`](plugins/sap_hana/) |
| **ONLYOFFICE Workspace Auth Token & ViewState Integrity Audit** | **CVE-2026-142118** / **CVE-2026-142119** | `CRITICAL 9.8` | ONLYOFFICE Workspace `<= 12.8.0` (2 CVEs) | [`plugins/onlyoffice_workspace/`](plugins/onlyoffice_workspace/) |
| **Microsoft Exchange Server XSS & Spoofing Compliance Audit** | **CVE-2026-145693** | `CRITICAL 9.3` | Exchange Server 2016 (`CU1–CU23`), 2019 (`CU1–CU15`), SE `<= 15.02.2562.057` | [`plugins/microsoft_exchange/`](plugins/microsoft_exchange/) |
| **Snipe-IT Stored XSS & Custom CSS Injection Audit** | **CVE-2026-145620** / **CVE-2026-145627** | `CRITICAL 9.3` | Snipe-IT `< 8.8.0` (`8.7.0`–`< 8.8.0` for CVE-2026-145627) (2 CVEs) | [`plugins/snipe_it/`](plugins/snipe_it/) |
| **dotCMS 8-CVE Critical Compliance Audit** | **CVE-2026-126099** / **CVE-2026-115523** / **CVE-2026-126106** | `CRITICAL 9.4` | dotCMS `< 26.11.09-01` & `25.07.10 LTS < v28` (8 CVEs) | [`plugins/dotcms/`](plugins/dotcms/) |
| **ZohoCorp ManageEngine Applications Manager Management Socket RCE Audit** | **CVE-2026-121827** | `CRITICAL 9.8` | ManageEngine Applications Manager `<= 182800` (`< 182801`) | [`plugins/manageengine_appmanager/`](plugins/manageengine_appmanager/) |
| **ZKTeco BioTime Pro Command Injection & Crypto Key Audit** | **CVE-2026-118323** / **CVE-2026-118325** | `CRITICAL 9.3` | ZKTeco BioTime Pro `< 2.0.2` (2 CVEs) | [`plugins/zkteco_biotime_pro/`](plugins/zkteco_biotime_pro/) |
| **Zimbra Collaboration Suite (ZCS) Multi-CVE Audit** | **CVE-2026-93646** / **CVE-2026-93648** / **CVE-2026-137837** | `CRITICAL 9.8` | Zimbra Collaboration Suite `10.1.0` through `10.1.21` (OnlyOffice JWT `10.1.16–10.1.20`) (6 CVEs) | [`plugins/zimbra/`](plugins/zimbra/) |
| **Veeam Backup & Replication & Veeam ONE Multi-CVE Audit** | **CVE-2026-108144** / **CVE-2026-87904** / **CVE-2026-107668** | `CRITICAL 9.5` | Veeam B&R `12 < 12.3.2.4934`, `13.0 < 13.1.2` & Veeam ONE `13.0 < 13.1.0.7940` (8 CVEs) | [`plugins/veeam/`](plugins/veeam/) |
| **Dolibarr ERP CRM WebDAV Auth & Path Traversal Audit** | **CVE-2026-142691** | `CRITICAL 9.2` | Dolibarr ERP CRM `8.0.0` through `24.0.4` (`< 24.0.5`) | [`plugins/dolibarr/`](plugins/dolibarr/) |
| **Ghost CMS Brute-Force Protection Bypass Compliance Audit** | **CVE-2026-140406** | `CRITICAL 9.2` | Ghost `1.0.0-alpha.8` to `< 6.76.0` | [`plugins/ghost/`](plugins/ghost/) |
| **Drupal Core Access Control & Forceful Browsing Audit** | **CVE-2026-136716** / **CVE-2026-132165** | `CRITICAL 9.8` | Drupal Core `<= 10.6.23`, `11.0.0`–`11.3.23`, `11.4.0`–`11.4.14` (2 CVEs) | [`plugins/drupal/`](plugins/drupal/) |
| **MONEO ERP WebSocket JSON-RPC Session Bypass Audit** | **CVE-2026-59103** | `CRITICAL 9.3` | MONEO ERP `< 2026.11.28` | [`plugins/moneo_erp/`](plugins/moneo_erp/) |
| **POSTAL 2 Workshop Mod Sandbox Escape Build Audit** | **CVE-2026-138154** | `CRITICAL 9.3` | POSTAL 2 `< build 26810491` | [`plugins/postal2/`](plugins/postal2/) |
| **VMware ESX / ESXi I/O Filter & XHCI USB Controller Audit** | **CVE-2026-123910** / **CVE-2026-123911** | `CRITICAL 9.8` | VMware ESXi `9.1 < 9.1.2.0`, `9.0 < 9.0.2.0200`, `8.0 < 8.0 U3m`, VCF `5.x < 5.2.5` (3 CVEs) | [`plugins/vmware_esxi/`](plugins/vmware_esxi/) |
| **RealVNC Server Unauthenticated UDP RCE Compliance Audit** | **CVE-2026-137738** | `CRITICAL 9.8` | RealVNC Server `6.4.0`–`7.19.0` (`< 7.19.1`) | [`plugins/realvnc_server/`](plugins/realvnc_server/) |
| **Mitel OpenScape 4000 & Manager Command Injection & Auth Audit** | **CVE-2026-137721** / **CVE-2026-137724** | `CRITICAL 10.0` | Mitel OpenScape 4000 & Manager `V10 <= R1.68`, `V11 R0.22`–`R2.11` (3 CVEs) | [`plugins/mitel_openscape/`](plugins/mitel_openscape/) |
| **Budibase Server Prototype Pollution & OIDC/SSO Auth Bypass Audit** | **CVE-2026-137498** / **CVE-2026-137499** | `CRITICAL 9.9` | Budibase `3.39.18`–`< 4.0.0` (2 CVEs) | [`plugins/budibase/`](plugins/budibase/) |
| **ToolJet OAuth SSO & Release Workflow Compliance Audit** | **CVE-2026-137536** / **CVE-2026-137964** | `CRITICAL 9.3` | ToolJet `< 3.21.96-LTS` (`< 3.21.94-beta`) (2 CVEs) | [`plugins/tooljet/`](plugins/tooljet/) |
| **Frappe Framework Document.update() Authorization Audit** | **CVE-2026-137550** | `CRITICAL 9.3` | Frappe Framework `< 15.122.0`, `16.x < 16.50.0` | [`plugins/frappe/`](plugins/frappe/) |
| **Twenty CRM Multi-Workspace Invitation Auth Bypass Audit** | **CVE-2026-137584** | `CRITICAL 9.1` | Twenty CRM `<= 2.63.0` (`< 2.63.1`) | [`plugins/twenty_crm/`](plugins/twenty_crm/) |
| **SiYuan WebDAV Error Rendering XSS Compliance Audit** | **CVE-2026-137471** | `CRITICAL 9.0` | SiYuan `< 3.8.10` | [`plugins/siyuan/`](plugins/siyuan/) |
| **Adobe Experience Manager (AEM) Forms & Core RCE Audit** | **CVE-2026-132877** / **CVE-2026-123266** | `CRITICAL 9.9` | Adobe Experience Manager `6.5 <= 6.5.26.0` (2 CVEs) | [`plugins/adobe_aem/`](plugins/adobe_aem/) |
| **Adobe Campaign Classic Multi-CVE RCE & SQLi Audit** | **CVE-2026-125675** / **CVE-2026-123987** | `CRITICAL 9.9` | Adobe Campaign Classic `<= 7.4.4 build 9403`, `7.4.5 <= build 9420` (11 CVEs) | [`plugins/adobe_campaign/`](plugins/adobe_campaign/) |
| **Oracle E-Business Suite & Oracle APEX Multi-CVE Audit** | **CVE-2026-114925** / **CVE-2026-114863** | `CRITICAL 9.8` | Oracle EBS `12.2.3`–`12.2.15`, Oracle APEX `<= 24.1.22`, `<= 24.2.21`, `<= 26.1.5`, `26.2.0` (6 CVEs) | [`plugins/oracle_ebs_apex/`](plugins/oracle_ebs_apex/) |
| **TYPO3 CMS Core Authentication & Deserialization Audit** | **CVE-2026-119623** | `CRITICAL 9.4` | TYPO3 CMS `< 10.4.63`, `< 11.5.57`, `< 12.4.52`, `< 13.4.40`, `< 14.3.12` | [`plugins/typo3_cms/`](plugins/typo3_cms/) |
| **mailcow: dockerized Host Header & Auth Bypass Audit** | **CVE-2026-125757** | `CRITICAL 9.4` | mailcow: dockerized `< 2026-11` | [`plugins/mailcow/`](plugins/mailcow/) |
| **FleetDM MDM Enrollment & SAML Auth Bypass Audit** | **CVE-2026-130759** | `CRITICAL 9.4` | FleetDM `4.71 < 4.88.2`, `4.89 < 4.89.3`, `4.90 < 4.90.3`, `4.91 < 4.91.2`, `4.92 < 4.92.3` | [`plugins/fleetdm/`](plugins/fleetdm/) |
| **N-able N-central RMM Authentication & Command Audit** | **CVE-2026-129280** | `CRITICAL 9.3` | N-able N-central `< 2026.4.1 HF3` | [`plugins/nable_ncentral/`](plugins/nable_ncentral/) |
| **NocoDB OAuth / JWT Token Authentication Bypass Audit** | **CVE-2026-130730** | `CRITICAL 9.3` | NocoDB `< 2026.10.1` | [`plugins/nocodb/`](plugins/nocodb/) |
| **SolarWinds Serv-U MFT Privilege Escalation & IDOR Audit** | **CVE-2026-123172** / **CVE-2026-82322** | `CRITICAL 9.1` | SolarWinds Serv-U `<= 2026.3` (`< 2026.4`, `15.5.x`) (9 CVEs) | [`plugins/solarwinds_servu/`](plugins/solarwinds_servu/) |
| **Joomla! CMS Multi-CVE Version Compliance Audit** | **CVE-2026-133347** / **CVE-2026-129393** / **CVE-2026-123214** | `CRITICAL 9.4` | Joomla! CMS `1.5.0`–`5.4.11` (`< 5.4.12`), `6.0.0`–`6.2.1` (`< 6.2.2`) (5 CVEs) | [`plugins/joomla/`](plugins/joomla/) |
| **MediaWiki & Extensions Multi-CVE Compliance Audit** | **CVE-2026-132726** / **CVE-2026-132669** | `CRITICAL 9.3` | MediaWiki `1.43 < 1.43.12`, `1.45 < 1.45.7`, `1.46 < 1.46.3`, `1.47.0` (4 CVEs) | [`plugins/mediawiki/`](plugins/mediawiki/) |
| **Poste.io Mail Server DMARC RCE Compliance Audit** | **CVE-2026-127027** | `CRITICAL 9.2` | Poste.io Mail Server `< 2.5.22` (`<= 2.5.21`) | [`plugins/poste_io/`](plugins/poste_io/) |
| **Splunk Enterprise & SOAR Multi-CVE Compliance Audit** | **CVE-2026-76536** / **CVE-2026-131253** | `CRITICAL 9.9` | Splunk Enterprise `< 9.4.17`/`10.0.12`/`10.2.9`/`10.4.5`/`10.6.1`, SOAR `< 8.8.0`, ES `< 8.7.0` (5 CVEs) | [`plugins/splunk_enterprise/`](plugins/splunk_enterprise/) |
| **VMware vCenter Server Directory Service Auth Bypass Audit** | **CVE-2026-123890** / **CVE-2026-123903** | `CRITICAL 9.8` | VMware vCenter Server `9.1 < 9.1.2`, `9.0 < 9.0.2.0300`, `8.0 < 8.0 U3m`, `5.x < 5.2.5` (2 CVEs) | [`plugins/vmware_vcenter/`](plugins/vmware_vcenter/) |
| **OpenCTI Platform Version Compliance Audit** | **CVE-2026-104840** | `CRITICAL 9.2` | OpenCTI `< 7.260428.0` | [`plugins/opencti/`](plugins/opencti/) |
| **phpMyFAQ Version Compliance Audit** | **CVE-2026-130369** / **CVE-2026-130371** / **CVE-2026-140385** | `CRITICAL 9.2` | phpMyFAQ `< 4.1.12`, `4.2.0-alpha`–`< 4.2.0-RC.2` (3 CVEs) | [`plugins/phpmyfaq/`](plugins/phpmyfaq/) |
| **SAP Web Dispatcher & NetWeaver Compliance Audit** | **CVE-2026-89126** | `CRITICAL 10.0` | SAP Web Dispatcher & ICM `7.22`–`9.21` | [`plugins/sap_netweaver/`](plugins/sap_netweaver/) |
| **Microsoft SharePoint Server Version Compliance Audit** | **CVE-2026-70193** / **CVE-2026-120002** | `CRITICAL 9.9` | SharePoint Server Subscription (`< 16.0.20326.20190`) / 2019 / 2016 (Nov 2026 PU) | [`plugins/sharepoint/`](plugins/sharepoint/) |
| **OpenEMR Multi-CVE Version Compliance Audit** | **CVE-2026-126473** / **CVE-2026-124445** | `CRITICAL 9.4` | OpenEMR `< 8.4.0` (`< 8.3.0`) | [`plugins/openemr/`](plugins/openemr/) |
| **GLPI Two-Factor Authentication Bypass Audit** | **CVE-2026-52848** | `CRITICAL 9.2` | GLPI `11.0.0` to `11.0.7` (`< 11.0.8`) | [`plugins/glpi/`](plugins/glpi/) |
| **Zoho ManageEngine ITSM, M365 Manager & DDI Audit** | **CVE-2026-12591** / **CVE-2026-12507** | `CRITICAL 9.9` | M365 Manager Plus `< 4818`, ServiceDesk Plus `< 15290`, DDI Central `< 6301` | [`plugins/manageengine_itsm/`](plugins/manageengine_itsm/) |
| **Zoho ManageEngine Log360 & EventLog Analyzer Audit** | **CVE-2026-13594** | `CRITICAL 9.1` | ManageEngine Log360 & EventLog Analyzer `<= 13062` | [`plugins/manageengine_log360/`](plugins/manageengine_log360/) |
| **Ivanti Endpoint Manager Version Compliance Audit** | **CVE-2026-121653** | `CRITICAL 9.8` | Ivanti Endpoint Manager `< 2024 SU8` (`< 11.0.6.8`) | [`plugins/ivanti_epm/`](plugins/ivanti_epm/) |
| **Apache OFBiz Screen Descriptor & Login Key Audit** | **CVE-2026-83542** | `CRITICAL 9.8` | Apache OFBiz `< 24.09.08` | [`plugins/apache_ofbiz/`](plugins/apache_ofbiz/) |
| **Craft CMS Version Compliance Audit** | **CVE-2026-115934** | `CRITICAL 9.3` | Craft CMS `< 4.18.9` & `< 5.11.2` | [`plugins/craft_cms/`](plugins/craft_cms/) |
| **Alinto SOGo Groupware SAML & Sieve Audit** | **CVE-2026-127131** | `CRITICAL 9.1` | Alinto SOGo `< 5.12.7` & `< 2.4.7` | [`plugins/sogo_groupware/`](plugins/sogo_groupware/) |
| **Azul Payara Server & Payara Micro Admin Auth Audit** | **CVE-2026-110003** / **CVE-2026-90908** | `CRITICAL 9.3` | Payara `< 7.6.0` / `< 7.2026.11`, `< 6.44.0`, `< 5.93.0` | [`plugins/azul_payara/`](plugins/azul_payara/) |
| **FreeSWITCH SIP & WebRTC Stack Version Audit** | **CVE-2026-116779** | `CRITICAL 9.8` | FreeSWITCH `< 1.11.3` | [`plugins/freeswitch/`](plugins/freeswitch/) |
| **NoMachine nxwebrunner Web Service Audit** | **CVE-2026-114549** | `CRITICAL 9.8` | NoMachine `nxwebrunner` `<= 9.7.3` | [`plugins/nomachine/`](plugins/nomachine/) |

</details>

---

## 🗂️ Repository Structure

```text
rtms-public/
├── main.py                                # Zero-DB standalone CLI & AI Agent query/download hub
├── registry.json                          # Machine-readable index of all plugins, CVEs & SHA-256 hashes
├── LICENSE                                # MIT Open-Source License
├── README.md                              # Main overview & categorized plugin directory
├── CATALOG.md                             # Complete single-page master plugin catalog
├── CONTRIBUTING.md                        # Developer specification & AST security guardrails
├── pyproject.toml                         # Unified test & package configuration
├── requirements.txt                       # Consolidated Python dependencies
│
├── plugins/                               # Dedicated security plugins directory
│   ├── citrix_netscaler/                  # Citrix NetScaler Console & ADC/Gateway (10 CVEs)
│   ├── fortios/                           # Fortinet FortiOS compliance auditor
│   ├── frankenphp/                        # FrankenPHP Application Server compliance auditor
│   ├── openemr/                           # OpenEMR healthcare EHR compliance auditor (6 CVEs)
│   ├── wordpress/                         # Dedicated WordPress & WooCommerce plugins hub (64 plugins)
│   │   ├── README.md                      # WordPress security plugins catalog
│   │   └── wp_*/                          # Individual WordPress plugin auditors
│   └── ...                                # 165 enterprise & infrastructure plugin directories
│
└── tests/                                 # Automated unit test suite
```

---

## 🚀 Quick Start (Standalone CLI & AI Agent Query Hub)

You can query the entire vulnerability catalog, inspect affected versions, download individual audit scripts directly from GitHub (or a local clone / internal HTTP mirror), or execute passive compliance checks **without installing PostgreSQL or the full RTMS Suite** using `main.py` (100% Python standard library):

### 1. Querying & Downloading via `main.py` (Zero-Database / Agent-Friendly)

```bash
# Display complete CLI help and usage examples
python3 main.py --help

# Search by CVE ID, product name, or keyword (add --json for AI Agents / CI pipelines)
python3 main.py search CVE-2026-136716
python3 main.py search fortios --json

# Display full vulnerability advisory, affected versions, and plugin README
python3 main.py info CVE-2026-136716

# Download ONLY the required audit script (with SHA-256 verification)
python3 main.py download CVE-2026-136716 --output ./audits --with-readme

# Fetch (if needed) and execute a passive audit in a single command
python3 main.py run CVE-2026-138165 --target http://192.168.0.1 --version 1.22 --json

# Use a custom repository source (--source / -s or RTMS_PUBLIC_SOURCE env var):
# - Local git clone path:
python3 main.py search CVE-2026-138165 --source /opt/rtms-public
# - Air-gapped / intranet HTTP mirror (e.g. python3 -m http.server 8080):
python3 main.py download CVE-2026-138165 --source http://192.168.1.50:8080/rtms-public
# - Custom GitHub fork:
python3 main.py search fortios --source my-org/rtms-public-fork

# Regenerate registry.json after adding new plugins
python3 main.py build-registry
```

> 💡 **Single-File Remote Mode:** Even if you only download `main.py` on an isolated machine (`curl -sO https://raw.githubusercontent.com/tritschler/rtms-public/main/main.py`), it automatically queries `registry.json` from GitHub (or from your `--source` / `RTMS_PUBLIC_SOURCE` mirror) and downloads the requested plugin on demand (`--remote`).

### 2. Full Repository Clone

```bash
git clone https://github.com/tritschler/rtms-public.git
cd rtms-public
pip install -r requirements.txt
```

### 3. Running a Plugin Script Directly

```bash
# Audit Citrix NetScaler Console / ADC & Gateway appliances
python plugins/citrix_netscaler/citrix_netscaler_cve_2026_120869_audit.py 192.168.1.10 -p 443 8443

# Audit FrankenPHP Application Server instances
python plugins/frankenphp/frankenphp_cve_2026_128014_audit.py 192.168.1.20 -p 80 443 8080

# Audit OpenEMR healthcare installations
python plugins/openemr/openemr_cve_2026_124445_audit.py 192.168.1.30 -p 80 443

# Audit a WordPress installation for a specific plugin
python plugins/wordpress/wp_automatorwp_pro/wp_automatorwp_pro_cve_2026_126173_audit.py 192.168.1.40 -p 80 443
```

---

## 🔌 Integration with RTMS Cybersecurity Suite

1. **File Drop into RTMS Scanner Probe**: Copy desired plugin scripts into `/opt/rtms-scanner/external_plugins/`. The dynamic RTMS plugin loader automatically validates the AST security guardrails and activates the plugin.
2. **Upload via RTMS Web UI**: Navigate to **Administration > Plugins** in the RTMS Web Console and upload the Python plugin file for automated subnet discovery or surgical IP verification.

---

## 🛠️ Contributing a New Plugin

Please read our full **[`CONTRIBUTING.md`](CONTRIBUTING.md)** for detailed specifications, AST security guardrails (`BasePlugin` contract, read-only network operations), and unit test guidelines:

```bash
uv run --extra dev pytest
```

---

## 🛡️ About RTMS (Real-Time Monitoring & Security)

Published with ❤️ by **[3TS Consulting SRL](https://3ts.ai)**, the team behind **RTMS** — a sovereign European cybersecurity and network posture management platform engineered for continuous asset visibility, threat detection, and **NIS 2 / CRA** regulatory compliance.

* 🌐 **Website:** [https://3ts.ai](https://3ts.ai)
* 📧 **Contact:** [contact@3ts.ai](mailto:contact@3ts.ai)
* ⚖️ **License:** Distributed under the **MIT License** (see [`LICENSE`](LICENSE)).
