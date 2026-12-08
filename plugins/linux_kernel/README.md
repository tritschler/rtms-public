# Linux Kernel — 21-CVE Critical Compliance Audit

## Overview
Passive compliance plugin verifying whether a **Linux kernel** version is affected by the **21 Critical CVEs** (`CVSS 9.1–9.8`) published in the November 30, December 3, and December 7, 2026 NVD advisory batches across `net/decapsulation`, `RDMA/srpt`, `net/bcm4908_enet`, `tcp/ktls`, `xprtrdma`, `ptp/kvm/x86`, `dlm`, `blk-mq`, `rnbd-srv`, `nvme-rdma`, `nvmet`, `nvmet-rdma`, `rds`, `ceph`/`libceph`, `nilfs2`, and `netfilter/nf_conntrack`.

## Covered CVEs & Affected Ranges
| CVE | CVSS | Subsystem | Introduced Version | Patched Baselines |
| :--- | :---: | :--- | :--- | :--- |
| `CVE-2026-143754` | 9.8 | `net/bcm4908_enet` | `5.13+` | `6.1.194+`, `6.6.164+`, `6.12.121+`, `6.18.67+`, `7.3.8+` |
| `CVE-2026-143551` | 9.4 | `RDMA/srpt` | `4.7+` | `6.1.194+`, `6.6.164+`, `6.12.121+`, `6.18.67+`, `7.3.8+` |
| `CVE-2026-143522` | 9.8 | `net/decapsulation` | `3.11+` | `6.1.194+`, `6.6.164+`, `6.12.121+`, `6.18.67+`, `7.3.8+` |
| `CVE-2026-143152` | 9.8 | `tcp/ktls` | `3.18+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-143156` | 9.8 | `xprtrdma` | `5.7+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-143211` | 9.3 | `ptp/kvm/x86` | `6.4+` (& backports `5.15.175–<5.15.227`, `6.1.121–<6.2`) | `5.15.227+`, `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139768` | 9.8 | `dlm` | `< 6.12.119` / `< 6.18.65` / `< 7.3.6` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139281` | 9.1 | `netfilter/nf_conntrack` | `2.6.15+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139121` | 9.8 | `blk-mq` | `5.13+` (& backports `4.14.233+`) | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139120` | 9.8 | `blk-mq` | `4.6+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139115` | 9.8 | `block/rnbd-srv` | `5.8+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139113` | 9.8 | `rnbd-srv` | `5.8+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-139112` | 9.8 | `rnbd-srv` | `5.8+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-138871` | 9.1 | `nilfs2` | `2.6.30+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-138816` | 9.8 | `nvme-rdma` | `4.15+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-100100` | 9.8 | `nvmet` | `6.16+` | `6.18.65+`, `7.3.6+` |
| `CVE-2026-100051` | 9.8 | `rds` | `4.10+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-99895` | 9.1 | `libceph` | `4.13+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-99894` | 9.8 | `libceph` | `4.13+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-99891` | 9.1 | `ceph` | `2.6.34+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |
| `CVE-2026-99858` | 9.8 | `nvmet-rdma` | `4.19+` | `6.12.119+`, `6.18.65+`, `7.3.6+` |

## Usage
```bash
python3 plugins/linux_kernel/linux_kernel_cve_2026_139768_audit.py --target srv01.example.local --version 6.12.118-generic
```
