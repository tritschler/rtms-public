#!/usr/bin/env python3
"""
RTMS Audit Plugin — Linux Kernel Multi-CVE Critical Compliance Audit (21 Critical CVEs)
Target CVEs (Nov 30, Dec 3 & Dec 7, 2026 NVD Batches — CVSS 9.1 to 9.8):
  - CVE-2026-143754 (CVSS 9.8): net/bcm4908_enet unordered TX ring index accesses (since 5.13; fixed in 6.1.194, 6.6.164, 6.12.121, 6.18.67, 7.3.8).
  - CVE-2026-143551 (CVSS 9.4): RDMA/srpt indirect RDMA context counter overflow (since 4.7; fixed in 6.1.194, 6.6.164, 6.12.121, 6.18.67, 7.3.8).
  - CVE-2026-143522 (CVSS 9.8): net receive header offset overflow during decapsulation (since 3.11; fixed in 6.1.194, 6.6.164, 6.12.121, 6.18.67, 7.3.8).
  - CVE-2026-143152 (CVSS 9.8): tcp/ktls slab use-after-free when coalescing segments after FIN (since 3.18).
  - CVE-2026-143156 (CVSS 9.8): xprtrdma unmap_sync/disconnect race condition (since 5.7).
  - CVE-2026-143211 (CVSS 9.3): ptp/kvm/x86 shared clock_pair page freed on encryption failure
    (5.15.175–<5.15.227, 6.1.121–<6.2, and 6.4+).
  - CVE-2026-139768 (CVSS 9.8): dlm buffer overflow (fixed in 6.12.119, 6.18.65, 7.3.6).
  - CVE-2026-139281 (CVSS 9.1): netfilter nf_conntrack IPv6 offset truncation (since 2.6.15).
  - CVE-2026-139121 (CVSS 9.8): blk-mq hctxs locking flaw (since 5.13 & backports 4.14.233+).
  - CVE-2026-139120 (CVSS 9.8): blk-mq queue setup locking flaw (since 4.6).
  - CVE-2026-139115 (CVSS 9.8): block/rnbd-srv double free on sysfs error (since 5.8).
  - CVE-2026-139113 (CVSS 9.8): rnbd-srv use-after-free on concurrent close (since 5.8).
  - CVE-2026-139112 (CVSS 9.8): rnbd-srv race condition during device open (since 5.8).
  - CVE-2026-138871 (CVSS 9.1): nilfs2 out-of-bounds directory read (since 2.6.30).
  - CVE-2026-138816 (CVSS 9.8): nvme-rdma improper memory region invalidation (since 4.15).
  - CVE-2026-100100 (CVSS 9.8): nvmet missing authentication before property set (since 6.16).
  - CVE-2026-100051 (CVSS 9.8): rds out-of-bounds conn_path walk (since 4.10).
  - CVE-2026-99895  (CVSS 9.1): libceph out-of-bounds read on CRUSH bucket entries (since 4.13).
  - CVE-2026-99894  (CVSS 9.8): libceph uninitialized CRUSH choose weights (since 4.13).
  - CVE-2026-99891  (CVSS 9.1): ceph cursor bounds error in mdsmap decoding (since 2.6.34).
  - CVE-2026-99858  (CVSS 9.8): nvmet-rdma integer wrap / out-of-bounds write (since 4.19).

Strictly read-only passive kernel version compliance check via supplied version string,
local platform metadata (for localhost), or passive SSH banner inspection.
"""

import argparse
import platform
import re
import socket
import sys
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str, options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


# (cve_id, cvss, subsystem, min_version)
LINUX_KERNEL_CVE_SPECS: List[Tuple[str, float, str, Tuple[int, int, int]]] = [
    ("CVE-2026-139768", 9.8, "dlm", (2, 6, 0)),
    ("CVE-2026-139281", 9.1, "netfilter/nf_conntrack", (2, 6, 15)),
    ("CVE-2026-138871", 9.1, "nilfs2", (2, 6, 30)),
    ("CVE-2026-99891", 9.1, "ceph", (2, 6, 34)),
    ("CVE-2026-143522", 9.8, "net/decapsulation", (3, 11, 0)),
    ("CVE-2026-143152", 9.8, "tcp/ktls", (3, 18, 0)),
    ("CVE-2026-139120", 9.8, "blk-mq", (4, 6, 0)),
    ("CVE-2026-143551", 9.4, "RDMA/srpt", (4, 7, 0)),
    ("CVE-2026-100051", 9.8, "rds", (4, 10, 0)),
    ("CVE-2026-99895", 9.1, "libceph", (4, 13, 0)),
    ("CVE-2026-99894", 9.8, "libceph", (4, 13, 0)),
    ("CVE-2026-138816", 9.8, "nvme-rdma", (4, 15, 0)),
    ("CVE-2026-99858", 9.8, "nvmet-rdma", (4, 19, 0)),
    ("CVE-2026-143156", 9.8, "xprtrdma", (5, 7, 0)),
    ("CVE-2026-139115", 9.8, "block/rnbd-srv", (5, 8, 0)),
    ("CVE-2026-139113", 9.8, "rnbd-srv", (5, 8, 0)),
    ("CVE-2026-139112", 9.8, "rnbd-srv", (5, 8, 0)),
    ("CVE-2026-139121", 9.8, "blk-mq", (5, 13, 0)),
    ("CVE-2026-143754", 9.8, "net/bcm4908_enet", (5, 13, 0)),
    ("CVE-2026-143211", 9.3, "ptp/kvm/x86", (6, 4, 0)),
    ("CVE-2026-100100", 9.8, "nvmet", (6, 16, 0)),
]

# Backported vulnerable ranges for CVE-2026-139121 prior to 5.13
_CVE_139121_BACKPORTS: List[Tuple[Tuple[int, int, int], Tuple[int, int, int]]] = [
    ((4, 14, 233), (4, 15, 0)),
    ((4, 19, 191), (4, 20, 0)),
    ((5, 4, 120), (5, 5, 0)),
    ((5, 10, 38), (5, 11, 0)),
    ((5, 11, 22), (5, 12, 0)),
    ((5, 12, 5), (5, 13, 0)),
]

# Backported vulnerable ranges for CVE-2026-143211 prior to 6.4
_CVE_143211_BACKPORTS: List[Tuple[Tuple[int, int, int], Tuple[int, int, int]]] = [
    ((5, 15, 175), (5, 15, 227)),
    ((6, 1, 121), (6, 2, 0)),
]

# Stable / LTS patched kernel baselines
_LINUX_PATCHED_BRANCHES_NOV_DEC3: Dict[Tuple[int, int], Tuple[int, int, int]] = {
    (6, 12): (6, 12, 119),
    (6, 18): (6, 18, 65),
    (7, 3): (7, 3, 6),
}

_LINUX_PATCHED_BRANCHES_DEC7: Dict[Tuple[int, int], Tuple[int, int, int]] = {
    (6, 1): (6, 1, 194),
    (6, 6): (6, 6, 164),
    (6, 12): (6, 12, 121),
    (6, 18): (6, 18, 67),
    (7, 3): (7, 3, 8),
}

_DEC7_LINUX_CVES = {"CVE-2026-143522", "CVE-2026-143551", "CVE-2026-143754"}

# Overall fully-patched baselines covering all 21 CVEs
LINUX_PATCHED_BRANCHES: Dict[Tuple[int, int], Tuple[int, int, int]] = {
    (6, 12): (6, 12, 121),
    (6, 18): (6, 18, 67),
    (7, 3): (7, 3, 8),
}

ALL_LINUX_KERNEL_CVES: List[str] = [spec[0] for spec in LINUX_KERNEL_CVE_SPECS]


def parse_linux_kernel_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Linux kernel release string (e.g. '6.12.118-generic', 'Linux 6.18.65-1',
    '5.15.0-101-generic') into (major, minor, patch).
    """
    if not text:
        return None
    m = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?(?:[\-+][A-Za-z0-9._\-]+)?", text.strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    if major < 2 or major > 9:
        return None
    return (major, minor, patch)


def _matches_139121(version: Tuple[int, int, int]) -> bool:
    if version >= (5, 13, 0):
        return True
    for start, end in _CVE_139121_BACKPORTS:
        if start <= version < end:
            return True
    return False


def _matches_143211(version: Tuple[int, int, int]) -> bool:
    if version >= (6, 4, 0):
        return True
    for start, end in _CVE_143211_BACKPORTS:
        if start <= version < end:
            return True
    return False


def is_linux_kernel_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate a Linux kernel version against the 21 critical CVEs in the Nov 30, Dec 3, and Dec 7, 2026 batches.
    Returns (is_vulnerable, recommended_fixed_version, matching_cves, max_cvss).
    """
    if version >= (7, 4, 0):
        return False, "7.3.8", [], 0.0

    branch = (version[0], version[1])
    if branch in LINUX_PATCHED_BRANCHES:
        fixed_tuple = LINUX_PATCHED_BRANCHES[branch]
        fixed_str = f"{fixed_tuple[0]}.{fixed_tuple[1]}.{fixed_tuple[2]}"
        if version >= fixed_tuple:
            return False, fixed_str, [], 0.0
    else:
        if version < (6, 12, 121):
            fixed_str = "6.12.121"
        elif version < (6, 18, 67):
            fixed_str = "6.18.67"
        else:
            fixed_str = "7.3.8"

    matching: List[str] = []
    max_cvss = 0.0
    for cve_id, cvss, _subsys, min_ver in LINUX_KERNEL_CVE_SPECS:
        if cve_id in _DEC7_LINUX_CVES:
            if branch in _LINUX_PATCHED_BRANCHES_DEC7 and version >= _LINUX_PATCHED_BRANCHES_DEC7[branch]:
                applies = False
            else:
                applies = version >= min_ver
        else:
            if branch in _LINUX_PATCHED_BRANCHES_NOV_DEC3 and version >= _LINUX_PATCHED_BRANCHES_NOV_DEC3[branch]:
                applies = False
            elif cve_id == "CVE-2026-139121":
                applies = _matches_139121(version)
            elif cve_id == "CVE-2026-143211":
                applies = _matches_143211(version)
            else:
                applies = version >= min_ver

        if applies:
            matching.append(cve_id)
            if cvss > max_cvss:
                max_cvss = cvss

    return (len(matching) > 0, fixed_str, matching, max_cvss)


class LinuxKernelAuditPlugin(BasePlugin):
    name = "linux_kernel_cve_2026_139768_audit"
    description = (
        "Passive kernel version check for 21 Linux kernel critical CVEs across net/decapsulation, "
        "RDMA/srpt, bcm4908_enet, tcp/ktls, xprtrdma, ptp/kvm, dlm, blk-mq, rnbd-srv, nvme/nvmet, "
        "ceph/libceph, rds, nilfs2, and netfilter (CVE-2026-143754 / CVE-2026-143522 / CVE-2026-139768, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.2.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "linux_kernel_cve_2026_139768_audit",
            "description": (
                "Passive kernel version check for 21 Linux kernel critical CVEs across net/decapsulation, "
                "RDMA/srpt, bcm4908_enet, tcp/ktls, xprtrdma, ptp/kvm, dlm, blk-mq, rnbd-srv, nvme/nvmet, "
                "ceph/libceph, rds, nilfs2, and netfilter (CVE-2026-143754 / CVE-2026-143522 / CVE-2026-139768, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": (
                "CVE-2026-143754, CVE-2026-143551, CVE-2026-143522, "
                "CVE-2026-143152, CVE-2026-143156, CVE-2026-143211, CVE-2026-139768, "
                "CVE-2026-139281, CVE-2026-138871, CVE-2026-99891, CVE-2026-139120, "
                "CVE-2026-100051, CVE-2026-99895, CVE-2026-99894, CVE-2026-138816, "
                "CVE-2026-99858, CVE-2026-139115, CVE-2026-139113, CVE-2026-139112, "
                "CVE-2026-139121, CVE-2026-100100"
            ),
            "version": "1.2.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _extract_host(self) -> str:
        t = self.target.strip()
        t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
        t = t.split("/")[0]
        return t.split(":")[0]

    def _probe_passive_version(self, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        host = self._extract_host().lower()

        if host in ("localhost", "127.0.0.1", "::1") and sys.platform.startswith("linux"):
            rel = platform.release()
            evidence.append(f"Local Linux platform.release(): {rel}")
            return rel, evidence

        ssh_port = int(self.options.get("ssh_port", 22))
        try:
            sock = socket.create_connection((host, ssh_port), timeout=timeout)
            try:
                banner = sock.recv(512).decode("utf-8", errors="ignore").strip()
            finally:
                sock.close()
            if banner:
                evidence.append(f"SSH banner on port {ssh_port}: {banner}")
                m = re.search(r"Linux[/\s]+(\d+\.\d+\.\d+)", banner, re.IGNORECASE)
                if m:
                    return m.group(1), evidence
        except Exception as e:
            evidence.append(f"Passive SSH banner probe {host}:{ssh_port} failed: {e}")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 5))
        raw_version = self.options.get("kernel_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied kernel_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_passive_version(timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_LINUX_KERNEL_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Linux kernel version (provide --version from uname -r or host inventory).",
                "remediation": "Upgrade Linux kernel to 6.12.121+, 6.18.67+, 7.3.8+, or distribution security kernel.",
                "evidence": evidence,
            }

        parsed = parse_linux_kernel_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_LINUX_KERNEL_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Linux kernel version format: '{raw_version}'.",
                "remediation": "Upgrade Linux kernel to 6.12.121+, 6.18.67+, or 7.3.8+.",
                "evidence": evidence,
            }

        vuln, fixed, matching_cves, max_cvss = is_linux_kernel_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matching_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Linux kernel {ver_display} is potentially affected by {len(matching_cves)} critical CVE(s) "
                    f"({', '.join(matching_cves[:5])}{'...' if len(matching_cves) > 5 else ''})."
                ),
                "remediation": (
                    f"Upgrade Linux kernel to {fixed}+ (or apply your Linux distribution's patched kernel release) immediately."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ALL_LINUX_KERNEL_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Linux kernel {ver_display} is at or above patched baseline {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Linux Kernel 21-CVE Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target hostname or IP (use 'localhost' for local Linux)")
    parser.add_argument("--version", dest="kernel_version", help="Kernel release string (e.g. '6.12.120-generic')")
    args = parser.parse_args()
    opts = {"kernel_version": args.kernel_version} if args.kernel_version else {}
    print(LinuxKernelAuditPlugin(args.target, opts).run_audit())
