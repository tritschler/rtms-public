#!/usr/bin/env python3
"""
RTMS Audit Plugin — Red Hat OpenShift Multi-CVE Compliance Audit
Target CVEs:
  - CVE-2026-140094 (CVSS v3.1: 9.9, Critical): Incomplete authorization checks in
    openshift-apiserver TemplateInstance instantiation (Red Hat OpenShift 4 and 5).
  - CVE-2026-141373 (CVSS v3.1: 9.9, Critical): Inadequate path segment validation
    in Operator Lifecycle Manager (OLM) catalog-operator resource references
    (Red Hat OpenShift Container Platform 4).

Strictly read-only passive version check via public /version metadata or supplied version string.
Does NOT create Kubernetes/OpenShift resources, authenticate, or modify cluster RBAC.
"""

import argparse
import json
import re
import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


OPENSHIFT_CVES: List[str] = ["CVE-2026-140094", "CVE-2026-141373"]


def parse_openshift_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Red Hat OpenShift version string (e.g. '4.16.12', 'v4.18.3', '5.0.0')
    into (major, minor, patch).
    """
    if not text:
        return None
    patterns = [
        r"(?:openshift[_\-\s]*version|ocp)[\"'=:\s]+v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(4|5)\.(\d+)(?:\.(\d+))?\b",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def get_affected_openshift_cves(version: Tuple[int, int, int]) -> List[str]:
    """Return the applicable CVEs for a vulnerable Red Hat OpenShift major version."""
    if version[0] == 4:
        return ["CVE-2026-140094", "CVE-2026-141373"]
    if version[0] == 5:
        return ["CVE-2026-140094"]
    return list(OPENSHIFT_CVES)


def is_openshift_version_vulnerable(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, remediation_target) for CVE-2026-140094 (OpenShift 4/5)
    and CVE-2026-141373 (OpenShift 4 OLM catalog-operator) prior to Red Hat errata.
    """
    if fixed_override:
        fixed_str = f"{fixed_override[0]}.{fixed_override[1]}.{fixed_override[2]}"
        return (version < fixed_override, fixed_str)

    major = version[0]
    if major == 4:
        # OpenShift 4.x requires Red Hat security errata (or future 4.21+ baseline)
        if version < (4, 21, 0):
            return True, "4.21.0 (or Red Hat OpenShift 4.x RHSA errata)"
        return False, "4.21.0"
    if major == 5:
        if version < (5, 0, 1):
            return True, "5.0.1 (or Red Hat OpenShift 5.x RHSA errata)"
        return False, "5.0.1"
    return False, "Red Hat OpenShift security errata"


class RedHatOpenShiftAuditPlugin(BasePlugin):
    name = "redhat_openshift_cve_2026_140094_audit"
    description = (
        "Passive version compliance check for Red Hat OpenShift openshift-apiserver and "
        "Operator Lifecycle Manager (OLM) flaws (CVE-2026-140094 / CVE-2026-141373, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.1.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "redhat_openshift_cve_2026_140094_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-140094, CVE-2026-141373",
            "version": "1.1.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 6443))
        scheme = "https" if port in (443, 6443, 8443) or self.options.get("ssl", True) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/version", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "application/json, text/html"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if path == "/version":
                try:
                    data = json.loads(body)
                    if isinstance(data, dict):
                        for key in ("openshiftVersion", "gitVersion"):
                            val = str(data.get(key) or "")
                            if "openshift" in val.lower() or key == "openshiftVersion":
                                parsed = parse_openshift_version(val)
                                if parsed:
                                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                                    evidence.append(f"Version extracted from /version ({key}): {ver_str}")
                                    return ver_str, evidence
                except json.JSONDecodeError:
                    pass

            if "openshift" in body.lower():
                parsed = parse_openshift_version(body)
                if parsed and parsed[0] in (4, 5):
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Version extracted from {path}: {ver_str}")
                    return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("openshift_version") or self.options.get("version")
        fixed_override_raw = self.options.get("fixed_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied openshift_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(OPENSHIFT_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Red Hat OpenShift version.",
                "remediation": (
                    "Update OpenShift Container Platform (openshift-apiserver and OLM "
                    "catalog-operator) to a patched release per Red Hat RHSA errata."
                ),
                "evidence": evidence,
            }

        parsed = parse_openshift_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(OPENSHIFT_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized OpenShift version format: '{raw_version}'.",
                "remediation": "Update OpenShift Container Platform to a patched release.",
                "evidence": evidence,
            }

        fixed_override = parse_openshift_version(str(fixed_override_raw)) if fixed_override_raw else None
        vuln, fixed = is_openshift_version_vulnerable(parsed, fixed_override=fixed_override)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        matched_cves = get_affected_openshift_cves(parsed)

        if vuln:
            if parsed[0] == 4:
                finding_text = (
                    f"Red Hat OpenShift {ver_display} is potentially affected by "
                    f"CVE-2026-140094 (openshift-apiserver authorization flaw) and "
                    f"CVE-2026-141373 (Operator Lifecycle Manager catalog-operator "
                    f"resource name validation flaw)."
                )
            else:
                finding_text = (
                    f"Red Hat OpenShift {ver_display} is potentially affected by CVE-2026-140094 "
                    f"(openshift-apiserver authorization flaw in OpenShift 5)."
                )
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.9,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": finding_text,
                "remediation": f"Upgrade OpenShift Container Platform to {fixed} immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(OPENSHIFT_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Red Hat OpenShift {ver_display} meets or exceeds baseline version {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Red Hat OpenShift CVE-2026-140094 / CVE-2026-141373 Passive Audit"
    )
    parser.add_argument("--target", required=True, help="Target API URL or hostname (default port 6443)")
    parser.add_argument("--version", dest="openshift_version", help="Override detected OpenShift version string")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional patched OpenShift version threshold")
    args = parser.parse_args()
    opts: Dict = {}
    if args.openshift_version:
        opts["openshift_version"] = args.openshift_version
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    print(RedHatOpenShiftAuditPlugin(args.target, opts).run_audit())
