#!/usr/bin/env python3
"""
RTMS Audit Plugin — Red Hat OpenShift 4.16 TALM Operator Privilege Escalation Audit
Target CVE:
  - CVE-2026-155150 (CVSS v3.1: 9.9, Critical): Potential privilege escalation due to
    OLMv0 RBAC role aggregation in topology-aware-lifecycle-manager
    (cluster-group-upgrades-operator) on Red Hat OpenShift Container Platform 4.16
    (Red Hat Advisory RHSA-2026:119742).

Affected & Patched Releases:
  - Red Hat OpenShift Container Platform 4.16 CNF vRAN extras topology-aware-lifecycle-manager
    (`openshift4/topology-aware-lifecycle-manager-rhel8-operator`,
     `openshift4/topology-aware-lifecycle-manager-rhel9-operator`,
     `openshift5/topology-aware-lifecycle-manager-rhel9-operator`)
    prior to RHSA-2026:119742 errata.

Strictly read-only passive compliance check via supplied version/errata (`--version`),
local cluster/operator inventory inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` inspection of `/version` and `/`.
Does NOT modify cluster RBAC, create OLM resources, or alter operator state.
"""

import argparse
import json
import os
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


TARGET_CVE = "CVE-2026-155150"
CVSS_SCORE = 9.9
ADVISORY_ID = "RHSA-2026:119742"
AFFECTED_MINOR = (4, 16)
DEFAULT_PORTS = (6443, 443, 8443)
TALM_TOKEN_RE = re.compile(
    r"(?:topology-aware-lifecycle-manager|cluster-group-upgrades-operator|talm)",
    re.IGNORECASE,
)


def parse_ocp_talm_metadata(text: str) -> Optional[Dict[str, object]]:
    """
    Parse OpenShift 4.16 / TALM version and RHSA-2026:119742 errata metadata.
    Returns a dict with keys: version (tuple), version_str (str), talm_detected (bool),
    errata_applied (bool), or None if no version/errata is present.
    """
    if not text or not text.strip():
        return None

    clean = text.strip()
    talm_detected = bool(TALM_TOKEN_RE.search(clean))
    errata_applied = bool(re.search(r"RHSA-2026:119742", clean, re.IGNORECASE))

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            advisories = data.get("applied_errata") or data.get("advisories") or []
            if isinstance(advisories, list) and any(
                "RHSA-2026:119742" in str(a).upper() for a in advisories
            ):
                errata_applied = True
            for key in ("talm_version", "openshiftVersion", "openshift_version", "version", "gitVersion"):
                val = str(data.get(key, "")).strip()
                if val:
                    parsed = _extract_semver(val)
                    if parsed:
                        return {
                            "version": parsed,
                            "version_str": f"{parsed[0]}.{parsed[1]}.{parsed[2]}",
                            "talm_detected": talm_detected or key == "talm_version",
                            "errata_applied": errata_applied,
                        }
    except Exception:
        pass

    patterns = [
        r"(?:openshiftVersion|openshift[_\-\s]*version|ocp|talm[_\-\s]*version)\s*[:=]\s*[\"']?v?(\d+\.\d+(?:\.\d+)?)",
        r"(?:topology-aware-lifecycle-manager|cluster-group-upgrades-operator)[-_.:/\s]+v?(\d+\.\d+(?:\.\d+)?)",
        r"\bv?(4\.\d+\.\d+)(?:[-+][0-9A-Za-z.-]+)?\b",
        r"^\s*v?(\d+\.\d+(?:\.\d+)?)(?:[-+][0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _extract_semver(m.group(1))
            if parsed:
                return {
                    "version": parsed,
                    "version_str": f"{parsed[0]}.{parsed[1]}.{parsed[2]}",
                    "talm_detected": talm_detected,
                    "errata_applied": errata_applied,
                }

    if errata_applied:
        return {
            "version": (4, 16, 0),
            "version_str": "4.16 (RHSA-2026:119742)",
            "talm_detected": True,
            "errata_applied": True,
        }
    return None


def _extract_semver(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", ver_str)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def evaluate_ocp_talm_compliance(
    version: Tuple[int, int, int],
    errata_applied: bool = False,
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate OpenShift / TALM version against CVE-2026-155150 (RHSA-2026:119742).
    Returns (is_vulnerable, remediation_target, reason).
    """
    disp = f"{version[0]}.{version[1]}.{version[2]}"
    remediation_target = ADVISORY_ID

    if errata_applied:
        return (
            False,
            ADVISORY_ID,
            (
                f"Red Hat OpenShift {disp} with {ADVISORY_ID} errata applied is remediated "
                f"against {TARGET_CVE}."
            ),
        )

    if fixed_override is not None:
        fixed_disp = f"{fixed_override[0]}.{fixed_override[1]}.{fixed_override[2]}"
        if version < fixed_override:
            return (
                True,
                f"{fixed_disp} ({ADVISORY_ID})",
                (
                    f"Red Hat OpenShift / TALM {disp} (< {fixed_disp}) is affected by "
                    f"{TARGET_CVE} (CVSS v3.1: {CVSS_SCORE}); apply {ADVISORY_ID}."
                ),
            )
        return (
            False,
            fixed_disp,
            f"Red Hat OpenShift / TALM {disp} meets or exceeds baseline {fixed_disp}.",
        )

    if (version[0], version[1]) == AFFECTED_MINOR:
        return (
            True,
            ADVISORY_ID,
            (
                f"Red Hat OpenShift {disp} (4.16 stream) is potentially affected by {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}) in topology-aware-lifecycle-manager "
                f"(cluster-group-upgrades-operator) OLMv0 RBAC role aggregation unless {ADVISORY_ID} is applied."
            ),
        )

    return (
        False,
        ADVISORY_ID,
        (
            f"Red Hat OpenShift {disp} is outside the 4.16 stream targeted by {ADVISORY_ID} "
            f"({TARGET_CVE}); ensure cluster operators track current Red Hat errata."
        ),
    )


class RedHatOpenShiftTalmAuditPlugin(BasePlugin):
    name = "redhat_openshift_talm_cve_2026_155150_audit"
    description = (
        "Passive version & errata compliance check for Red Hat OpenShift 4.16 "
        "topology-aware-lifecycle-manager (cluster-group-upgrades-operator) "
        "OLMv0 RBAC privilege escalation (CVE-2026-155150, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": self.name,
            "description": self.description,
            "severity": "CRITICAL",
            "cve": TARGET_CVE,
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        if target_services is None:
            return True
        if isinstance(target_services, (list, set, tuple)):
            ports = set()
            for p in target_services:
                try:
                    ports.add(int(p))
                except (ValueError, TypeError):
                    continue
            return bool(ports & set(DEFAULT_PORTS)) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in DEFAULT_PORTS:
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("openshift", "kubernetes", "k8s", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[Dict[str, object]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "clusterversion.json",
            "csv.json",
            "clusterserviceversion.yaml",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "sbom.json",
            "talm-version.txt",
            "version.txt",
            "rpm-qa.txt",
        )
        for fname in candidate_files:
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(65536)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            parsed = parse_ocp_talm_metadata(content)
            if parsed:
                evidence.append(
                    f"Extracted OpenShift/TALM metadata from {fname}: {parsed['version_str']}"
                )
                return parsed, evidence

        return None, evidence

    def _build_base_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in DEFAULT_PORTS)) else "http"
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}:6443", f"http://{host}"]
        return [f"https://{host}:6443", f"https://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Dict[str, object]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        ocp_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/version", "/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json, text/html",
                    },
                )
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(16384).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                if any(tok in body.lower() for tok in ("openshift", "kubernetes", "apiserver")):
                    ocp_detected = True

                if "openshift" in body.lower():
                    parsed = parse_ocp_talm_metadata(body)
                    if parsed:
                        evidence.append(f"Extracted OpenShift metadata from {url}")
                        return parsed, True, True, evidence

        return None, service_responsive, ocp_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("openshift_version") or self.options.get("version")
        fixed_override_raw = self.options.get("fixed_version")
        errata_opt = bool(self.options.get("errata_applied", False))
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        ocp_detected = False
        parsed: Optional[Dict[str, object]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_ocp_talm_metadata(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, ocp_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "OpenShift/Kubernetes API endpoint detected, but exact 4.16 / TALM version was not exposed passively."
                if ocp_detected
                else (
                    "Endpoint responsive, but no OpenShift 4.16 or TALM metadata observed."
                    if service_responsive
                    else "Could not passively determine Red Hat OpenShift 4.16 / TALM version."
                )
            )
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if ocp_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify OpenShift 4.16 CNF vRAN topology-aware-lifecycle-manager images and apply {ADVISORY_ID}."
                ),
                "evidence": evidence,
            }

        ver = parsed["version"]  # type: ignore[assignment]
        errata_applied = bool(parsed.get("errata_applied", False)) or errata_opt
        fixed_override = _extract_semver(str(fixed_override_raw)) if fixed_override_raw else None
        vuln, fixed, reason = evaluate_ocp_talm_compliance(
            ver, errata_applied=errata_applied, fixed_override=fixed_override
        )
        ver_display = str(parsed["version_str"])

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": TARGET_CVE,
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "advisory": ADVISORY_ID,
                "finding": reason,
                "remediation": (
                    f"Apply Red Hat errata {ADVISORY_ID} to update topology-aware-lifecycle-manager "
                    f"(cluster-group-upgrades-operator) packages and container images on OpenShift 4.16."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": TARGET_CVE,
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "advisory": ADVISORY_ID,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Red Hat OpenShift 4.16 TALM Compliance Audit (CVE-2026-155150)"
    )
    parser.add_argument("--target", required=True, help="OpenShift API URL, hostname/IP, or local cluster export dir")
    parser.add_argument("--version", dest="version", help="Override OpenShift/TALM version or errata (e.g. 4.16.12 or RHSA-2026:119742)")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional patched baseline version override")
    parser.add_argument("--port", type=int, help="Optional API server port (default 6443)")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with cluster/CSV manifests")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.version:
        opts["version"] = args.version
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(RedHatOpenShiftTalmAuditPlugin(args.target, opts).run_audit())
