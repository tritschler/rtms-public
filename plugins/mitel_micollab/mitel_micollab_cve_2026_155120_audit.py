#!/usr/bin/env python3
"""
RTMS Audit Plugin — Mitel MiCollab & MiVB SVI Multi-CVE Critical Compliance Audit
Target CVEs (6 Critical CVEs, CVSS v3.1: 9.0–10.0):
  - CVE-2026-155120 (CVSS v3.1: 10.0, Critical): Command injection in NuPoint Unified
    Messaging (NPM) component of Mitel MiCollab through 10.3 (10.3.0.18).
  - CVE-2026-155121 (CVSS v3.1: 10.0, Critical): Command injection in NPM user and
    mailbox management functions of Mitel MiCollab through 10.3 (10.3.0.18).
  - CVE-2026-146868 (CVSS v3.1: 9.9, Critical): Arbitrary file upload in MiCollab Client
    Service component of Mitel MiCollab and MiVoice Business Solution Virtual Instance (MiVB SVI).
  - CVE-2026-155119 (CVSS v3.1: 9.8, Critical): Command injection in NPM user-directory
    search function of Mitel MiCollab through 10.3 (10.3.0.18).
  - CVE-2026-155114 (CVSS v3.1: 9.1, Critical): Command injection in Audio, Web and
    Video Conferencing (AWV) component of Mitel MiCollab through 10.3 (10.3.0.18).
  - CVE-2026-146888 (CVSS v3.1: 9.0, Critical): Unauthenticated command injection in AWV
    component of Mitel MiCollab through 10.3 (10.3.0.18), actively exploited in Dec 2026.

Patched Versions:
  - Mitel MiCollab: 10.3 HF1 (10.3.0.105) or later
  - Mitel MiVB SVI: R2.1.0.9-6 or later (for CVE-2026-146868)

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/inventory inspection (`--project-dir`), or non-intrusive HTTP/HTTPS `GET`
requests on standard Mitel MiCollab endpoints (`/ucs/micollab/version.json`, `/ucs/micollab/`,
`/awc/`, `/portal/`, `/`).
Does NOT submit commands, upload files, or authenticate to administrative portals.
"""

import argparse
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


MICOLLAB_ALL_CVES: List[str] = [
    "CVE-2026-155120",
    "CVE-2026-155121",
    "CVE-2026-146868",
    "CVE-2026-155119",
    "CVE-2026-155114",
    "CVE-2026-146888",
]
MIVB_SVI_CVES: List[str] = ["CVE-2026-146868"]

MICOLLAB_MAX_VULN = (10, 3, 0, 18)
MICOLLAB_FIXED = (10, 3, 0, 105)
MICOLLAB_FIXED_STR = "10.3.0.105 (10.3 HF1)"

MIVB_SVI_FIXED = (2, 1, 0, 9, 6)
MIVB_SVI_FIXED_STR = "R2.1.0.9-6"


def _normalize_product(product: Optional[str]) -> str:
    if not product:
        return ""
    low = product.strip().lower().replace("-", "_").replace(" ", "_")
    if low in ("micollab", "mitel_micollab", "ucs"):
        return "micollab"
    if low in ("mivb_svi", "mivb", "svi", "mivoice_business_svi"):
        return "mivb_svi"
    return ""


def parse_mitel_micollab_version(
    text: str, product_hint: str = ""
) -> Optional[Tuple[str, Tuple[int, ...]]]:
    """
    Parse a Mitel MiCollab or MiVB SVI version string into (product, version_tuple).
    Examples:
      - '10.3.0.18' -> ('micollab', (10, 3, 0, 18))
      - 'MiCollab 10.3.0.105' -> ('micollab', (10, 3, 0, 105))
      - '10.3' -> ('micollab', (10, 3, 0, 0))
      - 'MiVB SVI R2.1.0.9-5' -> ('mivb_svi', (2, 1, 0, 9, 5))
      - 'R2.1.0.9-6' -> ('mivb_svi', (2, 1, 0, 9, 6))
    """
    if not text:
        return None

    clean = text.strip()
    norm_hint = _normalize_product(product_hint)

    # Pattern 1: Explicit MiVB SVI release format (e.g., R2.1.0.9-5 or MiVB SVI R2.1.0.9-6)
    m_svi = re.search(
        r"(?:MiVB[\s_-]*SVI[^0-9Rr]{0,15})?R(\d+)\.(\d+)\.(\d+)\.(\d+)-(\d+)\b",
        clean,
        re.IGNORECASE,
    )
    if m_svi:
        return (
            "mivb_svi",
            (
                int(m_svi.group(1)),
                int(m_svi.group(2)),
                int(m_svi.group(3)),
                int(m_svi.group(4)),
                int(m_svi.group(5)),
            ),
        )

    # Pattern 2: Explicit MiCollab label + version
    m_mc = re.search(
        r"(?:Mitel\s+)?MiCollab[^0-9\r\n]{0,25}v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?",
        clean,
        re.IGNORECASE,
    )
    if m_mc:
        return (
            "micollab",
            (
                int(m_mc.group(1)),
                int(m_mc.group(2)),
                int(m_mc.group(3) or 0),
                int(m_mc.group(4) or 0),
            ),
        )

    # Pattern 3: JSON version field
    m_json = re.search(
        r'["\'](?:micollab_)?version["\']\s*:\s*["\']v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?["\']',
        clean,
        re.IGNORECASE,
    )
    if m_json:
        return (
            norm_hint or "micollab",
            (
                int(m_json.group(1)),
                int(m_json.group(2)),
                int(m_json.group(3) or 0),
                int(m_json.group(4) or 0),
            ),
        )

    # Pattern 4: Standalone version string
    m_raw = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$", clean, re.IGNORECASE)
    if m_raw:
        return (
            norm_hint or "micollab",
            (
                int(m_raw.group(1)),
                int(m_raw.group(2)),
                int(m_raw.group(3) or 0),
                int(m_raw.group(4) or 0),
            ),
        )

    return None


def _format_version(product: str, ver: Tuple[int, ...]) -> str:
    if product == "mivb_svi" and len(ver) == 5:
        return f"R{ver[0]}.{ver[1]}.{ver[2]}.{ver[3]}-{ver[4]}"
    return ".".join(str(x) for x in ver)


def evaluate_mitel_micollab_version(
    product: str, ver: Tuple[int, ...]
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate Mitel MiCollab or MiVB SVI version against the 6 critical CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    disp = _format_version(product, ver)

    if product == "mivb_svi":
        if ver < MIVB_SVI_FIXED:
            return (
                True,
                list(MIVB_SVI_CVES),
                9.9,
                MIVB_SVI_FIXED_STR,
                (
                    f"Mitel MiVoice Business SVI {disp} (< {MIVB_SVI_FIXED_STR}) is vulnerable to "
                    "CVE-2026-146868 (CVSS v3.1: 9.9)."
                ),
            )
        return (
            False,
            [],
            0.0,
            MIVB_SVI_FIXED_STR,
            f"Mitel MiVoice Business SVI {disp} is patched (>= {MIVB_SVI_FIXED_STR}) against CVE-2026-146868.",
        )

    if ver < MICOLLAB_FIXED:
        note = " (<= 10.3.0.18 affected)" if ver <= MICOLLAB_MAX_VULN else " (< 10.3.0.105 HF1)"
        return (
            True,
            list(MICOLLAB_ALL_CVES),
            10.0,
            MICOLLAB_FIXED_STR,
            (
                f"Mitel MiCollab {disp}{note} is vulnerable to {', '.join(MICOLLAB_ALL_CVES)} "
                "(max CVSS v3.1: 10.0; CVE-2026-146888 actively exploited)."
            ),
        )

    return (
        False,
        [],
        0.0,
        MICOLLAB_FIXED_STR,
        f"Mitel MiCollab {disp} is patched (>= {MICOLLAB_FIXED_STR}) against all 6 critical CVEs.",
    )


class MitelMicollabAuditPlugin(BasePlugin):
    name = "mitel_micollab_cve_2026_155120_audit"
    description = (
        "Passive version compliance check for Mitel MiCollab & MiVB SVI multi-CVE critical "
        "vulnerabilities (CVE-2026-155120, CVE-2026-155121, CVE-2026-146868, CVE-2026-155119, "
        "CVE-2026-155114, CVE-2026-146888; CVSS 10.0)"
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
            "cve": "CVE-2026-155120",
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
            return bool(ports & {80, 443, 8443, 9443}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (80, 443, 8443, 9443):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("micollab", "mitel", "msl", "https", "http")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str, product_hint: str
    ) -> Tuple[Optional[Tuple[str, Tuple[int, ...]]], List[str], Dict[str, str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        found_parsed: Optional[Tuple[str, Tuple[int, ...]]] = None
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence, indicators

        candidate_files = (
            "version.json",
            "micollab.conf",
            "msl-version",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "docker-compose.yml",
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

            low = content.lower()
            for comp in ("npm", "awv", "ucs", "server-manager"):
                if comp in low:
                    indicators[f"component_{comp.replace('-', '_')}"] = "present"

            if found_parsed is None:
                parsed = parse_mitel_micollab_version(content, product_hint=product_hint)
                if parsed:
                    found_parsed = parsed
                    evidence.append(f"Version extracted from {fname}: {_format_version(*parsed)}")

        return found_parsed, evidence, indicators

    def _build_base_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443, 9443))) else "http"
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}"]
        return [f"https://{host}", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool], product_hint: str
    ) -> Tuple[Optional[Tuple[str, Tuple[int, ...]]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        mitel_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/ucs/micollab/version.json", "/ucs/micollab/", "/awc/", "/portal/", "/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                )
                body = ""
                headers: Dict[str, str] = {}
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(16384).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                combined = f"{server_hdr} {body[:4000]}".lower()
                if any(tok in combined for tok in ("micollab", "mitel", "nupoint", "mitel standard linux")):
                    mitel_detected = True

                for candidate in (body, server_hdr):
                    parsed = parse_mitel_micollab_version(candidate, product_hint=product_hint)
                    if parsed:
                        evidence.append(f"Extracted Mitel version from {url}: {_format_version(*parsed)}")
                        return parsed, True, True, evidence

        return None, service_responsive, mitel_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        product_hint = str(self.options.get("product") or "")
        raw_version = self.options.get("micollab_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        mitel_detected = False
        parsed: Optional[Tuple[str, Tuple[int, ...]]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_mitel_micollab_version(str(raw_version), product_hint=product_hint)
        elif project_dir:
            parsed, scan_ev, indicators = self._scan_local_dir(str(project_dir), product_hint)
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, mitel_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https, product_hint
            )
            evidence.extend(probe_ev)

        if not parsed:
            if mitel_detected:
                finding = (
                    "Mitel MiCollab interface detected, but exact version was not exposed passively. "
                    "Check version in MSL Server Manager or supply `--version`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Mitel MiCollab version metadata observed."
            else:
                finding = "Could not passively determine Mitel MiCollab / MiVB SVI version."

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MICOLLAB_ALL_CVES),
                "severity": "MEDIUM" if mitel_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade Mitel MiCollab to {MICOLLAB_FIXED_STR} (and MiVB SVI to {MIVB_SVI_FIXED_STR}), "
                    "and apply Mitel hardening KB000129466 restricting external access to management/AWV/NPM interfaces."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        prod, ver_tuple = parsed
        vuln, matched_cves, max_cvss, fixed, reason = evaluate_mitel_micollab_version(prod, ver_tuple)
        ver_display = _format_version(prod, ver_tuple)

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_product": prod,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade immediately to {fixed}. Apply Mitel KB000129466 access-control hardening "
                    "and restrict management/AWV/NPM endpoints from untrusted networks."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        res = {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(MICOLLAB_ALL_CVES if prod == "micollab" else MIVB_SVI_CVES),
            "severity": "NONE",
            "detected_product": prod,
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }
        if indicators:
            res["config_indicators"] = indicators
        return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Mitel MiCollab & MiVB SVI Multi-CVE Critical Compliance Audit "
            "(CVE-2026-155120 / 155121 / 146868 / 155119 / 155114 / 146888)"
        )
    )
    parser.add_argument("--target", required=True, help="Target URL, hostname/IP, or local directory")
    parser.add_argument("--version", dest="micollab_version", help="Override version (e.g. 10.3.0.18 or R2.1.0.9-5)")
    parser.add_argument("--product", choices=["micollab", "mivb_svi"], help="Optional product hint")
    parser.add_argument("--port", type=int, help="Optional target HTTP/HTTPS port")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with version/config manifests")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.micollab_version:
        opts["micollab_version"] = args.micollab_version
    if args.product:
        opts["product"] = args.product
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(MitelMicollabAuditPlugin(args.target, opts).run_audit())
