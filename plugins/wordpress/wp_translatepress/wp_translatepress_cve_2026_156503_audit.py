#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress TranslatePress Sensitive Information Exposure Audit
Target CVE:
  - CVE-2026-156503 (CVSS v3.1: 9.8, Critical): The TranslatePress – Translate
    Multilingual sites with AI Translation plugin for WordPress is vulnerable to
    Sensitive Information Exposure in all versions up to, and including, 3.4.3
    via the 'language' parameter of trp-ajax.php, enabling unauthenticated
    extraction of password reset tokens and administrator account takeover.

Affected & Patched Versions:
  - WordPress TranslatePress (`translatepress-multilingual`): <= 3.4.3 (Fixed in 3.4.4+)

Strictly read-only passive version check via WordPress static plugin metadata
(`readme.txt`, `index.php`, `package.json`, or HTML asset `?ver=` query strings),
read-only local WordPress directory inspection, or supplied version string.
Does NOT call `trp-ajax.php`, inject SQL comments, or modify WordPress state.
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


WP_TRANSLATEPRESS_CVES: List[str] = ["CVE-2026-156503"]
CVSS_SCORE = 9.8
FIXED_VERSION = "3.4.4"
FIXED_TUPLE = (3, 4, 4)
PLUGIN_SLUGS: Tuple[str, ...] = (
    "translatepress-multilingual",
    "translatepress-business",
)


def parse_wp_translatepress_version(
    text: str, allow_bare: bool = True
) -> Optional[Tuple[int, int, int]]:
    """
    Parse a WordPress TranslatePress version string into (major, minor, patch).
    Examples:
      - '3.4.3' -> (3, 4, 3)
      - 'Stable tag: 3.4.3' -> (3, 4, 3)
      - '/wp-content/plugins/translatepress-multilingual/assets/js/trp.js?ver=3.4.4' -> (3, 4, 4)
      - '{"version": "3.4.2"}' -> (3, 4, 2)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            val = str(data.get("version", "")).strip()
            if val:
                m_json = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?", val, re.IGNORECASE)
                if m_json:
                    return (
                        int(m_json.group(1)),
                        int(m_json.group(2)),
                        int(m_json.group(3) or 0),
                    )
    except Exception:
        pass

    patterns = [
        r"/wp-content/plugins/translatepress-[^/\"'\s>]+/[^\"'\s>]+?\?ver=v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"TranslatePress[^0-9\r\n]{1,35}v?(\d+)\.(\d+)(?:\.(\d+))?",
    ]
    if allow_bare:
        patterns.append(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b")

    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_translatepress_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-156503 (<= 3.4.3, patched in 3.4.4+)."""
    if version < FIXED_TUPLE:
        return True, FIXED_VERSION
    return False, FIXED_VERSION


class WPTranslatePressAuditPlugin(BasePlugin):
    name = "wp_translatepress_cve_2026_156503_audit"
    description = (
        "Passive version compliance check for WordPress TranslatePress sensitive "
        "information exposure vulnerability (CVE-2026-156503, CVSS 9.8)"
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
            "cve": WP_TRANSLATEPRESS_CVES[0],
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
            return bool(ports & {80, 443, 8080, 8443}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (80, 443, 8080, 8443):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("http", "https", "wordpress", "nginx", "apache")):
                    return True
            return False
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = ["readme.txt", "index.php", "translatepress.php", "package.json"]
        for slug in PLUGIN_SLUGS:
            candidate_files.extend(
                [
                    os.path.join("wp-content", "plugins", slug, "readme.txt"),
                    os.path.join("wp-content", "plugins", slug, "index.php"),
                    os.path.join("wp-content", "plugins", slug, "translatepress.php"),
                    os.path.join("wp-content", "plugins", slug, "package.json"),
                ]
            )

        for rel_path in candidate_files:
            fpath = os.path.join(base_dir, rel_path)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(65536)
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {rel_path}: {e}")
                continue
            if (
                rel_path in ("readme.txt", "index.php", "translatepress.php", "package.json")
                and "translatepress" not in content.lower()
            ):
                continue
            parsed = parse_wp_translatepress_version(content)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {rel_path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        candidate_paths = (
            "/wp-content/plugins/translatepress-multilingual/readme.txt",
            "/wp-content/plugins/translatepress-multilingual/package.json",
            "/",
        )
        for path in candidate_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                evidence.append(f"HTTP probe {url} returned status {e.code}")
                continue
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if path == "/" and "translatepress" not in body.lower():
                continue
            parsed = parse_wp_translatepress_version(body, allow_bare=(path != "/"))
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("plugin_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied plugin_version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_TRANSLATEPRESS_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine WordPress TranslatePress plugin version.",
                "remediation": (
                    f"Ensure TranslatePress (`translatepress-multilingual`) is updated to {FIXED_VERSION} "
                    "or later, or deactivate/remove the plugin until patched."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_translatepress_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_TRANSLATEPRESS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized WordPress TranslatePress version format: '{raw_version}'.",
                "remediation": f"Update TranslatePress (`translatepress-multilingual`) to {FIXED_VERSION} or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_translatepress_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(WP_TRANSLATEPRESS_CVES),
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"WordPress TranslatePress {ver_display} (<= 3.4.3) is vulnerable to "
                    f"{WP_TRANSLATEPRESS_CVES[0]} (unauthenticated sensitive information exposure "
                    "allowing password reset token disclosure and account takeover)."
                ),
                "remediation": (
                    f"Upgrade TranslatePress (`translatepress-multilingual`) immediately to version {fixed} "
                    "or later, and rotate active password reset tokens or review administrator accounts."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(WP_TRANSLATEPRESS_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"WordPress TranslatePress {ver_display} is patched ({fixed}+).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="WordPress TranslatePress CVE-2026-156503 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local WordPress directory"
    )
    parser.add_argument(
        "--version", dest="plugin_version", help="Override detected version string (e.g. 3.4.3)"
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local WordPress or plugin directory containing readme.txt",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.plugin_version:
        opts["plugin_version"] = args.plugin_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(WPTranslatePressAuditPlugin(args.target, opts).run_audit())
