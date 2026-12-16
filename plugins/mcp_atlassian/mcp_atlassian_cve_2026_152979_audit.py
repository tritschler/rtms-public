#!/usr/bin/env python3
"""
RTMS Audit Plugin — Atlassian MCP Server (`mcp-atlassian`) Multi-CVE Compliance Audit
Target CVEs (2 Critical CVEs, CVSS v4.0: 9.3–10.0):
  - CVE-2026-152979 (CVSS v4.0: 10.0, Critical): Authentication bypass in SSE
    transport middleware affecting `mcp-atlassian` from 0.22.0 before 0.23.1
    (Fixed in 0.23.1+).
  - CVE-2026-152952 (CVSS v4.0: 9.3, Critical): Path injection and SSRF flaw
    affecting `mcp-atlassian` before 0.24.1 (Fixed in 0.24.1+).

Affected & Patched Versions:
  - 0.22.0 <= version < 0.23.1: Affected by CVE-2026-152979 (10.0) & CVE-2026-152952 (9.3)
  - < 0.22.0 or 0.23.1 <= version < 0.24.1: Affected by CVE-2026-152952 (9.3)
  - >= 0.24.1: Compliant (patched for both CVEs)

Strictly read-only passive version check via:
  1. Inventory/SBOM supplied `--version` string
  2. Read-only local project manifest/lockfile inspection (`--path`: `pyproject.toml`,
     `requirements.txt`, `uv.lock`, `poetry.lock`, or local Python package metadata)
  3. Read-only HTTP/HTTPS GET on public metadata endpoints (`/healthz`, `/health`, `/version`, `/`)
Never invokes `/sse`, `/messages`, or any Jira/Confluence MCP tools.
"""

import argparse
import importlib.metadata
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


MCP_ATLASSIAN_CVES: List[str] = ["CVE-2026-152979", "CVE-2026-152952"]

MIN_152979_VERSION: Tuple[int, int, int] = (0, 22, 0)
FIXED_152979_VERSION: Tuple[int, int, int] = (0, 23, 1)
FIXED_152952_VERSION: Tuple[int, int, int] = (0, 24, 1)


def parse_mcp_atlassian_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an `mcp-atlassian` version string into (major, minor, patch).
    Examples:
      - '0.22.0' -> (0, 22, 0)
      - 'v0.23.1' -> (0, 23, 1)
      - 'mcp-atlassian==0.24.0' -> (0, 24, 0)
      - '{"serverInfo": {"name": "mcp-atlassian", "version": "0.24.1"}}' -> (0, 24, 1)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r'name\s*=\s*["\']mcp[_-]atlassian["\'][\s\S]{0,160}?version\s*=\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r'mcp[_-]atlassian["\']?\s*(?:==|>=|<=|~=|@|:|=|\s)\s*["\']?v?(\d+)\.(\d+)\.(\d+)\b',
        r'"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?"',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def format_mcp_atlassian_version(version: Tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def evaluate_mcp_atlassian_version(
    version: Tuple[int, int, int]
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate a parsed `mcp-atlassian` version tuple against CVE-2026-152979 and CVE-2026-152952.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ver_str = format_mcp_atlassian_version(version)
    matched: List[str] = []

    if MIN_152979_VERSION <= version < FIXED_152979_VERSION:
        matched.append("CVE-2026-152979")
    if version < FIXED_152952_VERSION:
        matched.append("CVE-2026-152952")

    if matched:
        max_cvss = 10.0 if "CVE-2026-152979" in matched else 9.3
        return (
            True,
            matched,
            max_cvss,
            "0.24.1",
            (
                f"mcp-atlassian {ver_str} is vulnerable to {', '.join(matched)} "
                f"(CVSS v4.0 up to {max_cvss}; patched in 0.24.1)."
            ),
        )

    return (
        False,
        [],
        0.0,
        "0.24.1",
        f"mcp-atlassian {ver_str} is at or above patched version 0.24.1 for CVE-2026-152979 and CVE-2026-152952.",
    )


class MCPAtlassianAuditPlugin(BasePlugin):
    name = "mcp_atlassian_cve_2026_152979_audit"
    description = (
        "Passive version compliance check for Atlassian MCP Server (mcp-atlassian) "
        "SSE authentication bypass and path injection/SSRF flaws "
        "(CVE-2026-152979 / CVE-2026-152952, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "mcp_atlassian_cve_2026_152979_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(MCP_ATLASSIAN_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 9000))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _inspect_local_manifests(self, search_path: str) -> Tuple[Optional[str], List[str]]:
        """Read-only inspection of Python dependency manifests/lockfiles for mcp-atlassian."""
        evidence: List[str] = []
        candidate_files: List[str] = []
        if os.path.isfile(search_path):
            candidate_files.append(search_path)
        elif os.path.isdir(search_path):
            for fname in ("uv.lock", "poetry.lock", "requirements.txt", "pyproject.toml", "package-lock.json"):
                fpath = os.path.join(search_path, fname)
                if os.path.isfile(fpath):
                    candidate_files.append(fpath)

        for fpath in candidate_files:
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                if "mcp-atlassian" in content.lower() or "mcp_atlassian" in content.lower():
                    parsed = parse_mcp_atlassian_version(content)
                    if parsed:
                        ver_str = format_mcp_atlassian_version(parsed)
                        evidence.append(f"Read-only manifest {fpath} reports mcp-atlassian {ver_str}")
                        return ver_str, evidence
            except Exception as e:
                evidence.append(f"Unable to read manifest {fpath}: {e}")
        return None, evidence

    def _inspect_local_installed_pkg(self) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        for dist_name in ("mcp-atlassian", "mcp_atlassian"):
            try:
                ver = importlib.metadata.version(dist_name)
                if ver:
                    evidence.append(f"Local Python environment package metadata reports {dist_name} {ver}")
                    return ver, evidence
            except importlib.metadata.PackageNotFoundError:
                continue
            except Exception as e:
                evidence.append(f"Local metadata check for {dist_name} failed: {e}")
        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively check public health/version metadata endpoints (never touches /sse or /messages)."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/healthz", "/health", "/version", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/plain, */*",
                },
                method="GET",
            )
            body = ""
            headers_blob = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(32768).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in e.headers.items()) if e.headers else ""
                    body = e.read(16384).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            if "atlassian" in combined.lower() or "mcp-atlassian" in combined.lower() or "mcp_atlassian" in combined.lower():
                try:
                    data = json.loads(body)
                    if isinstance(data, dict):
                        ver_val = data.get("version") or (
                            data.get("serverInfo", {}).get("version")
                            if isinstance(data.get("serverInfo"), dict)
                            else None
                        )
                        if ver_val:
                            parsed = parse_mcp_atlassian_version(str(ver_val))
                            if parsed:
                                ver_str = format_mcp_atlassian_version(parsed)
                                evidence.append(f"Passively extracted mcp-atlassian version from JSON at {path}: {ver_str}")
                                return ver_str, evidence
                except json.JSONDecodeError:
                    pass

                parsed = parse_mcp_atlassian_version(combined)
                if parsed:
                    ver_str = format_mcp_atlassian_version(parsed)
                    evidence.append(f"Passively extracted mcp-atlassian version from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"mcp-atlassian fingerprint observed at {path}, but version string not exposed.")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("mcp_atlassian_version") or self.options.get("version")
        local_path = self.options.get("path")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied mcp_atlassian_version option: {raw_version}")
        elif local_path:
            raw_version, mf_ev = self._inspect_local_manifests(str(local_path))
            evidence.extend(mf_ev)
        else:
            if self.target.strip().lower() in ("localhost", "127.0.0.1", "::1"):
                raw_version, pkg_ev = self._inspect_local_installed_pkg()
                evidence.extend(pkg_ev)
            if not raw_version and self.target:
                raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
                evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MCP_ATLASSIAN_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine mcp-atlassian version "
                    "(provide --version from package inventory/SBOM or --path to a lockfile/manifest)."
                ),
                "remediation": (
                    "Upgrade mcp-atlassian to version 0.24.1 or later, enforce authentication on all "
                    "transport routes, and restrict network exposure of the MCP server."
                ),
                "evidence": evidence,
            }

        parsed = parse_mcp_atlassian_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MCP_ATLASSIAN_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized mcp-atlassian version format: '{raw_version}'.",
                "remediation": "Upgrade mcp-atlassian to version 0.24.1 or later.",
                "evidence": evidence,
            }

        vuln, matched_cves, max_cvss, fixed, reason = evaluate_mcp_atlassian_version(parsed)
        ver_display = format_mcp_atlassian_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade mcp-atlassian immediately to version {fixed} or later "
                    "(0.23.1 resolves CVE-2026-152979; 0.24.1 resolves CVE-2026-152952). "
                    "Review Jira/Confluence API audit logs and rotate exposed operator credentials if applicable."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(MCP_ATLASSIAN_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Atlassian MCP Server (mcp-atlassian) CVE-2026-152979 / CVE-2026-152952 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL, hostname, or localhost")
    parser.add_argument("--version", dest="mcp_atlassian_version", help="Override detected mcp-atlassian version (e.g. 0.23.0)")
    parser.add_argument("--path", dest="path", help="Optional local project directory or manifest/lockfile path")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.mcp_atlassian_version:
        opts["mcp_atlassian_version"] = args.mcp_atlassian_version
    if args.path:
        opts["path"] = args.path
    print(MCPAtlassianAuditPlugin(args.target, opts).run_audit())
