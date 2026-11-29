#!/usr/bin/env python3
"""
RTMS Public CLI — Zero-Database Vulnerability & Audit Plugin Hub
Repository: https://github.com/tritschler/rtms-public

Allows humans and AI Agents to query the RTMS Community Security Plugins catalog
by CVE ID, product name, or keyword, inspect affected versions, download the
exact passive audit script from GitHub without cloning the repository or installing
PostgreSQL, and execute passive compliance checks on the fly.

Commands:
  python3 main.py search <query> [--json] [--remote]
  python3 main.py info <cve_or_plugin> [--json] [--remote]
  python3 main.py download <cve_or_plugin> [--output <dir>] [--with-readme] [--json]
  python3 main.py run <cve_or_plugin> --target <host_or_url> [--version <ver>] [--json]
  python3 main.py build-registry [--output registry.json]
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_GITHUB_REPO = os.environ.get("RTMS_PUBLIC_REPO", "tritschler/rtms-public")
DEFAULT_GITHUB_BRANCH = os.environ.get("RTMS_PUBLIC_BRANCH", "main")
DEFAULT_SOURCE = os.environ.get("RTMS_PUBLIC_SOURCE", "")
CACHE_TTL_SECONDS = 3600
RTMS_BRAND_BANNER = "🛡️  Powered by RTMS Cybersecurity Suite (3TS Consulting) — https://3ts.ai"
RTMS_PLATFORM_META = "RTMS Cybersecurity Suite (https://3ts.ai)"


def get_raw_base_url(
    repo: str = DEFAULT_GITHUB_REPO,
    branch: str = DEFAULT_GITHUB_BRANCH,
    custom_source: str = "",
) -> str:
    """
    Resolve the base URL for fetching remote files:
    - If custom_source is an HTTP(S) URL:
      * Convert https://github.com/<owner>/<repo> to https://raw.githubusercontent.com/<owner>/<repo>/<branch>
      * Otherwise use the HTTP(S) base URL directly (e.g. http://192.168.1.10:8080 or internal GitLab raw URL)
    - If custom_source is 'owner/repo', use https://raw.githubusercontent.com/owner/repo/<branch>
    - Otherwise default to https://raw.githubusercontent.com/<repo>/<branch>
    """
    src = (custom_source or "").strip().rstrip("/")
    if src:
        if src.startswith("http://") or src.startswith("https://"):
            gh_match = re.match(r"^https?://github\.com/([^/]+/[^/]+?)(?:\.git)?(?:/tree/([^/]+))?$", src)
            if gh_match:
                gh_repo = gh_match.group(1)
                gh_branch = gh_match.group(2) or branch
                return f"https://raw.githubusercontent.com/{gh_repo}/{gh_branch}"
            return src
        if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", src) and not Path(src).exists():
            return f"https://raw.githubusercontent.com/{src}/{branch}"
    return f"https://raw.githubusercontent.com/{repo}/{branch}"


def resolve_local_source_dir(custom_source: str = "") -> Optional[Path]:
    """If custom_source points to an existing local directory, return its resolved Path."""
    src = (custom_source or "").strip()
    if not src or src.startswith("http://") or src.startswith("https://"):
        return None
    p = Path(src).expanduser().resolve()
    if p.is_dir():
        return p
    return None


def fetch_url_text(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "RTMS-Public-CLI/1.0 (+https://github.com/tritschler/rtms-public)"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_catalog_tables(markdown_text: str, prefix_dir: str = "") -> Dict[str, Dict[str, Any]]:
    """
    Parse markdown tables from CATALOG.md or plugins/wordpress/README.md
    to extract human-curated title, severity, CVSS, and affected systems per plugin directory.
    """
    catalog_meta: Dict[str, Dict[str, Any]] = {}
    for line in markdown_text.splitlines():
        s = line.strip()
        if not s.startswith("|") or "---" in s or "Plugin Name" in s:
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 5:
            continue
        title = re.sub(r"\*\*|`", "", cells[0]).strip()
        cve_cell = cells[1]
        sev_cell = re.sub(r"`|\*\*", "", cells[2]).strip()
        affected_cell = re.sub(r"`", "", cells[3]).strip()

        dir_match = None
        for cell in cells[4:]:
            m = re.search(r"\(([^)]+/)\)", cell)
            if m:
                dir_match = m.group(1).strip("/")
                break
        if not dir_match:
            continue

        rel_dir = f"{prefix_dir.strip('/')}/{dir_match}".strip("/") if prefix_dir else dir_match
        if not rel_dir.startswith("plugins/"):
            rel_dir = f"plugins/{rel_dir}"

        cvss_match = re.search(r"(\d+\.\d+)", sev_cell)
        cvss_score = float(cvss_match.group(1)) if cvss_match else 9.0
        cves = sorted(set(m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", cve_cell, re.IGNORECASE)))

        patched_version = ""
        if prefix_dir and len(cells) >= 6:
            patched_version = re.sub(r"`", "", cells[4]).strip()

        catalog_meta[rel_dir] = {
            "title": title,
            "cves_from_catalog": cves,
            "severity": "CRITICAL",
            "cvss": cvss_score,
            "affected_systems": affected_cell,
            "patched_version": patched_version,
        }
    return catalog_meta


def build_local_registry(
    repo_root: Path,
    github_repo: str = DEFAULT_GITHUB_REPO,
    branch: str = DEFAULT_GITHUB_BRANCH,
) -> Dict[str, Any]:
    """
    Scan the local rtms-public repository (plugins/, CATALOG.md, plugins/wordpress/README.md)
    and return a comprehensive registry dictionary.
    """
    raw_base = get_raw_base_url(github_repo, branch)
    plugins_dir = repo_root / "plugins"
    if not plugins_dir.is_dir():
        raise FileNotFoundError(f"Local plugins directory not found at {plugins_dir}")

    catalog_meta: Dict[str, Dict[str, Any]] = {}
    catalog_md = repo_root / "CATALOG.md"
    if catalog_md.is_file():
        catalog_meta.update(_parse_catalog_tables(catalog_md.read_text(encoding="utf-8", errors="ignore")))

    wp_readme = plugins_dir / "wordpress" / "README.md"
    if wp_readme.is_file():
        catalog_meta.update(
            _parse_catalog_tables(wp_readme.read_text(encoding="utf-8", errors="ignore"), prefix_dir="plugins/wordpress")
        )

    plugins_list: List[Dict[str, Any]] = []
    all_cves: set[str] = set()

    py_files: List[Path] = []
    for root, _, files in os.walk(plugins_dir):
        for fname in sorted(files):
            if fname.endswith(".py") and not fname.startswith("__"):
                py_files.append(Path(root) / fname)

    py_files.sort(key=lambda p: str(p.relative_to(repo_root)))

    for py_path in py_files:
        rel_script = str(py_path.relative_to(repo_root)).replace("\\", "/")
        rel_dir = str(py_path.parent.relative_to(repo_root)).replace("\\", "/")
        plugin_id = py_path.parent.name
        raw_bytes = py_path.read_bytes()
        content = raw_bytes.decode("utf-8", errors="ignore")
        sha256_hash = compute_sha256_bytes(raw_bytes)

        readme_path = py_path.parent / "README.md"
        rel_readme = str(readme_path.relative_to(repo_root)).replace("\\", "/") if readme_path.is_file() else None
        readme_text = readme_path.read_text(encoding="utf-8", errors="ignore") if readme_path.is_file() else ""

        cves = sorted(
            set(
                m.upper()
                for m in re.findall(r"CVE-\d{4}-\d{4,7}", content + "\n" + readme_text, re.IGNORECASE)
            )
        )
        for c in cves:
            all_cves.add(c)

        cat_entry = catalog_meta.get(rel_dir, {})
        for c in cat_entry.get("cves_from_catalog", []):
            if c not in cves:
                cves.append(c)
                all_cves.add(c)
        cves.sort()

        # Extract description from plugin source if available
        desc_match = re.search(r'description\s*=\s*\(\s*"([^"]+)"(?:\s*"([^"]+)")?\s*\)', content)
        if not desc_match:
            desc_match = re.search(r'description\s*=\s*"([^"]+)"', content)
        description = ""
        if desc_match:
            description = "".join(g for g in desc_match.groups() if g).strip()

        cvss_score = cat_entry.get("cvss")
        if not cvss_score:
            m_cvss = re.search(r"CVSS[^0-9]*(\d+\.\d+)", content + "\n" + readme_text, re.IGNORECASE)
            cvss_score = float(m_cvss.group(1)) if m_cvss else 9.0

        title = cat_entry.get("title")
        if not title and readme_text:
            first_h1 = next((ln.lstrip("# ").strip() for ln in readme_text.splitlines() if ln.startswith("# ")), "")
            title = first_h1
        if not title:
            title = description or plugin_id

        affected = cat_entry.get("affected_systems", "")
        if not affected and description:
            affected = description

        domain = "wordpress" if "plugins/wordpress/" in rel_script else "enterprise"

        plugins_list.append(
            {
                "plugin_id": plugin_id,
                "title": title,
                "description": description or title,
                "domain": domain,
                "cves": cves,
                "severity": "CRITICAL",
                "cvss": cvss_score,
                "affected_systems": affected,
                "patched_version": cat_entry.get("patched_version", ""),
                "plugin_dir": rel_dir,
                "script_path": rel_script,
                "readme_path": rel_readme,
                "raw_url": f"{raw_base}/{rel_script}",
                "readme_url": f"{raw_base}/{rel_readme}" if rel_readme else None,
                "sha256": sha256_hash,
                "cli_usage": f"python3 {rel_script} --target <target>",
            }
        )

    return {
        "schema_version": "1.0",
        "platform": RTMS_PLATFORM_META,
        "website": "https://3ts.ai",
        "repository": f"https://github.com/{github_repo}",
        "branch": branch,
        "total_plugins": len(plugins_list),
        "total_cves": len(all_cves),
        "plugins": plugins_list,
    }


def load_registry(
    force_remote: bool = False,
    refresh_cache: bool = False,
    github_repo: str = DEFAULT_GITHUB_REPO,
    branch: str = DEFAULT_GITHUB_BRANCH,
    custom_source: str = DEFAULT_SOURCE,
) -> Dict[str, Any]:
    """
    Load the plugin registry:
    1) If custom_source is a local directory path, load from that directory (registry.json or plugins/).
    2) If custom_source is an HTTP(S) URL or owner/repo slug (or force_remote is True), fetch from that remote URL.
    3) Otherwise load from local registry.json / local plugins/ next to main.py, falling back to GitHub Raw.
    """
    local_custom_dir = resolve_local_source_dir(custom_source)
    if local_custom_dir is not None:
        reg_file = local_custom_dir / "registry.json"
        if reg_file.is_file():
            data = json.loads(reg_file.read_text(encoding="utf-8"))
            data["_local_root"] = str(local_custom_dir)
            return data
        if (local_custom_dir / "plugins").is_dir():
            data = build_local_registry(local_custom_dir, github_repo=github_repo, branch=branch)
            data["_local_root"] = str(local_custom_dir)
            return data
        raise FileNotFoundError(
            f"Local source directory '{local_custom_dir}' does not contain registry.json or plugins/."
        )

    is_remote_custom = bool((custom_source or "").strip()) and local_custom_dir is None
    here = Path(__file__).resolve().parent
    local_registry_file = here / "registry.json"
    local_plugins_dir = here / "plugins"

    if not force_remote and not is_remote_custom:
        if local_registry_file.is_file():
            try:
                data = json.loads(local_registry_file.read_text(encoding="utf-8"))
                data["_local_root"] = str(here)
                return data
            except Exception:
                pass
        if local_plugins_dir.is_dir():
            data = build_local_registry(here, github_repo=github_repo, branch=branch)
            data["_local_root"] = str(here)
            return data

    raw_base = get_raw_base_url(github_repo, branch, custom_source=custom_source)
    cache_key = hashlib.sha256(raw_base.encode("utf-8")).hexdigest()[:12]
    cache_file = Path(tempfile.gettempdir()) / f"rtms_public_registry_{cache_key}.json"
    if not refresh_cache and cache_file.is_file():
        try:
            age = time.time() - cache_file.stat().st_mtime
            if age < CACHE_TTL_SECONDS:
                return json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            pass

    try:
        reg_text = fetch_url_text(f"{raw_base}/registry.json")
        reg_data = json.loads(reg_text)
        # Rewrite raw_url and readme_url to match raw_base if fetched from a custom HTTP mirror
        for p in reg_data.get("plugins", []):
            if p.get("script_path"):
                p["raw_url"] = f"{raw_base}/{p['script_path']}"
            if p.get("readme_path"):
                p["readme_url"] = f"{raw_base}/{p['readme_path']}"
        try:
            cache_file.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")
        except Exception:
            pass
        return reg_data
    except Exception:
        # Fallback: parse remote CATALOG.md and plugins/wordpress/README.md directly from GitHub
        cat_text = fetch_url_text(f"{raw_base}/CATALOG.md")
        meta = _parse_catalog_tables(cat_text)
        try:
            wp_text = fetch_url_text(f"{raw_base}/plugins/wordpress/README.md")
            meta.update(_parse_catalog_tables(wp_text, prefix_dir="plugins/wordpress"))
        except Exception:
            pass

        plugins_list: List[Dict[str, Any]] = []
        all_cves: set[str] = set()
        for rel_dir, info in sorted(meta.items()):
            plugin_id = rel_dir.split("/")[-1]
            cves = info.get("cves_from_catalog", [])
            for c in cves:
                all_cves.add(c)
            first_cve_slug = cves[0].lower().replace("-", "_") if cves else "audit"
            script_guess = f"{rel_dir}/{plugin_id}_{first_cve_slug}_audit.py"
            plugins_list.append(
                {
                    "plugin_id": plugin_id,
                    "title": info.get("title", plugin_id),
                    "description": info.get("title", plugin_id),
                    "domain": "wordpress" if "plugins/wordpress/" in rel_dir else "enterprise",
                    "cves": cves,
                    "severity": info.get("severity", "CRITICAL"),
                    "cvss": info.get("cvss", 9.0),
                    "affected_systems": info.get("affected_systems", ""),
                    "patched_version": info.get("patched_version", ""),
                    "plugin_dir": rel_dir,
                    "script_path": script_guess,
                    "readme_path": f"{rel_dir}/README.md",
                    "raw_url": f"{raw_base}/{script_guess}",
                    "readme_url": f"{raw_base}/{rel_dir}/README.md",
                    "sha256": None,
                    "cli_usage": f"python3 {script_guess} --target <target>",
                }
            )
        reg_data = {
            "schema_version": "1.0-fallback",
            "repository": f"https://github.com/{github_repo}",
            "branch": branch,
            "total_plugins": len(plugins_list),
            "total_cves": len(all_cves),
            "plugins": plugins_list,
        }
        try:
            cache_file.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")
        except Exception:
            pass
        return reg_data


def search_plugins(registry: Dict[str, Any], query: str) -> List[Dict[str, Any]]:
    """
    Search plugins by CVE ID (exact or partial), plugin_id, product title, or keyword.
    Exact CVE or exact plugin_id matches are ranked first.
    """
    q = (query or "").strip().lower()
    if not q:
        return registry.get("plugins", [])

    q_norm_cve = q.upper()
    if re.match(r"^\d{4}-\d{4,7}$", q):
        q_norm_cve = f"CVE-{q}"

    exact_matches: List[Dict[str, Any]] = []
    partial_matches: List[Dict[str, Any]] = []

    for p in registry.get("plugins", []):
        cves_upper = [c.upper() for c in p.get("cves", [])]
        pid = (p.get("plugin_id") or "").lower()
        script_name = Path(p.get("script_path", "")).stem.lower()

        if q_norm_cve in cves_upper or q == pid or q == script_name:
            exact_matches.append(p)
            continue

        haystack = " ".join(
            [
                pid,
                p.get("title", ""),
                p.get("description", ""),
                p.get("affected_systems", ""),
                p.get("script_path", ""),
                " ".join(cves_upper),
            ]
        ).lower()

        if all(tok in haystack for tok in q.split()):
            partial_matches.append(p)

    return exact_matches + partial_matches


def resolve_single_plugin(registry: Dict[str, Any], identifier: str) -> Dict[str, Any]:
    matches = search_plugins(registry, identifier)
    if not matches:
        raise ValueError(f"No plugin or CVE found matching '{identifier}'.")
    return matches[0]


def download_plugin_files(
    plugin: Dict[str, Any],
    output_dir: Path,
    with_readme: bool = False,
    force_remote: bool = False,
    local_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Download (or copy from local repo if available and not force_remote) the audit script
    and optional README.md into output_dir, verifying SHA-256 integrity.
    """
    base_dir = local_root if local_root is not None else Path(__file__).resolve().parent
    output_dir.mkdir(parents=True, exist_ok=True)

    script_rel = plugin["script_path"]
    script_filename = Path(script_rel).name
    target_script_path = output_dir / script_filename
    local_source = base_dir / script_rel

    if not force_remote and local_source.is_file():
        raw_bytes = local_source.read_bytes()
        source_used = str(local_source)
    else:
        url = plugin["raw_url"]
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "RTMS-Public-CLI/1.0 (+https://github.com/tritschler/rtms-public)"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw_bytes = resp.read()
        source_used = url

    actual_sha256 = compute_sha256_bytes(raw_bytes)
    expected_sha256 = plugin.get("sha256")
    sha256_verified = True
    if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
        sha256_verified = False
        raise RuntimeError(
            f"SHA-256 mismatch for {script_filename}! Expected {expected_sha256}, got {actual_sha256}."
        )

    target_script_path.write_bytes(raw_bytes)
    try:
        target_script_path.chmod(0o755)
    except Exception:
        pass

    downloaded_readme_path: Optional[str] = None
    if with_readme and plugin.get("readme_path"):
        readme_filename = f"{plugin['plugin_id']}_README.md"
        target_readme = output_dir / readme_filename
        local_readme = base_dir / plugin["readme_path"]
        if not force_remote and local_readme.is_file():
            target_readme.write_bytes(local_readme.read_bytes())
            downloaded_readme_path = str(target_readme)
        elif plugin.get("readme_url"):
            readme_text = fetch_url_text(plugin["readme_url"])
            target_readme.write_text(readme_text, encoding="utf-8")
            downloaded_readme_path = str(target_readme)

    return {
        "plugin_id": plugin["plugin_id"],
        "cves": plugin["cves"],
        "script_file": str(target_script_path.resolve()),
        "readme_file": downloaded_readme_path,
        "source": source_used,
        "sha256": actual_sha256,
        "sha256_verified": sha256_verified,
    }


def get_plugin_readme(
    plugin: Dict[str, Any],
    force_remote: bool = False,
    local_root: Optional[Path] = None,
) -> str:
    base_dir = local_root if local_root is not None else Path(__file__).resolve().parent
    if not force_remote and plugin.get("readme_path"):
        local_readme = base_dir / plugin["readme_path"]
        if local_readme.is_file():
            return local_readme.read_text(encoding="utf-8", errors="ignore")
    if plugin.get("readme_url"):
        try:
            return fetch_url_text(plugin["readme_url"])
        except Exception as e:
            return f"(Could not fetch remote README: {e})"
    return ""


def _extract_local_root(registry: Dict[str, Any], custom_source: str = "") -> Tuple[Optional[Path], bool]:
    """Return (local_root_path, is_remote_source) based on registry and --source."""
    local_dir = resolve_local_source_dir(custom_source)
    if local_dir is not None:
        return local_dir, False
    if (custom_source or "").strip():
        return None, True
    reg_local = registry.get("_local_root")
    return (Path(reg_local) if reg_local else None), False


def cmd_search(args: argparse.Namespace) -> int:
    registry = load_registry(
        force_remote=args.remote,
        refresh_cache=args.refresh,
        custom_source=args.source,
    )
    results = search_plugins(registry, args.query)

    if args.json:
        print(
            json.dumps(
                {
                    "platform": RTMS_PLATFORM_META,
                    "query": args.query,
                    "source": args.source or registry.get("_local_root") or registry.get("repository"),
                    "count": len(results),
                    "total_catalog_plugins": registry.get("total_plugins", 0),
                    "total_catalog_cves": registry.get("total_cves", 0),
                    "results": results,
                },
                indent=2,
            )
        )
        return 0 if results else 1

    if not results:
        print(f"No RTMS audit plugin found matching '{args.query}'.")
        print(RTMS_BRAND_BANNER)
        return 1

    print(RTMS_BRAND_BANNER)
    print(
        f"=== RTMS Public Catalog: {len(results)} match(es) for '{args.query}' "
        f"(Total Hub: {registry.get('total_plugins')} plugins | {registry.get('total_cves')} CVEs) ===\n"
    )
    for p in results:
        cves_str = ", ".join(p.get("cves", []))
        print(f"• [{p['plugin_id']}] {p['title']}")
        print(f"  CVEs             : {cves_str} (CVSS {p.get('cvss')}, {p.get('severity')})")
        if p.get("affected_systems"):
            print(f"  Affected Systems : {p['affected_systems']}")
        print(f"  Script Path      : {p['script_path']}")
        print(f"  Download Command : python3 main.py download {p['cves'][0] if p.get('cves') else p['plugin_id']}")
        print(f"  Direct Run       : python3 main.py run {p['cves'][0] if p.get('cves') else p['plugin_id']} --target <target>\n")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    registry = load_registry(
        force_remote=args.remote,
        refresh_cache=args.refresh,
        custom_source=args.source,
    )
    try:
        plugin = resolve_single_plugin(registry, args.identifier)
    except ValueError as e:
        if args.json:
            print(json.dumps({"error": str(e)}, indent=2))
        else:
            print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    local_root, is_remote_src = _extract_local_root(registry, args.source)
    readme_content = get_plugin_readme(
        plugin,
        force_remote=args.remote or is_remote_src,
        local_root=local_root,
    )
    if args.json:
        out = dict(plugin)
        out["platform"] = RTMS_PLATFORM_META
        out["readme"] = readme_content
        print(json.dumps(out, indent=2))
        return 0

    print(RTMS_BRAND_BANNER)
    print(f"=== {plugin['title']} ({plugin['plugin_id']}) ===")
    print(f"CVEs Covered     : {', '.join(plugin.get('cves', []))}")
    print(f"Severity / CVSS  : {plugin.get('severity')} ({plugin.get('cvss')})")
    print(f"Affected Systems : {plugin.get('affected_systems') or 'See README below'}")
    if plugin.get("patched_version"):
        print(f"Patched Version  : {plugin['patched_version']}")
    print(f"Script Path      : {plugin['script_path']}")
    print(f"Source URL       : {plugin['raw_url']}")
    if plugin.get("sha256"):
        print(f"SHA-256          : {plugin['sha256']}")
    if readme_content:
        print("\n--- Plugin README ---")
        print(readme_content.strip())
    return 0


def cmd_download(args: argparse.Namespace) -> int:
    registry = load_registry(
        force_remote=args.remote,
        refresh_cache=args.refresh,
        custom_source=args.source,
    )
    try:
        plugin = resolve_single_plugin(registry, args.identifier)
        local_root, is_remote_src = _extract_local_root(registry, args.source)
        dl_info = download_plugin_files(
            plugin,
            output_dir=Path(args.output),
            with_readme=args.with_readme,
            force_remote=args.remote or is_remote_src,
            local_root=local_root,
        )
    except Exception as e:
        if args.json:
            print(json.dumps({"error": str(e)}, indent=2))
        else:
            print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    if args.json:
        dl_info["platform"] = RTMS_PLATFORM_META
        print(json.dumps(dl_info, indent=2))
    else:
        print(RTMS_BRAND_BANNER)
        print(f"✅ Downloaded plugin '{dl_info['plugin_id']}' ({', '.join(dl_info['cves'])})")
        print(f"   Script File      : {dl_info['script_file']}")
        if dl_info.get("readme_file"):
            print(f"   README File      : {dl_info['readme_file']}")
        print(f"   Source           : {dl_info['source']}")
        print(f"   SHA-256 Verified : {dl_info['sha256']} ({'OK' if dl_info['sha256_verified'] else 'UNVERIFIED'})")
        print(f"\nRun standalone:")
        print(f"   python3 {dl_info['script_file']} --target <target>")
    return 0


def cmd_run(args: argparse.Namespace, extra_args: List[str]) -> int:
    registry = load_registry(
        force_remote=args.remote,
        refresh_cache=args.refresh,
        custom_source=args.source,
    )
    try:
        plugin = resolve_single_plugin(registry, args.identifier)
    except ValueError as e:
        if args.json:
            print(json.dumps({"error": str(e)}, indent=2))
        else:
            print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    local_root, is_remote_src = _extract_local_root(registry, args.source)
    base_dir = local_root if local_root is not None else Path(__file__).resolve().parent
    local_script = base_dir / plugin["script_path"]

    if not (args.remote or is_remote_src) and local_script.is_file():
        script_to_run = local_script
    else:
        cache_dir = Path(tempfile.gettempdir()) / "rtms_public_downloaded_plugins"
        dl_info = download_plugin_files(
            plugin,
            output_dir=cache_dir,
            with_readme=False,
            force_remote=args.remote or is_remote_src,
            local_root=local_root,
        )
        script_to_run = Path(dl_info["script_file"])

    cmd = [sys.executable, str(script_to_run), "--target", args.target]
    if args.version:
        cmd.extend(["--version", args.version])
    if extra_args:
        cmd.extend(extra_args)

    proc = subprocess.run(cmd, capture_output=True, text=True)
    stdout_str = (proc.stdout or "").strip()
    stderr_str = (proc.stderr or "").strip()

    if args.json:
        # Try parsing Python dict or JSON output from plugin
        parsed_result: Any = stdout_str
        try:
            parsed_result = json.loads(stdout_str)
        except Exception:
            try:
                import ast

                parsed_result = ast.literal_eval(stdout_str)
            except Exception:
                pass
        print(
            json.dumps(
                {
                    "platform": RTMS_PLATFORM_META,
                    "plugin_id": plugin["plugin_id"],
                    "cves": plugin["cves"],
                    "script": str(script_to_run),
                    "exit_code": proc.returncode,
                    "result": parsed_result,
                    "stderr": stderr_str or None,
                },
                indent=2,
            )
        )
    else:
        print(RTMS_BRAND_BANNER)
        if stdout_str:
            print(stdout_str)
        if stderr_str:
            print(stderr_str, file=sys.stderr)
    return proc.returncode


def cmd_build_registry(args: argparse.Namespace) -> int:
    here = Path(__file__).resolve().parent
    reg = build_local_registry(here)
    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = here / out_path
    out_path.write_text(json.dumps(reg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        print(
            json.dumps(
                {
                    "output": str(out_path),
                    "total_plugins": reg["total_plugins"],
                    "total_cves": reg["total_cves"],
                },
                indent=2,
            )
        )
    else:
        print(
            f"✅ Generated {out_path} ({reg['total_plugins']} plugins covering {reg['total_cves']} critical CVEs)."
        )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    epilog_text = """Examples:
  # 1. Search by CVE ID, product name, or keyword (human or --json for AI Agents)
  python3 main.py search CVE-2026-138165
  python3 main.py search fortios --json
  python3 main.py search "command injection"

  # 2. Query a custom local clone path, local HTTP server, or GitHub fork (--source / -s)
  python3 main.py search CVE-2026-138165 --source /opt/rtms-public
  python3 main.py search CVE-2026-138165 --source http://192.168.1.50:8080/rtms-public

  # 3. Show full technical advisory and README for a CVE or plugin
  python3 main.py info CVE-2026-136716
  python3 main.py info drupal --remote

  # 4. Download ONLY the needed audit script from GitHub or custom source (verifies SHA-256)
  python3 main.py download CVE-2026-138165 --output ./audits --with-readme

  # 5. Fetch (if needed) and execute a passive version audit in one command
  python3 main.py run CVE-2026-138165 --target 192.168.0.1 --version 1.22 --json

  # 6. Regenerate registry.json from local plugins/ directory
  python3 main.py build-registry
"""
    parser = argparse.ArgumentParser(
        prog="python3 main.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            f"{RTMS_BRAND_BANNER}\n"
            "RTMS Public CLI — Search, inspect, download, and run passive CVE compliance audit plugins "
            "locally or directly from GitHub / custom HTTP mirror without PostgreSQL."
        ),
        epilog=epilog_text,
    )
    sub = parser.add_subparsers(dest="command", required=False)

    source_help = (
        "Optional custom repository source: local clone path (e.g. /opt/rtms-public), "
        "local/intranet HTTP URL (e.g. http://192.168.1.50:8080), or GitHub repo slug (owner/repo). "
        "Can also be set via RTMS_PUBLIC_SOURCE env var."
    )

    # 1. search
    p_search = sub.add_parser("search", help="Search plugins by CVE ID, product name, or keyword")
    p_search.add_argument("query", nargs="?", default="", help="CVE ID (e.g. CVE-2026-136716), product, or keyword")
    p_search.add_argument("--source", "-s", default=DEFAULT_SOURCE, help=source_help)
    p_search.add_argument("--json", action="store_true", help="Output machine-readable JSON (ideal for AI agents)")
    p_search.add_argument("--remote", action="store_true", help="Force querying remote source instead of local files")
    p_search.add_argument("--refresh", action="store_true", help="Bypass local temp cache when querying remote source")

    # 2. info
    p_info = sub.add_parser("info", help="Display full details and README for a CVE or plugin")
    p_info.add_argument("identifier", help="CVE ID (e.g. CVE-2026-136716) or plugin name (e.g. drupal)")
    p_info.add_argument("--source", "-s", default=DEFAULT_SOURCE, help=source_help)
    p_info.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_info.add_argument("--remote", action="store_true", help="Force fetching metadata and README from remote source")
    p_info.add_argument("--refresh", action="store_true", help="Bypass local temp cache")

    # 3. download
    p_dl = sub.add_parser("download", help="Download the standalone Python audit script for a CVE or plugin")
    p_dl.add_argument("identifier", help="CVE ID (e.g. CVE-2026-136716) or plugin name (e.g. drupal)")
    p_dl.add_argument("--output", "-o", default=".", help="Destination directory (default: current directory)")
    p_dl.add_argument("--with-readme", action="store_true", help="Also download the plugin's README.md")
    p_dl.add_argument("--source", "-s", default=DEFAULT_SOURCE, help=source_help)
    p_dl.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_dl.add_argument("--remote", action="store_true", help="Force downloading from remote source")
    p_dl.add_argument("--refresh", action="store_true", help="Bypass local temp cache")

    # 4. run
    p_run = sub.add_parser("run", help="Fetch (if needed) and execute the passive audit script against a target")
    p_run.add_argument("identifier", help="CVE ID (e.g. CVE-2026-136716) or plugin name (e.g. drupal)")
    p_run.add_argument("--target", "-t", required=True, help="Target URL, hostname, or IP address")
    p_run.add_argument("--version", "-v", help="Optional override version/firmware string for passive check")
    p_run.add_argument("--source", "-s", default=DEFAULT_SOURCE, help=source_help)
    p_run.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_run.add_argument("--remote", action="store_true", help="Force fetching script from remote source before running")
    p_run.add_argument("--refresh", action="store_true", help="Bypass local temp cache")

    # 5. build-registry
    p_reg = sub.add_parser("build-registry", help="Generate registry.json from local plugins/ directory")
    p_reg.add_argument("--output", "-o", default="registry.json", help="Output path (default: registry.json)")
    p_reg.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args, extra = parser.parse_known_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "search":
        return cmd_search(args)
    if args.command == "info":
        return cmd_info(args)
    if args.command == "download":
        return cmd_download(args)
    if args.command == "run":
        return cmd_run(args, extra)
    if args.command == "build-registry":
        return cmd_build_registry(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
