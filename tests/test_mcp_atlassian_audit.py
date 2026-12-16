from pathlib import Path

from plugins.mcp_atlassian.mcp_atlassian_cve_2026_152979_audit import (
    MCPAtlassianAuditPlugin,
    evaluate_mcp_atlassian_version,
    parse_mcp_atlassian_version,
)


def test_parse_mcp_atlassian_version():
    assert parse_mcp_atlassian_version("0.22.0") == (0, 22, 0)
    assert parse_mcp_atlassian_version("v0.23.1") == (0, 23, 1)
    assert parse_mcp_atlassian_version("mcp-atlassian==0.24.0") == (0, 24, 0)
    assert parse_mcp_atlassian_version('{"serverInfo": {"name": "mcp-atlassian", "version": "0.24.1"}}') == (0, 24, 1)
    assert parse_mcp_atlassian_version('[[package]]\nname = "mcp-atlassian"\nversion = "0.23.0"\n') == (0, 23, 0)
    assert parse_mcp_atlassian_version("") is None


def test_evaluate_mcp_atlassian_version():
    # < 0.22.0 -> CVE-2026-152952 only (CVSS 9.3)
    assert evaluate_mcp_atlassian_version((0, 21, 5))[:4] == (True, ["CVE-2026-152952"], 9.3, "0.24.1")

    # 0.22.0 .. < 0.23.1 -> both CVE-2026-152979 (10.0) & CVE-2026-152952 (9.3)
    assert evaluate_mcp_atlassian_version((0, 22, 0))[:4] == (True, ["CVE-2026-152979", "CVE-2026-152952"], 10.0, "0.24.1")
    assert evaluate_mcp_atlassian_version((0, 23, 0))[:4] == (True, ["CVE-2026-152979", "CVE-2026-152952"], 10.0, "0.24.1")

    # 0.23.1 .. < 0.24.1 -> CVE-2026-152952 only (CVSS 9.3)
    assert evaluate_mcp_atlassian_version((0, 23, 1))[:4] == (True, ["CVE-2026-152952"], 9.3, "0.24.1")
    assert evaluate_mcp_atlassian_version((0, 24, 0))[:4] == (True, ["CVE-2026-152952"], 9.3, "0.24.1")

    # >= 0.24.1 -> OK
    assert evaluate_mcp_atlassian_version((0, 24, 1))[0] is False
    assert evaluate_mcp_atlassian_version((0, 25, 0))[0] is False


def test_mcp_atlassian_run_audit_and_manifest(tmp_path: Path):
    res_both = MCPAtlassianAuditPlugin("https://mcp.example.local", {"mcp_atlassian_version": "0.23.0"}).run_audit()
    assert res_both["status"] == "Vulnerable"
    assert res_both["cve"] == ["CVE-2026-152979", "CVE-2026-152952"]
    assert res_both["cvss"] == 10.0
    assert res_both["fixed_version"] == "0.24.1"

    res_ssrf = MCPAtlassianAuditPlugin("https://mcp.example.local", {"mcp_atlassian_version": "0.23.5"}).run_audit()
    assert res_ssrf["status"] == "Vulnerable"
    assert res_ssrf["cve"] == ["CVE-2026-152952"]
    assert res_ssrf["cvss"] == 9.3

    res_ok = MCPAtlassianAuditPlugin("https://mcp.example.local", {"mcp_atlassian_version": "0.24.1"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    # Read-only manifest inspection test
    lockfile = tmp_path / "uv.lock"
    lockfile.write_text('[[package]]\nname = "mcp-atlassian"\nversion = "0.22.4"\n', encoding="utf-8")
    res_mf = MCPAtlassianAuditPlugin("localhost", {"path": str(tmp_path)}).run_audit()
    assert res_mf["status"] == "Vulnerable"
    assert res_mf["cve"] == ["CVE-2026-152979", "CVE-2026-152952"]
    assert res_mf["detected_version"] == "0.22.4"

    res_bad = MCPAtlassianAuditPlugin("https://mcp.example.local", {"mcp_atlassian_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
