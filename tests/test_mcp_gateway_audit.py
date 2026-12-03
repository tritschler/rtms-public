from plugins.mcp_gateway.mcp_gateway_cve_2026_76092_audit import (
    MCPGatewayAuditPlugin,
    is_mcp_gateway_version_vulnerable,
    parse_mcp_gateway_version,
)


def test_parse_mcp_gateway_version():
    assert parse_mcp_gateway_version("0.43.0") == (0, 43, 0)
    assert parse_mcp_gateway_version("v0.43.1") == (0, 43, 1)
    assert parse_mcp_gateway_version('{"serverInfo": {"name": "mcp-gateway", "version": "0.25.0"}}') == (0, 25, 0)
    assert parse_mcp_gateway_version("") is None


def test_is_mcp_gateway_version_vulnerable():
    assert is_mcp_gateway_version_vulnerable((0, 9, 2))[0] is False
    assert is_mcp_gateway_version_vulnerable((0, 9, 3)) == (True, "0.43.1", ["CVE-2026-76099"])
    assert is_mcp_gateway_version_vulnerable((0, 24, 9)) == (True, "0.43.1", ["CVE-2026-76099"])
    assert is_mcp_gateway_version_vulnerable((0, 25, 0)) == (True, "0.43.1", ["CVE-2026-76092", "CVE-2026-76099"])
    assert is_mcp_gateway_version_vulnerable((0, 43, 0)) == (True, "0.43.1", ["CVE-2026-76092", "CVE-2026-76099"])
    assert is_mcp_gateway_version_vulnerable((0, 43, 1))[0] is False


def test_mcp_gateway_run_audit():
    res_both = MCPGatewayAuditPlugin("http://mcp.internal:8811", {"gateway_version": "0.43.0"}).run_audit()
    assert res_both["status"] == "Vulnerable"
    assert set(res_both["cve"]) == {"CVE-2026-76092", "CVE-2026-76099"}
    assert res_both["cvss"] == 9.2

    res_one = MCPGatewayAuditPlugin("http://mcp.internal:8811", {"gateway_version": "0.10.0"}).run_audit()
    assert res_one["status"] == "Vulnerable"
    assert res_one["cve"] == ["CVE-2026-76099"]
    assert res_one["cvss"] == 9.0

    res_ok = MCPGatewayAuditPlugin("http://mcp.internal:8811", {"gateway_version": "0.43.1"}).run_audit()
    assert res_ok["status"] == "OK"
