from plugins.jupyter_mcp_server.jupyter_mcp_server_cve_2026_137189_audit import (
    JupyterMCPServerAuditPlugin,
    is_jupyter_mcp_version_vulnerable,
    parse_jupyter_mcp_version,
)


def test_parse_jupyter_mcp_version():
    assert parse_jupyter_mcp_version("2.1.2") == (2, 1, 2)
    assert parse_jupyter_mcp_version("jupyter-mcp-server/2.1.3") == (2, 1, 3)
    assert parse_jupyter_mcp_version("") is None


def test_is_jupyter_mcp_version_vulnerable():
    assert is_jupyter_mcp_version_vulnerable((2, 1, 2))[0] is True
    assert is_jupyter_mcp_version_vulnerable((2, 0, 0))[0] is True
    assert is_jupyter_mcp_version_vulnerable((2, 1, 3))[0] is False


def test_jupyter_mcp_server_run_audit():
    res_v = JupyterMCPServerAuditPlugin(
        "http://mcp.example.local:4040", {"mcp_version": "2.1.2"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-137189" in res_v["cve"]
    assert res_v["cvss"] == 9.3

    res_ok = JupyterMCPServerAuditPlugin(
        "http://mcp.example.local:4040", {"mcp_version": "2.1.3"}
    ).run_audit()
    assert res_ok["status"] == "OK"
