import json
from unittest.mock import MagicMock, patch

from plugins.microsoft_nemesiis.microsoft_nemesiis_cve_2026_142748_audit import (
    MicrosoftNemesIisAuditPlugin,
    evaluate_nemesiis_compliance,
    parse_netfx_version,
)


def test_parse_netfx_version():
    p1 = parse_netfx_version(".NET Framework 4.8.1")
    assert p1 is not None and p1["version_tuple"] == (4, 8, 1) and p1["is_netfx"] is True

    p2 = parse_netfx_version(".NET 8.0.10")
    assert p2 is not None and p2["is_netfx"] is False

    p3 = parse_netfx_version("4.0.30319")
    assert p3 is not None and p3["runtime"] == "netfx-header"

    p4 = parse_netfx_version(
        json.dumps({"dotnet_framework_version": "4.7.2", "patch_date": "2026-12-08"})
    )
    assert p4 is not None and p4["version_tuple"] == (4, 7, 2) and p4["patch_date"] == "2026-12-08"
    assert parse_netfx_version("") is None


def test_evaluate_nemesiis_compliance():
    p_vuln = parse_netfx_version(".NET Framework 4.8")
    assert p_vuln is not None
    assert evaluate_nemesiis_compliance(p_vuln)[0] == "Vulnerable"
    assert evaluate_nemesiis_compliance(p_vuln, patch_date_override="2026-11-10")[0] == "Vulnerable"
    assert evaluate_nemesiis_compliance(p_vuln, patch_date_override="2026-12-08")[0] == "OK"

    p_modern = parse_netfx_version(".NET Core 3.1")
    assert p_modern is not None
    assert evaluate_nemesiis_compliance(p_modern)[0] == "OK"

    p_hdr = parse_netfx_version("4.0.30319")
    assert p_hdr is not None
    assert evaluate_nemesiis_compliance(p_hdr)[0] == "Inconclusive"


def test_microsoft_nemesiis_run_audit_and_local_scan(tmp_path):
    res_vuln = MicrosoftNemesIisAuditPlugin(
        "iis.example.local", {"version": ".NET Framework 4.8.1", "patch_date": "2026-11-12"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-142748"
    assert res_vuln["cvss"] == 9.8

    res_ok = MicrosoftNemesIisAuditPlugin(
        "iis.example.local", {"version": ".NET Framework 4.8.1", "patch_date": "2026-12-08"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "web.config").write_text(
        '<configuration><system.web><compilation targetFramework="4.7.2" /><machineKey /></system.web></configuration>',
        encoding="utf-8",
    )
    res_dir = MicrosoftNemesIisAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == ".NET Framework 4.7.2"
    assert any("machineKey" in ev for ev in res_dir["evidence"])


def test_microsoft_nemesiis_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {
        "Server": "Microsoft-IIS/10.0",
        "X-Powered-By": "ASP.NET",
        "X-AspNet-Version": "4.0.30319",
    }
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = MicrosoftNemesIisAuditPlugin("https://iis.example.local").run_audit()
    assert res["status"] == "Inconclusive"
    assert res["severity"] == "HIGH"
    assert res["detected_version"] == "ASP.NET 4.0.30319"
