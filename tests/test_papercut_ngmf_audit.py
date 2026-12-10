from unittest.mock import MagicMock, patch

from plugins.papercut_ngmf.papercut_ngmf_cve_2026_94182_audit import (
    PaperCutNGMFAuditPlugin,
    is_papercut_ngmf_vulnerable,
    is_print_deploy_vulnerable,
    parse_papercut_version,
    parse_print_deploy_client_build,
    parse_print_deploy_server_version,
)


def test_parse_papercut_versions():
    assert parse_papercut_version("26.0.6") == (26, 0, 6)
    assert parse_papercut_version("PaperCut MF 25.0.12 (Build 71234)") == (25, 0, 12)
    assert parse_papercut_version("PaperCut NG v24.1.9") == (24, 1, 9)
    assert parse_papercut_version('"applicationVersion": "26.0.7"') == (26, 0, 7)
    assert parse_papercut_version("nginx/1.26.0") is None

    assert parse_print_deploy_server_version("1.10.4436") == (1, 10, 4436)
    assert parse_print_deploy_server_version("Print Deploy Server 1.10.4437") == (1, 10, 4437)
    assert parse_print_deploy_client_build("3103") == 3103
    assert parse_print_deploy_client_build("Print Deploy Client 3104") == 3104
    assert parse_print_deploy_client_build("2026.1.3102") == 3102


def test_is_papercut_ngmf_vulnerable():
    v2604, cves_2604, fixed_2604, cvss_2604, _ = is_papercut_ngmf_vulnerable((26, 0, 4))
    assert v2604 is True
    assert cves_2604 == ["CVE-2026-94182", "CVE-2026-85099"]
    assert fixed_2604 == "26.0.7"
    assert cvss_2604 == 9.3

    v2605, cves_2605, _, _, _ = is_papercut_ngmf_vulnerable((26, 0, 5))
    assert v2605 is True
    assert cves_2605 == ["CVE-2026-94182"]

    v2607, cves_2607, _, _, _ = is_papercut_ngmf_vulnerable((26, 0, 7))
    assert v2607 is False
    assert cves_2607 == []

    v2512, cves_2512, _, _, _ = is_papercut_ngmf_vulnerable((25, 0, 12))
    assert v2512 is True
    assert cves_2512 == ["CVE-2026-94182", "CVE-2026-85099"]

    v2513, cves_2513, _, _, _ = is_papercut_ngmf_vulnerable((25, 0, 13))
    assert v2513 is True
    assert cves_2513 == ["CVE-2026-94182"]

    v2514, cves_2514, _, _, _ = is_papercut_ngmf_vulnerable((25, 0, 14))
    assert v2514 is False
    assert cves_2514 == []

    v2409, cves_2409, _, _, _ = is_papercut_ngmf_vulnerable((24, 1, 9))
    assert v2409 is True
    assert cves_2409 == ["CVE-2026-94182", "CVE-2026-85099"]

    v2410, cves_2410, _, _, _ = is_papercut_ngmf_vulnerable((24, 1, 10))
    assert v2410 is True
    assert cves_2410 == ["CVE-2026-94182"]


def test_is_print_deploy_vulnerable():
    v_srv, cves_srv, _, cvss_srv, _ = is_print_deploy_vulnerable(server_version=(1, 10, 4436))
    assert v_srv is True
    assert cves_srv == ["CVE-2026-6894"]
    assert cvss_srv == 9.0

    v_cli, cves_cli, _, _, _ = is_print_deploy_vulnerable(client_build=3103)
    assert v_cli is True
    assert cves_cli == ["CVE-2026-6894"]

    v_ok, cves_ok, _, _, _ = is_print_deploy_vulnerable(
        server_version=(1, 10, 4437), client_build=3104
    )
    assert v_ok is False
    assert cves_ok == []


def test_papercut_run_audit_supplied_and_probe():
    res_vuln = PaperCutNGMFAuditPlugin(
        "https://print.example.local:9192",
        {"papercut_version": "26.0.4", "print_deploy_version": "1.10.4436"},
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-94182", "CVE-2026-85099", "CVE-2026-6894"]
    assert res_vuln["cvss"] == 9.3

    res_ok = PaperCutNGMFAuditPlugin(
        "https://print.example.local:9192",
        {"papercut_version": "26.0.7", "print_deploy_version": "1.10.4437", "print_deploy_client_version": "3104"},
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Server", "Jetty")]
    mock_resp.read.return_value = b"<title>PaperCut MF 25.0.12</title>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = PaperCutNGMFAuditPlugin("https://print.example.local:9192").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert "25.0.12" in res_probe["detected_version"]
        assert "CVE-2026-94182" in res_probe["cve"]
        assert "CVE-2026-85099" in res_probe["cve"]
