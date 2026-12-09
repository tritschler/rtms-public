from unittest.mock import MagicMock, patch

from plugins.froxlor.froxlor_cve_2026_147650_audit import (
    FroxlorAuditPlugin,
    is_froxlor_version_vulnerable,
    parse_froxlor_version,
)


def test_parse_froxlor_version():
    assert parse_froxlor_version("2.3.16") == (2, 3, 16)
    assert parse_froxlor_version("Froxlor 2.2.4") == (2, 2, 4)
    assert parse_froxlor_version("Froxlor v2.1.0-1") == (2, 1, 0)
    assert parse_froxlor_version("X-Froxlor-Version: 2.3.17") == (2, 3, 17)
    assert parse_froxlor_version("froxlor.min.js?v=2.0.24") == (2, 0, 24)
    assert parse_froxlor_version("nginx/1.26.0") is None
    assert parse_froxlor_version("") is None


def test_is_froxlor_version_vulnerable():
    vuln_2024, cves_2024, _, _ = is_froxlor_version_vulnerable((2, 0, 24))
    assert vuln_2024 is True
    assert cves_2024 == ["CVE-2026-147653"]

    vuln_210, cves_210, _, _ = is_froxlor_version_vulnerable((2, 1, 0))
    assert vuln_210 is True
    assert cves_210 == ["CVE-2026-147650", "CVE-2026-147653"]

    vuln_2316, cves_2316, _, _ = is_froxlor_version_vulnerable((2, 3, 16))
    assert vuln_2316 is True
    assert cves_2316 == ["CVE-2026-147650", "CVE-2026-147652", "CVE-2026-147653"]

    vuln_2317, cves_2317, _, _ = is_froxlor_version_vulnerable((2, 3, 17))
    assert vuln_2317 is False
    assert cves_2317 == []

    vuln_old, cves_old, _, _ = is_froxlor_version_vulnerable((2, 0, 23))
    assert vuln_old is False
    assert cves_old == []


def test_froxlor_run_audit_supplied_and_probe():
    res_vuln = FroxlorAuditPlugin(
        "https://panel.example.local", {"froxlor_version": "2.3.16"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-147650", "CVE-2026-147652", "CVE-2026-147653"]
    assert res_vuln["cvss"] == 9.4

    res_ok = FroxlorAuditPlugin(
        "https://panel.example.local", {"froxlor_version": "2.3.17"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Server", "Apache")]
    mock_resp.read.return_value = b"<footer>Froxlor 2.2.8 Server Management Panel</footer>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = FroxlorAuditPlugin("https://panel.example.local").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["detected_version"] == "2.2.8"
        assert "CVE-2026-147652" in res_probe["cve"]
