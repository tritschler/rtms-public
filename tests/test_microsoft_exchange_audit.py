from unittest.mock import MagicMock, patch

from plugins.microsoft_exchange.microsoft_exchange_cve_2026_145693_audit import (
    MicrosoftExchangeAuditPlugin,
    is_exchange_version_vulnerable,
    parse_exchange_version,
)


def test_parse_exchange_version():
    assert parse_exchange_version("15.02.2562.057") == (15, 2, 2562, 57)
    assert parse_exchange_version("15.2.2562.58") == (15, 2, 2562, 58)
    assert parse_exchange_version("X-OWA-Version: 15.2.1748.10") == (15, 2, 1748, 10)
    assert parse_exchange_version("/owa/auth/15.1.2507/themes/resources/favicon.ico") == (15, 1, 2507, 0)
    assert parse_exchange_version("Exchange Server 2019 CU15")[0:2] == (15, 2)
    assert parse_exchange_version("Exchange Server 2016 CU23")[0:2] == (15, 1)
    assert parse_exchange_version("") is None


def test_is_exchange_version_vulnerable():
    assert is_exchange_version_vulnerable((15, 1, 2507, 44))[0] is True
    assert is_exchange_version_vulnerable((15, 2, 1748, 10))[0] is True
    assert is_exchange_version_vulnerable((15, 2, 2562, 57))[0] is True
    assert is_exchange_version_vulnerable((15, 2, 2562, 58))[0] is False
    assert is_exchange_version_vulnerable((15, 2, 2600, 1))[0] is False
    assert is_exchange_version_vulnerable((15, 3, 100, 0))[0] is False


def test_exchange_run_audit_supplied_version():
    res_vuln = MicrosoftExchangeAuditPlugin(
        "https://mail.example.local", {"exchange_version": "15.02.2562.057"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-145693"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["detected_version"] == "15.02.2562.057"

    res_ok = MicrosoftExchangeAuditPlugin(
        "https://mail.example.local", {"exchange_version": "15.02.2562.058"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = MicrosoftExchangeAuditPlugin(
        "https://mail.example.local", {"exchange_version": "unknown"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_exchange_run_audit_passive_probe():
    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [
        ("X-OWA-Version", "15.2.1748.10"),
        ("X-FEServer", "EXCH01"),
    ]
    mock_resp.read.return_value = b"<html><title>Outlook</title></html>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = MicrosoftExchangeAuditPlugin("https://mail.example.local").run_audit()
        assert res["status"] == "Vulnerable"
        assert res["detected_version"] == "15.02.1748.010"
