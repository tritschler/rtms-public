from unittest.mock import MagicMock, patch

from plugins.php_core.php_core_cve_2026_151070_audit import (
    PHP_DEC2026_CVES,
    PhpCoreDec2026AuditPlugin,
    evaluate_php_version,
    parse_php_version,
)


def test_parse_php_version():
    assert parse_php_version("8.4.28") == (8, 4, 28)
    assert parse_php_version("PHP/8.3.37") == (8, 3, 37)
    assert parse_php_version("PHP 8.6.0 (cli) (built: Nov 20 2026)") == (8, 6, 0)
    assert parse_php_version("FROM php:8.5.13-apache") == (8, 5, 13)
    assert parse_php_version("Apache/2.4.62 (Debian) PHP/8.2.36") == (8, 2, 36)
    assert parse_php_version("") is None


def test_evaluate_php_version():
    for v_tuple, expected_fixed in [
        ((8, 1, 30), "8.2.37+ / 8.3.38+ / 8.4.29+ / 8.5.14+ / 8.6.1+"),
        ((8, 2, 36), "8.2.37"),
        ((8, 3, 37), "8.3.38"),
        ((8, 4, 28), "8.4.29"),
        ((8, 5, 13), "8.5.14"),
        ((8, 6, 0), "8.6.1"),
    ]:
        vuln, cves, cvss, fixed, _ = evaluate_php_version(*v_tuple)
        assert vuln is True
        assert cves == PHP_DEC2026_CVES
        assert cvss == 9.3
        assert fixed == expected_fixed

    for v_tuple in [(8, 2, 37), (8, 3, 38), (8, 4, 29), (8, 5, 14), (8, 6, 1), (8, 7, 0)]:
        vuln, cves, cvss, _, _ = evaluate_php_version(*v_tuple)
        assert vuln is False
        assert cves == []
        assert cvss == 0.0


def test_php_run_audit_and_local_scan(tmp_path):
    res_v = PhpCoreDec2026AuditPlugin("app.example.local", {"version": "8.6.0"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert len(res_v["cve"]) == 5
    assert res_v["cvss"] == 9.3
    assert res_v["fixed_version"] == "8.6.1"

    res_ok = PhpCoreDec2026AuditPlugin("app.example.local", {"version": "8.6.1"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = PhpCoreDec2026AuditPlugin("app.example.local", {"version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    (tmp_path / "Dockerfile").write_text("FROM php:8.4.28-apache\n", encoding="utf-8")
    (tmp_path / "php.ini").write_text("opcache.jit = tracing\n", encoding="utf-8")
    res_dir = PhpCoreDec2026AuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "8.4.28"
    assert res_dir["config_indicators"]["sapi_hint"] == "apache2handler"
    assert res_dir["config_indicators"]["opcache_jit"] == "tracing"


def test_php_http_header_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {
        "Server": "Apache/2.4.62 (Debian)",
        "X-Powered-By": "PHP/8.3.37",
    }
    mock_resp.__enter__.return_value = mock_resp
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = PhpCoreDec2026AuditPlugin("https://web.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "8.3.37"
    assert res["fixed_version"] == "8.3.38"
    assert res["config_indicators"]["sapi_hint"] == "apache2handler"
