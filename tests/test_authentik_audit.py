from unittest.mock import MagicMock, patch

from plugins.authentik.authentik_cve_2026_160087_audit import (
    AuthentikAuditPlugin,
    evaluate_authentik_version,
    parse_authentik_version,
)


def test_parse_authentik_version():
    assert parse_authentik_version("2026.8.6") == (2026, 8, 6)
    assert parse_authentik_version("v2026.5.8") == (2026, 5, 8)
    assert parse_authentik_version('{"version_current": "2026.8.7", "build_hash": "abc123"}') == (2026, 8, 7)
    assert parse_authentik_version("image: ghcr.io/goauthentik/server:2026.5.9") == (2026, 5, 9)
    assert parse_authentik_version("") is None


def test_evaluate_authentik_version():
    assert evaluate_authentik_version(2025, 10, 4)[0] is True
    assert evaluate_authentik_version(2026, 5, 8)[0] is True
    assert evaluate_authentik_version(2026, 5, 9)[0] is False
    assert evaluate_authentik_version(2026, 8, 0)[0] is True
    assert evaluate_authentik_version(2026, 8, 6)[0] is True
    assert evaluate_authentik_version(2026, 8, 7)[0] is False


def test_authentik_run_audit_and_local_scan(tmp_path):
    res_vuln = AuthentikAuditPlugin("sso.example.local", {"version": "2026.8.6"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160087", "CVE-2026-160086"]
    assert res_vuln["cvss"] == 9.4
    assert res_vuln["fixed_version"] == "2026.8.7"

    res_ok = AuthentikAuditPlugin("sso.example.local", {"version": "2026.5.9"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  server:\n    image: ghcr.io/goauthentik/server:2026.5.8\n  proxy:\n    image: ghcr.io/goauthentik/proxy:2026.5.8\n",
        encoding="utf-8",
    )
    res_dir = AuthentikAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2026.5.8"
    assert res_dir["fixed_version"] == "2026.5.9"
    assert res_dir["config_indicators"]["proxy_outpost_detected"] == "true"


def test_authentik_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"version_current": "2026.8.5", "capabilities": ["can_save_media"]}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = AuthentikAuditPlugin("https://sso.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "2026.8.5"
    assert res["fixed_version"] == "2026.8.7"
