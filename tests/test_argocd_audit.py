from unittest.mock import MagicMock, patch

from plugins.argocd.argocd_cve_2026_159562_audit import (
    ArgoCDSymlinkAuditPlugin,
    evaluate_argocd_version,
    parse_argocd_version,
)


def test_parse_argocd_version():
    assert parse_argocd_version("3.5.12") == (3, 5, 12)
    assert parse_argocd_version("v3.6.6+27e6a94") == (3, 6, 6)
    assert parse_argocd_version('{"Version":"v3.4.18+abc123","GoVersion":"go1.24"}') == (3, 4, 18)
    assert parse_argocd_version("image: quay.io/argoproj/argocd:v3.6.7") == (3, 6, 7)
    assert parse_argocd_version("") is None


def test_evaluate_argocd_version():
    assert evaluate_argocd_version(1, 7, 9)[0] is False
    assert evaluate_argocd_version(1, 8, 0)[0] is True
    assert evaluate_argocd_version(3, 4, 18)[0] is True
    assert evaluate_argocd_version(3, 4, 19)[0] is False
    assert evaluate_argocd_version(3, 5, 12)[0] is True
    assert evaluate_argocd_version(3, 5, 13)[0] is False
    assert evaluate_argocd_version(3, 6, 6)[0] is True
    assert evaluate_argocd_version(3, 6, 7)[0] is False


def test_argocd_run_audit_and_local_scan(tmp_path):
    res_vuln = ArgoCDSymlinkAuditPlugin("argocd.example.local", {"version": "3.5.12"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-159562"]
    assert res_vuln["cvss"] == 9.4
    assert res_vuln["fixed_version"] == "3.5.13"

    res_ok = ArgoCDSymlinkAuditPlugin("argocd.example.local", {"version": "3.6.7"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "image: quay.io/argoproj/argocd:v3.6.6\nARGOCD_ENABLE_SOURCE_HYDRATOR: 'true'\n",
        encoding="utf-8",
    )
    res_dir = ArgoCDSymlinkAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.6.6"
    assert res_dir["fixed_version"] == "3.6.7"
    assert res_dir["config_indicators"]["source_hydrator_enabled"] == "true"


def test_argocd_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = (
        b'{"Version":"v3.4.18+8a9b0c","BuildDate":"2026-12-01T00:00:00Z","KubectlVersion":"v1.31.0"}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ArgoCDSymlinkAuditPlugin("https://argocd.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.4.18"
    assert res["fixed_version"] == "3.4.19"
