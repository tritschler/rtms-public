from unittest.mock import MagicMock, patch

from plugins.papercut_ngmf_auth_deser.papercut_ngmf_auth_deser_cve_2026_160620_audit import (
    PaperCutNGMFAuthDeserAuditPlugin,
    evaluate_papercut_version,
    parse_papercut_version,
)


def test_parse_papercut_version():
    assert parse_papercut_version("26.0.7") == (26, 0, 7)
    assert parse_papercut_version("PaperCut MF 25.0.14 (Build 73100)") == (25, 0, 14)
    assert parse_papercut_version('{"applicationVersion": "26.0.8"}') == (26, 0, 8)
    assert parse_papercut_version("") is None


def test_evaluate_papercut_version():
    assert evaluate_papercut_version((24, 1, 9))[0] is True
    assert evaluate_papercut_version((25, 0, 14))[0] is True
    assert evaluate_papercut_version((25, 0, 15))[0] is False
    assert evaluate_papercut_version((26, 0, 7))[0] is True
    assert evaluate_papercut_version((26, 0, 8))[0] is False


def test_papercut_run_audit_and_local_scan(tmp_path):
    res_vuln = PaperCutNGMFAuthDeserAuditPlugin(
        "print.example.local", {"version": "26.0.7"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160620", "CVE-2026-160619"]
    assert res_vuln["cvss"] == 9.2
    assert res_vuln["fixed_version"] == "26.0.8"

    res_ok = PaperCutNGMFAuthDeserAuditPlugin(
        "print.example.local", {"version": "25.0.15"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "server.properties").write_text(
        "papercut_version=25.0.14\n",
        encoding="utf-8",
    )
    res_dir = PaperCutNGMFAuthDeserAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "25.0.14"


def test_papercut_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "PaperCut"}
    mock_resp.read.return_value = b"<title>PaperCut MF 26.0.7</title>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = PaperCutNGMFAuthDeserAuditPlugin("print.example.local", {"port": 9192}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "26.0.7"
    assert res["fixed_version"] == "26.0.8"
