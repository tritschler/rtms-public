from unittest.mock import MagicMock, patch

from plugins.mitel_micollab.mitel_micollab_cve_2026_155120_audit import (
    MICOLLAB_ALL_CVES,
    MIVB_SVI_CVES,
    MitelMicollabAuditPlugin,
    evaluate_mitel_micollab_version,
    parse_mitel_micollab_version,
)


def test_parse_mitel_micollab_version():
    assert parse_mitel_micollab_version("10.3.0.18") == ("micollab", (10, 3, 0, 18))
    assert parse_mitel_micollab_version("Mitel MiCollab 10.3.0.105") == ("micollab", (10, 3, 0, 105))
    assert parse_mitel_micollab_version('{"version": "10.2.1.5"}') == ("micollab", (10, 2, 1, 5))
    assert parse_mitel_micollab_version("MiVB SVI R2.1.0.9-5") == ("mivb_svi", (2, 1, 0, 9, 5))
    assert parse_mitel_micollab_version("R2.1.0.9-6") == ("mivb_svi", (2, 1, 0, 9, 6))
    assert parse_mitel_micollab_version("") is None


def test_evaluate_mitel_micollab_version():
    vuln, cves, cvss, fixed, _ = evaluate_mitel_micollab_version("micollab", (10, 3, 0, 18))
    assert vuln is True
    assert cves == MICOLLAB_ALL_CVES
    assert cvss == 10.0
    assert "10.3.0.105" in fixed

    vuln_ok, cves_ok, _, _, _ = evaluate_mitel_micollab_version("micollab", (10, 3, 0, 105))
    assert vuln_ok is False
    assert cves_ok == []

    vuln_svi, cves_svi, cvss_svi, fixed_svi, _ = evaluate_mitel_micollab_version("mivb_svi", (2, 1, 0, 9, 5))
    assert vuln_svi is True
    assert cves_svi == MIVB_SVI_CVES
    assert cvss_svi == 9.9
    assert fixed_svi == "R2.1.0.9-6"

    assert evaluate_mitel_micollab_version("mivb_svi", (2, 1, 0, 9, 6))[0] is False


def test_mitel_micollab_run_audit_and_local_scan(tmp_path):
    res_v = MitelMicollabAuditPlugin("uc.example.local", {"version": "10.3.0.18"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert len(res_v["cve"]) == 6
    assert res_v["cvss"] == 10.0

    res_ok = MitelMicollabAuditPlugin("uc.example.local", {"version": "10.3.0.105"}).run_audit()
    assert res_ok["status"] == "OK"

    res_svi = MitelMicollabAuditPlugin(
        "mivb.example.local", {"version": "R2.1.0.9-5", "product": "mivb_svi"}
    ).run_audit()
    assert res_svi["status"] == "Vulnerable"
    assert res_svi["cve"] == ["CVE-2026-146868"]

    (tmp_path / "version.json").write_text('{"version": "10.3.0.14", "components": ["npm", "awv"]}', encoding="utf-8")
    res_dir = MitelMicollabAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "10.3.0.14"
    assert res_dir["config_indicators"]["component_npm"] == "present"
    assert res_dir["config_indicators"]["component_awv"] == "present"


def test_mitel_micollab_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "Apache"}
    mock_resp.read.return_value = b'{"product": "MiCollab", "version": "10.3.0.18"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = MitelMicollabAuditPlugin("https://micollab.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "10.3.0.18"
    assert len(res["cve"]) == 6
