import json
from unittest.mock import MagicMock, patch

from plugins.redhat_openshift_talm.redhat_openshift_talm_cve_2026_155150_audit import (
    RedHatOpenShiftTalmAuditPlugin,
    evaluate_ocp_talm_compliance,
    parse_ocp_talm_metadata,
)


def test_parse_ocp_talm_metadata():
    p1 = parse_ocp_talm_metadata("4.16.12")
    assert p1 is not None and p1["version"] == (4, 16, 12) and p1["errata_applied"] is False

    p2 = parse_ocp_talm_metadata("RHSA-2026:119742")
    assert p2 is not None and p2["errata_applied"] is True

    p3 = parse_ocp_talm_metadata(
        json.dumps(
            {
                "openshiftVersion": "4.16.25",
                "talm_version": "4.16.0",
                "applied_errata": ["RHSA-2026:119742"],
            }
        )
    )
    assert p3 is not None and p3["version"] == (4, 16, 0) and p3["errata_applied"] is True
    assert parse_ocp_talm_metadata("") is None


def test_evaluate_ocp_talm_compliance():
    assert evaluate_ocp_talm_compliance((4, 16, 12), errata_applied=False)[0] is True
    assert evaluate_ocp_talm_compliance((4, 16, 12), errata_applied=True)[0] is False
    assert evaluate_ocp_talm_compliance((4, 17, 1), errata_applied=False)[0] is False
    assert evaluate_ocp_talm_compliance((4, 16, 30), fixed_override=(4, 16, 31))[0] is True
    assert evaluate_ocp_talm_compliance((4, 16, 31), fixed_override=(4, 16, 31))[0] is False


def test_redhat_openshift_talm_run_audit_and_local_scan(tmp_path):
    res_vuln = RedHatOpenShiftTalmAuditPlugin(
        "https://api.ocp.example.local:6443", {"version": "4.16.18"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-155150"
    assert res_vuln["cvss"] == 9.9
    assert res_vuln["advisory"] == "RHSA-2026:119742"

    res_ok = RedHatOpenShiftTalmAuditPlugin(
        "https://api.ocp.example.local:6443", {"version": "4.16.18 RHSA-2026:119742"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "clusterversion.json").write_text(
        json.dumps({"openshiftVersion": "4.16.10"}),
        encoding="utf-8",
    )
    res_dir = RedHatOpenShiftTalmAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "4.16.10"


def test_redhat_openshift_talm_http_probe_mocked():
    payload = json.dumps({"openshiftVersion": "4.16.14", "gitVersion": "v1.29.8+openshift"}).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.read.return_value = payload
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = RedHatOpenShiftTalmAuditPlugin("https://api.ocp.example.local:6443").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.16.14"
    assert res["advisory"] == "RHSA-2026:119742"
