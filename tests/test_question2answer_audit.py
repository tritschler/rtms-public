from plugins.question2answer.question2answer_cve_2026_151064_audit import (
    Question2AnswerAuditPlugin,
    is_q2a_version_vulnerable,
    parse_q2a_version,
)


def test_parse_q2a_version():
    assert parse_q2a_version("1.8.8") == (1, 8, 8)
    assert parse_q2a_version("v1.8.9") == (1, 8, 9)
    assert parse_q2a_version("define('QA_VERSION', '1.8.8');") == (1, 8, 8)
    assert parse_q2a_version('<script src="./qa-content/qa-global.js?1.8.7"></script>') == (1, 8, 7)
    assert parse_q2a_version("Powered by Question2Answer 1.8.6") == (1, 8, 6)
    assert parse_q2a_version("not-a-version") is None


def test_is_q2a_version_vulnerable():
    assert is_q2a_version_vulnerable((1, 8, 8))[:2] == (True, "1.8.9")
    assert is_q2a_version_vulnerable((1, 7, 5))[:2] == (True, "1.8.9")
    assert is_q2a_version_vulnerable((1, 8, 9))[0] is False
    assert is_q2a_version_vulnerable((1, 9, 0))[0] is False


def test_question2answer_run_audit_and_local_scan(tmp_path):
    res_vuln = Question2AnswerAuditPlugin(
        "https://qa.example.local", {"question2answer_version": "1.8.8"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-151064"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["detected_version"] == "1.8.8"
    assert res_vuln["fixed_version"] == "1.8.9"

    res_ok = Question2AnswerAuditPlugin(
        "https://qa.example.local", {"question2answer_version": "1.8.9"}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = Question2AnswerAuditPlugin(
        "https://qa.example.local", {"question2answer_version": "invalid"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"

    inc_dir = tmp_path / "qa-include"
    inc_dir.mkdir(parents=True)
    (inc_dir / "qa-base.php").write_text("<?php\ndefine('QA_VERSION', '1.8.7');\n", encoding="utf-8")
    res_local = Question2AnswerAuditPlugin(str(tmp_path)).run_audit()
    assert res_local["status"] == "Vulnerable"
    assert res_local["detected_version"] == "1.8.7"
    assert res_local["cve"] == ["CVE-2026-151064"]
