from plugins.wordpress.wp_quiz_master_next.wp_quiz_master_next_cve_2026_141056_audit import (
    WPQuizMasterNextAuditPlugin,
    is_wp_quiz_master_next_vulnerable,
    parse_wp_quiz_master_next_version,
)


def test_parse_wp_quiz_master_next_version():
    assert parse_wp_quiz_master_next_version("Stable tag: 11.3.2") == (11, 3, 2)
    assert parse_wp_quiz_master_next_version(
        '<script src="/wp-content/plugins/quiz-master-next/js/qsm-quiz.js?ver=11.3.3"></script>'
    ) == (11, 3, 3)
    assert parse_wp_quiz_master_next_version("") is None


def test_is_wp_quiz_master_next_vulnerable():
    assert is_wp_quiz_master_next_vulnerable((11, 3, 2)) == (True, "11.3.3")
    assert is_wp_quiz_master_next_vulnerable((9, 0, 0))[0] is True
    assert is_wp_quiz_master_next_vulnerable((11, 3, 3))[0] is False


def test_wp_quiz_master_next_run_audit():
    res_v = WPQuizMasterNextAuditPlugin(
        "https://wp.example.local", {"plugin_version": "11.3.2"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-141056"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "11.3.3"

    res_ok = WPQuizMasterNextAuditPlugin(
        "https://wp.example.local", {"plugin_version": "11.3.3"}
    ).run_audit()
    assert res_ok["status"] == "OK"
