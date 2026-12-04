from plugins.wordpress.wp_nik_voice_ticketing_ai.wp_nik_voice_ticketing_ai_cve_2026_143966_audit import (
    WPNikVoiceTicketingAIAuditPlugin,
    is_wp_nik_voice_ticketing_ai_vulnerable,
    parse_wp_nik_voice_ticketing_ai_version,
)


def test_parse_wp_nik_voice_ticketing_ai_version():
    assert parse_wp_nik_voice_ticketing_ai_version("Stable tag: 1.2.4") == (1, 2, 4)
    assert parse_wp_nik_voice_ticketing_ai_version(
        '<script src="/wp-content/plugins/nik-voice-ticketing-ai/assets/js/app.js?ver=1.2.5"></script>'
    ) == (1, 2, 5)
    assert parse_wp_nik_voice_ticketing_ai_version("") is None


def test_is_wp_nik_voice_ticketing_ai_vulnerable():
    assert is_wp_nik_voice_ticketing_ai_vulnerable((1, 2, 4)) == (True, "1.2.5")
    assert is_wp_nik_voice_ticketing_ai_vulnerable((1, 0, 0))[0] is True
    assert is_wp_nik_voice_ticketing_ai_vulnerable((1, 2, 5))[0] is False


def test_wp_nik_voice_ticketing_ai_run_audit():
    res_v = WPNikVoiceTicketingAIAuditPlugin(
        "https://wp.example.local", {"plugin_version": "1.2.4"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-143966" in res_v["cve"]
    assert res_v["cvss"] == 9.3
    assert res_v["fixed_version"] == "1.2.5"

    res_ok = WPNikVoiceTicketingAIAuditPlugin(
        "https://wp.example.local", {"plugin_version": "1.2.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"
