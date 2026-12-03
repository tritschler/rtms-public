from plugins.wordpress.wp_event_aggregator.wp_event_aggregator_cve_2026_141455_audit import (
    WPEventAggregatorAuditPlugin,
    is_wp_event_aggregator_vulnerable,
    parse_wp_event_aggregator_version,
)


def test_parse_wp_event_aggregator_version():
    assert parse_wp_event_aggregator_version("Stable tag: 1.9.5") == (1, 9, 5)
    assert parse_wp_event_aggregator_version(
        '<script src="/wp-content/plugins/wp-event-aggregator/assets/js/app.js?ver=1.9.6"></script>'
    ) == (1, 9, 6)
    assert parse_wp_event_aggregator_version("") is None


def test_is_wp_event_aggregator_vulnerable():
    assert is_wp_event_aggregator_vulnerable((1, 9, 5)) == (True, "1.9.6")
    assert is_wp_event_aggregator_vulnerable((1, 8, 0))[0] is True
    assert is_wp_event_aggregator_vulnerable((1, 9, 6))[0] is False


def test_wp_event_aggregator_run_audit():
    res_v = WPEventAggregatorAuditPlugin("https://wp.example.local", {"plugin_version": "1.9.5"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-141455" in res_v["cve"]
    assert res_v["cvss"] == 9.8

    res_ok = WPEventAggregatorAuditPlugin("https://wp.example.local", {"plugin_version": "1.9.6"}).run_audit()
    assert res_ok["status"] == "OK"
