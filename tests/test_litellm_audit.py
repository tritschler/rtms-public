from plugins.litellm.litellm_cve_2026_145672_audit import (
    LiteLLMAuditPlugin,
    is_litellm_version_vulnerable,
    parse_litellm_version,
)


def test_parse_litellm_version():
    assert parse_litellm_version("1.106.4") == (1, 106, 4)
    assert parse_litellm_version("v1.103.9-stable") == (1, 103, 9)
    assert parse_litellm_version("x-litellm-version: 1.105.5") == (1, 105, 5)
    assert parse_litellm_version('{"litellm_version": "1.104.7"}') == (1, 104, 7)
    assert parse_litellm_version('{"info": {"title": "LiteLLM API", "version": "1.106.5"}}') == (1, 106, 5)
    assert parse_litellm_version("") is None


def test_is_litellm_version_vulnerable():
    assert is_litellm_version_vulnerable((1, 102, 0)) == (True, "1.103.10")
    assert is_litellm_version_vulnerable((1, 103, 9)) == (True, "1.103.10")
    assert is_litellm_version_vulnerable((1, 103, 10)) == (False, "1.103.10")

    assert is_litellm_version_vulnerable((1, 104, 0)) == (True, "1.104.8")
    assert is_litellm_version_vulnerable((1, 104, 7)) == (True, "1.104.8")
    assert is_litellm_version_vulnerable((1, 104, 8)) == (False, "1.104.8")

    assert is_litellm_version_vulnerable((1, 105, 5)) == (True, "1.105.6")
    assert is_litellm_version_vulnerable((1, 105, 6)) == (False, "1.105.6")

    assert is_litellm_version_vulnerable((1, 106, 4)) == (True, "1.106.5")
    assert is_litellm_version_vulnerable((1, 106, 5)) == (False, "1.106.5")
    assert is_litellm_version_vulnerable((1, 107, 0))[0] is False


def test_litellm_run_audit():
    res_v = LiteLLMAuditPlugin(
        "http://litellm.example.local:4000", {"litellm_version": "1.106.4"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-145672"]
    assert res_v["cvss"] == 10.0
    assert res_v["fixed_version"] == "1.106.5"

    res_v_104 = LiteLLMAuditPlugin(
        "http://litellm.example.local:4000", {"litellm_version": "1.104.7"}
    ).run_audit()
    assert res_v_104["status"] == "Vulnerable"
    assert res_v_104["fixed_version"] == "1.104.8"

    res_ok = LiteLLMAuditPlugin(
        "http://litellm.example.local:4000", {"litellm_version": "1.106.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"
