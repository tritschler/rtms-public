from plugins.django.django_cve_2026_132092_audit import (
    DjangoAuditPlugin,
    is_django_version_vulnerable,
    parse_django_version,
)


def test_parse_django_version():
    assert parse_django_version("Django 6.1.3") == (6, 1, 3)
    assert parse_django_version("Django/5.2.19") == (5, 2, 19)
    assert parse_django_version("6.0.10") == (6, 0, 10)
    assert parse_django_version("") is None


def test_is_django_version_vulnerable():
    assert is_django_version_vulnerable((4, 2, 20))[0] is True
    assert is_django_version_vulnerable((5, 2, 19))[0] is True
    assert is_django_version_vulnerable((5, 2, 20))[0] is False
    assert is_django_version_vulnerable((6, 0, 10))[0] is True
    assert is_django_version_vulnerable((6, 0, 11))[0] is False
    assert is_django_version_vulnerable((6, 1, 3))[0] is True
    assert is_django_version_vulnerable((6, 1, 4))[0] is False


def test_django_run_audit():
    res_v = DjangoAuditPlugin("https://app.example.com", {"django_version": "6.1.3"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-132092" in res_v["cve"]
    assert res_v["cvss"] == 9.3
    assert res_v["fixed_version"] == "6.1.4"

    res_ok = DjangoAuditPlugin("https://app.example.com", {"django_version": "6.1.4"}).run_audit()
    assert res_ok["status"] == "OK"
