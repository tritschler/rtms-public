import json

from plugins.yurunhttp.yurunhttp_cve_2026_151181_audit import (
    YURUNHTTP_ALL_CVES,
    YurunHttpAuditPlugin,
    evaluate_yurunhttp_version,
    extract_yurunhttp_version_from_text,
    parse_semver,
)


def test_parse_and_evaluate_yurunhttp_version():
    assert parse_semver("5.1.0") == (5, 1, 0, ())
    assert parse_semver("v5.1.1") == (5, 1, 1, ())
    assert parse_semver("^5.2") == (5, 2, 0, ())
    assert parse_semver("5.2.0-rc.1") == (5, 2, 0, ("rc", 1))
    assert parse_semver("invalid") is None

    # < 5.1.1 -> affected by both CVEs
    vuln_both, cves_both, fixed_both, _ = evaluate_yurunhttp_version(parse_semver("5.1.0"))
    assert vuln_both is True
    assert cves_both == ["CVE-2026-151181", "CVE-2026-151184"]
    assert fixed_both == "5.2.0"

    # 5.1.1 <= v < 5.2.0 -> affected only by CVE-2026-151181
    vuln_one, cves_one, fixed_one, _ = evaluate_yurunhttp_version(parse_semver("5.1.1"))
    assert vuln_one is True
    assert cves_one == ["CVE-2026-151181"]
    assert fixed_one == "5.2.0"

    vuln_pre, cves_pre, _, _ = evaluate_yurunhttp_version(parse_semver("5.2.0-rc.1"))
    assert vuln_pre is True
    assert cves_pre == ["CVE-2026-151181"]

    # >= 5.2.0 -> Safe
    vuln_ok, cves_ok, fixed_ok, _ = evaluate_yurunhttp_version(parse_semver("5.2.0"))
    assert vuln_ok is False
    assert cves_ok == []
    assert fixed_ok == "5.2.0"


def test_extract_yurunhttp_version_from_composer_manifests():
    composer_lock = json.dumps(
        {
            "packages": [
                {"name": "psr/http-message", "version": "2.0"},
                {"name": "yurunsoft/yurun-http", "version": "v5.1.0"},
            ]
        }
    )
    assert extract_yurunhttp_version_from_text(composer_lock) == (5, 1, 0, ())

    composer_json = json.dumps({"require": {"yurunsoft/yurun-http": "^5.1.5"}})
    assert extract_yurunhttp_version_from_text(composer_json) == (5, 1, 5, ())

    installed_v1 = json.dumps([{"name": "yurunsoft/yurun-http", "version": "5.2.0"}])
    assert extract_yurunhttp_version_from_text(installed_v1) == (5, 2, 0, ())


def test_yurunhttp_run_audit_and_manifest_scan(tmp_path):
    assert len(YURUNHTTP_ALL_CVES) == 2

    res_both = YurunHttpAuditPlugin("php-app.local", {"yurunhttp_version": "5.1.0"}).run_audit()
    assert res_both["status"] == "Vulnerable"
    assert res_both["cve"] == ["CVE-2026-151181", "CVE-2026-151184"]
    assert res_both["cvss"] == 9.1
    assert res_both["fixed_version"] == "5.2.0"

    res_one = YurunHttpAuditPlugin("php-app.local", {"yurunhttp_version": "5.1.2"}).run_audit()
    assert res_one["status"] == "Vulnerable"
    assert res_one["cve"] == ["CVE-2026-151181"]
    assert res_one["fixed_version"] == "5.2.0"

    res_ok = YurunHttpAuditPlugin("php-app.local", {"yurunhttp_version": "5.2.0"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = YurunHttpAuditPlugin("php-app.local", {"yurunhttp_version": "not-a-version"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    lockfile = tmp_path / "composer.lock"
    lockfile.write_text(
        json.dumps({"packages": [{"name": "yurunsoft/yurun-http", "version": "v5.0.8"}]}),
        encoding="utf-8",
    )
    res_dir = YurunHttpAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "5.0.8"
    assert res_dir["cve"] == ["CVE-2026-151181", "CVE-2026-151184"]
