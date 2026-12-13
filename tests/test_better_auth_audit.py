import json

from plugins.better_auth.better_auth_cve_2026_150674_audit import (
    BETTER_AUTH_ALL_CVES,
    BetterAuthAuditPlugin,
    compare_semver,
    evaluate_better_auth_version,
    extract_package_versions_from_text,
    parse_semver,
)


def test_parse_and_compare_semver():
    assert parse_semver("1.7.15") == (1, 7, 15, ())
    assert parse_semver("^1.8.0-beta.4") == (1, 8, 0, ("beta", 4))
    assert parse_semver("1.5.0-beta.12") == (1, 5, 0, ("beta", 12))
    assert parse_semver("not-a-version") is None

    assert compare_semver(parse_semver("1.8.0-beta.4"), parse_semver("1.8.0-beta.5")) == -1
    assert compare_semver(parse_semver("1.8.0-beta.5"), parse_semver("1.8.0-beta.10")) == -1
    assert compare_semver(parse_semver("1.8.0-beta.5"), parse_semver("1.8.0")) == -1
    assert compare_semver(parse_semver("1.5.0-beta.11"), parse_semver("1.5.0-beta.12")) == -1


def test_evaluate_better_auth_core():
    assert evaluate_better_auth_version(parse_semver("1.3.6"), "better-auth")[0] is False
    v_min, cves_min, fixed_min, _ = evaluate_better_auth_version(parse_semver("1.3.7"), "better-auth")
    assert v_min is True
    assert cves_min == ["CVE-2026-150674"]
    assert fixed_min == "1.7.16"

    assert evaluate_better_auth_version(parse_semver("1.7.15"), "better-auth")[0] is True
    assert evaluate_better_auth_version(parse_semver("1.7.16"), "better-auth")[0] is False

    v_beta, cves_beta, fixed_beta, _ = evaluate_better_auth_version(parse_semver("1.8.0-beta.4"), "better-auth")
    assert v_beta is True
    assert cves_beta == ["CVE-2026-150674"]
    assert fixed_beta == "1.8.0-beta.5"

    assert evaluate_better_auth_version(parse_semver("1.8.0-beta.5"), "better-auth")[0] is False
    assert evaluate_better_auth_version(parse_semver("1.8.0"), "better-auth")[0] is False


def test_evaluate_better_auth_electron():
    assert evaluate_better_auth_version(parse_semver("1.5.0-beta.11"), "@better-auth/electron")[0] is False
    v_min, cves_min, fixed_min, _ = evaluate_better_auth_version(
        parse_semver("1.5.0-beta.12"), "@better-auth/electron"
    )
    assert v_min is True
    assert cves_min == ["CVE-2026-150675"]
    assert fixed_min == "1.7.16"

    assert evaluate_better_auth_version(parse_semver("1.7.15"), "@better-auth/electron")[0] is True
    assert evaluate_better_auth_version(parse_semver("1.7.16"), "@better-auth/electron")[0] is False
    assert evaluate_better_auth_version(parse_semver("1.8.0-beta.0"), "@better-auth/electron")[0] is True
    assert evaluate_better_auth_version(parse_semver("1.8.0-beta.5"), "@better-auth/electron")[0] is False


def test_extract_package_versions_from_text():
    pkg_json = json.dumps(
        {
            "dependencies": {
                "better-auth": "^1.7.15",
                "@better-auth/electron": "1.8.0-beta.4",
            }
        }
    )
    extracted = extract_package_versions_from_text(pkg_json)
    assert extracted["better-auth"] == (1, 7, 15, ())
    assert extracted["@better-auth/electron"] == (1, 8, 0, ("beta", 4))

    electron_only = '"@better-auth/electron": "1.7.15"'
    extracted_el = extract_package_versions_from_text(electron_only)
    assert "better-auth" not in extracted_el
    assert extracted_el["@better-auth/electron"] == (1, 7, 15, ())


def test_better_auth_run_audit_and_manifest_scan(tmp_path):
    assert len(BETTER_AUTH_ALL_CVES) == 2

    res_core = BetterAuthAuditPlugin("app.example.local", {"better_auth_version": "1.7.15"}).run_audit()
    assert res_core["status"] == "Vulnerable"
    assert res_core["cve"] == ["CVE-2026-150674"]
    assert res_core["cvss"] == 9.1
    assert res_core["fixed_version"] == "1.7.16"

    res_el = BetterAuthAuditPlugin("app.example.local", {"electron_version": "1.8.0-beta.4"}).run_audit()
    assert res_el["status"] == "Vulnerable"
    assert res_el["cve"] == ["CVE-2026-150675"]
    assert res_el["fixed_version"] == "1.8.0-beta.5"

    res_ok = BetterAuthAuditPlugin("app.example.local", {"better_auth_version": "1.7.16"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = BetterAuthAuditPlugin("app.example.local", {"better_auth_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/better-auth": {"version": "1.7.14"},
                    "node_modules/@better-auth/electron": {"version": "1.7.14"},
                },
            }
        ),
        encoding="utf-8",
    )
    res_dir = BetterAuthAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["cve"] == ["CVE-2026-150674", "CVE-2026-150675"]
    assert res_dir["detected_packages"] == {
        "better-auth": "1.7.14",
        "@better-auth/electron": "1.7.14",
    }
