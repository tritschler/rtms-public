from pathlib import Path

from plugins.google_gemini_cli.google_gemini_cli_cve_2026_85259_audit import (
    GoogleGeminiCliAuditPlugin,
    inspect_workflow_text,
    is_gemini_cli_date_vulnerable,
    parse_gemini_cli_date,
)


def test_parse_gemini_cli_date():
    assert parse_gemini_cli_date("2026-05-11") == (2026, 5, 11)
    assert parse_gemini_cli_date("run-gemini-cli@2026-05-12") == (2026, 5, 12)
    assert parse_gemini_cli_date("v0.1.0-nightly.20260501") == (2026, 5, 1)
    assert parse_gemini_cli_date("invalid") is None


def test_is_gemini_cli_date_vulnerable():
    assert is_gemini_cli_date_vulnerable((2026, 5, 11)) == (True, "2026-05-12")
    assert is_gemini_cli_date_vulnerable((2026, 5, 12)) == (False, "2026-05-12")
    assert is_gemini_cli_date_vulnerable((2026, 6, 1)) == (False, "2026-05-12")


def test_inspect_workflow_text():
    yaml_sample = """
    jobs:
      triage:
        steps:
          - uses: google-github-actions/run-gemini-cli@2026-05-01
    """
    matches = inspect_workflow_text(yaml_sample)
    assert len(matches) == 1
    assert matches[0]["action"] == "google-github-actions/run-gemini-cli"
    assert matches[0]["ref"] == "2026-05-01"


def test_google_gemini_cli_run_audit(tmp_path: Path):
    res_v = GoogleGeminiCliAuditPlugin("org/repo", {"revision_date": "2026-05-11"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-85259"]
    assert res_v["cvss"] == 10.0

    res_ok = GoogleGeminiCliAuditPlugin("org/repo", {"revision_date": "2026-05-12"}).run_audit()
    assert res_ok["status"] == "OK"

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "triage.yml").write_text(
        "steps:\n  - uses: google-github-actions/run-gemini-cli@2026-05-05\n",
        encoding="utf-8",
    )
    res_wf = GoogleGeminiCliAuditPlugin(str(tmp_path), {}).run_audit()
    assert res_wf["status"] == "Vulnerable"
    assert "CVE-2026-85259" in res_wf["cve"]
