import json
from pathlib import Path

from main import (
    download_plugin_files,
    load_registry,
    main as cli_main,
    resolve_single_plugin,
    search_plugins,
)


def test_load_registry_and_search_by_cve():
    reg = load_registry(force_remote=False)
    assert reg["total_plugins"] >= 160
    assert reg["total_cves"] >= 350

    matches = search_plugins(reg, "CVE-2026-138165")
    assert len(matches) == 1
    assert matches[0]["plugin_id"] == "dlink_r15"
    assert "CVE-2026-138165" in matches[0]["cves"]


def test_search_by_product_and_download(tmp_path: Path):
    reg = load_registry(force_remote=False)
    plugin = resolve_single_plugin(reg, "tenda_ac10u")
    assert "CVE-2026-138091" in plugin["cves"]

    dl = download_plugin_files(plugin, output_dir=tmp_path, with_readme=True, force_remote=False)
    assert Path(dl["script_file"]).is_file()
    assert Path(dl["readme_file"]).is_file()
    assert dl["sha256_verified"] is True


def test_cli_main_search_and_run_json(capsys):
    rc = cli_main(["search", "CVE-2026-138199", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1
    assert out["results"][0]["plugin_id"] == "dlink_dir629"

    rc_run = cli_main(["run", "CVE-2026-138199", "--target", "192.168.0.1", "--version", "1.03.B01 CN", "--json"])
    assert rc_run == 0
    run_out = json.loads(capsys.readouterr().out)
    assert run_out["result"]["status"] == "Vulnerable"


def test_cli_custom_source_option(capsys):
    repo_dir = str(Path(__file__).resolve().parent.parent)
    rc = cli_main(["search", "CVE-2026-138005", "--source", repo_dir, "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1
    assert out["results"][0]["plugin_id"] == "trendnet_tew"

