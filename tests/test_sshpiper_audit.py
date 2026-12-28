from unittest.mock import MagicMock, patch

from plugins.sshpiper.sshpiper_cve_2026_160651_audit import (
    SshpiperAuditPlugin,
    evaluate_sshpiper_version,
    parse_sshpiper_version,
)


def test_parse_sshpiper_version():
    assert parse_sshpiper_version("1.6.3") == (1, 6, 3, ())
    assert parse_sshpiper_version("v1.6.4") == (1, 6, 4, ())
    assert parse_sshpiper_version("github.com/tg123/sshpiper v1.6.2") == (1, 6, 2, ())
    assert parse_sshpiper_version("image: farmer1992/sshpiperd:v1.6.3") == (1, 6, 3, ())
    assert parse_sshpiper_version('{"name": "sshpiper", "version": "1.6.1"}') == (1, 6, 1, ())
    assert parse_sshpiper_version("") is None


def test_evaluate_sshpiper_version():
    assert evaluate_sshpiper_version((1, 5, 0, ()))[0] is True
    assert evaluate_sshpiper_version((1, 6, 3, ()))[0] is True
    assert evaluate_sshpiper_version((1, 6, 4, ("rc", 1)))[0] is True
    assert evaluate_sshpiper_version((1, 6, 4, ()))[0] is False
    assert evaluate_sshpiper_version((1, 7, 0, ()))[0] is False


def test_sshpiper_run_audit_and_local_scan(tmp_path):
    res_vuln = SshpiperAuditPlugin("bastion.example.local", {"version": "1.6.3"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160651"]
    assert res_vuln["cvss"] == 10.0
    assert res_vuln["fixed_version"] == "1.6.4"

    res_ok = SshpiperAuditPlugin("bastion.example.local", {"version": "1.6.4"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  sshpiper:\n    image: farmer1992/sshpiperd:v1.6.2\n    command: kubernetes\n",
        encoding="utf-8",
    )
    res_dir = SshpiperAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.6.2"
    assert res_dir["config_indicators"]["sshpiper_plugin_reference_detected"] == "true"


def test_sshpiper_ssh_banner_mocked():
    mock_sock = MagicMock()
    mock_sock.recv.return_value = b"SSH-2.0-sshpiper-1.6.3\r\n"
    mock_sock.__enter__.return_value = mock_sock

    with patch("socket.create_connection", return_value=mock_sock):
        res = SshpiperAuditPlugin("bastion.example.local", {"port": 2222}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "1.6.3"
    assert res["fixed_version"] == "1.6.4"
