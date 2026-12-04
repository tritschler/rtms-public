from plugins.rabbitmq.rabbitmq_cve_2026_144233_audit import (
    RabbitMQAuditPlugin,
    is_rabbitmq_version_vulnerable,
    parse_amqp_start_version,
    parse_rabbitmq_version,
)


def test_parse_rabbitmq_version():
    assert parse_rabbitmq_version("4.2.12") == (4, 2, 12)
    assert parse_rabbitmq_version("RabbitMQ 4.3.7") == (4, 3, 7)
    assert parse_rabbitmq_version('{"rabbitmq_version": "4.4.0"}') == (4, 4, 0)
    assert parse_rabbitmq_version("") is None


def test_parse_amqp_start_version():
    frame = b"\x01\x00\x00\x00\x00\x00\x40productS\x00\x00\x00\x08RabbitMQ\x07versionS\x00\x00\x00\x064.2.12"
    assert parse_amqp_start_version(frame) == "4.2.12"
    assert parse_amqp_start_version(b"not-amqp") is None


def test_is_rabbitmq_version_vulnerable():
    assert is_rabbitmq_version_vulnerable((4, 2, 8))[0] is False
    assert is_rabbitmq_version_vulnerable((4, 2, 9))[0] is True
    assert is_rabbitmq_version_vulnerable((4, 2, 12))[0] is True
    assert is_rabbitmq_version_vulnerable((4, 2, 13))[0] is False
    assert is_rabbitmq_version_vulnerable((4, 3, 2))[0] is False
    assert is_rabbitmq_version_vulnerable((4, 3, 3))[0] is True
    assert is_rabbitmq_version_vulnerable((4, 3, 7))[0] is True
    assert is_rabbitmq_version_vulnerable((4, 3, 8))[0] is False
    assert is_rabbitmq_version_vulnerable((4, 4, 0))[0] is True
    assert is_rabbitmq_version_vulnerable((4, 4, 1))[0] is False


def test_rabbitmq_run_audit():
    res_v = RabbitMQAuditPlugin("http://mq.example.local:15672", {"rabbitmq_version": "4.3.7"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-144233" in res_v["cve"]
    assert res_v["cvss"] == 9.1
    assert res_v["fixed_version"] == "4.3.8"

    res_ok = RabbitMQAuditPlugin("http://mq.example.local:15672", {"rabbitmq_version": "4.3.8"}).run_audit()
    assert res_ok["status"] == "OK"
