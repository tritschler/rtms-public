import datetime
import struct
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from plugins.nsa_pqc_cnsa_readiness.nsa_pqc_cnsa_readiness_audit import (
    HRR_MAGIC_RANDOM,
    NsaPqcCnsaReadinessAuditPlugin,
    build_tls_client_hello,
    evaluate_ssh_kexinit,
    evaluate_tls_profile,
    evaluate_x509_certificate_info,
    extract_cert_info_from_der,
    parse_ssh_kexinit_payload,
    parse_tls_server_hello,
)


def _make_mock_tls13_hrr(cipher_id: int, selected_group_id: int) -> bytes:
    """Build a synthetic TLS 1.3 HelloRetryRequest ServerHello record."""
    exts = bytearray()
    # supported_versions (0x002B): TLS 1.3 (0x0304)
    exts += struct.pack("!HHH", 0x002B, 2, 0x0304)
    # key_share (0x0033): selected_group
    exts += struct.pack("!HHH", 0x0033, 2, selected_group_id)

    sh_body = bytearray()
    sh_body += struct.pack("!H", 0x0303)  # legacy_version
    sh_body += HRR_MAGIC_RANDOM
    sh_body += b"\x00"  # session_id len
    sh_body += struct.pack("!H", cipher_id)
    sh_body += b"\x00"  # compression
    sh_body += struct.pack("!H", len(exts)) + exts

    handshake = struct.pack("!B", 0x02) + len(sh_body).to_bytes(3, "big") + bytes(sh_body)
    return struct.pack("!BBBH", 0x16, 3, 3, len(handshake)) + handshake


def _make_mock_ssh_kexinit(
    kex: list[str], host_keys: list[str], ciphers: list[str], macs: list[str]
) -> bytes:
    """Build a synthetic SSH_MSG_KEXINIT payload."""
    payload = bytearray([0x14]) + (b"\x00" * 16)
    lists = [kex, host_keys, ciphers, ciphers, macs, macs, ["none"], ["none"]]
    for items in lists:
        raw = ",".join(items).encode("ascii")
        payload += struct.pack("!I", len(raw)) + raw
    return bytes(payload)


def _generate_self_signed_der(key, sig_hash) -> bytes:
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
    )
    cert = builder.sign(key, sig_hash)
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls_client_hello_and_server_hello_parsing():
    ch = build_tls_client_hello(
        "srv.example.local",
        tls_version_wire=(3, 3),
        supported_versions=[0x0304],
        named_groups=[0x0202, 0x11ED],
    )
    assert ch[0] == 0x16  # Handshake record
    assert ch[5] == 0x01  # ClientHello

    hrr = _make_mock_tls13_hrr(0x1302, 0x11ED)
    parsed = parse_tls_server_hello(hrr)
    assert parsed is not None
    assert parsed["version"] == "TLSv1.3"
    assert parsed["is_hrr"] is True
    assert parsed["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert parsed["selected_group"] == "SecP384r1MLKEM1024"

    # Alert record should return None
    assert parse_tls_server_hello(b"\x15\x03\x03\x00\x02\x02\x28") is None


def test_ssh_kexinit_parsing_and_evaluation():
    raw_pqc = _make_mock_ssh_kexinit(
        kex=["mlkem1024nistp384-sha384", "ecdh-sha2-nistp384"],
        host_keys=["ecdsa-sha2-nistp384", "rsa-sha2-512"],
        ciphers=["aes256-gcm@openssh.com", "aes256-ctr"],
        macs=["hmac-sha2-512-etm@openssh.com"],
    )
    parsed_pqc = parse_ssh_kexinit_payload(raw_pqc)
    assert parsed_pqc is not None
    res_pqc = evaluate_ssh_kexinit(parsed_pqc)
    assert res_pqc["status"] == "OK"
    assert "mlkem1024nistp384-sha384" in res_pqc["pqc_kex_offered"]

    raw_weak = _make_mock_ssh_kexinit(
        kex=["diffie-hellman-group14-sha1", "ecdh-sha2-nistp256"],
        host_keys=["ssh-dss", "ssh-ed25519"],
        ciphers=["aes128-ctr", "3des-cbc"],
        macs=["hmac-sha1"],
    )
    parsed_weak = parse_ssh_kexinit_payload(raw_weak)
    assert parsed_weak is not None
    res_weak = evaluate_ssh_kexinit(parsed_weak)
    assert res_weak["status"] == "Vulnerable"
    assert len(res_weak["issues"]) >= 4


def test_x509_certificate_extraction_and_evaluation():
    # CNSA 1.0 compliant P-384 + SHA-384
    ec384_der = _generate_self_signed_der(ec.generate_private_key(ec.SECP384R1()), hashes.SHA384())
    meta_384 = extract_cert_info_from_der(ec384_der)
    assert meta_384 is not None
    eval_384 = evaluate_x509_certificate_info(meta_384)
    assert eval_384["compliance_level"] == "cnsa1"
    assert eval_384["issues"] == []

    # Non-CNSA P-256
    ec256_der = _generate_self_signed_der(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    meta_256 = extract_cert_info_from_der(ec256_der)
    assert meta_256 is not None
    eval_256 = evaluate_x509_certificate_info(meta_256)
    assert eval_256["compliance_level"] == "non_compliant"
    assert any("non-CNSA elliptic curve" in i for i in eval_256["issues"])

    # Non-CNSA Ed25519
    ed_der = _generate_self_signed_der(ed25519.Ed25519PrivateKey.generate(), None)
    meta_ed = extract_cert_info_from_der(ed_der)
    assert meta_ed is not None
    eval_ed = evaluate_x509_certificate_info(meta_ed)
    assert eval_ed["compliance_level"] == "non_compliant"

    # Legacy RSA 2048 -> warning (below RSA 3K)
    rsa2k_der = _generate_self_signed_der(
        rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA384()
    )
    meta_2k = extract_cert_info_from_der(rsa2k_der)
    assert meta_2k is not None
    eval_2k = evaluate_x509_certificate_info(meta_2k)
    assert eval_2k["compliance_level"] == "legacy_2k"
    assert len(eval_2k["warnings"]) == 1

    # CNSA 2.0 ML-DSA-87 certificate metadata
    eval_mldsa = evaluate_x509_certificate_info(
        {
            "subject": "CN=pqc.example.local",
            "key_type": "ML-DSA-87",
            "sig_oid": "2.16.840.1.101.3.4.3.19",
        }
    )
    assert eval_mldsa["compliance_level"] == "cnsa2"
    assert eval_mldsa["issues"] == []


def test_evaluate_tls_profile_tiers():
    # 1. CNSA 2.0 Ready -> OK
    res_ok = evaluate_tls_profile(
        {
            "tls13_supported": True,
            "tls12_supported": False,
            "legacy_protocols": [],
            "pqc_group": "SecP384r1MLKEM1024",
            "preferred_group": "SecP384r1MLKEM1024",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "certificates": [
                {
                    "subject": "CN=pqc.example.local",
                    "key_type": "ML-DSA-87",
                    "sig_oid": "2.16.840.1.101.3.4.3.19",
                }
            ],
        }
    )
    assert res_ok["status"] == "OK"

    # 2. CNSA 1.0 Interim -> Warning
    res_warn = evaluate_tls_profile(
        {
            "tls13_supported": True,
            "tls12_supported": True,
            "legacy_protocols": [],
            "pqc_group": None,
            "preferred_group": "secp384r1",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "certificates": [
                {
                    "subject": "CN=cnsa1.example.local",
                    "key_type": "EC",
                    "curve": "secp384r1",
                    "sig_hash": "sha384",
                }
            ],
        }
    )
    assert res_warn["status"] == "Warning"
    assert res_warn["issues"] == []

    # 3. Non-Compliant (TLS 1.0 + P-256 + AES-128) -> Vulnerable
    res_vuln = evaluate_tls_profile(
        {
            "tls13_supported": False,
            "tls12_supported": True,
            "legacy_protocols": ["TLSv1.0"],
            "pqc_group": None,
            "preferred_group": "secp256r1",
            "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "certificates": [],
        }
    )
    assert res_vuln["status"] == "Vulnerable"
    assert len(res_vuln["issues"]) >= 3


def test_plugin_run_audit_supplied_and_mocked_network():
    # Supplied CNSA 2.0 ready profile
    plugin_ok = NsaPqcCnsaReadinessAuditPlugin(
        "pqc.example.local",
        {
            "tls_info": {
                "tls13_supported": True,
                "legacy_protocols": [],
                "pqc_group": "MLKEM1024",
                "preferred_group": "MLKEM1024",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "certificates": [
                    {
                        "subject": "CN=pqc.example.local",
                        "key_type": "ML-DSA-87",
                        "sig_oid": "2.16.840.1.101.3.4.3.19",
                    }
                ],
            }
        },
    )
    res_ok = plugin_ok.run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["advisory"] == "NSA-PP-26-4956"

    # Mocked network probe detecting non-compliant TLS + weak SSH
    plugin_net = NsaPqcCnsaReadinessAuditPlugin("legacy.example.local")
    with (
        patch.object(
            plugin_net,
            "_probe_tls_port",
            return_value={
                "port": 443,
                "tls13_supported": False,
                "tls12_supported": True,
                "legacy_protocols": ["TLSv1.1"],
                "pqc_group": None,
                "preferred_group": "x25519",
                "cipher_suite": "TLS_AES_128_GCM_SHA256",
                "certificates": [],
            },
        ),
        patch.object(
            plugin_net,
            "_probe_ssh_port",
            return_value={
                "port": 22,
                "banner": "SSH-2.0-OpenSSH_8.9",
                "ssh_v1": False,
                "kexinit": {
                    "kex_algorithms": ["curve25519-sha256", "diffie-hellman-group14-sha1"],
                    "server_host_key_algorithms": ["ssh-ed25519"],
                    "encryption_algorithms": ["aes128-ctr"],
                    "mac_algorithms": ["hmac-sha1"],
                },
            },
        ),
    ):
        res_net = plugin_net.run_audit()
        assert res_net["status"] == "Vulnerable"
        assert res_net["pqc_readiness"] == "Non-Compliant"
        assert any("[TLS:443]" in i for i in res_net["issues"])
        assert any("[SSH:22]" in i for i in res_net["issues"])
