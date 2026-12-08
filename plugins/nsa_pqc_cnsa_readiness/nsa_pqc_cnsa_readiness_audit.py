#!/usr/bin/env python3
"""
RTMS Audit Plugin — NSA PP-26-4956 Post-Quantum Cryptography (CNSA 2.0 / 1.0) Readiness Audit

Reference Advisory:
  - NSA Cybersecurity Advisory PP-26-4956 (December 2026, Ver 1.0):
    "Immediate Actions to Push Toward Post-Quantum" (Executive Order 14412 / CNSS Policy 15)

Strictly read-only, passive cryptographic inventory and compliance audit for network
services (TLS and SSH) covering:
  - Action 1: Inventory cryptographic algorithms in use (TLS, SSH, X.509 certificates) and
    flag algorithms not approved in CNSA 2.0 or CNSA 1.0 (DSA, EdDSA, curves other than
    P-384/P-521, deprecated DH groups, weak hashes/ciphers).
  - Action 2: Verify TLS 1.3 adoption, RFC 10024 PQ/T hybrid or ML-KEM-1024 key exchange
    support, AES-256 / SHA-384+ cipher suites, and absence of legacy TLS 1.0 / 1.1.
  - Action 3 & 4: Audit X.509 certificate chains (leaf, intermediate, root) for ML-DSA-87,
    RSA >= 3072-bit, ECDSA P-384/P-521, and SHA-384/512 signatures (flagging RSA < 3072,
    P-256, DSA, EdDSA, SHA-1/MD5/SHA-256).
  - Action 6: Identify residual weak or legacy cryptography on TLS and SSH endpoints
    (passive pre-auth SSH_MSG_KEXINIT inspection) to drive remediation & isolation plans.

Maturity Classification:
  - OK         : CNSA 2.0 / PQC Ready (TLS 1.3 + ML-KEM-1024 / RFC 10024 hybrid + AES-256 +
                 SHA-384/512 + compliant certificates/SSH, zero weak/legacy algorithms).
  - Warning    : CNSA 1.0 Interim (strong classical CNSA 1.0 profile without PQC yet, or
                 temporary RSA 2048 legacy compatibility without weaker algorithms).
  - Vulnerable : Non-Compliant with NSA PP-26-4956 (legacy TLS 1.0/1.1, missing TLS 1.3,
                 weak/non-CNSA KEX, cipher, hash, certificate algorithm, or weak SSH offers).
"""

import argparse
import json
import os
import re
import socket
import ssl
import struct
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:  # type: ignore
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


ADVISORY_REF = "NSA-PP-26-4956"
DEFAULT_TLS_PORTS: List[int] = [443, 8443, 636, 993, 995, 465]
DEFAULT_SSH_PORTS: List[int] = [22]

# TLS 1.3 HelloRetryRequest sentinel random (RFC 8446 Section 4.1.3)
HRR_MAGIC_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

# IANA TLS NamedGroup identifiers (RFC 8446 / RFC 10024 / draft-becker-cnsa2-tls-profile)
TLS_NAMED_GROUPS: Dict[int, str] = {
    0x0202: "MLKEM1024",
    0x11ED: "SecP384r1MLKEM1024",
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x0201: "MLKEM768",
    0x0200: "MLKEM512",
    0x6399: "X25519Kyber768Draft00",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x0017: "secp256r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
}

PQC_TLS_GROUPS: Set[str] = {
    "MLKEM1024",
    "SecP384r1MLKEM1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "MLKEM768",
    "X25519Kyber768Draft00",
}
CNSA2_STRICT_TLS_GROUPS: Set[str] = {"MLKEM1024", "SecP384r1MLKEM1024"}
CNSA1_CLASSICAL_TLS_GROUPS: Set[str] = {
    "secp384r1",
    "secp521r1",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
}
NON_CNSA_TLS_GROUPS: Set[str] = {"secp256r1", "x25519", "x448", "ffdhe2048", "MLKEM512"}

# TLS Cipher Suite IDs (common TLS 1.3 + TLS 1.2)
TLS_CIPHER_SUITES: Dict[int, str] = {
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
}

# ML-DSA signature/key OIDs (NIST FIPS 204)
ML_DSA_OIDS: Dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

# SSH algorithm classification per NSA PP-26-4956 / CNSA 2.0 / CNSA 1.0
SSH_PQC_KEX: Set[str] = {
    "mlkem1024nistp384-sha384",
    "mlkem768nistp256-sha256",
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
SSH_CNSA1_KEX: Set[str] = {
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group17-sha512",
    "diffie-hellman-group18-sha512",
}
SSH_WEAK_KEX_PATTERNS: Tuple[str, ...] = (
    "sha1",
    "group1-",
    "group14-",
    "nistp256",
    "curve25519-sha256",
    "curve448",
)
SSH_WEAK_HOST_KEY_PREFIXES: Tuple[str, ...] = (
    "ssh-dss",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ssh-ed25519",
    "sk-ssh-ed25519",
    "sk-ecdsa-sha2-nistp256",
)
SSH_CNSA_HOST_KEY_PREFIXES: Tuple[str, ...] = (
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "ssh-mldsa87",
)
SSH_CNSA_CIPHERS: Set[str] = {
    "aes256-gcm@openssh.com",
    "aes256-ctr",
    "AEAD_AES_256_GCM",
}
SSH_WEAK_CIPHER_TOKENS: Tuple[str, ...] = (
    "3des",
    "arcfour",
    "blowfish",
    "cast128",
    "des",
    "cbc",
    "aes128",
    "aes192",
    "chacha20",
    "none",
)
SSH_WEAK_MAC_TOKENS: Tuple[str, ...] = (
    "md5",
    "sha1",
    "ripemd",
    "umac-64",
    "umac-128",
    "sha2-256",
    "none",
)


def build_tls_client_hello(
    server_name: str,
    tls_version_wire: Tuple[int, int] = (3, 3),
    supported_versions: Optional[List[int]] = None,
    named_groups: Optional[List[int]] = None,
    cipher_suites: Optional[List[int]] = None,
) -> bytes:
    """
    Build a standards-compliant, strictly passive TLS ClientHello record.
    For TLS 1.3 probes, uses an empty key_share extension (RFC 8446 Section 4.2.8)
    so the server replies with a HelloRetryRequest indicating its exact selected
    NamedGroup and CipherSuite without requiring local PQC key generation.
    """
    if cipher_suites is None:
        cipher_suites = [
            0x1302,  # TLS_AES_256_GCM_SHA384
            0x1301,  # TLS_AES_128_GCM_SHA256
            0x1303,  # TLS_CHACHA20_POLY1305_SHA256
            0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0x009F,  # TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
            0x0035,  # TLS_RSA_WITH_AES_256_CBC_SHA
            0x002F,  # TLS_RSA_WITH_AES_128_CBC_SHA
        ]

    client_random = os.urandom(32)
    session_id = os.urandom(32) if supported_versions and 0x0304 in supported_versions else b""
    ciphers_bytes = b"".join(struct.pack("!H", cs) for cs in cipher_suites)

    extensions = bytearray()

    # SNI extension (0x0000) for hostnames (not bare IPv4/IPv6)
    if server_name and not re.match(r"^[\d.:]+$", server_name):
        host_bytes = server_name.encode("ascii", errors="ignore")
        if host_bytes:
            sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
            sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
            extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # supported_groups extension (0x000A)
    if named_groups:
        groups_body = b"".join(struct.pack("!H", g) for g in named_groups)
        groups_ext = struct.pack("!H", len(groups_body)) + groups_body
        extensions += struct.pack("!HH", 0x000A, len(groups_ext)) + groups_ext

    # signature_algorithms extension (0x000D)
    sig_algs = [
        0x0906,  # mldsa87 (draft/IANA)
        0x0905,  # mldsa65
        0x0503,  # ecdsa_secp384r1_sha384
        0x0603,  # ecdsa_secp521r1_sha512
        0x0805,  # rsa_pss_rsae_sha384
        0x0806,  # rsa_pss_rsae_sha512
        0x0501,  # rsa_pkcs1_sha384
        0x0601,  # rsa_pkcs1_sha512
        0x0403,  # ecdsa_secp256r1_sha256
        0x0804,  # rsa_pss_rsae_sha256
        0x0401,  # rsa_pkcs1_sha256
        0x0807,  # ed25519
    ]
    sig_body = b"".join(struct.pack("!H", sa) for sa in sig_algs)
    sig_ext = struct.pack("!H", len(sig_body)) + sig_body
    extensions += struct.pack("!HH", 0x000D, len(sig_ext)) + sig_ext

    # supported_versions (0x002B) & empty key_share (0x0033) for TLS 1.3 probes
    if supported_versions:
        sv_body = b"".join(struct.pack("!H", v) for v in supported_versions)
        sv_ext = struct.pack("!B", len(sv_body)) + sv_body
        extensions += struct.pack("!HH", 0x002B, len(sv_ext)) + sv_ext
        if 0x0304 in supported_versions:
            # Empty client_shares triggers HelloRetryRequest with server's chosen NamedGroup
            extensions += struct.pack("!HHH", 0x0033, 2, 0)

    body = bytearray()
    body += struct.pack("!BB", tls_version_wire[0], tls_version_wire[1])
    body += client_random
    body += struct.pack("!B", len(session_id)) + session_id
    body += struct.pack("!H", len(ciphers_bytes)) + ciphers_bytes
    body += b"\x01\x00"  # compression methods: null
    if extensions:
        body += struct.pack("!H", len(extensions)) + extensions

    handshake = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + bytes(body)
    record_ver = tls_version_wire if tls_version_wire[1] <= 3 else (3, 1)
    return struct.pack("!BBBH", 0x16, record_ver[0], record_ver[1], len(handshake)) + handshake


def parse_tls_server_hello(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Parse a raw TLS record containing a ServerHello or HelloRetryRequest.
    Returns dict with version, cipher_suite_id, cipher_suite_name, is_hrr,
    selected_group_id, and selected_group_name, or None if not a ServerHello.
    """
    if not data or len(data) < 9:
        return None

    content_type = data[0]
    if content_type != 0x16:  # Not a Handshake record (e.g. 0x15 Alert)
        return None

    rec_len = struct.unpack("!H", data[3:5])[0]
    payload = data[5 : 5 + rec_len]
    if len(payload) < 4 or payload[0] != 0x02:  # 0x02 = ServerHello
        return None

    hs_len = int.from_bytes(payload[1:4], "big")
    sh = payload[4 : 4 + hs_len]
    if len(sh) < 38:
        return None

    legacy_ver = struct.unpack("!H", sh[0:2])[0]
    srv_random = sh[2:34]
    is_hrr = srv_random == HRR_MAGIC_RANDOM
    sid_len = sh[34]
    idx = 35 + sid_len
    if idx + 3 > len(sh):
        return None

    cipher_id = struct.unpack("!H", sh[idx : idx + 2])[0]
    idx += 3  # cipher_suite (2) + compression_method (1)

    selected_version = legacy_ver
    selected_group_id: Optional[int] = None

    if idx + 2 <= len(sh):
        ext_total_len = struct.unpack("!H", sh[idx : idx + 2])[0]
        idx += 2
        ext_end = min(idx + ext_total_len, len(sh))
        while idx + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", sh[idx : idx + 4])
            idx += 4
            ext_data = sh[idx : idx + ext_len]
            idx += ext_len
            if ext_type == 0x002B and len(ext_data) == 2:
                selected_version = struct.unpack("!H", ext_data)[0]
            elif ext_type == 0x0033 and len(ext_data) >= 2:
                selected_group_id = struct.unpack("!H", ext_data[0:2])[0]

    ver_map = {
        0x0300: "SSLv3",
        0x0301: "TLSv1.0",
        0x0302: "TLSv1.1",
        0x0303: "TLSv1.2",
        0x0304: "TLSv1.3",
    }
    return {
        "version": ver_map.get(selected_version, f"0x{selected_version:04x}"),
        "cipher_suite_id": cipher_id,
        "cipher_suite": TLS_CIPHER_SUITES.get(cipher_id, f"0x{cipher_id:04x}"),
        "is_hrr": is_hrr,
        "selected_group_id": selected_group_id,
        "selected_group": (
            TLS_NAMED_GROUPS.get(selected_group_id, f"0x{selected_group_id:04x}")
            if selected_group_id is not None
            else None
        ),
    }


def parse_ssh_kexinit_payload(payload: bytes) -> Optional[Dict[str, List[str]]]:
    """
    Parse an SSH_MSG_KEXINIT payload (RFC 4253 Section 7.1, message type 0x14).
    Returns kex, host_keys, ciphers, and macs offered by the SSH server.
    """
    if not payload or len(payload) < 17 or payload[0] != 0x14:
        return None

    idx = 17  # 1 byte msg type + 16 byte cookie
    lists: List[List[str]] = []
    for _ in range(8):
        if idx + 4 > len(payload):
            return None
        str_len = struct.unpack("!I", payload[idx : idx + 4])[0]
        idx += 4
        if idx + str_len > len(payload):
            return None
        raw = payload[idx : idx + str_len].decode("ascii", errors="ignore")
        idx += str_len
        items = [x.strip() for x in raw.split(",") if x.strip()]
        lists.append(items)

    return {
        "kex_algorithms": lists[0],
        "server_host_key_algorithms": lists[1],
        "encryption_algorithms": sorted(set(lists[2] + lists[3])),
        "mac_algorithms": sorted(set(lists[4] + lists[5])),
    }


def evaluate_x509_certificate_info(cert_info: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate an X.509 certificate metadata dictionary against NSA PP-26-4956
    (Actions 3 & 4, CNSA 2.0 & CNSA 1.0):
      - cert_info keys: subject, key_type ('RSA'|'EC'|'DSA'|'Ed25519'|'Ed448'|'ML-DSA-87'|...),
        key_size (int|None), curve (str|None), sig_hash (str|None), sig_oid (str|None).
    Returns dict with compliance_level ('cnsa2'|'cnsa1'|'legacy_2k'|'non_compliant'),
    issues (list[str]), and warnings (list[str]).
    """
    key_type = str(cert_info.get("key_type") or "").upper()
    key_size = cert_info.get("key_size")
    curve = str(cert_info.get("curve") or "").lower()
    sig_hash = str(cert_info.get("sig_hash") or "").lower()
    sig_oid = str(cert_info.get("sig_oid") or "")
    subject = str(cert_info.get("subject") or "certificate")

    issues: List[str] = []
    warnings: List[str] = []
    is_pqc_key = False

    # 1. Public Key Algorithm & Size
    if key_type in ("ML-DSA-87", "MLDSA87"):
        is_pqc_key = True
    elif key_type in ("ML-DSA-65", "ML-DSA-44"):
        issues.append(
            f"{subject}: uses {key_type}; CNSA 2.0 requires ML-DSA-87 for digital signatures."
        )
    elif key_type == "RSA":
        if key_size is None or int(key_size) < 2048:
            issues.append(
                f"{subject}: weak RSA key size ({key_size} bits; NSA PP-26-4956 requires >= 3072-bit RSA or PQC)."
            )
        elif int(key_size) < 3072:
            warnings.append(
                f"{subject}: RSA {key_size}-bit key is below NSA CNSA 1.0 / root baseline (RSA >= 3072 bits; 2048-bit is legacy-only)."
            )
    elif key_type in ("EC", "ECDSA"):
        if curve in ("secp384r1", "p-384", "p384", "secp521r1", "p-521", "p521"):
            pass
        else:
            issues.append(
                f"{subject}: uses non-CNSA elliptic curve '{curve or 'unknown'}' (NSA PP-26-4956 requires P-384/P-521 for CNSA 1.0 or ML-DSA-87 for CNSA 2.0)."
            )
    elif key_type in ("DSA", "ED25519", "ED448", "EDDSA"):
        issues.append(
            f"{subject}: uses {key_type}, which is explicitly not approved in CNSA 2.0 or CNSA 1.0 (Action 1)."
        )
    else:
        warnings.append(f"{subject}: unrecognized public key type '{key_type}'.")

    # 2. Signature Algorithm / Hash
    if sig_oid in ML_DSA_OIDS:
        mldsa_name = ML_DSA_OIDS[sig_oid]
        if mldsa_name != "ML-DSA-87":
            issues.append(f"{subject}: signed with {mldsa_name}; CNSA 2.0 requires ML-DSA-87.")
    elif sig_hash:
        if sig_hash in ("md5", "sha1"):
            issues.append(f"{subject}: deprecated signature hash '{sig_hash}'.")
        elif sig_hash in ("sha224", "sha256"):
            warnings.append(
                f"{subject}: signature hash '{sig_hash}' is below CNSA 1.0/2.0 minimum (SHA-384 or SHA-512)."
            )
        elif sig_hash not in ("sha384", "sha512"):
            warnings.append(f"{subject}: non-standard signature hash '{sig_hash}'.")

    if issues:
        level = "non_compliant"
    elif is_pqc_key and not warnings:
        level = "cnsa2"
    elif warnings:
        level = "legacy_2k" if (key_type == "RSA" and key_size == 2048) else "cnsa1"
    else:
        level = "cnsa1"

    return {
        "subject": subject,
        "key_type": key_type,
        "key_size": key_size,
        "curve": curve or None,
        "sig_hash": sig_hash or None,
        "compliance_level": level,
        "issues": issues,
        "warnings": warnings,
    }


def extract_cert_info_from_der(der_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Extract normalized X.509 certificate metadata from DER bytes using cryptography."""
    if not HAS_CRYPTOGRAPHY or not der_bytes:
        return None
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        pub = cert.public_key()
        key_type = type(pub).__name__
        key_size: Optional[int] = None
        curve: Optional[str] = None

        if isinstance(pub, rsa.RSAPublicKey):
            key_type = "RSA"
            key_size = pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            key_type = "EC"
            key_size = pub.key_size
            curve = pub.curve.name
        elif isinstance(pub, dsa.DSAPublicKey):
            key_type = "DSA"
            key_size = pub.key_size
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            key_type = "Ed25519"
            key_size = 256
        elif isinstance(pub, ed448.Ed448PublicKey):
            key_type = "Ed448"
            key_size = 448

        sig_oid = cert.signature_algorithm_oid.dotted_string
        if sig_oid in ML_DSA_OIDS and key_type not in ("RSA", "EC", "DSA", "Ed25519", "Ed448"):
            key_type = ML_DSA_OIDS[sig_oid]

        sig_hash_obj = cert.signature_hash_algorithm
        sig_hash = sig_hash_obj.name.lower() if sig_hash_obj is not None else ""

        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "key_type": key_type,
            "key_size": key_size,
            "curve": curve,
            "sig_hash": sig_hash,
            "sig_oid": sig_oid,
        }
    except Exception:
        return None


def evaluate_tls_profile(tls_info: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate a TLS endpoint cryptographic profile against NSA PP-26-4956
    (Actions 1, 2, 3, 4, 6).
    Expected keys in tls_info:
      - tls13_supported (bool)
      - tls12_supported (bool)
      - legacy_protocols (list[str], e.g. ['TLSv1.0', 'TLSv1.1'])
      - pqc_group (str|None, e.g. 'MLKEM1024', 'SecP384r1MLKEM1024', 'X25519MLKEM768')
      - preferred_group (str|None, e.g. 'secp384r1', 'secp256r1', 'x25519')
      - cipher_suite (str|None, e.g. 'TLS_AES_256_GCM_SHA384')
      - certificates (list[dict], each compatible with evaluate_x509_certificate_info)
    Returns dict with status ('OK'|'Warning'|'Vulnerable'), tier, issues, warnings, cert_results.
    """
    issues: List[str] = []
    warnings: List[str] = []

    tls13 = bool(tls_info.get("tls13_supported", False))
    tls12 = bool(tls_info.get("tls12_supported", False))
    legacy = list(tls_info.get("legacy_protocols") or [])
    pqc_group = tls_info.get("pqc_group")
    preferred_group = tls_info.get("preferred_group")
    cipher_suite = str(tls_info.get("cipher_suite") or "")
    certs = list(tls_info.get("certificates") or [])

    # 1. Protocol versions (Action 2)
    if legacy:
        issues.append(
            f"Deprecated TLS protocol(s) accepted: {', '.join(legacy)} (must disable per NSA Action 2)."
        )
    if not tls13:
        if tls12:
            issues.append(
                "TLS 1.3 is not enabled (only TLS 1.2 detected; NSA Action 2 requires moving TLS services to TLS 1.3)."
            )
        else:
            issues.append("Neither TLS 1.3 nor TLS 1.2 could be negotiated.")

    # 2. Key Exchange Group / PQC Readiness (Actions 1 & 2)
    has_cnsa2_kex = bool(pqc_group and pqc_group in CNSA2_STRICT_TLS_GROUPS)
    has_hybrid_pqc = bool(pqc_group and pqc_group in PQC_TLS_GROUPS)

    if has_cnsa2_kex:
        pass
    elif has_hybrid_pqc:
        warnings.append(
            f"Hybrid PQC key exchange '{pqc_group}' is supported (RFC 10024), but CNSA 2.0 final target is ML-KEM-1024 / SecP384r1MLKEM1024."
        )
    else:
        if preferred_group in NON_CNSA_TLS_GROUPS:
            issues.append(
                f"Non-CNSA TLS key exchange group '{preferred_group}' selected (NSA Action 1 & 2 require P-384/P-521/DH-3072+ or ML-KEM-1024/RFC 10024 hybrid)."
            )
        elif preferred_group in CNSA1_CLASSICAL_TLS_GROUPS:
            warnings.append(
                f"Classical CNSA 1.0 key exchange '{preferred_group}' in use without PQC/RFC 10024 hybrid support."
            )
        elif preferred_group:
            warnings.append(
                f"Unclassified TLS key exchange group '{preferred_group}' without PQC support."
            )
        else:
            warnings.append("No PQC / RFC 10024 hybrid TLS 1.3 key exchange group detected.")

    # 3. Cipher Suite & Hash (Appendix Tables I & II)
    cs_upper = cipher_suite.upper()
    if cs_upper:
        if any(tok in cs_upper for tok in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")):
            issues.append(f"Weak/obsolete cipher suite negotiated: {cipher_suite}.")
        elif "AES_128" in cs_upper or "AES128" in cs_upper or "CHACHA20" in cs_upper:
            issues.append(
                f"Non-CNSA cipher suite negotiated: {cipher_suite} (CNSA 1.0/2.0 mandates AES-256)."
            )
        elif "AES_256" in cs_upper or "AES256" in cs_upper:
            if "SHA384" not in cs_upper and "SHA512" not in cs_upper:
                warnings.append(
                    f"Cipher suite {cipher_suite} does not pair AES-256 with SHA-384/SHA-512."
                )

    # 4. Certificate Chain (Actions 3 & 4)
    cert_results: List[Dict[str, Any]] = []
    for c in certs:
        cr = evaluate_x509_certificate_info(c)
        cert_results.append(cr)
        issues.extend(cr["issues"])
        warnings.extend(cr["warnings"])

    if issues:
        status = "Vulnerable"
        tier = "Non-Compliant (Weak / Non-CNSA Cryptography)"
    elif has_cnsa2_kex and not warnings:
        status = "OK"
        tier = "CNSA 2.0 / PQC Ready"
    elif has_hybrid_pqc and not issues:
        status = "Warning"
        tier = "PQC Hybrid Transition (RFC 10024)"
    else:
        status = "Warning"
        tier = "CNSA 1.0 Interim (PQC Migration Needed)"

    return {
        "status": status,
        "tier": tier,
        "issues": issues,
        "warnings": warnings,
        "certificates": cert_results,
    }


def evaluate_ssh_kexinit(kexinit: Dict[str, List[str]]) -> Dict[str, Any]:
    """
    Evaluate algorithms advertised in SSH_MSG_KEXINIT against NSA PP-26-4956
    (Actions 1 & 6).
    """
    issues: List[str] = []
    warnings: List[str] = []

    kex_algs = list(kexinit.get("kex_algorithms") or [])
    host_keys = list(kexinit.get("server_host_key_algorithms") or [])
    ciphers = list(kexinit.get("encryption_algorithms") or [])
    macs = list(kexinit.get("mac_algorithms") or [])

    pqc_kex_offered = [k for k in kex_algs if k in SSH_PQC_KEX]
    cnsa1_kex_offered = [k for k in kex_algs if k in SSH_CNSA1_KEX]
    weak_kex_offered = [
        k
        for k in kex_algs
        if k not in SSH_PQC_KEX
        and k not in SSH_CNSA1_KEX
        and any(tok in k.lower() for tok in SSH_WEAK_KEX_PATTERNS)
    ]

    if weak_kex_offered:
        issues.append(
            f"SSH advertises weak/non-CNSA KEX algorithm(s): {', '.join(weak_kex_offered[:5])}."
        )
    if not pqc_kex_offered:
        if cnsa1_kex_offered:
            warnings.append(
                f"SSH supports CNSA 1.0 KEX ({', '.join(cnsa1_kex_offered[:3])}) but no PQC hybrid KEX."
            )
        else:
            issues.append("SSH does not advertise any CNSA 2.0 or CNSA 1.0 approved KEX algorithm.")

    weak_host_keys = [
        h for h in host_keys if any(h.lower().startswith(p) for p in SSH_WEAK_HOST_KEY_PREFIXES)
    ]
    cnsa_host_keys = [
        h for h in host_keys if any(h.lower().startswith(p) for p in SSH_CNSA_HOST_KEY_PREFIXES)
    ]
    if weak_host_keys:
        issues.append(
            f"SSH advertises non-CNSA/deprecated host key algorithm(s): {', '.join(weak_host_keys[:5])}."
        )
    if not cnsa_host_keys and host_keys:
        issues.append("SSH does not advertise any CNSA-approved host key algorithm (P-384/P-521/RSA-SHA2-512/ML-DSA).")

    weak_ciphers = [
        c for c in ciphers if c not in SSH_CNSA_CIPHERS and any(t in c.lower() for t in SSH_WEAK_CIPHER_TOKENS)
    ]
    cnsa_ciphers = [c for c in ciphers if c in SSH_CNSA_CIPHERS]
    if weak_ciphers:
        issues.append(
            f"SSH advertises weak/non-CNSA cipher(s): {', '.join(weak_ciphers[:5])} (CNSA requires AES-256)."
        )
    if not cnsa_ciphers and ciphers:
        issues.append("SSH does not advertise AES-256 cipher suites.")

    weak_macs = [m for m in macs if any(t in m.lower() for t in SSH_WEAK_MAC_TOKENS)]
    if weak_macs:
        issues.append(
            f"SSH advertises weak/non-CNSA MAC algorithm(s): {', '.join(weak_macs[:5])} (CNSA requires SHA-384/512 or AEAD)."
        )

    if issues:
        status = "Vulnerable"
        tier = "Non-Compliant (Weak / Non-CNSA SSH Cryptography)"
    elif pqc_kex_offered and not warnings:
        status = "OK"
        tier = "CNSA 2.0 / PQC Hybrid Ready"
    else:
        status = "Warning"
        tier = "CNSA 1.0 Interim (PQC Migration Needed)"

    return {
        "status": status,
        "tier": tier,
        "pqc_kex_offered": pqc_kex_offered,
        "issues": issues,
        "warnings": warnings,
    }


class NsaPqcCnsaReadinessAuditPlugin(BasePlugin):
    name = "nsa_pqc_cnsa_readiness_audit"
    description = (
        "Passive cryptographic inventory and readiness audit for NSA Advisory PP-26-4956 "
        "(CNSA 2.0 / CNSA 1.0 / RFC 10024 PQC transition across TLS 1.3, X.509 chains, and SSH)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "nsa_pqc_cnsa_readiness_audit",
            "description": (
                "Passive cryptographic inventory and readiness audit for NSA Advisory PP-26-4956 "
                "(CNSA 2.0 / CNSA 1.0 / RFC 10024 PQC transition across TLS 1.3, X.509 chains, and SSH)"
            ),
            "severity": "HIGH",
            "cve": None,
            "advisory": ADVISORY_REF,
            "version": "1.0.0",
        }
        self.discovered_tls_ports: List[int] = []
        self.discovered_ssh_ports: List[int] = []

    def _extract_host(self) -> Tuple[str, Optional[int]]:
        t = self.target.strip()
        t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
        t = t.split("/")[0]
        if ":" in t and not t.startswith("["):
            host, port_s = t.rsplit(":", 1)
            if port_s.isdigit():
                return host, int(port_s)
        return t, None

    def check_requirements(self, target_ip: str = "", target_services: Any = None) -> bool:
        self.discovered_tls_ports = []
        self.discovered_ssh_ports = []
        if isinstance(target_services, (list, set, tuple)):
            for p in target_services:
                try:
                    pi = int(p)
                except (TypeError, ValueError):
                    continue
                if pi in DEFAULT_SSH_PORTS or pi == 2222:
                    self.discovered_ssh_ports.append(pi)
                elif pi in DEFAULT_TLS_PORTS or pi in (443, 8443, 9443):
                    self.discovered_tls_ports.append(pi)
            return bool(self.discovered_tls_ports or self.discovered_ssh_ports)
        if isinstance(target_services, dict):
            for p_raw, svc in target_services.items():
                try:
                    pi = int(p_raw)
                except (TypeError, ValueError):
                    continue
                svc_s = str(svc).lower()
                if pi in DEFAULT_SSH_PORTS or "ssh" in svc_s:
                    self.discovered_ssh_ports.append(pi)
                elif pi in DEFAULT_TLS_PORTS or any(k in svc_s for k in ("https", "tls", "ssl")):
                    self.discovered_tls_ports.append(pi)
            return bool(self.discovered_tls_ports or self.discovered_ssh_ports)
        return True

    def _raw_tls_probe(
        self,
        host: str,
        port: int,
        timeout: float,
        tls_version_wire: Tuple[int, int],
        supported_versions: Optional[List[int]] = None,
        named_groups: Optional[List[int]] = None,
    ) -> Optional[Dict[str, Any]]:
        hello = build_tls_client_hello(
            server_name=host,
            tls_version_wire=tls_version_wire,
            supported_versions=supported_versions,
            named_groups=named_groups,
        )
        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            sock.sendall(hello)
            resp = sock.recv(4096)
            return parse_tls_server_hello(resp)
        except Exception:
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def _probe_tls_port(self, host: str, port: int, timeout: float) -> Optional[Dict[str, Any]]:
        """Passively inspect TLS versions, PQC/RFC 10024 KEX support, cipher, and X.509 chain."""
        # 1. Check TLS 1.3 PQC / Hybrid group support (empty key_share -> HRR)
        pqc_groups = [0x0202, 0x11ED, 0x11EC, 0x11EB, 0x0201]
        pqc_sh = self._raw_tls_probe(
            host, port, timeout, (3, 3), supported_versions=[0x0304], named_groups=pqc_groups
        )
        pqc_group = (
            pqc_sh.get("selected_group")
            if pqc_sh and pqc_sh.get("version") == "TLSv1.3"
            else None
        )

        # 2. Check TLS 1.3 default preference across PQC + CNSA 1.0 + common classical groups
        all_groups = [
            0x0202,
            0x11ED,
            0x11EC,
            0x0018,
            0x0019,
            0x0101,
            0x0102,
            0x0017,
            0x001D,
            0x0100,
        ]
        tls13_sh = self._raw_tls_probe(
            host, port, timeout, (3, 3), supported_versions=[0x0304], named_groups=all_groups
        )
        tls13_supported = bool(tls13_sh and tls13_sh.get("version") == "TLSv1.3")
        preferred_group = tls13_sh.get("selected_group") if tls13_supported else None
        cipher_suite = tls13_sh.get("cipher_suite") if tls13_supported else None

        # 3. Check TLS 1.2 support
        tls12_sh = self._raw_tls_probe(
            host, port, timeout, (3, 3), supported_versions=[0x0303], named_groups=[0x0018, 0x0017]
        )
        tls12_supported = bool(tls12_sh and tls12_sh.get("version") == "TLSv1.2")
        if not cipher_suite and tls12_sh:
            cipher_suite = tls12_sh.get("cipher_suite")

        # 4. Check legacy TLS 1.0 / TLS 1.1 acceptance
        legacy_protocols: List[str] = []
        if self._raw_tls_probe(host, port, timeout, (3, 1)):
            legacy_protocols.append("TLSv1.0")
        if self._raw_tls_probe(host, port, timeout, (3, 2)):
            legacy_protocols.append("TLSv1.1")

        # 5. Standard SSL handshake to inspect negotiated cipher and X.509 certificate chain
        certs_meta: List[Dict[str, Any]] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    if not cipher_suite:
                        c_info = tls_sock.cipher()
                        if c_info:
                            cipher_suite = c_info[0]
                    if not tls13_supported and tls_sock.version() == "TLSv1.3":
                        tls13_supported = True
                    if not tls12_supported and tls_sock.version() == "TLSv1.2":
                        tls12_supported = True

                    chain_ders: List[bytes] = []
                    if hasattr(tls_sock, "get_unverified_chain"):
                        try:
                            chain_objs = tls_sock.get_unverified_chain() or []
                            for obj in chain_objs:
                                if hasattr(obj, "public_bytes"):
                                    chain_ders.append(obj.public_bytes(ssl.ENCODING_DER))
                                elif isinstance(obj, (bytes, bytearray)):
                                    chain_ders.append(bytes(obj))
                        except Exception:
                            chain_ders = []
                    if not chain_ders:
                        leaf_der = tls_sock.getpeercert(binary_form=True)
                        if leaf_der:
                            chain_ders.append(leaf_der)

                    for der in chain_ders:
                        meta = extract_cert_info_from_der(der)
                        if meta:
                            certs_meta.append(meta)
        except Exception:
            if not (tls13_supported or tls12_supported or legacy_protocols):
                return None

        return {
            "port": port,
            "tls13_supported": tls13_supported,
            "tls12_supported": tls12_supported,
            "legacy_protocols": legacy_protocols,
            "pqc_group": pqc_group,
            "preferred_group": preferred_group,
            "cipher_suite": cipher_suite,
            "certificates": certs_meta,
        }

    def _probe_ssh_port(self, host: str, port: int, timeout: float) -> Optional[Dict[str, Any]]:
        """Passively read SSH banner and initial SSH_MSG_KEXINIT packet (pre-auth)."""
        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            banner = sock.recv(512).decode("ascii", errors="ignore").strip()
            if not banner.startswith("SSH-"):
                return None
            if banner.startswith("SSH-1.") and not banner.startswith("SSH-1.99"):
                return {
                    "port": port,
                    "banner": banner,
                    "ssh_v1": True,
                    "kexinit": None,
                }
            sock.sendall(b"SSH-2.0-RTMS_PQC_Audit_1.0\r\n")
            buf = b""
            while len(buf) < 4:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if len(buf) < 5:
                return None
            pkt_len = struct.unpack("!I", buf[:4])[0]
            if pkt_len > 65536:
                return None
            while len(buf) < 4 + pkt_len:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            pad_len = buf[4]
            payload = buf[5 : 4 + pkt_len - pad_len]
            kexinit = parse_ssh_kexinit_payload(payload)
            return {
                "port": port,
                "banner": banner,
                "ssh_v1": banner.startswith("SSH-1.99"),
                "kexinit": kexinit,
            }
        except Exception:
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def run_audit(
        self, target_ip: str = "", target_services: Any = None, credentials: Any = None
    ) -> Dict[str, Any]:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = float(self.options.get("timeout", 5.0))
        evidence: List[str] = []
        all_issues: List[str] = []
        all_warnings: List[str] = []
        inventory: Dict[str, Any] = {"tls": [], "ssh": []}

        # Support offline / inventory-supplied mode for deterministic auditing & testing
        supplied_tls = self.options.get("tls_info")
        supplied_ssh = self.options.get("ssh_kexinit")

        if supplied_tls is not None:
            eval_tls = evaluate_tls_profile(supplied_tls)
            inventory["tls"].append({"profile": supplied_tls, "assessment": eval_tls})
            all_issues.extend(eval_tls["issues"])
            all_warnings.extend(eval_tls["warnings"])
            evidence.append(f"Evaluated supplied TLS profile: {eval_tls['tier']}")

        if supplied_ssh is not None:
            eval_ssh = evaluate_ssh_kexinit(supplied_ssh)
            inventory["ssh"].append({"kexinit": supplied_ssh, "assessment": eval_ssh})
            all_issues.extend(eval_ssh["issues"])
            all_warnings.extend(eval_ssh["warnings"])
            evidence.append(f"Evaluated supplied SSH KEXINIT: {eval_ssh['tier']}")

        if supplied_tls is None and supplied_ssh is None:
            host, explicit_port = self._extract_host()
            tls_ports = (
                [explicit_port]
                if explicit_port and explicit_port not in DEFAULT_SSH_PORTS
                else list(
                    self.options.get("tls_ports")
                    or self.discovered_tls_ports
                    or [443]
                )
            )
            ssh_ports = (
                [explicit_port]
                if explicit_port and explicit_port in DEFAULT_SSH_PORTS
                else list(
                    self.options.get("ssh_ports")
                    or self.discovered_ssh_ports
                    or ([] if explicit_port else [22])
                )
            )

            for port in tls_ports:
                tls_raw = self._probe_tls_port(host, int(port), timeout)
                if tls_raw:
                    eval_tls = evaluate_tls_profile(tls_raw)
                    inventory["tls"].append({"port": port, "profile": tls_raw, "assessment": eval_tls})
                    all_issues.extend(f"[TLS:{port}] {msg}" for msg in eval_tls["issues"])
                    all_warnings.extend(f"[TLS:{port}] {msg}" for msg in eval_tls["warnings"])
                    evidence.append(
                        f"TLS port {port}: tls13={tls_raw['tls13_supported']}, "
                        f"pqc_group={tls_raw['pqc_group']}, group={tls_raw['preferred_group']}, "
                        f"cipher={tls_raw['cipher_suite']}, tier={eval_tls['tier']}"
                    )

            for port in ssh_ports:
                ssh_raw = self._probe_ssh_port(host, int(port), timeout)
                if ssh_raw:
                    if ssh_raw.get("ssh_v1"):
                        all_issues.append(f"[SSH:{port}] Legacy SSHv1 protocol supported ({ssh_raw['banner']}).")
                    if ssh_raw.get("kexinit"):
                        eval_ssh = evaluate_ssh_kexinit(ssh_raw["kexinit"])
                        inventory["ssh"].append({"port": port, "banner": ssh_raw["banner"], "assessment": eval_ssh})
                        all_issues.extend(f"[SSH:{port}] {msg}" for msg in eval_ssh["issues"])
                        all_warnings.extend(f"[SSH:{port}] {msg}" for msg in eval_ssh["warnings"])
                        evidence.append(
                            f"SSH port {port} ({ssh_raw['banner']}): pqc_kex={eval_ssh['pqc_kex_offered']}, tier={eval_ssh['tier']}"
                        )

        if not inventory["tls"] and not inventory["ssh"]:
            return {
                "plugin": self.name,
                "target": self.target,
                "advisory": ADVISORY_REF,
                "status": "Inconclusive",
                "severity": "INFO",
                "finding": "No reachable TLS or SSH cryptographic endpoints responded on audited ports.",
                "remediation": (
                    "Verify target ports (--tls-ports / --ssh-ports) and inventory internal "
                    "cryptography per NSA Advisory PP-26-4956 Action 1."
                ),
                "evidence": evidence,
                "inventory": inventory,
            }

        if all_issues:
            return {
                "plugin": self.name,
                "target": self.target,
                "advisory": ADVISORY_REF,
                "status": "Vulnerable",
                "severity": "HIGH",
                "pqc_readiness": "Non-Compliant",
                "issues": all_issues,
                "warnings": all_warnings,
                "finding": (
                    f"Target {self.target} exposes {len(all_issues)} cryptographic non-compliance "
                    f"finding(s) against NSA Advisory PP-26-4956 (CNSA 2.0 / CNSA 1.0): "
                    f"{'; '.join(all_issues[:3])}"
                ),
                "remediation": (
                    "Follow NSA PP-26-4956: (1) Upgrade TLS services to TLS 1.3 and disable TLS 1.0/1.1, "
                    "(2) Enable ML-KEM-1024 / RFC 10024 hybrid KEX or CNSA 1.0 interim (P-384, AES-256, SHA-384), "
                    "(3) Replace DSA/EdDSA/P-256/RSA<3072 certificates with RSA >= 3072, P-384, or ML-DSA-87, "
                    "(4) Remove weak SSH KEX/cipher/MAC offers and isolate non-upgradable legacy systems."
                ),
                "evidence": evidence,
                "inventory": inventory,
            }

        if all_warnings:
            return {
                "plugin": self.name,
                "target": self.target,
                "advisory": ADVISORY_REF,
                "status": "Warning",
                "severity": "MEDIUM",
                "pqc_readiness": "CNSA 1.0 Interim / Transition",
                "issues": [],
                "warnings": all_warnings,
                "finding": (
                    f"Target {self.target} meets CNSA 1.0 interim protections but is not yet fully "
                    f"CNSA 2.0 PQC-ready ({len(all_warnings)} transition item(s)): "
                    f"{'; '.join(all_warnings[:3])}"
                ),
                "remediation": (
                    "Plan software/firmware upgrades (NSA PP-26-4956 Action 5) to enable ML-KEM-1024 / "
                    "RFC 10024 hybrid key exchange, ML-DSA-87 certificates, and SHA-384/512 signatures."
                ),
                "evidence": evidence,
                "inventory": inventory,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "advisory": ADVISORY_REF,
            "status": "OK",
            "severity": "NONE",
            "pqc_readiness": "CNSA 2.0 / PQC Ready",
            "issues": [],
            "warnings": [],
            "finding": (
                f"Target {self.target} satisfies NSA PP-26-4956 CNSA 2.0 / PQC readiness checks "
                "across all audited endpoints."
            ),
            "remediation": "No immediate action required; continue monitoring for residual weak cryptography.",
            "evidence": evidence,
            "inventory": inventory,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="NSA PP-26-4956 Post-Quantum Cryptography (CNSA 2.0 / 1.0) Passive Readiness Audit"
    )
    parser.add_argument("--target", required=True, help="Target hostname, IP, or host:port")
    parser.add_argument(
        "--tls-ports",
        nargs="*",
        type=int,
        default=None,
        help="TLS ports to probe (default: 443)",
    )
    parser.add_argument(
        "--ssh-ports",
        nargs="*",
        type=int,
        default=None,
        help="SSH ports to probe (default: 22)",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="Socket timeout in seconds")
    args = parser.parse_args()

    opts: Dict[str, Any] = {"timeout": args.timeout}
    if args.tls_ports is not None:
        opts["tls_ports"] = args.tls_ports
    if args.ssh_ports is not None:
        opts["ssh_ports"] = args.ssh_ports
    print(json.dumps(NsaPqcCnsaReadinessAuditPlugin(args.target, opts).run_audit(), indent=2))
