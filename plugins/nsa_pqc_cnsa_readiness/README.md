# NSA PP-26-4956 — Post-Quantum Cryptography (CNSA 2.0 / CNSA 1.0) Readiness Audit

## Overview
Passive, strictly read-only cryptographic inventory and compliance plugin for **[RTMS Cybersecurity Suite](https://3ts.ai)** implementing automated network checks for **NSA Cybersecurity Advisory PP-26-4956** (*Immediate Actions to Push Toward Post-Quantum*, December 2026 Ver 1.0, Executive Order 14412 / CNSS Policy 15).

## Scope & Audited Controls
| NSA Action | Protocol / Layer | Automated Passive Verification |
| :--- | :--- | :--- |
| **Action 1 & 2** | **TLS (`443`, `8443`, `636`, `993`, `995`, `465`)** | Detects legacy TLS 1.0/1.1, verifies TLS 1.3 availability, probes PQC / **RFC 10024** hybrid key exchange (`MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`) via RFC 8446 `HelloRetryRequest`, and validates **AES-256 + SHA-384/512** cipher suites. |
| **Action 3 & 4** | **X.509 Certificate Chains** | Inspects leaf, intermediate, and root certificates for **ML-DSA-87**, **RSA ≥ 3072-bit**, **ECDSA P-384 / P-521**, and **SHA-384/512** signatures; flags `DSA`, `EdDSA` (`Ed25519`/`Ed448`), `P-256`, `RSA < 3072`, and `SHA-1`/`MD5`/`SHA-256`. |
| **Action 1 & 6** | **SSH (`22`)** | Reads pre-auth `SSH_MSG_KEXINIT` to detect PQC hybrid KEX (`mlkem1024nistp384-sha384`, `mlkem768x25519-sha256`, `sntrup761x25519-sha512`) vs CNSA 1.0 vs deprecated/non-CNSA KEX, host keys, ciphers, and MACs. |

## Maturity Classification
* **`OK` (`CNSA 2.0 / PQC Ready`)**: TLS 1.3 + `MLKEM1024` / `SecP384r1MLKEM1024` + AES-256 + SHA-384/512 + compliant certificates/SSH and zero weak algorithms.
* **`Warning` (`CNSA 1.0 Interim / Transition`)**: Strong CNSA 1.0 classical configuration without PQC enabled yet (or RFC 10024 transition hybrid / temporary RSA 2048 legacy key).
* **`Vulnerable` (`Non-Compliant`)**: Legacy TLS 1.0/1.1, missing TLS 1.3, non-CNSA curves (`P-256`, standalone `X25519`, `Ed25519`, `DSA`), weak RSA/DH keys, non-AES-256 ciphers, weak hashes, or weak SSH offers.

## Usage
```bash
python3 plugins/nsa_pqc_cnsa_readiness/nsa_pqc_cnsa_readiness_audit.py --target srv01.example.local
python3 plugins/nsa_pqc_cnsa_readiness/nsa_pqc_cnsa_readiness_audit.py --target srv01.example.local --tls-ports 443 8443 --ssh-ports 22
```

## Complementarity with RTMS Local Agent CBOM (`rtms-web`)
While this network plugin audits externally exposed TLS/X.509/SSH handshakes, the **RTMS Local Agent CBOM collector** (`inventory.crypto_posture` + on-demand `query_type="crypto_posture"`) provides host-level visibility into OS crypto policies, running processes linking legacy `libssl 1.0/1.1`, local public X.509 stores, SSH host public keys/`sshd_config`, and Action 5 software readiness (`OpenSSL >= 3.5`, `OpenSSH >= 9.9`, `OpenJDK >= 24`) via `GET /api/assets/{asset_id}/pqc-readiness` and `GET /api/pqc/readiness-summary`.
