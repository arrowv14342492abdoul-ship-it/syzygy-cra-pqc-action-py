# `syzygy-cra-pqc-action` (Python 3.12+ SDK · Apache-2.0)

> **Non-CMVP Honesty Banner:** Independent EU CRA (`Reg (EU) 2024/2847`) & CNSA 2.0 CI/CD compliance scanner and `ML-DSA-87` verdict signer — **NOT** an independently NIST CMVP / FIPS 140-3 validated cryptographic module. Maintained by standalone EU entity **Syzygy Holdings B.V.** (Netherlands · EU ITAR-Free).

Enforces EU Cyber Resilience Act (`Reg (EU) 2024/2847`, Art. 14 reporting live Sept 11, 2026 / full compliance Dec 11, 2027) and NSA CNSA 2.0 cryptographic gates across source repositories:
- **10 Fail-Closed Rules (`CRA-PQC-001..CRA-PQC-010`):** Detects classical RSA, classical ECDSA/EdDSA-only, classical DH/ECDH/X25519 non-hybrid KEX, SHA-1/MD5, 3DES/RC4/DES, legacy TLS 1.0/1.1/1.2, hardcoded private keys, missing CycloneDX 1.6 CBOM, missing Art. 14 CVD contact, and absent PQC hybrid readiness.
- **9 PQC-Safe Recognition Rules:** Recognizes `ML-KEM-1024`, `X25519MLKEM768`, `ML-DSA-87`, `ML-DSA-65`, `SLH-DSA-SHAKE-256s`, `LMS`/`XMSS`, `AES-256-GCM`, `SHA-512||SHA3-512`, and `TLS 1.3 PQ`.
- **Real FIPS 204 `ML-DSA-87` Verdict Signing (`cryptography >= 49.0.0`):** Signs canonical `SHA-512 || SHA3-512` audit verdicts with real `4,627`-byte `ML-DSA-87` signatures + exports **OASIS SARIF 2.1.0** and **CycloneDX 1.6 CBOM**.

## Quickstart
```bash
pip install syzygy-cra-pqc-action
syzygy-cra-pqc-action selftest --json
```

- **Repository:** https://github.com/arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action-py
- **Security:** `security@syzygy-pqc.eu` (`https://syzygy-pqc.eu/.well-known/security.txt`)
