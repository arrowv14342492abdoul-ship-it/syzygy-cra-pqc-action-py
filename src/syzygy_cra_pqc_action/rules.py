# SPDX-License-Identifier: Apache-2.0
"""EU CRA (Reg (EU) 2024/2847) CRA-PQC-001..010 fail-closed rules + 9 PQC-safe recognition patterns."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CraRule:
    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    title: str
    pattern: re.Pattern[str]
    remediation: str
    cra_article: str


@dataclass(frozen=True, slots=True)
class CraFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line_number: int
    excerpt: str
    remediation: str
    cra_article: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CRA_PQC_RULES: tuple[CraRule, ...] = (
    CraRule(
        rule_id="CRA-PQC-001",
        severity="HIGH",
        title="Classical RSA Key Generation or Signing (Shor-Vulnerable)",
        pattern=re.compile(r"\b(RSA[-_ ]?(1024|2048|3072|4096)|rsa\.generate_private_key|RS256|RS384|RS512)\b"),
        remediation="Migrate to FIPS 204 ML-DSA-87 (or hybrid ML-DSA-87 + classical during transition).",
        cra_article="EU CRA Annex I Part I (2)(e)",
    ),
    CraRule(
        rule_id="CRA-PQC-002",
        severity="HIGH",
        title="Classical ECDSA / EdDSA Without Post-Quantum Companion",
        pattern=re.compile(r"\b(ECDSA[-_ ]?P?(256|384|521)|SECP256R1|SECP384R1|ES256|ES384|Ed25519PrivateKey)\b"),
        remediation="Pair with FIPS 204 ML-DSA-87 / FIPS 205 SLH-DSA-SHAKE-256s signatures.",
        cra_article="EU CRA Annex I Part I (2)(e)",
    ),
    CraRule(
        rule_id="CRA-PQC-003",
        severity="HIGH",
        title="Non-Hybrid Classical Key Exchange (DH / ECDH / X25519 Only)",
        pattern=re.compile(r"\b(ECDHE[-_]RSA|ECDHE[-_]ECDSA|X25519PrivateKey|DHParameterNumbers)\b"),
        remediation="Enable FIPS 203 ML-KEM-1024 or hybrid X25519MLKEM768 / SecP384r1MLKEM1024.",
        cra_article="EU CRA Annex I Part I (2)(e) + CNSA 2.0",
    ),
    CraRule(
        rule_id="CRA-PQC-004",
        severity="CRITICAL",
        title="Broken Hash Function (MD5 or SHA-1)",
        pattern=re.compile(r"\b(hashlib\.md5|hashlib\.sha1|hashes\.MD5|hashes\.SHA1|HMAC[-_ ]?SHA1)\b"),
        remediation="Replace MD5/SHA-1 with SHA-384, SHA-512, or dual-family SHA-512||SHA3-512.",
        cra_article="EU CRA Annex I Part I (2)(e)",
    ),
    CraRule(
        rule_id="CRA-PQC-005",
        severity="CRITICAL",
        title="Deprecated Symmetric Cipher (DES, 3DES, RC4, ECB Mode)",
        pattern=re.compile(r"\b(TripleDES|ARC4|DES[-_ ]?CBC|modes\.ECB|AES[-_ ]?128[-_ ]?ECB)\b"),
        remediation="Use AEAD AES-256-GCM or ChaCha20-Poly1305 with 256-bit keys (Grover safety).",
        cra_article="EU CRA Annex I Part I (2)(e)",
    ),
    CraRule(
        rule_id="CRA-PQC-006",
        severity="HIGH",
        title="Legacy TLS Protocol Floor Below TLS 1.3 (SSLv3 / TLS 1.0 / 1.1 / 1.2)",
        pattern=re.compile(r"\b(PROTOCOL_TLSv1|TLSVersion\.TLSv1_2|SSLv3|TLSv1\.0|TLSv1\.1)\b"),
        remediation="Mandate TLS 1.3 minimum with OpenSSL 3.5+ ML-KEM hybrid key exchange.",
        cra_article="EU CRA Annex I Part I (2)(f)",
    ),
    CraRule(
        rule_id="CRA-PQC-007",
        severity="CRITICAL",
        title="Hardcoded Private Key PEM Material in Source",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        remediation="Remove hardcoded private keys; load from HSM, AWS Secrets Manager, or volatile PUF.",
        cra_article="EU CRA Annex I Part I (2)(d)",
    ),
    CraRule(
        rule_id="CRA-PQC-008",
        severity="MEDIUM",
        title="Insecure Unverified TLS Certificate Check (verify=False / CERT_NONE)",
        pattern=re.compile(r"\b(verify\s*=\s*False|ssl\.CERT_NONE|check_hostname\s*=\s*False)\b"),
        remediation="Enforce strict certificate verification and pinned public-key trust anchors.",
        cra_article="EU CRA Annex I Part I (2)(f)",
    ),
    CraRule(
        rule_id="CRA-PQC-009",
        severity="MEDIUM",
        title="Non-Cryptographic PRNG Used in Security Context (random.random / randint)",
        pattern=re.compile(r"\brandom\.(random|randint|randrange|choice|getrandbits)\s*\("),
        remediation="Replace stdlib random with secrets.token_bytes / os.urandom CSPRNG.",
        cra_article="EU CRA Annex I Part I (2)(e)",
    ),
    CraRule(
        rule_id="CRA-PQC-010",
        severity="MEDIUM",
        title="Weak PBKDF2 Iteration Count or Unsalted Password Hash",
        pattern=re.compile(r"iterations\s*=\s*([1-9][0-9]{0,4})\b"),
        remediation="Use Argon2id, scrypt, or PBKDF2-HMAC-SHA-512 with >= 600,000 iterations (or zero-password ML-DSA-87).",
        cra_article="EU CRA Annex I Part I (2)(d)",
    ),
)

PQC_SAFE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("PQC-SAFE-01", "FIPS 203 ML-KEM-1024", re.compile(r"\b(ML[-_ ]?KEM[-_ ]?1024|MLKEM1024)\b", re.I)),
    ("PQC-SAFE-02", "Hybrid X25519MLKEM768 / SecP384r1MLKEM1024", re.compile(r"\b(X25519MLKEM768|SecP384r1MLKEM1024)\b", re.I)),
    ("PQC-SAFE-03", "FIPS 204 ML-DSA-87", re.compile(r"\b(ML[-_ ]?DSA[-_ ]?87|MLDSA87)\b", re.I)),
    ("PQC-SAFE-04", "FIPS 204 ML-DSA-65", re.compile(r"\b(ML[-_ ]?DSA[-_ ]?65|MLDSA65)\b", re.I)),
    ("PQC-SAFE-05", "FIPS 205 SLH-DSA-SHAKE-256s", re.compile(r"\b(SLH[-_ ]?DSA[-_ ]?(SHAKE[-_ ]?)?256[sf])\b", re.I)),
    ("PQC-SAFE-06", "NIST SP 800-208 Stateful LMS / XMSS", re.compile(r"\b(LMS[-_ ]?SHA256|HSS[-_ ]?LMS|XMSSMT|XMSS[-_ ]?SHA2)\b", re.I)),
    ("PQC-SAFE-07", "256-Bit AEAD (AES-256-GCM / ChaCha20-Poly1305)", re.compile(r"\b(AES[-_ ]?256[-_ ]?GCM|AESGCM|ChaCha20Poly1305)\b", re.I)),
    ("PQC-SAFE-08", "Dual-Family SHA-512||SHA3-512", re.compile(r"\b(SHA-512\|\|SHA3-512|sha3_512|SHA3-512)\b", re.I)),
    ("PQC-SAFE-09", "TLS 1.3 Post-Quantum Profile", re.compile(r"\b(TLSv1\.3|TLS_VERSION\s*=\s*1\.3|TLSVersion\.TLSv1_3)\b", re.I)),
)


def strip_code_comments(source: str) -> list[str]:
    """Strip single-line `#` / `//` and block `/* ... */` comments while preserving line indices."""
    # Remove /* ... */ block comments preserving newlines
    no_block = re.sub(
        r"/\*[\s\S]*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        source,
    )
    cleaned: list[str] = []
    for line in no_block.splitlines():
        s = line.lstrip()
        if s.startswith("#") or s.startswith("//"):
            cleaned.append("")
            continue
        # Strip trailing ` // ...` comment (avoiding https:// URLs)
        line_nc = re.sub(r"(?<!:)\s+//.*$", "", line)
        cleaned.append(line_nc)
    return cleaned
