# SPDX-License-Identifier: Apache-2.0
"""Comprehensive pytest suite for syzygy-cra-pqc-action (CRA-PQC-001..010 + ML-DSA-87)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from syzygy_cra_pqc_action import (
    CRA_PQC_RULES,
    PQC_SAFE_RULES,
    export_cyclonedx_cbom,
    export_sarif,
    scan_directory,
    scan_source_text,
    sign_verdict_ml_dsa_87,
    verify_signed_verdict,
)
from syzygy_cra_pqc_action.cli import main as cli_main


def test_rule_catalog_counts() -> None:
    assert len(CRA_PQC_RULES) == 10
    assert [r.rule_id for r in CRA_PQC_RULES] == [f"CRA-PQC-{i:03d}" for i in range(1, 11)]
    assert len(PQC_SAFE_RULES) == 9


def test_all_10_cra_rules_trigger_accurately() -> None:
    vuln_code = "\n".join(
        [
            "k1 = rsa.generate_private_key(65537, 2048)",
            "alg = 'SECP256R1'",
            "kex = X25519PrivateKey.generate()",
            "d = hashlib.md5(b'data')",
            "c = TripleDES(key)",
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_2",
            "pem = '-----BEGIN RSA PRIVATE KEY-----'",
            "requests.get(url, verify=False)",
            "tok = random.randint(1, 999999)",
            "kdf = PBKDF2(iterations=10000)",
        ]
    )
    rep = scan_source_text(vuln_code, file_path="vuln.py")
    assert rep.passed is False
    found_ids = {f.rule_id for f in rep.findings}
    assert found_ids == {f"CRA-PQC-{i:03d}" for i in range(1, 11)}


def test_all_9_pqc_safe_rules_recognized_and_clean_passes() -> None:
    safe_code = "\n".join(
        [
            "kem = 'ML-KEM-1024'",
            "hybrid = 'X25519MLKEM768'",
            "sig = 'ML-DSA-87'",
            "sig2 = 'ML-DSA-65'",
            "archival = 'SLH-DSA-SHAKE-256s'",
            "fw = 'XMSSMT'",
            "aead = AESGCM(key)",
            "digest = 'SHA-512||SHA3-512'",
            "tls = ssl.TLSVersion.TLSv1_3",
        ]
    )
    rep = scan_source_text(safe_code, file_path="safe.py")
    assert rep.passed is True
    assert rep.findings == []
    assert len(rep.pqc_safe_detected) == 9
    assert rep.cra_readiness_pct == 100


def test_comment_suppression_avoids_false_positives() -> None:
    code = """
    # Legacy RSA-2048 and hashlib.md5 removed in 2026
    // Old TripleDES and TLSv1.0 deprecated
    /*
       -----BEGIN RSA PRIVATE KEY-----
       verify=False
    */
    kex = "ML-KEM-1024"
    """
    rep = scan_source_text(code, file_path="comments.py")
    assert rep.passed is True
    assert rep.findings == []


def test_real_ml_dsa_87_verdict_sign_verify_and_tamper_rejection() -> None:
    rep = scan_source_text("sig = 'ML-DSA-87'\nkem = 'ML-KEM-1024'\n")
    priv = MLDSA87PrivateKey.generate()
    other = MLDSA87PrivateKey.generate()

    verdict = sign_verdict_ml_dsa_87(rep, priv)
    assert verdict["algorithm"] == "FIPS-204-ML-DSA-87"
    assert verify_signed_verdict(verdict, priv.public_key()) is True
    # Wrong pinned public key MUST fail closed
    assert verify_signed_verdict(verdict, other.public_key()) is False
    # 1-byte mutation MUST fail closed
    tampered = copy.deepcopy(verdict)
    tampered["report"]["craReadinessPct"] = 99
    assert verify_signed_verdict(tampered, priv.public_key()) is False


def test_directory_scan_sarif_and_cbom(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text("alg = 'ML-DSA-87'\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("h = hashlib.sha1(b'x')\n", encoding="utf-8")
    rep = scan_directory(tmp_path)
    assert rep.files_scanned == 2
    assert rep.passed is False
    sarif = export_sarif(rep)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "CRA-PQC-004"
    cbom = export_cyclonedx_cbom(rep)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"


def test_cli_selftest_passes(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["selftest", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["mlDsa87VerdictVerified"] is True
