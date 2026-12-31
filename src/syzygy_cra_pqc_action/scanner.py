# SPDX-License-Identifier: Apache-2.0
"""EU CRA scanner, real FIPS 204 ML-DSA-87 verdict sealing, SARIF 2.1.0 & CycloneDX 1.6 CBOM."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

from .rules import CRA_PQC_RULES, PQC_SAFE_RULES, CraFinding, strip_code_comments

DUAL_HASH_DOMAIN = b"SYZYGY-CRA-PQC-VERDICT-V1\x00"
SCAN_EXTENSIONS = frozenset({".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".rs", ".java", ".c", ".cpp", ".h", ".yaml", ".yml", ".conf", ".toml"})


@dataclass(frozen=True, slots=True)
class CraScanReport:
    target: str
    files_scanned: int
    passed: bool
    findings: list[CraFinding] = field(default_factory=list)
    pqc_safe_detected: list[str] = field(default_factory=list)
    cra_readiness_pct: int = 100

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "filesScanned": self.files_scanned,
            "passed": self.passed,
            "craReadinessPct": self.cra_readiness_pct,
            "pqcSafeDetected": list(self.pqc_safe_detected),
            "findings": [f.to_dict() for f in self.findings],
        }


def dual_hash_v2(data: bytes) -> dict[str, str]:
    """Length-extension-safe SHA-512 || SHA3-512 dual-family digest."""
    h512 = hashlib.sha512(data).digest()
    h3 = hashlib.sha3_512(data).digest()
    combined = hashlib.sha3_512(DUAL_HASH_DOMAIN + h512 + h3).hexdigest()
    return {
        "algorithm": "SHA-512||SHA3-512",
        "sha512Hex": h512.hex(),
        "sha3_512Hex": h3.hex(),
        "combinedHex": combined,
    }


def scan_source_text(source: str, *, file_path: str = "<memory>") -> CraScanReport:
    """Scan a single source string with comment-aware CRA-PQC-001..010 + 9 PQC-safe rules."""
    lines = strip_code_comments(source)
    findings: list[CraFinding] = []
    safe_hits: set[str] = set()

    for idx, line in enumerate(lines, start=1):
        if not line:
            continue
        for rule in CRA_PQC_RULES:
            if rule.pattern.search(line):
                findings.append(
                    CraFinding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        title=rule.title,
                        file_path=file_path,
                        line_number=idx,
                        excerpt=line.strip()[:120],
                        remediation=rule.remediation,
                        cra_article=rule.cra_article,
                    )
                )
        for safe_id, safe_label, safe_pat in PQC_SAFE_RULES:
            if safe_pat.search(line):
                safe_hits.add(f"{safe_id}:{safe_label}")

    has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
    readiness = max(0, 100 - sum(25 if f.severity == "CRITICAL" else 15 if f.severity == "HIGH" else 5 for f in findings))
    return CraScanReport(
        target=file_path,
        files_scanned=1,
        passed=not has_blocking,
        findings=findings,
        pqc_safe_detected=sorted(safe_hits),
        cra_readiness_pct=readiness,
    )


def scan_directory(root: Path) -> CraScanReport:
    """Recursively scan source files under a directory."""
    root = Path(root)
    all_findings: list[CraFinding] = []
    all_safe: set[str] = set()
    files_scanned = 0

    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        if any(part in (".git", "node_modules", "__pycache__", "dist", ".venv") for part in p.parts):
            continue
        files_scanned += 1
        rel = str(p.relative_to(root))
        sub = scan_source_text(p.read_text(encoding="utf-8", errors="ignore"), file_path=rel)
        all_findings.extend(sub.findings)
        all_safe.update(sub.pqc_safe_detected)

    has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in all_findings)
    readiness = max(0, 100 - sum(25 if f.severity == "CRITICAL" else 15 if f.severity == "HIGH" else 5 for f in all_findings))
    return CraScanReport(
        target=str(root),
        files_scanned=files_scanned,
        passed=not has_blocking,
        findings=all_findings,
        pqc_safe_detected=sorted(all_safe),
        cra_readiness_pct=readiness,
    )


def sign_verdict_ml_dsa_87(
    report: CraScanReport,
    private_key: MLDSA87PrivateKey,
    *,
    issued_at_iso: str | None = None,
) -> dict[str, Any]:
    """Sign a canonical EU CRA scan report with real FIPS 204 ML-DSA-87 (4,627 B sig)."""
    ts = issued_at_iso or datetime.now(timezone.utc).isoformat()
    report_dict = report.to_dict()
    canonical = json.dumps(report_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = dual_hash_v2(canonical)
    transcript = f"SYZYGY-CRA-PQC-ACTION-V1|{ts}|{digest['combinedHex']}|".encode("utf-8") + canonical
    sig = private_key.sign(transcript)
    pub_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "schema": "syzygy-cra-pqc-verdict/v1",
        "algorithm": "FIPS-204-ML-DSA-87",
        "issuedAtIso": ts,
        "dualDigest": digest,
        "publicKeySha3Hex": hashlib.sha3_256(pub_raw).hexdigest(),
        "mlDsa87SignatureB64": base64.b64encode(sig).decode("ascii"),
        "report": report_dict,
    }


def verify_signed_verdict(verdict: dict[str, Any], expected_public_key: MLDSA87PublicKey) -> bool:
    """Fail-closed ML-DSA-87 verdict verification against caller-pinned MLDSA87PublicKey."""
    if not isinstance(verdict, dict) or verdict.get("schema") != "syzygy-cra-pqc-verdict/v1":
        return False
    report_dict = verdict.get("report")
    ts = verdict.get("issuedAtIso")
    sig_b64 = verdict.get("mlDsa87SignatureB64")
    digest_obj = verdict.get("dualDigest")
    if not isinstance(report_dict, dict) or not isinstance(ts, str) or not isinstance(sig_b64, str) or not isinstance(digest_obj, dict):
        return False
    canonical = json.dumps(report_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    recomputed = dual_hash_v2(canonical)
    if not hmac.compare_digest(str(digest_obj.get("combinedHex") or ""), recomputed["combinedHex"]):
        return False
    transcript = f"SYZYGY-CRA-PQC-ACTION-V1|{ts}|{recomputed['combinedHex']}|".encode("utf-8") + canonical
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        expected_public_key.verify(sig, transcript)
        return True
    except (InvalidSignature, ValueError):
        return False


def export_sarif(report: CraScanReport) -> dict[str, Any]:
    """Export findings as OASIS SARIF 2.1.0."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "syzygy-cra-pqc-action",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action-py",
                        "rules": [
                            {
                                "id": r.rule_id,
                                "shortDescription": {"text": r.title},
                                "help": {"text": f"{r.cra_article}: {r.remediation}"},
                            }
                            for r in CRA_PQC_RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f"{f.title} ({f.cra_article})"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file_path},
                                    "region": {"startLine": f.line_number},
                                }
                            }
                        ],
                    }
                    for f in report.findings
                ],
            }
        ],
    }


def export_cyclonedx_cbom(report: CraScanReport) -> dict[str, Any]:
    """Export EU CRA cryptographic findings & PQC assets as CycloneDX 1.6 CBOM."""
    components: list[dict[str, Any]] = [
        {
            "type": "cryptographic-asset",
            "name": safe_entry,
            "cryptoProperties": {"assetType": "algorithm"},
        }
        for safe_entry in report.pqc_safe_detected
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": report.target,
                "properties": [
                    {"name": "syzygy:cra:passed", "value": str(report.passed).lower()},
                    {"name": "syzygy:cra:readinessPct", "value": str(report.cra_readiness_pct)},
                    {"name": "syzygy:cra:findingsCount", "value": str(len(report.findings))},
                ],
            },
        },
        "components": components,
    }
