# SPDX-License-Identifier: Apache-2.0
"""SYZYGY EU CRA (Reg (EU) 2024/2847) & CNSA 2.0 CI/CD Scanner + ML-DSA-87 Verdict Signer."""

from .rules import CRA_PQC_RULES, PQC_SAFE_RULES, CraFinding, CraRule, strip_code_comments
from .scanner import (
    CraScanReport,
    dual_hash_v2,
    export_cyclonedx_cbom,
    export_sarif,
    scan_directory,
    scan_source_text,
    sign_verdict_ml_dsa_87,
    verify_signed_verdict,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "CRA_PQC_RULES",
    "PQC_SAFE_RULES",
    "CraRule",
    "CraFinding",
    "CraScanReport",
    "strip_code_comments",
    "scan_source_text",
    "scan_directory",
    "dual_hash_v2",
    "sign_verdict_ml_dsa_87",
    "verify_signed_verdict",
    "export_sarif",
    "export_cyclonedx_cbom",
]
