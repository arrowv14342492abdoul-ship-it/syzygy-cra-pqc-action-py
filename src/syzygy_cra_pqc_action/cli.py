# SPDX-License-Identifier: Apache-2.0
"""CLI entrypoint for syzygy-cra-pqc-action."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from .scanner import (
    export_cyclonedx_cbom,
    export_sarif,
    scan_directory,
    scan_source_text,
    sign_verdict_ml_dsa_87,
    verify_signed_verdict,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="syzygy-cra-pqc-action")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("selftest", help="Run offline CRA-PQC + ML-DSA-87 self-test.")
    p_st.add_argument("--json", action="store_true", dest="as_json")

    p_scan = sub.add_parser("scan", help="Scan a directory for EU CRA PQC compliance.")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument("--sarif", action="store_true")
    p_scan.add_argument("--cbom", action="store_true")
    p_scan.add_argument("--sign", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "selftest":
        clean = scan_source_text("kex = 'ML-KEM-1024'\nsig = 'ML-DSA-87'\nmode = 'AES-256-GCM'\ntls = 'TLSv1.3'\n")
        bad = scan_source_text("h = hashlib.md5(b'x')\nk = rsa.generate_private_key(65537, 2048)\n")
        priv = MLDSA87PrivateKey.generate()
        verdict = sign_verdict_ml_dsa_87(clean, priv)
        sig_ok = verify_signed_verdict(verdict, priv.public_key())
        ok = clean.passed and (not bad.passed) and sig_ok and len(clean.pqc_safe_detected) >= 4
        payload = {
            "package": "syzygy-cra-pqc-action",
            "version": "1.0.0",
            "ok": ok,
            "cleanPassed": clean.passed,
            "pqcSafeDetected": len(clean.pqc_safe_detected),
            "badFindingsCaught": len(bad.findings),
            "mlDsa87VerdictVerified": sig_ok,
        }
        print(json.dumps(payload, indent=2))
        return 0 if ok else 2

    rep = scan_directory(args.path)
    if args.sarif:
        print(json.dumps(export_sarif(rep), indent=2))
    elif args.cbom:
        print(json.dumps(export_cyclonedx_cbom(rep), indent=2))
    elif args.sign:
        priv = MLDSA87PrivateKey.generate()
        print(json.dumps(sign_verdict_ml_dsa_87(rep, priv), indent=2))
    else:
        print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.passed else 2


if __name__ == "__main__":
    sys.exit(main())
