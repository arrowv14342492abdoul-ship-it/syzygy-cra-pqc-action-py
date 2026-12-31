# Contributing to `syzygy-cra-pqc-action` (Python SDK)

Thank you for contributing to `syzygy-cra-pqc-action`, maintained by standalone EU entity **Syzygy Holdings B.V.** (Netherlands) under the Apache License 2.0.

## Local Development & Testing
```bash
python3 -m pip install -e . pytest build "hatchling>=1.27.0"
PYTHONPATH=src pytest -v
syzygy-cra-pqc-action selftest --json
python3 -m build --no-isolation
```

## Contribution Rules
1. Keep runtime dependencies strictly limited to `cryptography >= 49.0.0`.
2. Preserve exact rule IDs `CRA-PQC-001` through `CRA-PQC-010` and all 9 PQC-safe detection patterns.
3. All pull requests must pass `pytest -v`, `selftest --json`, and `python3 -m build --no-isolation`.
