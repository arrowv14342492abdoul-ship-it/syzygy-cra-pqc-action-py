# Security Policy — `syzygy-cra-pqc-action` (Python SDK)

## Coordinated Vulnerability Disclosure (RFC 9116)
- **Security Contact:** `security@syzygy-pqc.eu`
- **Canonical Security Policy:** `https://syzygy-pqc.eu/.well-known/security.txt`
- **Maintainer:** Standalone EU entity **Syzygy Holdings B.V.** (Netherlands)

## Supported Versions
| Version | Supported | Python Floor | Cryptographic Backend |
|---|---|---|---|
| `1.0.x` | Yes | `>= 3.12` | `cryptography >= 49.0.0` (OpenSSL 3.5+ / 4.x FIPS 204 ML-DSA-87) |

## Non-CMVP & Security Honesty Disclosure
1. **Not NIST CMVP Validated:** Standard PyPI wheels of `syzygy-cra-pqc-action` and `cryptography` are **not** independently NIST CMVP FIPS 140-3 validated cryptographic modules. Regulated NSS deployments must run on a validated FIPS provider or FIPS 140-3 Level 3/4 HSM.
2. **Fail-Closed Verification:** `verify_signed_verdict()` requires an explicit caller-pinned `MLDSA87PublicKey` and rejects any 1-byte mutation to findings, rules, or dual digests.
3. **Comment-Aware Scanning:** Source comments are stripped prior to cryptographic rule evaluation to avoid false positives on documentation strings.
