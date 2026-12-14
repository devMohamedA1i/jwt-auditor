# sec-jwt-auditor

Strict JWT structure verifier and misconfiguration scanner flagging `alg:none`, weak HS256 secrets, suspicious kids, and missing claims.
Built with Python for application security and software supply-chain safety, it is designed to run locally and be exercised entirely offline in tests.

## Problem

JWT bugs are silent auth bypasses. This auditor decodes without trusting the token and flags the misconfigurations that matter before verification policy is even reached.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Audit a token:

```bash
sec-jwt-auditor "$TOKEN" --json --fail-on-findings
```

3. Test candidate secrets:

```bash
sec-jwt-auditor "$TOKEN" --secret changeme --secret secret
```

## Architecture

Headers/payloads are base64url-decoded. Checks cover alg none, missing signatures, weak/default HS256 secrets (constant-time compared), expiry, missing iss/aud, traversal-like kids, and unexpected typ.

## Usage

```python
from sec_jwt_auditor import audit_token

print(audit_token(token).findings)
```

CLI flags: positional `token`, repeated `--secret`, `--json`, and `--fail-on-findings`.

## License

Apache-2.0. See [LICENSE](LICENSE).
