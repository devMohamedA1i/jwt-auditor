"""JWT decoding and misconfiguration auditing (no verification)."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass

WEAK_SECRETS = {
    "secret",
    "password",
    "changeme",
    "your-256-bit-secret",
    "supersecret",
    "jwtsecret",
    "123456",
}


def b64url_decode(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


@dataclass(frozen=True, slots=True)
class JwtAudit:
    header: dict
    payload: dict
    findings: tuple[str, ...]
    signature_present: bool

    @property
    def ok(self):
        return not self.findings

    def to_dict(self):
        return {
            "header": self.header,
            "payload": self.payload,
            "findings": list(self.findings),
            "ok": self.ok,
        }


def decode_unverified(token):
    parts = str(token).strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have three segments")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    return header, payload, bool(parts[2])


def audit_token(token, weak_secrets=None, now=None):
    now = time.time() if now is None else float(now)
    header, payload, has_sig = decode_unverified(token)
    findings = []
    alg = str(header.get("alg", "")).upper()
    if alg == "NONE":
        findings.append("alg_none_accepted")
    if alg == "HS256":
        candidates = set(weak_secrets or WEAK_SECRETS) | WEAK_SECRETS
        signing_input = ".".join(str(token).split(".")[:2]).encode()
        signature = b64url_decode(str(token).split(".")[2]) if has_sig else b""
        import hmac as _hmac

        for candidate in candidates:
            expected = _hmac.new(candidate.encode(), signing_input, hashlib.sha256).digest()
            if _hmac.compare_digest(expected, signature):
                findings.append("weak_hs256_secret")
                break
    if not has_sig and alg != "NONE":
        findings.append("missing_signature")
    if "exp" not in payload:
        findings.append("missing_exp")
    elif float(payload["exp"]) <= now:
        findings.append("expired_token")
    if "iss" not in payload:
        findings.append("missing_iss")
    if "aud" not in payload:
        findings.append("missing_aud")
    if "kid" in header and (
        ".." in str(header["kid"]) or "/" in str(header["kid"]) or "\\" in str(header["kid"])
    ):
        findings.append("suspicious_kid")
    if header.get("typ") not in (None, "JWT"):
        findings.append("unexpected_typ")
    return JwtAudit(header, payload, tuple(findings), has_sig)


def make_token(header, payload, secret=None):
    def enc(obj):
        return (
            base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode())
            .decode()
            .rstrip("=")
        )

    signing = f"{enc(header)}.{enc(payload)}"
    if secret is None:
        return signing + "."
    import hmac as _hmac

    sig = _hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()
    return signing + "." + base64.urlsafe_b64encode(sig).decode().rstrip("=")
