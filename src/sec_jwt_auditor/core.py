"""JWT decoding and misconfiguration auditing (no verification)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac as _hmac
import json
import math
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

_HMAC_ALGS = {
    "HS256": (hashlib.sha256, "weak_hs256_secret"),
    "HS384": (hashlib.sha384, "weak_hs384_secret"),
    "HS512": (hashlib.sha512, "weak_hs512_secret"),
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
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return header, payload, bool(parts[2])


def audit_token(token, weak_secrets=None, now=None):
    now = time.time() if now is None else float(now)
    raw = str(token).strip()
    header, payload, has_sig = decode_unverified(raw)
    parts = raw.split(".")
    findings = []
    alg = str(header.get("alg", "")).strip().upper()
    if not alg:
        findings.append("missing_alg")
    elif alg == "NONE":
        findings.append("alg_none_accepted")
    if alg in _HMAC_ALGS and has_sig:
        digestmod, finding_name = _HMAC_ALGS[alg]
        candidates = set(weak_secrets or WEAK_SECRETS) | WEAK_SECRETS
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        try:
            signature = b64url_decode(parts[2])
        except (binascii.Error, ValueError):
            signature = b""
        for candidate in candidates:
            expected = _hmac.new(candidate.encode(), signing_input, digestmod).digest()
            if _hmac.compare_digest(expected, signature):
                findings.append(finding_name)
                break
    if not has_sig and alg != "NONE":
        findings.append("missing_signature")
    if "exp" not in payload:
        findings.append("missing_exp")
    else:
        exp_raw = payload["exp"]
        if isinstance(exp_raw, bool):
            findings.append("invalid_exp")
        else:
            try:
                exp_val = float(exp_raw)
                if not math.isfinite(exp_val):
                    findings.append("invalid_exp")
                elif exp_val <= now:
                    findings.append("expired_token")
            except (TypeError, ValueError):
                findings.append("invalid_exp")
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
    sig = _hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()
    return signing + "." + base64.urlsafe_b64encode(sig).decode().rstrip("=")
