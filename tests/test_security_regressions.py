from sec_jwt_auditor.core import audit_token, make_token


def test_whitespace_wrapped_token_still_detects_weak_secret():
    token = make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "1", "iss": "app", "aud": "api", "exp": 9999999999},
        secret="secret",
    )
    audit = audit_token(f"  {token}\n", now=1000)
    assert "weak_hs256_secret" in audit.findings


def test_missing_alg_and_invalid_exp_flagged():
    token = make_token(
        {"typ": "JWT"},
        {"sub": "1", "iss": "app", "aud": "api", "exp": True},
        secret="strong-random-secret-key",
    )
    audit = audit_token(token, now=1000)
    assert "missing_alg" in audit.findings
    assert "invalid_exp" in audit.findings
