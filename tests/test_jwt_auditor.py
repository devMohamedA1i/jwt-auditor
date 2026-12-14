from sec_jwt_auditor import audit_token, make_token
from sec_jwt_auditor.cli import main


def test_alg_none_and_missing_claims():
    token = make_token({"alg": "none", "typ": "JWT"}, {"sub": "1"})
    audit = audit_token(token)
    assert "alg_none_accepted" in audit.findings
    assert "missing_exp" in audit.findings


def test_weak_secret_detected():
    token = make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "1", "exp": 9999999999, "iss": "i", "aud": "a"},
        secret="secret",
    )
    assert "weak_hs256_secret" in audit_token(token).findings


def test_clean_token():
    token = make_token(
        {"alg": "HS256", "typ": "JWT", "kid": "key-1"},
        {"sub": "1", "exp": 9999999999, "iss": "i", "aud": "a"},
        secret="a-long-random-signing-secret-value",
    )
    assert audit_token(token).ok is True


def test_suspicious_kid_and_cli(capsys):
    token = make_token(
        {"alg": "HS256", "kid": "../etc/passwd"},
        {"sub": "1", "exp": 9999999999, "iss": "i", "aud": "a"},
        secret="x" * 32,
    )
    assert "suspicious_kid" in audit_token(token).findings
    assert main([token, "--json"]) == 0
    assert "suspicious_kid" in capsys.readouterr().out
