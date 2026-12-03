"""Phase 4: redaction of secrets and personal data."""

import pytest

from evidence_collector.redaction import MASK, redact_headers, redact_text, redact_url


@pytest.mark.parametrize(
    "secret",
    [
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        # Fake keys are assembled at runtime so secret scanners don't flag this file.
        "AKIA" + "IOSFODNN7EXAMPLE",
        "gh" + "p_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        "sk-" + "proj-abcdefghijklmnopqrstuvwxyz123456",
        "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc",
        "victim.person@example.com",
        "4111 1111 1111 1111",
        "+92 300 1234567",
    ],
)
def test_secrets_removed_from_text(secret):
    out = redact_text(f"before {secret} after")
    assert secret not in out and "before" in out and "after" in out


def test_key_value_pairs():
    out = redact_text('{"password": "hunter2xx", "api_key":"abcd1234", "name": "ok"} token=zzz999')
    assert "hunter2xx" not in out and "abcd1234" not in out and "zzz999" not in out
    assert '"name": "ok"' in out


def test_bearer_and_private_key():
    pem = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIx\n-----END RSA " + "PRIVATE KEY-----"
    out = redact_text("Authorization: Bearer abc.def.ghi123456\n" + pem)
    assert "abc.def.ghi123456" not in out and "MIIx" not in out


def test_headers():
    out = redact_headers({"Cookie": "sid=1", "Authorization": "Basic Zm9v", "Content-Type": "text/html",
                          "X-Debug": "user=a@b.com"})
    assert out["Cookie"] == MASK and out["Authorization"] == MASK
    assert out["Content-Type"] == "text/html" and "a@b.com" not in out["X-Debug"]


def test_url():
    out = redact_url("https://user:pw@app.test/reset?token=s3cr3t&id=42&email=a@b.com#frag")
    assert "s3cr3t" not in out and "pw" not in out and "a@b.com" not in out
    assert "id=42" in out and "app.test/reset" in out


def test_truncation_and_empty():
    assert redact_text(None) == ""
    assert "truncated" in redact_text("x" * 100, max_length=10)
