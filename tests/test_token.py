"""token 签发与校验的单元测试。"""

from __future__ import annotations

import base64
import json
import time

import pytest

from captcha import token

SECRET = b"unit-test-secret"


def _encode(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_roundtrip() -> None:
    payload = {"cid": "c_abc", "exp": int(time.time()) + 60}
    signed = token.sign(payload, SECRET)
    assert token.verify(signed, SECRET) == payload


def test_tampered_payload_rejected() -> None:
    signed = token.sign({"cid": "c_abc", "exp": int(time.time()) + 60}, SECRET)
    _, signature = signed.split(".")
    forged = f"{_encode({'cid': 'c_abc', 'exp': int(time.time()) + 9999})}.{signature}"
    with pytest.raises(token.TokenError):
        token.verify(forged, SECRET)


def test_expired_rejected() -> None:
    signed = token.sign({"cid": "c_abc", "exp": int(time.time()) - 1}, SECRET)
    with pytest.raises(token.ExpiredToken):
        token.verify(signed, SECRET)


def test_wrong_secret_rejected() -> None:
    signed = token.sign({"cid": "c_abc", "exp": int(time.time()) + 60}, SECRET)
    with pytest.raises(token.TokenError):
        token.verify(signed, b"another-secret")


@pytest.mark.parametrize("bad", ["", "no-dot", "a.b", "非ASCII.eA", "not base64.also%not", "W10.eA"])
def test_malformed_rejected(bad: str) -> None:
    with pytest.raises(token.TokenError):
        token.verify(bad, SECRET)
