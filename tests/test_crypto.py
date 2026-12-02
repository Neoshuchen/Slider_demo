"""加密原语的单元测试（协议 v3：分用途密钥与填充）。"""

from __future__ import annotations

import time

import pytest

from captcha import crypto


def _key() -> bytes:
    return bytes(range(32))


def _seal(purpose: str, payload: dict, *, seq: int = 1, ts: int | None = None) -> dict:
    return crypto.seal(
        _key(), purpose=purpose, direction="c2s", sid="s_test", seq=seq, payload=payload, ts=ts
    )


def test_envelope_roundtrip() -> None:
    envelope = _seal("init", {"a": 1})
    assert envelope["v"] == crypto.PROTOCOL_VERSION
    assert envelope["op"] == "init"
    assert envelope["seq"] == 1
    assert (
        crypto.open_envelope(
            _key(), envelope, purpose="init", direction="c2s", sid="s_test", seq=1
        )
        == {"a": 1}
    )


def test_padding_bucket_differs_per_purpose() -> None:
    for purpose, endpoint in crypto.ENDPOINTS.items():
        unit = endpoint.bucket
        ciphertext = crypto.b64d(_seal(purpose, {"a": 1})[endpoint.request])
        # 密文 = 填充后的明文 + GCM 认证标签（16 字节）
        assert (len(ciphertext) - 16) % unit == 0
        assert len(ciphertext) - 16 >= unit


def test_cross_purpose_envelope_rejected() -> None:
    """init 的信封不能当作 verify 的信封解开：密钥和 AAD 都不同。"""
    envelope = _seal("init", {"a": 1})
    envelope["op"] = "verify"
    envelope["attempt"] = envelope.pop("challenge_request")
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(
            _key(), envelope, purpose="verify", direction="c2s", sid="s_test", seq=1
        )


def test_envelope_requires_v3_and_explicit_matching_purpose() -> None:
    """v3 是新的认证格式，禁用隐式用途和降级。"""
    envelope = _seal("init", {"a": 1})
    expected = dict(purpose="init", direction="c2s", sid="s_test", seq=1)
    envelope["op"] = "login"
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(_key(), envelope, **expected)
    del envelope["op"]
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(_key(), envelope, **expected)
    envelope.update(v=2, op="init")
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(_key(), envelope, **expected)


def test_wrong_direction_rejected() -> None:
    envelope = _seal("init", {"a": 1})
    envelope["challenge_reply"] = envelope.pop("challenge_request")
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(
            _key(), envelope, purpose="init", direction="s2c", sid="s_test", seq=1, status=200
        )


def test_wrong_seq_rejected() -> None:
    envelope = _seal("init", {"a": 1})
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(
            _key(), envelope, purpose="init", direction="c2s", sid="s_test", seq=2
        )


def test_tampered_ciphertext_rejected() -> None:
    envelope = _seal("verify", {"a": 1})
    ciphertext = bytearray(crypto.b64d(envelope["attempt"]))
    ciphertext[0] ^= 0xFF
    envelope["attempt"] = crypto.b64e(bytes(ciphertext))
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(
            _key(), envelope, purpose="verify", direction="c2s", sid="s_test", seq=1
        )


def test_stale_timestamp_rejected() -> None:
    envelope = _seal("init", {"a": 1}, ts=int(time.time()) - crypto.MAX_CLOCK_SKEW - 5)
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(
            _key(), envelope, purpose="init", direction="c2s", sid="s_test", seq=1
        )


@pytest.mark.parametrize("purpose", ["init", "verify", "login"])
def test_responses_authenticate_status_and_timestamp(purpose: str) -> None:
    """响应元数据参与 GCM 认证，即使时间仍在有效窗口内也不能替换。"""
    context = dict(purpose=purpose, direction="s2c", sid="s_test", seq=1)
    envelope = crypto.seal(_key(), **context, payload={"result": "fail"}, status=400)
    assert set(envelope) == {"v", "op", "sid", "seq", "ts", "iv", crypto.ENDPOINTS[purpose].response}
    assert crypto.open_envelope(_key(), envelope, **context, status=400) == {"result": "fail"}
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(_key(), envelope, **context, status=200)
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(_key(), dict(envelope, ts=envelope["ts"] + 1), **context, status=400)


def test_unknown_purpose_rejected() -> None:
    with pytest.raises(crypto.CryptoError):
        crypto.seal(_key(), purpose="reset", direction="c2s", sid="s_test", seq=1, payload={})
    with pytest.raises(crypto.CryptoError):
        crypto.derive_purpose_key(b"\x01" * 32, "s_test", "reset", "c2s")


def test_derived_keys_differ_by_purpose_and_direction() -> None:
    shared = bytes(range(32))
    keys = {
        crypto.derive_purpose_key(shared, "s_abc", purpose, direction)
        for purpose in crypto.ENDPOINTS
        for direction in ("c2s", "s2c")
    }
    assert len(keys) == len(crypto.ENDPOINTS) * 2
    assert all(len(key) == crypto.KEY_LENGTH for key in keys)


def test_pow_roundtrip() -> None:
    seed = b"0123456789abcdef"
    nonce = crypto.solve_pow(seed, 10)
    assert crypto.verify_pow(seed, nonce, 10)
    assert not crypto.verify_pow(seed, b"\x00\x00", 10)


def test_chain_digest_binds_every_sample() -> None:
    key = crypto.derive_traj_key(b"\x01" * 32, "lot-1")
    samples = [(0.0, 0.0, 0), (10.2, 0.4, 30), (21.7, -0.3, 61)]
    baseline = crypto.chain_digest(key, sid="s_1", challenge_id="c_1", lot="lot-1", samples=samples)
    assert baseline == crypto.chain_digest(
        key, sid="s_1", challenge_id="c_1", lot="lot-1", samples=samples
    )

    changed = crypto.chain_digest(
        key, sid="s_1", challenge_id="c_1", lot="lot-1",
        samples=[(0.0, 0.0, 0), (10.2, 0.4, 31), (21.7, -0.3, 61)],
    )
    assert baseline != changed

    other_lot = crypto.chain_digest(
        crypto.derive_traj_key(b"\x01" * 32, "lot-2"),
        sid="s_1", challenge_id="c_1", lot="lot-2", samples=samples,
    )
    assert baseline != other_lot


def test_quantize_matches_frontend_rule() -> None:
    assert crypto.quantize(12.34) == 123
    assert crypto.quantize(12.35) == 124
    assert crypto.quantize(-1.25) == -12
    assert crypto.quantize(0.0) == 0
