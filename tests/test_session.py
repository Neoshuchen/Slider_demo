"""加密会话的单元测试（协议 v3）。"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from captcha import crypto
from captcha.session import SessionError, SessionStore


class FakeClock:
    """可手动推进的单调时钟。"""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _pair(store: SessionStore):
    """新建客户端密钥并完成一次握手，返回会话与共享密钥。"""
    client_key = crypto.generate_keypair()
    session = store.create("1.1.1.1", crypto.export_public(client_key))
    shared = client_key.exchange(ec.ECDH(), crypto.load_public(session.server_public))
    return session, shared


def _envelope(shared: bytes, sid: str, purpose: str, seq: int) -> dict:
    return crypto.seal(
        crypto.derive_purpose_key(shared, sid, purpose, "c2s"),
        purpose=purpose,
        direction="c2s",
        sid=sid,
        seq=seq,
        payload={"a": 1},
    )


def test_handshake_derives_identical_shared_secret() -> None:
    store = SessionStore(clock=FakeClock())
    session, shared = _pair(store)
    assert shared == session.shared
    second, _ = _pair(store)
    assert second.server_public != session.server_public


def test_envelope_must_follow_sequence() -> None:
    store = SessionStore(clock=FakeClock())
    session, shared = _pair(store)

    first = _envelope(shared, session.sid, "init", 1)
    _, payload = store.open_envelope(first, "1.1.1.1", purpose="init")
    assert payload == {"a": 1}

    replay = _envelope(shared, session.sid, "init", 1)
    with pytest.raises(SessionError) as excinfo:
        store.open_envelope(replay, "1.1.1.1", purpose="init")
    assert excinfo.value.code == "SEQ_MISMATCH"


def test_purpose_mismatch_rejected() -> None:
    """init 的信封拿到 verify 用途下解密，应当失败。"""
    store = SessionStore(clock=FakeClock())
    session, shared = _pair(store)
    envelope = _envelope(shared, session.sid, "init", 1)
    with pytest.raises(SessionError) as excinfo:
        store.open_envelope(envelope, "1.1.1.1", purpose="verify")
    assert excinfo.value.code == "ENVELOPE_INVALID"


def test_session_is_ip_bound() -> None:
    store = SessionStore(clock=FakeClock())
    session, shared = _pair(store)
    envelope = _envelope(shared, session.sid, "init", 1)
    with pytest.raises(SessionError) as excinfo:
        store.open_envelope(envelope, "9.9.9.9", purpose="init")
    assert excinfo.value.code == "SESSION_INVALID"


def test_session_expires() -> None:
    clock = FakeClock()
    store = SessionStore(clock=clock, ttl=60)
    session, shared = _pair(store)
    clock.advance(61)
    envelope = _envelope(shared, session.sid, "init", 1)
    with pytest.raises(SessionError) as excinfo:
        store.open_envelope(envelope, "1.1.1.1", purpose="init")
    assert excinfo.value.code == "SESSION_INVALID"


def test_handshake_rate_limited() -> None:
    store = SessionStore(clock=FakeClock(), handshake_limit=2)
    for _ in range(2):
        store.create("2.2.2.2", crypto.export_public(crypto.generate_keypair()))
    with pytest.raises(SessionError) as excinfo:
        store.create("2.2.2.2", crypto.export_public(crypto.generate_keypair()))
    assert excinfo.value.code == "TOO_MANY_HANDSHAKE"


def test_pow_bound_to_session() -> None:
    store = SessionStore(clock=FakeClock(), pow_bits=8)
    session = store.create("3.3.3.3", crypto.export_public(crypto.generate_keypair()))
    nonce = crypto.solve_pow(session.pow_seed, session.pow_bits)
    assert store.consume_pow(session, nonce)
    assert not store.consume_pow(session, nonce)
    assert not store.consume_pow(session, b"\x00\x00")


def test_response_uses_direction_specific_key() -> None:
    store = SessionStore(clock=FakeClock())
    session, shared = _pair(store)

    response = store.seal_response(session, 1, {"ok": True}, purpose="verify", status=200)
    opened = crypto.open_envelope(
        crypto.derive_purpose_key(shared, session.sid, "verify", "s2c"),
        response,
        purpose="verify",
        direction="s2c", status=200,
        sid=session.sid,
        seq=1,
    )
    assert opened == {"ok": True}

    # 用 init 的响应密钥解不开 verify 的响应
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(
            crypto.derive_purpose_key(shared, session.sid, "init", "s2c"),
            response,
            purpose="init",
            direction="s2c", status=200,
            sid=session.sid,
            seq=1,
        )