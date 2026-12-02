"""加密会话存储。

握手成功后保存协商密钥、序号与一次性工作量证明种子。后续每个请求都要求：
会话存在且未过期、来源 IP 一致、序号严格递增；解密成功后才推进序号，
保证一个信封只能使用一次。
"""

from __future__ import annotations

import math
import os
import secrets
import threading
import time

from cryptography.hazmat.primitives.asymmetric import ec

from captcha import crypto

SESSION_TTL = 300
MAX_SESSIONS = 5000
MAX_SESSIONS_PER_IP = 40
HANDSHAKE_WINDOW = 60
HANDSHAKE_LIMIT = 30


class SessionError(ValueError):
    """会话无效、序号不匹配或信封无法解密。"""

    def __init__(self, code: str, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_after = retry_after


class Session:
    """一次握手协商出的会话状态。

    只保存共享密钥；各接口的 AES 密钥在每次请求时按用途即时派生，
    不在内存里常驻多把派生密钥。
    """

    __slots__ = (
        "sid", "ip", "shared", "server_public", "lock",
        "next_seq", "expires_at", "pow_seed", "pow_bits", "created_at",
    )

    def __init__(
        self,
        *,
        sid: str,
        ip: str,
        shared: bytes,
        server_public: bytes,
        pow_seed: bytes,
        pow_bits: int,
        expires_at: float,
        created_at: float,
    ) -> None:
        self.sid = sid
        self.ip = ip
        self.shared = shared
        self.server_public = server_public
        self.lock = threading.Lock()
        self.next_seq = 1
        self.expires_at = expires_at
        self.pow_seed = pow_seed
        self.pow_bits = pow_bits
        self.created_at = created_at


class SessionStore:
    """进程内会话存储（演示用；多实例部署需换 Redis）。"""

    def __init__(
        self,
        *,
        clock=time.monotonic,
        ttl: int = SESSION_TTL,
        pow_bits: int = crypto.POW_BITS,
        handshake_limit: int = HANDSHAKE_LIMIT,
        handshake_window: int = HANDSHAKE_WINDOW,
    ) -> None:
        if not 1 <= pow_bits <= 16:
            raise ValueError("浏览器协议支持 1 到 16 位 PoW")
        self._clock = clock
        self.ttl = ttl
        self.pow_bits = pow_bits
        self.handshake_limit = handshake_limit
        self.handshake_window = handshake_window

        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._handshakes: dict[str, list[float]] = {}

    def create(self, ip: str, peer_public_raw: bytes) -> Session:
        """完成一次握手：校验公钥、限频、协商密钥并登记会话。"""
        now = self._clock()
        with self._lock:
            self._purge(now)
            hits = self._handshakes.setdefault(ip, [])
            hits[:] = [stamp for stamp in hits if now - stamp <= self.handshake_window]
            if len(hits) >= self.handshake_limit:
                wait = max(1, math.ceil(self.handshake_window - (now - hits[0])))
                raise SessionError("TOO_MANY_HANDSHAKE", "握手请求过于频繁", wait)
            hits.append(now)
        # 先预留握手额度，再在全局锁外生成临时密钥，其他会话可继续收发。
        peer = crypto.load_public(peer_public_raw)
        private = crypto.generate_keypair()
        sid = "s_" + secrets.token_urlsafe(18)
        session = Session(
            sid=sid,
            ip=ip,
            shared=private.exchange(ec.ECDH(), peer),
            server_public=crypto.export_public(private),
            pow_seed=os.urandom(16),
            pow_bits=self.pow_bits,
            expires_at=now + self.ttl,
            created_at=now,
        )
        with self._lock:
            self._sessions[sid] = session
            self._enforce_capacity(ip)
            return session

    def open_envelope(self, envelope: dict, ip: str, *, purpose: str) -> tuple[Session, dict]:
        """按信封找到会话、校验序号并解密，成功后推进序号。

        :param purpose: 接口用途，参与密钥派生与 AAD，信封不能跨接口复用。
        """
        sid = envelope.get("sid")
        seq = envelope.get("seq")
        if not isinstance(sid, str) or not isinstance(seq, int):
            raise SessionError("SESSION_INVALID", "会话无效")

        with self._lock:
            session = self._sessions.get(sid)
        if session is None or session.ip != ip:
            raise SessionError("SESSION_INVALID", "会话无效或已过期")
        # 序号检查和推进在同一把会话锁内，其他用户不必等待本次解密。
        with session.lock:
            if session.expires_at <= self._clock():
                raise SessionError("SESSION_INVALID", "会话无效或已过期")
            if seq != session.next_seq:
                raise SessionError("SEQ_MISMATCH", "请求序号不匹配")

            try:
                payload = crypto.open_envelope(
                    crypto.derive_purpose_key(session.shared, session.sid, purpose, "c2s"),
                    envelope,
                    purpose=purpose,
                    direction="c2s",
                    sid=session.sid,
                    seq=seq,
                )
            except crypto.CryptoError as exc:
                raise SessionError("ENVELOPE_INVALID", "请求内容无法解密") from exc

            session.next_seq += 1
            return session, payload

    def seal_response(
        self, session: Session, seq: int, payload: dict, *, purpose: str, status: int
    ) -> dict:
        """为 session 的第 seq 次请求加密 payload，返回认证 purpose 和 HTTP status 的响应。"""
        return crypto.seal(
            crypto.derive_purpose_key(session.shared, session.sid, purpose, "s2c"),
            purpose=purpose,
            direction="s2c",
            sid=session.sid,
            seq=seq,
            payload=payload,
            status=status,
        )

    def consume_pow(self, session: Session, nonce: bytes) -> bool:
        """校验 session 的工作量证明 nonce，返回成功时原子消费本轮出题资格。"""
        with session.lock:
            if not session.pow_seed or not crypto.verify_pow(session.pow_seed, nonce, session.pow_bits):
                return False
            session.pow_seed = b""
            return True

    def expires_in(self, session: Session, ttl: int) -> int:
        """返回 ttl 与 session 剩余有效期中较短的整秒数，已过期返回零。"""
        return max(0, min(ttl, int(session.expires_at - self._clock())))

    def _enforce_capacity(self, ip: str) -> None:
        # 单 IP 与全局都设上限，避免握手接口被用来打爆内存
        per_ip = [item for item in self._sessions.values() if item.ip == ip]
        if len(per_ip) > MAX_SESSIONS_PER_IP:
            for item in sorted(per_ip, key=lambda s: s.created_at)[: len(per_ip) - MAX_SESSIONS_PER_IP]:
                self._sessions.pop(item.sid, None)
        if len(self._sessions) > MAX_SESSIONS:
            overflow = len(self._sessions) - MAX_SESSIONS
            for item in sorted(self._sessions.values(), key=lambda s: s.created_at)[:overflow]:
                self._sessions.pop(item.sid, None)

    def _purge(self, now: float) -> None:
        expired = [sid for sid, item in self._sessions.items() if item.expires_at <= now]
        for sid in expired:
            del self._sessions[sid]
        stale = [ip for ip, hits in self._handshakes.items() if not hits or now - hits[-1] > self.handshake_window]
        for ip in stale:
            del self._handshakes[ip]
