"""传输层加密、完整性校验与工作量证明。

v3 为每个路由和方向派生独立密钥。路由、方向、会话、序号、时间戳和
响应 HTTP 状态共同参与 GCM 认证。线上格式见 README 的协议表。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import time
from typing import Any, Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from captcha.protocol import ENDPOINTS, SPEC

PROTOCOL_VERSION = SPEC["version"]
IV_LENGTH = 12
KEY_LENGTH = 32
MAX_CLOCK_SKEW = SPEC["max_clock_skew"]    # 信封时间戳允许偏差（秒）
POW_BITS = 12           # 工作量证明难度：哈希前导零位数
DIRECTIONS = ("c2s", "s2c")


class CryptoError(ValueError):
    """加密、解密或数据格式错误。"""


# ---------- 编码 ----------

def b64e(raw: bytes) -> str:
    """无填充的 urlsafe Base64 编码。"""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    """解码 :func:`b64e` 的结果，非法输入统一抛 CryptoError。"""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, TypeError, ValueError) as exc:
        raise CryptoError("编码错误") from exc
    if b64e(raw) != text:
        raise CryptoError("需要无填充的 Base64URL 编码")
    return raw


# ---------- 密钥协商 ----------

def generate_keypair() -> ec.EllipticCurvePrivateKey:
    """生成一把 P-256 私钥。"""
    return ec.generate_private_key(ec.SECP256R1())


def export_public(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """导出未压缩点格式（65 字节）的公钥。"""
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def load_public(raw: bytes) -> ec.EllipticCurvePublicKey:
    """解析未压缩点格式的公钥。"""
    if len(raw) != 65 or raw[0] != 0x04:
        raise CryptoError("公钥格式错误")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError as exc:
        raise CryptoError("公钥不可用") from exc


def derive_purpose_key(
    shared: bytes, sid: str, purpose: str, direction: str
) -> bytes:
    """按“接口用途 + 传输方向”派生独立 AES-256 密钥。

    这样即使同一会话里抓到 init 的密文，也无法当作 verify 的密文使用。

    :param shared: ECDH 协商出的共享密钥。
    :param sid: 会话 ID，作为 HKDF 的 salt。
    :param purpose: ``init`` / ``verify`` / ``login``。
    :param direction: ``c2s``（请求）或 ``s2c``（响应）。
    """
    if purpose not in ENDPOINTS:
        raise CryptoError("未知接口用途")
    if direction not in DIRECTIONS:
        raise CryptoError("未知传输方向")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=sid.encode("ascii"),
        info=f"sd3/{purpose}/{direction}".encode("ascii"),
    ).derive(shared)


# ---------- 信封 ----------

def _padded(payload: dict[str, Any], unit: int) -> dict[str, Any]:
    """按接口约定的粒度填充明文，弱化密文长度侧信道。"""
    if "_p" in payload:
        raise CryptoError("保留字段 _p 不允许由调用方提供")
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    overhead = len(',"_p":""') if payload else len('"_p":""')
    # 先把固定开销算进目标长度，保证补出来的明文一定是 unit 的整数倍
    target = ((len(raw) + overhead + unit - 1) // unit) * unit
    padded = dict(payload)
    padded["_p"] = "a" * (target - len(raw) - overhead)
    return padded


def _context(purpose: str, direction: str, sid: str, seq: int, ts: int, status: int) -> tuple[str, bytes]:
    """由本地路由和实际 HTTP 状态构造密文字段名与认证数据。请求的状态位固定为 0。"""
    if purpose not in ENDPOINTS or direction not in DIRECTIONS:
        raise CryptoError("未知接口或方向")
    endpoint = ENDPOINTS[purpose]
    if direction == "c2s" and status == 0:
        field = endpoint.request
    elif direction == "s2c" and 100 <= status <= 599:
        field = endpoint.response
    else:
        raise CryptoError("传输方向与 HTTP 状态不匹配")
    return field, f"sd3|POST|{endpoint.path}|{direction}|{sid}|{seq}|{ts}|{status}".encode("ascii")


def seal(
    key: bytes,
    *,
    purpose: str,
    direction: str,
    sid: str,
    seq: int,
    payload: dict[str, Any],
    ts: int | None = None,
    status: int = 0,
) -> dict[str, Any]:
    """使用 key 加密 payload，返回绑定 purpose、direction、sid、seq、ts 和 status 的信封。"""
    timestamp = int(time.time()) if ts is None else ts
    field, aad = _context(purpose, direction, sid, seq, timestamp, status)
    body = json.dumps(
        _padded(payload, ENDPOINTS[purpose].bucket), separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    iv = os.urandom(IV_LENGTH)
    ciphertext = AESGCM(key).encrypt(iv, body, aad)
    return {
        "v": PROTOCOL_VERSION,
        "op": purpose,
        "sid": sid,
        "seq": seq,
        "ts": timestamp,
        "iv": b64e(iv),
        field: b64e(ciphertext),
    }


def open_envelope(
    key: bytes,
    envelope: dict[str, Any],
    *,
    purpose: str,
    direction: str,
    sid: str,
    seq: int,
    now: int | None = None,
    status: int = 0,
) -> dict[str, Any]:
    """校验并解密信封，返回原始 payload。

    任何字段与预期不符都抛 :class:`CryptoError`，不区分具体原因，避免给探测者反馈。
    """
    if not isinstance(envelope, dict) or envelope.get("v") != PROTOCOL_VERSION:
        raise CryptoError("信封版本不支持")
    if envelope.get("op") != purpose:
        raise CryptoError("信封用途不匹配")
    if envelope.get("sid") != sid or envelope.get("seq") != seq:
        raise CryptoError("信封会话或序号不匹配")

    ts = envelope.get("ts")
    current = int(time.time()) if now is None else now
    if not isinstance(ts, int) or abs(current - ts) > MAX_CLOCK_SKEW:
        raise CryptoError("信封时间戳超出允许范围")

    field, aad = _context(purpose, direction, sid, seq, ts, status)
    if set(envelope) != {"v", "op", "sid", "seq", "ts", "iv", field}:
        raise CryptoError("信封字段不匹配")
    try:
        iv = b64d(envelope["iv"])
        if len(iv) != IV_LENGTH:
            raise CryptoError("IV 长度错误")
        plaintext = AESGCM(key).decrypt(iv, b64d(envelope[field]), aad)
    except (InvalidTag, KeyError, TypeError, ValueError) as exc:
        raise CryptoError("信封解密失败") from exc

    unit = ENDPOINTS[purpose].bucket
    if len(plaintext) % unit != 0:
        # 明文长度不符合该接口的填充约定，说明客户端用了别的接口参数
        raise CryptoError("明文长度不符合接口约定")

    try:
        payload = json.loads(plaintext)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CryptoError("信封内容损坏") from exc
    if not isinstance(payload, dict) or not isinstance(payload.pop("_p", None), str):
        raise CryptoError("信封内容格式错误")
    return payload


# ---------- 工作量证明 ----------

def leading_zero_bits(data: bytes) -> int:
    """统计字节串开头的零 bit 数量。"""
    bits = 0
    for byte in data:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def verify_pow(seed: bytes, nonce: bytes, bits: int) -> bool:
    """校验 ``sha256(seed || nonce)`` 的前导零位数是否达到要求。"""
    if not 4 <= len(nonce) <= 16 or not 1 <= bits <= 24:
        return False
    return leading_zero_bits(hashlib.sha256(seed + nonce).digest()) >= bits


def solve_pow(seed: bytes, bits: int, limit: int = 1 << 22) -> bytes:
    """暴力求解满足难度的 8 字节 nonce，测试客户端与调试脚本使用。"""
    for counter in range(limit):
        nonce = counter.to_bytes(8, "big")
        if verify_pow(seed, nonce, bits):
            return nonce
    raise CryptoError("工作量证明求解失败")


# ---------- 轨迹链式摘要 ----------

def derive_traj_key(shared: bytes, lot: str) -> bytes:
    """由会话共享密钥和一次性 lot 派生轨迹摘要密钥。"""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=lot.encode("ascii"),
        info=b"sd3/traj",
    ).derive(shared)


def quantize(value: float) -> int:
    """把像素值量化到 0.1px；前后端必须用同一种取整方式。"""
    return int(math.floor(value * 10 + 0.5))


def chain_digest(
    traj_key: bytes,
    *,
    sid: str,
    challenge_id: str,
    lot: str,
    samples: Iterable[tuple[float, float, int]],
) -> bytes:
    """按顺序对采样点做链式 HMAC。

    每一步都把上一步的摘要拼进消息，因此改动任意一个点都会让最终摘要变化；
    摘要同时绑定会话、挑战与 lot，不能拿到别的挑战里复用。
    """
    tag = hmac.new(
        traj_key,
        f"sd3/traj|{sid}|{challenge_id}|{lot}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    for index, (x, y, t) in enumerate(samples):
        step = f"|{index}|{quantize(x)}|{quantize(y)}|{t}".encode("ascii")
        tag = hmac.new(traj_key, tag + step, hashlib.sha256).digest()
    return tag
