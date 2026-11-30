"""传输层加密、完整性校验与工作量证明。

协议 v2 的差异：**每个接口使用独立密钥与应用层参数**。

- 密钥：``HKDF(shared, salt=sid, info="sd2/{用途}/{方向}")``，
  init / verify / login 各自一把，请求与响应方向再分开；
- AAD：``sd2|{用途}|{方向}|{sid}|{seq}``，信封不能跨接口、跨方向、跨序号顶替；
- 填充：每个接口使用不同粒度（init 1024 / verify 2048 / login 512），
  服务端解密后还会校验长度是否落在该接口的粒度上；
- 轨迹摘要：密钥 ``HKDF(shared, salt=lot, info="sd2/traj")``，绑定会话、挑战与 lot。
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

PROTOCOL_VERSION = 2
IV_LENGTH = 12
KEY_LENGTH = 32
MAX_CLOCK_SKEW = 120    # 信封时间戳允许偏差（秒）
POW_BITS = 12           # 工作量证明难度：哈希前导零位数
PURPOSES = ("init", "verify", "login")
DIRECTIONS = ("c2s", "s2c")
# 不同接口使用不同填充粒度，密文长度本身也带上接口特征
PAD_BUCKETS = {"init": 1024, "verify": 2048, "login": 512}


class CryptoError(ValueError):
    """加密、解密或数据格式错误。"""


# ---------- 编码 ----------

def b64e(raw: bytes) -> str:
    """无填充的 urlsafe Base64 编码。"""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    """解码 :func:`b64e` 的结果，非法输入统一抛 CryptoError。"""
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise CryptoError("编码错误") from exc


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
    if purpose not in PURPOSES:
        raise CryptoError("未知接口用途")
    if direction not in DIRECTIONS:
        raise CryptoError("未知传输方向")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=sid.encode("ascii"),
        info=f"sd2/{purpose}/{direction}".encode("ascii"),
    ).derive(shared)


# ---------- 信封 ----------

def _padded(payload: dict[str, Any], unit: int) -> dict[str, Any]:
    """按接口约定的粒度填充明文，弱化密文长度侧信道。"""
    if "_p" in payload:
        raise CryptoError("保留字段 _p 不允许由调用方提供")
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    overhead = len(',"_p":""')
    # 先把固定开销算进目标长度，保证补出来的明文一定是 unit 的整数倍
    target = max(unit, ((len(raw) + overhead) // unit + 1) * unit)
    padded = dict(payload)
    padded["_p"] = "a" * (target - len(raw) - overhead)
    return padded


def seal(
    key: bytes,
    *,
    purpose: str,
    direction: str,
    sid: str,
    seq: int,
    payload: dict[str, Any],
    ts: int | None = None,
) -> dict[str, Any]:
    """把 payload 封装成加密信封。"""
    if purpose not in PAD_BUCKETS:
        raise CryptoError("未知接口用途")
    body = json.dumps(
        _padded(payload, PAD_BUCKETS[purpose]), separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    iv = os.urandom(IV_LENGTH)
    aad = f"sd2|{purpose}|{direction}|{sid}|{seq}".encode("ascii")
    ciphertext = AESGCM(key).encrypt(iv, body, aad)
    return {
        "v": PROTOCOL_VERSION,
        "op": purpose,
        "sid": sid,
        "seq": seq,
        "ts": int(time.time()) if ts is None else ts,
        "iv": b64e(iv),
        "ct": b64e(ciphertext),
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
) -> dict[str, Any]:
    """校验并解密信封，返回原始 payload。

    任何字段与预期不符都抛 :class:`CryptoError`，不区分具体原因，避免给探测者反馈。
    """
    if not isinstance(envelope, dict) or envelope.get("v") != PROTOCOL_VERSION:
        raise CryptoError("信封版本不支持")
    # 旧 v2 信封可省略用途；密钥和 AAD 始终由目标接口决定。
    if envelope.get("op", purpose) != purpose:
        raise CryptoError("信封用途不匹配")
    if envelope.get("sid") != sid or envelope.get("seq") != seq:
        raise CryptoError("信封会话或序号不匹配")

    ts = envelope.get("ts")
    current = int(time.time()) if now is None else now
    if not isinstance(ts, int) or abs(current - ts) > MAX_CLOCK_SKEW:
        raise CryptoError("信封时间戳超出允许范围")

    aad = f"sd2|{purpose}|{direction}|{sid}|{seq}".encode("ascii")
    try:
        plaintext = AESGCM(key).decrypt(b64d(envelope["iv"]), b64d(envelope["ct"]), aad)
    except (InvalidTag, KeyError, TypeError, ValueError) as exc:
        raise CryptoError("信封解密失败") from exc

    unit = PAD_BUCKETS[purpose]
    if len(plaintext) % unit != 0:
        # 明文长度不符合该接口的填充约定，说明客户端用了别的接口参数
        raise CryptoError("明文长度不符合接口约定")

    try:
        payload = json.loads(plaintext)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CryptoError("信封内容损坏") from exc
    if not isinstance(payload, dict):
        raise CryptoError("信封内容格式错误")
    payload.pop("_p", None)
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
        info=b"sd2/traj",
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
        f"sd2/traj|{sid}|{challenge_id}|{lot}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    for index, (x, y, t) in enumerate(samples):
        step = f"|{index}|{quantize(x)}|{quantize(y)}|{t}".encode("ascii")
        tag = hmac.new(traj_key, tag + step, hashlib.sha256).digest()
    return tag