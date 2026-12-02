"""挑战 token 的签发与校验。

token 结构为 ``base64url(payload JSON) + "." + base64url(HMAC-SHA256)``。
签名绑定挑战 ID、批次和过期时间。服务端从一次性挑战记录读取缺口坐标。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from typing import Any


class TokenError(ValueError):
    """token 无效：格式错误、签名不匹配或内容不可解析。"""


class ExpiredToken(TokenError):
    """token 已超过有效期。"""


def _b64e(raw: bytes) -> str:
    """无填充的 urlsafe Base64 编码。"""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    """解码 :func:`_b64e` 产生的字符串，非法输入统一抛 TokenError。"""
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise TokenError("token 编码错误") from exc


def sign(payload: dict[str, Any], secret: bytes) -> str:
    """序列化 payload 并附加 HMAC-SHA256 签名。

    :param payload: 需要签名且可 JSON 序列化的内容。
    :param secret: 服务端私钥，不能下发到客户端。
    :return: ``payload.signature`` 形式的 token 字符串。
    """
    body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64e(signature)}"


def verify(token: str, secret: bytes, *, now: int | None = None) -> dict[str, Any]:
    """校验签名与过期时间并返回 payload。

    :param token: 客户端回传的 token。
    :param secret: 与签发时相同的私钥。
    :param now: 当前 Unix 秒，便于测试注入；默认取系统时间。
    :raises ExpiredToken: token 已过期。
    :raises TokenError: 格式错误、签名不匹配或内容损坏。
    """
    try:
        body, signature = token.split(".")
    except ValueError as exc:
        raise TokenError("token 格式错误") from exc

    if not body.isascii():
        raise TokenError("token 编码错误")
    expected = hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64d(signature)):
        raise TokenError("token 签名不匹配")

    try:
        payload = json.loads(_b64d(body))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TokenError("token 内容损坏") from exc
    if not isinstance(payload, dict):
        raise TokenError("token 内容格式错误")

    current = int(time.time()) if now is None else now
    if type(payload.get("exp")) is not int:
        raise TokenError("token 有效期格式错误")
    if payload["exp"] <= current:
        raise ExpiredToken("token 已过期")
    return payload
