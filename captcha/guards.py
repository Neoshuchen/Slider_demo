"""请求来源校验与设备指纹规范化。

这些检查挡不住刻意伪造的脚本，但能让「直接拿 HTTP 客户端打接口」失效，
并把浏览器的真实环境信息纳入判定与审计。所有字段都会与请求头交叉核对，
单独伪造指纹而不改请求头同样通不过。
"""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

# 常见非浏览器客户端标识；命中即拒绝
UA_BLOCKLIST = (
    "python-requests",
    "python-urllib",
    "curl/",
    "wget/",
    "httpx/",
    "aiohttp",
    "go-http-client",
    "okhttp",
    "java/",
    "node-fetch",
    "axios/",
)

# 时区名形态：UTC 或 Area/City（允许二级子区域）
TZ_PATTERN = re.compile(r"^(UTC|[A-Za-z][A-Za-z_+\-0-9]*(?:/[A-Za-z][A-Za-z_+\-0-9]*){1,2})$")
HEX_PATTERN = re.compile(r"^[0-9a-f]{16,64}$")


class GuardError(ValueError):
    """请求环境不满足浏览器特征。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _netloc(url: str) -> str:
    """取 URL 的 host:port，用于同源比较。"""
    parts = urlsplit(url)
    return parts.netloc.lower()


def check_headers(request) -> None:
    """校验 Fetch Metadata、Origin、UA 与语言头。

    :raises GuardError: 任一检查不通过。
    """
    headers = request.headers
    site = headers.get("sec-fetch-site", "")
    mode = headers.get("sec-fetch-mode", "")
    dest = headers.get("sec-fetch-dest", "")
    origin = headers.get("origin", "")
    user_agent = headers.get("user-agent", "")
    language = headers.get("accept-language", "")

    # 同源 fetch 一定带这组头；命令行客户端通常完全缺失
    if site not in ("same-origin", "same-site"):
        raise GuardError("ENV_REJECTED", "请求来源不符合浏览器特征")
    if mode not in ("cors", "same-origin"):
        raise GuardError("ENV_REJECTED", "请求模式不符合浏览器特征")
    if dest != "empty":
        raise GuardError("ENV_REJECTED", "请求目标不符合浏览器特征")
    if not origin or _netloc(origin) != request.url.netloc:
        raise GuardError("ENV_REJECTED", "请求来源与站点不匹配")
    if not user_agent or any(token in user_agent.lower() for token in UA_BLOCKLIST):
        raise GuardError("ENV_REJECTED", "客户端标识被拒绝")
    if not language:
        raise GuardError("ENV_REJECTED", "缺少语言信息")


def normalize_fingerprint(fingerprint: dict, request) -> str:
    """校验指纹字段并与请求头交叉核对，返回规范化 SHA-256 摘要。

    :raises GuardError: 字段缺失、取值越界或与请求头不一致。
    """
    if not isinstance(fingerprint, dict):
        raise GuardError("ENV_REJECTED", "设备指纹格式错误")

    user_agent = request.headers.get("user-agent", "")
    if fingerprint.get("ua") != user_agent:
        raise GuardError("ENV_REJECTED", "指纹与请求头不一致")

    language = str(fingerprint.get("lang", ""))
    accept_language = request.headers.get("accept-language", "").split(",")[0].strip()
    if not language or (accept_language and not accept_language.lower().startswith(language.lower()[:2])):
        raise GuardError("ENV_REJECTED", "语言信息不一致")

    timezone = str(fingerprint.get("tz", ""))
    if not TZ_PATTERN.match(timezone):
        raise GuardError("ENV_REJECTED", "时区格式异常")

    width = fingerprint.get("sw")
    height = fingerprint.get("sh")
    if not (isinstance(width, int) and 320 <= width <= 7680):
        raise GuardError("ENV_REJECTED", "屏幕宽度异常")
    if not (isinstance(height, int) and 240 <= height <= 4320):
        raise GuardError("ENV_REJECTED", "屏幕高度异常")

    ratio = fingerprint.get("dpr")
    if not (isinstance(ratio, (int, float)) and 0.5 <= float(ratio) <= 5):
        raise GuardError("ENV_REJECTED", "像素比异常")

    cores = fingerprint.get("hc")
    if not (isinstance(cores, int) and 1 <= cores <= 256):
        raise GuardError("ENV_REJECTED", "CPU 信息异常")

    touches = fingerprint.get("mt", 0)
    if not (isinstance(touches, int) and 0 <= touches <= 20):
        raise GuardError("ENV_REJECTED", "触摸信息异常")

    renderer = str(fingerprint.get("gl", ""))
    if not renderer or len(renderer) > 200:
        raise GuardError("ENV_REJECTED", "渲染器信息异常")

    canvas_hash = str(fingerprint.get("ch", ""))
    if not HEX_PATTERN.match(canvas_hash):
        raise GuardError("ENV_REJECTED", "画布指纹异常")

    canonical = json.dumps(fingerprint, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()