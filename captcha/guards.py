"""校验同源请求特征与环境字段。UA 和语言与请求头核对，其余字段检查格式和范围。"""

from __future__ import annotations

import re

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
    if site != "same-origin":
        raise GuardError("ENV_REJECTED", "请求来源不符合浏览器特征")
    if mode not in ("cors", "same-origin"):
        raise GuardError("ENV_REJECTED", "请求模式不符合浏览器特征")
    if dest != "empty":
        raise GuardError("ENV_REJECTED", "请求目标不符合浏览器特征")
    if origin.lower() != f"{request.url.scheme}://{request.url.netloc}".lower():
        raise GuardError("ENV_REJECTED", "请求来源与站点不匹配")
    if not user_agent or any(token in user_agent.lower() for token in UA_BLOCKLIST):
        raise GuardError("ENV_REJECTED", "客户端标识被拒绝")
    if not language:
        raise GuardError("ENV_REJECTED", "缺少语言信息")


def check_fingerprint(fingerprint: dict, request) -> None:
    """校验 fingerprint 的协议字段及与 request 的一致性，通过时返回 None。

    :raises GuardError: 字段缺失、取值越界或与请求头不一致。
    """
    if not isinstance(fingerprint, dict) or set(fingerprint) != {
        "ua", "lang", "tz", "sw", "sh", "dpr", "hc", "mt", "gl", "ch",
    }:
        raise GuardError("ENV_REJECTED", "设备指纹格式错误")

    if any(not isinstance(fingerprint[key], str) for key in ("ua", "lang", "tz", "gl", "ch")):
        raise GuardError("ENV_REJECTED", "环境字段类型错误")
    user_agent = request.headers.get("user-agent", "")
    if fingerprint.get("ua") != user_agent:
        raise GuardError("ENV_REJECTED", "指纹与请求头不一致")

    language = fingerprint["lang"].lower().split("-")[0]
    accept_language = request.headers.get("accept-language", "").split(",")[0].strip()
    if not language or language != accept_language.lower().split(";")[0].split("-")[0]:
        raise GuardError("ENV_REJECTED", "语言信息不一致")

    if not TZ_PATTERN.fullmatch(fingerprint["tz"]):
        raise GuardError("ENV_REJECTED", "时区格式异常")

    width = fingerprint.get("sw")
    height = fingerprint.get("sh")
    if not (type(width) is int and 320 <= width <= 7680):
        raise GuardError("ENV_REJECTED", "屏幕宽度异常")
    if not (type(height) is int and 240 <= height <= 4320):
        raise GuardError("ENV_REJECTED", "屏幕高度异常")

    ratio = fingerprint.get("dpr")
    if not (type(ratio) in (int, float) and 0.5 <= ratio <= 5):
        raise GuardError("ENV_REJECTED", "像素比异常")

    cores = fingerprint.get("hc")
    if not (type(cores) is int and 1 <= cores <= 256):
        raise GuardError("ENV_REJECTED", "CPU 信息异常")

    touches = fingerprint.get("mt", 0)
    if not (type(touches) is int and 0 <= touches <= 20):
        raise GuardError("ENV_REJECTED", "触摸信息异常")

    renderer = fingerprint["gl"]
    if not renderer or len(renderer) > 200:
        raise GuardError("ENV_REJECTED", "渲染器信息异常")

    if not HEX_PATTERN.fullmatch(fingerprint["ch"]):
        raise GuardError("ENV_REJECTED", "画布指纹异常")
