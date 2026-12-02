"""请求环境与设备指纹校验的单元测试。"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from captcha import guards


class FakeRequest:
    """只提供 guards 需要的 headers 与 url.netloc。"""

    def __init__(self, headers: dict | None = None, netloc: str = "testserver") -> None:
        self.headers = headers or {}
        self.url = SimpleNamespace(scheme="http", netloc=netloc)


BASE_HEADERS = {
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    "origin": "http://testserver",
    "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/126.0.0.0",
    "accept-language": "zh-CN,zh;q=0.9",
}

BASE_FINGERPRINT = {
    "ua": "Mozilla/5.0 (Windows NT 10.0) Chrome/126.0.0.0",
    "lang": "zh-CN",
    "tz": "Asia/Shanghai",
    "sw": 1920,
    "sh": 1080,
    "dpr": 1.0,
    "hc": 8,
    "mt": 0,
    "gl": "ANGLE (Intel, Intel(R) UHD Graphics)",
    "ch": "0123456789abcdef01234567",
}


def test_browser_headers_accepted() -> None:
    guards.check_headers(FakeRequest(BASE_HEADERS))


@pytest.mark.parametrize(
    "field,value",
    [
        ("sec-fetch-site", ""),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
        ("origin", "http://other.test"),
        ("origin", "https://testserver"),
        ("user-agent", "python-requests/2.31"),
        ("accept-language", ""),
    ],
)
def test_incomplete_browser_headers_rejected(field: str, value: str) -> None:
    headers = dict(BASE_HEADERS)
    headers[field] = value
    with pytest.raises(guards.GuardError):
        guards.check_headers(FakeRequest(headers))


def test_complete_fingerprint_accepted_independently_of_key_order() -> None:
    """环境数据仅用于本次出题检查，无需存储设备标识。"""
    guards.check_fingerprint(dict(reversed(BASE_FINGERPRINT.items())), FakeRequest(BASE_HEADERS))


@pytest.mark.parametrize(
    "field,value",
    [
        ("ua", "another-agent"),
        ("lang", "en-US"),
        ("tz", "not a timezone"),
        ("sw", 100),
        ("sh", 9000),
        ("dpr", 9),
        ("hc", 0),
        ("mt", -1),
        ("gl", ""),
        ("ch", "zz"),
    ],
)
def test_invalid_fingerprint_fields_rejected(field: str, value) -> None:
    fingerprint = dict(BASE_FINGERPRINT)
    fingerprint[field] = value
    with pytest.raises(guards.GuardError):
        guards.check_fingerprint(fingerprint, FakeRequest(BASE_HEADERS))
