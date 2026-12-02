"""测试用加密客户端：与前端 ``transport.js`` 实现同一套协议（v3）。

握手 → 按接口用途派生密钥 → 信封收发 → PoW 求解 → 轨迹链式摘要。
"""

from __future__ import annotations

import os
import time

from cryptography.hazmat.primitives.asymmetric import ec

from captcha import crypto

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

# 真实浏览器同源 fetch 会带的头，服务端据此做基础环境校验
BROWSER_HEADERS = {
    "Origin": "http://testserver",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
    "User-Agent": BROWSER_UA,
    "Accept-Language": "zh-CN,zh;q=0.9",
}

FINGERPRINT = {
    "ua": BROWSER_UA,
    "lang": "zh-CN",
    "tz": "Asia/Shanghai",
    "sw": 1920,
    "sh": 1080,
    "dpr": 1.0,
    "hc": 8,
    "mt": 0,
    "gl": "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0)",
    "ch": "0123456789abcdef01234567",
}


class SecureClient:
    """完成握手、加密请求与轨迹摘要的测试客户端。"""

    def __init__(self, test_client) -> None:
        self._client = test_client
        self.sid = ""
        self.seq = 0
        self.shared = b""
        self.pow = b""
        self._keys: dict[tuple[str, str], bytes] = {}

    def handshake(self) -> None:
        """执行一次握手并派生会话共享密钥。"""
        private = crypto.generate_keypair()
        nonce = crypto.b64e(os.urandom(16))
        response = self._client.post(
            "/api/captcha/handshake",
            json={
                "v": crypto.PROTOCOL_VERSION,
                "pub": crypto.b64e(crypto.export_public(private)),
                "ts": int(time.time()),
                "nonce": nonce,
            },
            headers=BROWSER_HEADERS,
        )
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["result"] == "ok"
        assert data["nonce"] == nonce

        server_public = crypto.load_public(crypto.b64d(data["pub"]))
        self.shared = private.exchange(ec.ECDH(), server_public)
        self.sid = data["sid"]
        self.pow = crypto.solve_pow(crypto.b64d(data["pow"]["seed"]), data["pow"]["bits"])
        self.seq = 0
        self._keys = {}

    def key(self, purpose: str, direction: str) -> bytes:
        """按接口用途取密钥（与前端一样按需派生并缓存）。"""
        cache_key = (purpose, direction)
        if cache_key not in self._keys:
            self._keys[cache_key] = crypto.derive_purpose_key(
                self.shared, self.sid, purpose, direction
            )
        return self._keys[cache_key]

    def envelope(self, payload: dict, purpose: str) -> dict:
        """构造下一个请求信封并推进序号。"""
        if not self.sid:
            self.handshake()
        self.seq += 1
        return self.seal_with_seq(payload, self.seq, purpose)

    def seal_with_seq(self, payload: dict, seq: int, purpose: str) -> dict:
        """用指定序号构造信封（用于序号跳变测试）。"""
        if not self.sid:
            self.handshake()
        return crypto.seal(
            self.key(purpose, "c2s"),
            purpose=purpose,
            direction="c2s",
            sid=self.sid,
            seq=seq,
            payload=payload,
        )

    def post(self, path: str, payload: dict, purpose: str) -> tuple[int, dict]:
        """发送加密请求并解密响应。"""
        envelope = self.envelope(payload, purpose)
        response = self._client.post(path, json=envelope, headers=BROWSER_HEADERS)
        data = response.json()
        if isinstance(data, dict) and data.get("v") == crypto.PROTOCOL_VERSION:
            data = crypto.open_envelope(
                self.key(purpose, "s2c"),
                data,
                purpose=purpose,
                direction="s2c",
                sid=self.sid,
                seq=self.seq,
                status=response.status_code,
            )
        return response.status_code, data

    def init(self, fingerprint: dict | None = None) -> tuple[int, dict]:
        """请求一道新题。"""
        # 每次出题消耗一份工作量证明，刷新也需要新一轮握手。
        self.handshake()
        return self.post(
            "/api/captcha/init",
            {"pow": crypto.b64e(self.pow), "fp": fingerprint or FINGERPRINT},
            "init",
        )

    def chain(self, lot: str, challenge_id: str, track: list[dict]) -> str:
        """按与服务端相同的顺序计算轨迹摘要。"""
        digest = crypto.chain_digest(
            crypto.derive_traj_key(self.shared, lot),
            sid=self.sid,
            challenge_id=challenge_id,
            lot=lot,
            samples=[(point["x"], point["y"], point["t"]) for point in track],
        )
        return crypto.b64e(digest)


def verify_payload(
    client: SecureClient,
    challenge: dict,
    points,
    x_end: float,
    *,
    trusted: bool = True,
    pre: dict | None = None,
    chain: str | None = None,
    token_value: str | None = None,
) -> dict:
    """组装 verify 请求的明文载荷。

    :param challenge: init 响应里的 ``challenge`` 对象。
    """
    track = [{"x": point.x, "y": point.y, "t": point.t} for point in points]
    return {
        "challenge_id": challenge["challenge_id"],
        "token": token_value if token_value is not None else challenge["token"],
        "track": track,
        "x_end": x_end,
        "chain": chain or client.chain(challenge["lot"], challenge["challenge_id"], track),
        "trusted": trusted,
        "pre": pre if pre is not None else {"pointer": "mouse", "moves": 6},
    }
