"""接口层测试：握手、分接口密钥、错误结构、完整性与频控。"""

from __future__ import annotations

import time

import pytest

from fastapi.testclient import TestClient

import app as app_module
from captcha import crypto, image, token
from helpers import bot_track, human_track
from secure_client import BROWSER_HEADERS, FINGERPRINT, SecureClient, verify_payload

SECRET = b"api-test-secret"


def _client(**store_options) -> tuple[TestClient, object, SecureClient]:
    challenge_store = app_module.store.ChallengeStore(**store_options)
    application = app_module.create_app(secret=SECRET, challenge_store=challenge_store)
    client = TestClient(application)
    return client, challenge_store, SecureClient(client)


def _challenge(challenge_store, data: dict):
    # 白盒读取：接口本身不暴露缺口坐标
    return challenge_store._challenges[data["challenge"]["challenge_id"]]  # noqa: SLF001


def test_plain_http_client_rejected() -> None:
    """缺少浏览器同源请求头时，即使信封结构合法也会被挡在最外层。"""
    client, _, _ = _client()
    response = client.post(
        "/api/captcha/init",
        json={"v": 3, "op": "init", "sid": "s_x", "seq": 1, "ts": int(time.time()),
              "iv": "A" * 16, "challenge_request": "AA"},
    )
    assert response.status_code == 400
    assert response.json()["result"] == "error"
    assert response.json()["failure"]["code"] == "ENV_REJECTED"


def test_init_returns_encrypted_challenge() -> None:
    _, _, secure = _client()
    status, data = secure.init()
    assert status == 200
    assert data["result"] == "ok"
    assert "failure" not in data

    challenge = data["challenge"]
    assert challenge["bg"].startswith("data:image/png;base64,")
    assert challenge["piece"].startswith("data:image/png;base64,")
    assert challenge["image_w"] == image.IMAGE_W
    assert challenge["piece_w"] == image.PIECE_W
    assert "answer" not in str(challenge)

    claim = token.verify(challenge["token"], SECRET)
    assert set(claim) == {"cid", "lot", "exp"}
    assert claim["lot"] == challenge["lot"]


def test_piece_is_aligned_with_gap_row() -> None:
    """滑块必须与缺口同高，否则用户无法判断水平对齐位置。"""
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = _challenge(challenge_store, data)
    assert challenge.piece_y == challenge.answer_y
    assert data["challenge"]["piece_y"] == challenge.answer_y


def test_wrong_position_returns_failure_structure() -> None:
    _, _, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    points = human_track(10, 600)

    status, body = secure.post(
        "/api/captcha/verify", verify_payload(secure, challenge, points, challenge["piece_x"]), "verify"
    )
    assert status == 400
    assert body["result"] == "fail"
    assert body["verified"] is False
    assert "ticket" not in body
    failure = body["failure"]
    assert failure["code"] == "ATTEMPT_REJECTED"
    assert failure["stage"] == "verification"
    assert failure["action"] == "new_challenge"


@pytest.mark.parametrize("show_score", [False, True])
def test_inconsistent_endpoint_rejected_without_answer_disclosure(monkeypatch, show_score) -> None:
    """核对协议精度下的轨迹终点，并检查两种调试配置的失败响应。"""
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", show_score)
    _, store, secure = _client()
    _, data = secure.init()
    challenge = _challenge(store, data)
    points = human_track(challenge.answer_x - challenge.piece_x)
    payload = verify_payload(secure, data["challenge"], points, challenge.answer_x + 1)
    status, body = secure.post("/api/captcha/verify", payload, "verify")

    assert status == 400
    assert body["failure"]["code"] == "ATTEMPT_REJECTED"
    if show_score:
        assert body["detail"]["reason_code"] == "POSITION_MISMATCH"
    assert body["verified"] is False
    assert ("detail" in body) == show_score
    assert not {"answer_x", "delta"}.intersection(body.get("detail", {}))


def test_challenge_is_single_use() -> None:
    _, _, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    points = human_track(10, 600)

    first = verify_payload(secure, challenge, points, challenge["piece_x"])
    secure.post("/api/captcha/verify", first, "verify")

    status, body = secure.post("/api/captcha/verify", first, "verify")
    assert status == 409
    assert body["failure"]["code"] == "CHALLENGE_CONSUMED"
    assert body["failure"]["stage"] == "challenge"


def test_human_track_passes_and_ticket_is_single_use(monkeypatch) -> None:
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", True)
    now = 1000.0
    _, challenge_store, secure = _client(clock=lambda: now)
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = human_track(stored.answer_x - stored.piece_x, 1100)

    # 模拟浏览器从按下到松手的实际耗时，避免测试等待墙钟。
    now += points[-1].t / 1000
    status, body = secure.post(
        "/api/captcha/verify",
        verify_payload(secure, challenge, points, stored.answer_x),
        "verify",
    )
    assert status == 200, body
    assert body["result"] == "ok"
    assert "failure" not in body
    assert body["verified"] is True
    assert set(body["ticket"]) == {"value", "expires_in", "scope"}
    assert body["ticket"]["scope"] == "demo.login"
    assert "answer_x" not in body["detail"]
    assert body["detail"]["score"] >= 80

    status, login = secure.post("/api/demo/login", {"ticket": body["ticket"]["value"]}, "login")
    assert status == 200
    assert login["result"] == "ok"
    assert login["grant"]["subject"] == "demo"

    status, reused = secure.post("/api/demo/login", {"ticket": body["ticket"]["value"]}, "login")
    assert status == 403
    assert reused["result"] == "fail"
    assert reused["failure"]["code"] == "INVALID_TICKET"
    assert reused["failure"]["stage"] == "credential"


def test_bot_track_rejected_even_with_correct_position(monkeypatch) -> None:
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", True)
    now = 1000.0
    _, challenge_store, secure = _client(clock=lambda: now)
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = bot_track(stored.answer_x - stored.piece_x)
    now += points[-1].t / 1000

    status, body = secure.post(
        "/api/captcha/verify",
        verify_payload(secure, challenge, points, stored.answer_x),
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "ATTEMPT_REJECTED"
    assert body["detail"]["reason_code"] == "BEHAVIOR_REJECTED"
    assert body["detail"]["score"] == 0


def test_untrusted_events_rejected(monkeypatch) -> None:
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", True)
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = human_track(stored.answer_x - stored.piece_x, 1100)

    status, body = secure.post(
        "/api/captcha/verify",
        verify_payload(secure, challenge, points, stored.answer_x, trusted=False),
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "ATTEMPT_REJECTED"
    assert body["detail"]["reason_code"] == "UNTRUSTED_EVENT"
    assert body["failure"]["stage"] == "verification"


def test_integrity_failure_rejected(monkeypatch) -> None:
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", True)
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = human_track(stored.answer_x - stored.piece_x, 1100)

    status, body = secure.post(
        "/api/captcha/verify",
        verify_payload(
            secure, challenge, points, stored.answer_x, chain=crypto.b64e(b"\x00" * 32)
        ),
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "ATTEMPT_REJECTED"
    assert body["detail"]["reason_code"] == "INTEGRITY_FAILED"
    assert body["failure"]["stage"] == "verification"


def test_tampered_track_breaks_integrity(monkeypatch) -> None:
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", True)
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = human_track(stored.answer_x - stored.piece_x, 1100)

    payload = verify_payload(secure, challenge, points, stored.answer_x)
    payload["track"][5]["t"] += 7

    status, body = secure.post("/api/captcha/verify", payload, "verify")
    assert status == 400
    assert body["failure"]["code"] == "ATTEMPT_REJECTED"
    assert body["detail"]["reason_code"] == "INTEGRITY_FAILED"


def test_verify_envelope_cannot_be_reused_for_other_purpose() -> None:
    """同一序号的信封换个接口用途提交，密钥与 AAD 都不匹配。"""
    client, _, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    points = human_track(50, 600)
    payload = verify_payload(secure, challenge, points, challenge["piece_x"])

    envelope = secure.envelope(payload, "verify")
    response = client.post("/api/demo/login", json=envelope, headers=BROWSER_HEADERS)
    # 即使最短的 verify 密文也超过登录接口的预算，在解密前即被拒绝。
    assert response.status_code == 413
    assert response.json()["failure"]["code"] == "REQUEST_TOO_LARGE"
    assert "verified" not in response.json()


def test_expired_token_rejected() -> None:
    _, _, secure = _client()
    signed = token.sign({"cid": "c_expired", "lot": "lot", "exp": int(time.time()) - 1}, SECRET)
    points = human_track(100)
    status, body = secure.post(
        "/api/captcha/verify",
        {
            "challenge_id": "c_expired",
            "token": signed,
            "track": [{"x": point.x, "y": point.y, "t": point.t} for point in points],
            "x_end": 100,
            "pre": {"pointer": "mouse", "moves": 0},
            "chain": crypto.b64e(b"\x00" * 32),
            "trusted": True,
        },
        "verify",
    )
    assert status == 410
    assert body["failure"]["code"] == "CHALLENGE_EXPIRED"


def test_tampered_token_rejected() -> None:
    _, _, secure = _client()
    signed = token.sign({"cid": "c_any", "lot": "lot", "exp": int(time.time()) + 60}, SECRET)
    points = human_track(100)
    status, body = secure.post(
        "/api/captcha/verify",
        {
            "challenge_id": "c_any",
            "token": signed[:-4] + "AAAA",
            "track": [{"x": point.x, "y": point.y, "t": point.t} for point in points],
            "x_end": 100,
            "pre": {"pointer": "mouse", "moves": 0},
            "chain": crypto.b64e(b"\x00" * 32),
            "trusted": True,
        },
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "INVALID_TOKEN"


def test_malformed_envelope_returns_uniform_error() -> None:
    """信封外层字段缺失时，也应返回 result/failure 结构，而不是框架默认 422。"""
    client, _, _ = _client()
    response = client.post("/api/captcha/init", json={})
    assert response.status_code == 422
    body = response.json()
    assert body["result"] == "error"
    assert body["failure"]["code"] == "INVALID_ENVELOPE"
    assert body["failure"]["stage"] == "transport"


def test_sequence_mismatch_rejected() -> None:
    client, _, secure = _client()
    secure.handshake()
    payload = {"pow": crypto.b64e(secure.pow), "fp": FINGERPRINT}
    response = client.post(
        "/api/captcha/init",
        json=secure.seal_with_seq(payload, 5, "init"),
        headers=BROWSER_HEADERS,
    )
    assert response.status_code == 409
    assert response.json()["result"] == "error"
    assert response.json()["failure"]["code"] == "SEQ_MISMATCH"


def test_invalid_pow_rejected() -> None:
    _, _, secure = _client()
    status, body = secure.post(
        "/api/captcha/init", {"pow": crypto.b64e(b"\x00\x00"), "fp": FINGERPRINT}, "init"
    )
    assert status == 400
    assert body["failure"]["code"] == "POW_INVALID"
    assert body["failure"]["stage"] == "challenge"


def test_fingerprint_mismatch_rejected() -> None:
    _, _, secure = _client()
    fingerprint = dict(FINGERPRINT)
    fingerprint["ua"] = "Mozilla/5.0 (X11; Linux) Firefox/128.0"
    status, body = secure.init(fingerprint=fingerprint)
    assert status == 400
    assert body["failure"]["code"] == "ENV_REJECTED"


def test_banned_ip_cannot_get_challenge() -> None:
    _, challenge_store, secure = _client()
    for _ in range(challenge_store.fail_hard_limit):
        challenge_store.record_failure("testclient")

    status, body = secure.init()
    assert status == 429
    assert body["failure"]["code"] == "TOO_MANY_ATTEMPTS"
    assert body["failure"]["stage"] == "rate_limit"
    assert body["failure"]["retry_after"] > 0


def test_oversized_track_rejected() -> None:
    _, _, secure = _client()
    status, body = secure.post(
        "/api/captcha/verify",
        {
            "challenge_id": "c_x",
            "token": "x",
            "track": [{"x": 1, "y": 0, "t": index} for index in range(2001)],
            "x_end": 1,
            "pre": {"pointer": "mouse", "moves": 0},
            "chain": crypto.b64e(b"\x00" * 32),
            "trusted": True,
        },
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "INVALID_PAYLOAD"


def test_pow_allows_one_issue_and_challenge_stays_with_issuer() -> None:
    """同一 IP 的不同会话各自拥有题目；重复取题不会得到第二份挑战。"""
    client, store, owner = _client()
    _, data = owner.init()
    challenge = data["challenge"]
    status, body = owner.post("/api/captcha/init", {"pow": crypto.b64e(owner.pow), "fp": FINGERPRINT}, "init")
    assert (status, body["failure"]["code"]) == (400, "POW_INVALID")
    assert len(store._challenges) == 1

    other = SecureClient(client)
    other.handshake()
    points = human_track(10, 600)
    status, body = other.post(
        "/api/captcha/verify", verify_payload(other, challenge, points, challenge["piece_x"]), "verify"
    )
    assert (status, body["failure"]["code"]) == (409, "CHALLENGE_CONSUMED")
    assert challenge["challenge_id"] in store._challenges


def test_foreign_session_cannot_consume_login_ticket() -> None:
    client, store, owner = _client()
    owner.handshake()
    ticket = store.issue_ticket(owner.sid)
    other = SecureClient(client)
    status, body = other.post("/api/demo/login", {"ticket": ticket}, "login")
    assert status == 403 and "grant" not in body
    assert owner.post("/api/demo/login", {"ticket": ticket}, "login")[0] == 200


def test_claimed_duration_cannot_exceed_server_observed_age(monkeypatch) -> None:
    """注入静止的单调时钟，确认服务端在签发票据前独立核对耗时。"""
    monkeypatch.setattr(app_module, "DEMO_SHOW_SCORE", True)
    _, store, owner = _client(clock=lambda: 1000.0)
    _, data = owner.init()
    record = _challenge(store, data)
    points = human_track(record.answer_x - record.piece_x)
    payload = verify_payload(owner, data["challenge"], points, record.answer_x)
    status, body = owner.post("/api/captcha/verify", payload, "verify")
    assert status == 400 and "ticket" not in body
    assert body["detail"]["reason_code"] == "DURATION_MISMATCH"


def test_outer_and_inner_contracts_reject_unexpected_fields() -> None:
    client, _, owner = _client()
    envelope = owner.envelope({"ticket": "t_unused"}, "login")
    for invalid in (dict(envelope, v=2), dict(envelope, ct="old"), dict(envelope, seq="1")):
        response = client.post("/api/demo/login", json=invalid, headers=BROWSER_HEADERS)
        assert response.status_code == 422 and response.json()["result"] == "error"
    response = client.post("/api/captcha/verify", json=envelope, headers=BROWSER_HEADERS)
    assert response.status_code == 422
    assert "decision" not in response.json()
    owner.handshake()
    status, body = owner.post("/api/demo/login", {"ticket": "t_unused", "grant": {}}, "login")
    assert status == 400 and body["failure"]["code"] == "INVALID_PAYLOAD" and "grant" not in body


def test_ingress_limits_streamed_and_malformed_requests_before_handshake() -> None:
    """无 Content-Length 的请求同样受到实际字节上限与来源频控保护。"""
    client, _, _ = _client(request_limit=2)
    path = "/api/captcha/handshake"
    response = client.post(path, content=iter([b" " * 700, b" " * 700]),
                           headers={**BROWSER_HEADERS, "Content-Type": "application/json"})
    assert response.status_code == 413
    assert response.json()["failure"]["code"] == "REQUEST_TOO_LARGE"
    assert client.post(path, json={}).status_code == 422
    limited = client.post(path, json={})
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) == limited.json()["failure"]["retry_after"]
    assert limited.json()["failure"]["action"] == "wait"


def test_published_contract_describes_all_three_encrypted_exchanges() -> None:
    """OpenAPI 分别列出各接口的必填收发字段，以及入口层的明文错误。"""
    client, _, _ = _client()
    schema = client.get("/openapi.json").json()
    models = schema["components"]["schemas"]
    for endpoint in crypto.ENDPOINTS.values():
        post = schema["paths"][endpoint.path]["post"]
        request = post["requestBody"]["content"]["application/json"]["schema"]["$ref"]
        reply = post["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
        assert endpoint.request in models[request.split("/")[-1]]["required"]
        assert endpoint.response in models[reply.split("/")[-1]]["required"]
        assert "413" in post["responses"]


def test_non_json_bytes_return_transport_contract() -> None:
    client, _, _ = _client()
    response = client.post("/api/captcha/handshake", content=b"\xff", headers={"Content-Type": "application/json"})
    assert response.status_code == 422 and response.json()["failure"]["code"] == "INVALID_ENVELOPE"
