"""接口层测试：握手、分接口密钥、错误结构、完整性与频控。"""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

import app as app_module
from captcha import crypto, image, token
from helpers import bot_track, human_track
from secure_client import BROWSER_HEADERS, FINGERPRINT, SecureClient, verify_payload

SECRET = b"api-test-secret"


def _client() -> tuple[TestClient, object, SecureClient]:
    challenge_store = app_module.store.ChallengeStore()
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
        json={"v": 2, "sid": "s_x", "seq": 1, "ts": int(time.time()), "iv": "AA", "ct": "AA"},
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
    assert failure["code"] == "POSITION_MISMATCH"
    assert failure["stage"] == "geometry"
    assert failure["retryable"] is True
    assert failure["remaining_attempts"] == 2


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


def test_human_track_passes_and_ticket_is_single_use() -> None:
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = human_track(stored.answer_x - stored.piece_x, 1100)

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


def test_bot_track_rejected_even_with_correct_position() -> None:
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = bot_track(stored.answer_x - stored.piece_x)

    status, body = secure.post(
        "/api/captcha/verify",
        verify_payload(secure, challenge, points, stored.answer_x),
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "BEHAVIOR_REJECTED"
    assert body["failure"]["stage"] == "behavior"
    assert body["detail"]["score"] == 0


def test_untrusted_events_rejected() -> None:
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
    assert body["failure"]["code"] == "UNTRUSTED_EVENT"
    assert body["failure"]["stage"] == "trust"


def test_integrity_failure_rejected() -> None:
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
    assert body["failure"]["code"] == "INTEGRITY_FAILED"
    assert body["failure"]["stage"] == "integrity"


def test_tampered_track_breaks_integrity() -> None:
    _, challenge_store, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    stored = _challenge(challenge_store, data)
    points = human_track(stored.answer_x - stored.piece_x, 1100)

    payload = verify_payload(secure, challenge, points, stored.answer_x)
    payload["track"][5]["t"] += 7

    status, body = secure.post("/api/captcha/verify", payload, "verify")
    assert status == 400
    assert body["failure"]["code"] == "INTEGRITY_FAILED"


def test_verify_envelope_cannot_be_reused_for_other_purpose() -> None:
    """同一序号的信封换个接口用途提交，密钥与 AAD 都不匹配。"""
    client, _, secure = _client()
    _, data = secure.init()
    challenge = data["challenge"]
    points = human_track(50, 600)
    payload = verify_payload(secure, challenge, points, challenge["piece_x"])

    envelope = secure.envelope(payload, "verify")
    response = client.post("/api/demo/login", json=envelope, headers=BROWSER_HEADERS)
    assert response.status_code == 400
    assert response.json()["failure"]["code"] == "ENVELOPE_INVALID"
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
            "duration": points[-1].t,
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
            "duration": points[-1].t,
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
            "duration": 2001,
            "chain": crypto.b64e(b"\x00" * 32),
            "trusted": True,
        },
        "verify",
    )
    assert status == 400
    assert body["failure"]["code"] == "INVALID_PAYLOAD"