"""滑块验证码 Demo 服务（协议 v3）。

协议流程：

1. ``POST /api/captcha/handshake``：P-256 ECDH 协商密钥，下发 PoW 种子（明文）；
2. ``POST /api/captcha/init``：加密信封，携带 PoW 结果与设备指纹，出题；
3. ``POST /api/captcha/verify``：加密信封，携带轨迹、链式摘要与交互信号；
4. ``POST /api/demo/login``：加密信封，凭一次性凭据放行。

三个业务接口各自使用独立的密钥、AAD 与填充粒度；响应按 ``result`` 区分
``ok`` / ``fail`` / ``error``，成功与失败的字段结构不同。
"""

from __future__ import annotations

import base64
import hmac
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.routing import APIRoute
from starlette.responses import Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from captcha import behavior, crypto, guards, image, protocol, session, store, token

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

POSITION_TOLERANCE = 4     # 缺口容差（原图像素）
TIMER_SLACK_MS = 100       # 浏览器隐私模式下 performance.now() 可能按 100ms 取整
DEMO_SHOW_SCORE = os.environ.get("DEMO_SHOW_SCORE", "0") == "1"
# 合成事件在生产环境应当拒绝；自动化 UI 测试可临时打开该开关
DEMO_ALLOW_UNTRUSTED = os.environ.get("DEMO_ALLOW_UNTRUSTED", "0") == "1"


def _client_ip(request: Request) -> str:
    """取客户端地址。

    演示环境直接使用 peer address；反向代理后必须改为读取可信的
    X-Forwarded-For，并校验代理白名单。
    """
    return request.client.host if request.client else "unknown"


def _no_store(payload: dict, status: int = 200, retry_after: int | None = None) -> JSONResponse:
    """返回禁止缓存的 JSON 响应。"""
    headers = {"Cache-Control": "no-store"}
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return JSONResponse(payload, status_code=status, headers=headers)


def _data_url(png: bytes) -> str:
    """把 PNG 字节包装成 data URL。"""
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def _failure_body(
    code: str, message: str, *, purpose: str | None = None,
    retry_after: int | None = None, detail: dict | None = None,
) -> dict:
    """按错误码构造允许公开的字段。等待时间来自频控窗口，诊断仅用于本地校验。"""
    allowed = protocol.SPEC["business_errors"][purpose] if purpose else protocol.SPEC["transport_errors"]
    if code not in allowed and not (purpose is None and code == "TOO_MANY_HANDSHAKE"):
        raise ValueError("错误码与响应通道不匹配")
    _, stage, action = protocol.ERRORS[code]
    failure = {"code": code, "message": message, "stage": stage, "action": action}
    if action == "wait":
        if retry_after is None or retry_after <= 0:
            raise ValueError("限流响应必须包含有效等待时间")
        failure["retry_after"] = retry_after
    body = {"result": "fail" if purpose else "error", "failure": failure}
    if purpose == "verify":
        body["verified"] = False
        if DEMO_SHOW_SCORE and detail is not None:
            body["detail"] = protocol.Diagnostics.model_validate(detail).model_dump(exclude_none=True)
    return body


def _plain_failure(code: str, message: str, retry_after: int | None = None) -> JSONResponse:
    """按错误码返回明文传输错误；限流时同时设置标准 Retry-After 头。"""
    body = _failure_body(code, message, retry_after=retry_after)
    return _no_store(body, protocol.ERRORS[code][0], retry_after)


def create_app(
    *,
    secret: bytes | None = None,
    challenge_store: store.ChallengeStore | None = None,
    session_store: session.SessionStore | None = None,
) -> FastAPI:
    """创建应用实例。

    :param secret: token 签名私钥；未提供时读取 ``CAPTCHA_SECRET``，再退回随机值。
    :param challenge_store: 挑战存储；默认新建进程内实例。
    :param session_store: 会话存储；默认新建进程内实例（每次握手协商独立密钥）。
    """
    app_secret = secret or os.environ.get("CAPTCHA_SECRET", "").encode() or secrets.token_bytes(32)
    store_instance = challenge_store or store.ChallengeStore()
    session_instance = session_store or session.SessionStore()

    application = FastAPI(title="滑块验证码 Demo", docs_url=None, redoc_url=None)

    # 密文上限外预留 1 KiB 给 JSON 头部。对分块上传同样在解析 JSON 前执行上限。
    body_limits = {
        "/api/captcha/handshake": 1024,
        **{endpoint.path: 1024 + endpoint.max_request for endpoint in crypto.ENDPOINTS.values()},
    }

    class CaptchaRoute(APIRoute):
        """在 API 读取请求体前限制来源频率和实际接收字节数。"""

        def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
            """返回当前路由的请求处理函数；超额时直接返回 413 或 429。"""
            handler = super().get_route_handler()
            limit = body_limits.get(self.path)
            if limit is None:
                return handler

            async def limited(request: Request) -> Response:
                wait = store_instance.request_wait(_client_ip(request))
                if wait:
                    return _plain_failure("TOO_MANY_REQUESTS", "请求过于频繁", wait)
                length = request.headers.get("content-length")
                if length and (not length.isascii() or not length.isdecimal() or len(length) > 10 or int(length) > limit):
                    return _plain_failure("REQUEST_TOO_LARGE", "请求体过大")
                received = 0

                async def receive():
                    nonlocal received
                    message = await request.receive()
                    received += len(message.get("body", b""))
                    if received > limit:
                        raise HTTPException(413)
                    return message

                return await handler(Request(request.scope, receive))

            return limited

    application.router.route_class = CaptchaRoute

    @application.exception_handler(413)
    async def oversized(request: Request, exc: Exception) -> JSONResponse:
        """将实际读取超限转换为统一的传输错误。"""
        return _plain_failure("REQUEST_TOO_LARGE", "请求体过大")

    @application.exception_handler(RequestValidationError)
    @application.exception_handler(400)
    async def validation_failure(request: Request, exc: Exception) -> JSONResponse:
        """信封外层结构不合法时，也返回统一的失败结构，而不是框架默认的 422 列表。"""
        return _plain_failure("INVALID_ENVELOPE", "请求格式或协议版本错误")

    def open_request(
        envelope: protocol.Envelope, request: Request, purpose: str
    ) -> tuple[session.Session, dict]:
        """统一处理来源校验、会话查找与信封解密（按接口用途取密钥）。"""
        guards.check_headers(request)
        return session_instance.open_envelope(
            envelope.model_dump(), _client_ip(request), purpose=purpose
        )

    def sealed(
        sess: session.Session, seq: int, purpose: str, payload: dict, status: int = 200
    ) -> JSONResponse:
        """把业务结果封装成服务端信封（密钥与 AAD 按接口用途区分）。"""
        if status == 200:
            payload = protocol.SUCCESS[purpose].model_validate(payload).model_dump(exclude_none=True)
        wire = session_instance.seal_response(sess, seq, payload, purpose=purpose, status=status)
        return _no_store(wire, status, payload.get("failure", {}).get("retry_after"))

    def sealed_failure(
        sess: session.Session, seq: int, purpose: str, code: str, message: str,
        *, retry_after: int | None = None, detail: dict | None = None,
    ) -> JSONResponse:
        """返回认证的业务拒绝，错误码同时确定 HTTP 状态及客户端动作。"""
        body = _failure_body(code, message, purpose=purpose, retry_after=retry_after, detail=detail)
        return sealed(sess, seq, purpose, body, protocol.ERRORS[code][0])

    @application.exception_handler(guards.GuardError)
    async def bad_source(request: Request, exc: guards.GuardError) -> JSONResponse:
        """来源检查发生在解密前，统一返回明文错误。"""
        return _plain_failure(exc.code, exc.message)

    @application.exception_handler(session.SessionError)
    async def bad_session(request: Request, exc: session.SessionError) -> JSONResponse:
        """会话不可用时返回传输错误，不给出业务判定。"""
        return _plain_failure(exc.code, exc.message, exc.retry_after)

    @application.post("/api/captcha/handshake", response_model=protocol.HandshakeReply,
                      responses=protocol.error_responses("handshake", protocol.HandshakeReply))
    def handshake(body: protocol.HandshakeRequest, request: Request) -> JSONResponse:
        """协商会话密钥并下发工作量证明种子。"""
        try:
            guards.check_headers(request)
            if abs(int(time.time()) - body.ts) > crypto.MAX_CLOCK_SKEW:
                raise guards.GuardError("ENV_REJECTED", "时间戳超出允许范围")
            peer_public = crypto.b64d(body.pub)
            if len(crypto.b64d(body.nonce)) != 16:
                raise guards.GuardError("ENV_REJECTED", "握手随机数长度错误")
        except (guards.GuardError, crypto.CryptoError) as exc:
            message = exc.message if isinstance(exc, guards.GuardError) else "握手参数编码错误"
            return _plain_failure("ENV_REJECTED", message)

        try:
            sess = session_instance.create(_client_ip(request), peer_public)
        except crypto.CryptoError:
            return _plain_failure("ENV_REJECTED", "公钥无效")

        reply = protocol.HandshakeReply.model_validate(
            {
                "result": "ok",
                "v": crypto.PROTOCOL_VERSION,
                "sid": sess.sid,
                "nonce": body.nonce,
                "pub": crypto.b64e(sess.server_public),
                "pow": {"seed": crypto.b64e(sess.pow_seed), "bits": sess.pow_bits},
                "ts": int(time.time()),
                "ttl": session_instance.ttl,
            }
        )
        return _no_store(reply.model_dump())

    @application.post(crypto.ENDPOINTS["init"].path, response_model=protocol.InitReply,
                      responses=protocol.error_responses("init", protocol.InitReply))
    def init_captcha(envelope: protocol.InitEnvelope, request: Request) -> JSONResponse:
        """下发一次新挑战（加密响应，成功时 challenge 字段存在）。"""
        purpose = "init"
        sess, payload = open_request(envelope, request, purpose)

        try:
            init_payload = protocol.InitPayload.model_validate(payload)
        except ValidationError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_PAYLOAD", "请求内容无效")

        try:
            pow_nonce = crypto.b64d(init_payload.pow)
        except crypto.CryptoError:
            return sealed_failure(sess, envelope.seq, purpose, "POW_INVALID", "工作量证明无效")
        if not session_instance.consume_pow(sess, pow_nonce):
            return sealed_failure(sess, envelope.seq, purpose, "POW_INVALID", "工作量证明无效")

        try:
            guards.check_fingerprint(init_payload.fp, request)
        except guards.GuardError as exc:
            return sealed_failure(sess, envelope.seq, purpose, exc.code, exc.message)

        ip = _client_ip(request)
        allowed, retry_after = store_instance.allow_init(ip)
        if not allowed:
            return sealed_failure(
                sess, envelope.seq, purpose,
                "TOO_MANY_ATTEMPTS", "请求过于频繁，请稍后再试",
                retry_after=retry_after,
            )

        challenge_image = image.render_challenge()
        ttl = session_instance.expires_in(sess, store_instance.challenge_ttl)
        if not ttl:
            raise session.SessionError("SESSION_INVALID", "会话已过期")
        lot = secrets.token_urlsafe(12)
        challenge = store_instance.create(
            sid=sess.sid,
            answer_x=challenge_image.answer_x,
            answer_y=challenge_image.answer_y,
            piece_x=challenge_image.piece_x,
            piece_y=challenge_image.piece_y,
            piece_w=challenge_image.piece_w,
            piece_h=challenge_image.piece_h,
            lot=lot,
        )
        expires_at = int(time.time()) + ttl
        signed = token.sign(
            {"cid": challenge.challenge_id, "lot": lot, "exp": expires_at},
            app_secret,
        )

        return sealed(
            sess,
            envelope.seq,
            purpose,
            {
                "result": "ok",
                "challenge": {
                    "challenge_id": challenge.challenge_id,
                    "token": signed,
                    "lot": lot,
                    "bg": _data_url(challenge_image.bg_png),
                    "piece": _data_url(challenge_image.piece_png),
                    "image_w": challenge_image.image_w,
                    "image_h": challenge_image.image_h,
                    "piece_w": challenge_image.piece_w,
                    "piece_h": challenge_image.piece_h,
                    "piece_x": challenge_image.piece_x,
                    "piece_y": challenge_image.piece_y,
                    "max_offset": challenge_image.max_offset,
                    "expires_in": ttl,
                },
            },
        )

    @application.post(crypto.ENDPOINTS["verify"].path, response_model=protocol.VerifyReply,
                      responses=protocol.error_responses("verify", protocol.VerifyReply))
    def verify_captcha(envelope: protocol.VerifyEnvelope, request: Request) -> JSONResponse:
        """校验拖动结果（成功返回 ticket，失败返回 failure）。"""
        purpose = "verify"
        sess, payload = open_request(envelope, request, purpose)

        try:
            verify_payload = protocol.VerifyPayload.model_validate(payload)
        except ValidationError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_PAYLOAD", "请求内容无效")

        try:
            claim = token.verify(verify_payload.token, app_secret)
        except token.ExpiredToken:
            return sealed_failure(
                sess, envelope.seq, purpose, "CHALLENGE_EXPIRED", "验证已超时，请重新获取"
            )
        except token.TokenError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_TOKEN", "验证参数无效")

        if claim.get("cid") != verify_payload.challenge_id:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_TOKEN", "验证参数无效")

        ip = _client_ip(request)
        wait = store_instance.failure_wait(ip)
        if wait:
            return sealed_failure(sess, envelope.seq, purpose, "TOO_MANY_ATTEMPTS", "请稍后重新取题", retry_after=wait)

        # 只有取题会话能在锁内消费挑战，其他会话提交不会作废原用户的题目。
        challenge = store_instance.take(verify_payload.challenge_id, sess.sid)
        if challenge is None:
            return sealed_failure(
                sess, envelope.seq, purpose, "CHALLENGE_CONSUMED", "题目已失效，请重新获取"
            )

        detail: dict = {
            "x_end": round(verify_payload.x_end, 1),
            "points": len(verify_payload.track),
        }

        def reject(reason: str) -> JSONResponse:
            """记录本次判定；公开响应给出统一拒绝，仅教学模式包含内部原因。"""
            store_instance.record_failure(ip)
            detail["reason_code"] = reason
            return sealed_failure(sess, envelope.seq, purpose, "ATTEMPT_REJECTED", "验证未通过，请重新尝试", detail=detail)

        # 浏览器上报的可信事件标记仅作为辅助信号。
        if not verify_payload.trusted and not DEMO_ALLOW_UNTRUSTED:
            return reject("UNTRUSTED_EVENT")

        if claim.get("lot") != challenge.lot:
            return reject("INVALID_TOKEN")

        # 链式摘要：轨迹必须与当前会话、挑战和 lot 绑定，且顺序完整
        samples = [(point.x, point.y, point.t) for point in verify_payload.track]
        expected = crypto.chain_digest(
            crypto.derive_traj_key(sess.shared, challenge.lot),
            sid=sess.sid,
            challenge_id=challenge.challenge_id,
            lot=challenge.lot,
            samples=samples,
        )
        try:
            provided = crypto.b64d(verify_payload.chain)
        except crypto.CryptoError:
            provided = b""
        if not hmac.compare_digest(expected, provided):
            return reject("INTEGRITY_FAILED")

        track = verify_payload.track
        # 浏览器从零位移开始记录，同毫秒可有多个事件；评分与几何校验须使用同一时序。
        if not track or track[0].x != 0 or track[0].t != 0 or any(
            later.t < earlier.t for earlier, later in zip(track, track[1:])
        ):
            return reject("BEHAVIOR_REJECTED")

        # x_end 是原图绝对坐标，轨迹 x 是相对拼图起点的位移，两者按协议精度核对。
        end_x = challenge.piece_x + track[-1].x
        if (
            crypto.quantize(end_x) != crypto.quantize(verify_payload.x_end)
            or abs(end_x - challenge.answer_x) > POSITION_TOLERANCE
        ):
            return reject("POSITION_MISMATCH")

        # 浏览器从按下才计时，声称的耗时应落在服务端独立观测的出题至提交窗口内。
        if track[-1].t > store_instance.age_ms(challenge) + TIMER_SLACK_MS:
            return reject("DURATION_MISMATCH")
        result = behavior.evaluate(
            [behavior.TrackPoint(point.x, point.y, point.t) for point in verify_payload.track],
            verify_payload.pre.model_dump(),
        )
        detail.update(score=result.score, reasons=list(result.reasons), metrics=result.metrics)
        if not result.passed:
            return reject("BEHAVIOR_REJECTED")

        ttl = session_instance.expires_in(sess, store_instance.ticket_ttl)
        if not ttl:
            raise session.SessionError("SESSION_INVALID", "会话已过期")
        ticket = store_instance.issue_ticket(sess.sid)
        store_instance.soften_failures(ip)
        body: dict = {
            "result": "ok",
            "verified": True,
            "ticket": {"value": ticket, "expires_in": ttl, "scope": "demo.login"},
        }
        if DEMO_SHOW_SCORE:
            body["detail"] = detail
        return sealed(sess, envelope.seq, purpose, body)

    @application.post(crypto.ENDPOINTS["login"].path, response_model=protocol.LoginReply,
                      responses=protocol.error_responses("login", protocol.LoginReply))
    def demo_login(envelope: protocol.LoginEnvelope, request: Request) -> JSONResponse:
        """演示业务接口：凭一次性凭据放行。"""
        purpose = "login"
        sess, payload = open_request(envelope, request, purpose)

        try:
            login_payload = protocol.LoginPayload.model_validate(payload)
        except ValidationError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_PAYLOAD", "请求内容无效")

        if not store_instance.use_ticket(login_payload.ticket, sess.sid):
            return sealed_failure(
                sess, envelope.seq, purpose, "INVALID_TICKET", "验证凭据无效或已被使用"
            )
        return sealed(
            sess,
            envelope.seq,
            purpose,
            {
                "result": "ok",
                "grant": {"subject": "demo", "message": "验证通过，登录成功（演示）"},
            },
        )

    @application.get("/")
    def index() -> FileResponse:
        """返回演示页面。"""
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-store"})

    application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return application


app = create_app()
