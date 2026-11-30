"""滑块验证码 Demo 服务（协议 v2）。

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
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from captcha import behavior, crypto, guards, image, session, store, token

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

CHALLENGE_TTL = 120        # 挑战有效期（秒）
TICKET_TTL = 300           # 通过后凭据有效期（秒）
POSITION_TOLERANCE = 4     # 缺口容差（原图像素）
MAX_TRACK_POINTS = 2000
DEMO_SHOW_SCORE = os.environ.get("DEMO_SHOW_SCORE", "1") == "1"
# 合成事件在生产环境应当拒绝；自动化 UI 测试可临时打开该开关
DEMO_ALLOW_UNTRUSTED = os.environ.get("DEMO_ALLOW_UNTRUSTED", "0") == "1"

# 失败码所属阶段：便于客户端按阶段做不同处理（重试 / 重新取题 / 等待）
STAGES = {
    "ENV_REJECTED": "transport",
    "SESSION_INVALID": "transport",
    "SEQ_MISMATCH": "transport",
    "ENVELOPE_INVALID": "transport",
    "INVALID_ENVELOPE": "transport",
    "TOO_MANY_HANDSHAKE": "rate_limit",
    "TOO_MANY_ATTEMPTS": "rate_limit",
    "INVALID_PAYLOAD": "payload",
    "POW_INVALID": "challenge",
    "INVALID_TOKEN": "challenge",
    "CHALLENGE_EXPIRED": "challenge",
    "CHALLENGE_CONSUMED": "challenge",
    "INTEGRITY_FAILED": "integrity",
    "UNTRUSTED_EVENT": "trust",
    "POSITION_MISMATCH": "geometry",
    "BEHAVIOR_REJECTED": "behavior",
    "INVALID_TICKET": "credential",
}

# 同一会话下重试是否有意义：传输层与行为层可以重试，凭据类不行
RETRYABLE = {
    "ENV_REJECTED": False,
    "SESSION_INVALID": True,
    "SEQ_MISMATCH": True,
    "ENVELOPE_INVALID": True,
    "INVALID_ENVELOPE": False,
    "TOO_MANY_HANDSHAKE": False,
    "TOO_MANY_ATTEMPTS": True,
    "INVALID_PAYLOAD": False,
    "POW_INVALID": False,
    "INVALID_TOKEN": False,
    "CHALLENGE_EXPIRED": False,
    "CHALLENGE_CONSUMED": False,
    "INTEGRITY_FAILED": True,
    "UNTRUSTED_EVENT": True,
    "POSITION_MISMATCH": True,
    "BEHAVIOR_REJECTED": True,
    "INVALID_TICKET": False,
}


class HandshakeRequest(BaseModel):
    """握手请求：客户端临时公钥与时间戳。"""

    v: int = 2
    pub: str = Field(max_length=128)
    ts: int
    nonce: str = Field(max_length=64)


class Envelope(BaseModel):
    """加密信封的外层结构。"""

    model_config = ConfigDict(extra="forbid")

    v: int
    op: str = Field(default="", max_length=16)  # 旧 v2 请求可以省略用途
    sid: str = Field(max_length=64)
    seq: int
    ts: int
    iv: str = Field(max_length=64)
    ct: str = Field(max_length=200_000)


class InitPayload(BaseModel):
    """init 信封内的明文结构。"""

    pow: str = Field(max_length=64)
    fp: dict


class VerifyTrackPoint(BaseModel):
    """一次指针采样点。"""

    x: float
    y: float
    t: int


class VerifyPayload(BaseModel):
    """verify 信封内的明文结构。"""

    challenge_id: str = Field(max_length=64)
    token: str = Field(max_length=2048)
    track: list[VerifyTrackPoint] = Field(max_length=MAX_TRACK_POINTS)
    x_end: float
    duration: int = 0
    chain: str = Field(max_length=64)
    trusted: bool = False
    pre: dict | None = None


class LoginPayload(BaseModel):
    """演示登录信封内的明文结构。"""

    ticket: str = Field(max_length=128)


def _client_ip(request: Request) -> str:
    """取客户端地址。

    演示环境直接使用 peer address；反向代理后必须改为读取可信的
    X-Forwarded-For，并校验代理白名单。
    """
    return request.client.host if request.client else "unknown"


def _no_store(payload: dict, status: int = 200) -> JSONResponse:
    """返回禁止缓存的 JSON 响应。"""
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


def _data_url(png: bytes) -> str:
    """把 PNG 字节包装成 data URL。"""
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def _failure_body(
    code: str,
    message: str,
    *,
    transport: bool = False,
    remaining: int | None = None,
    retry_after: int | None = None,
    detail: dict | None = None,
) -> dict:
    """构造统一的失败结构。

    ``result`` 取 ``fail``（业务拒绝）或 ``error``（传输层无法建立/解密）；
    具体原因集中在 ``failure``，成功响应不会出现这个字段。
    """
    failure: dict = {
        "code": code,
        "message": message,
        "stage": STAGES.get(code, "unknown"),
        "retryable": RETRYABLE.get(code, False),
    }
    if remaining is not None:
        failure["remaining_attempts"] = remaining
    if retry_after is not None:
        failure["retry_after"] = retry_after

    body: dict = {"result": "error" if transport else "fail", "failure": failure}
    if detail is not None and DEMO_SHOW_SCORE:
        body["detail"] = detail
    return body


def create_app(
    *,
    secret: bytes | None = None,
    challenge_store: store.ChallengeStore | None = None,
    session_store: session.SessionStore | None = None,
) -> FastAPI:
    """创建应用实例。

    :param secret: token 签名私钥；未提供时读取 ``CAPTCHA_SECRET``，再退回随机值。
    :param challenge_store: 挑战存储；默认新建进程内实例。
    :param session_store: 会话存储；默认新建进程内实例（内含服务端 ECDH 密钥）。
    """
    app_secret = secret or os.environ.get("CAPTCHA_SECRET", "").encode() or secrets.token_bytes(32)
    store_instance = challenge_store or store.ChallengeStore()
    session_instance = session_store or session.SessionStore()

    application = FastAPI(title="滑块验证码 Demo", docs_url=None, redoc_url=None)

    @application.exception_handler(RequestValidationError)
    async def validation_failure(request: Request, exc: RequestValidationError) -> JSONResponse:
        """信封外层结构不合法时，也返回统一的失败结构，而不是框架默认的 422 列表。"""
        return _no_store(_failure_body("INVALID_ENVELOPE", "请求格式错误", transport=True), 422)

    def open_request(
        envelope: Envelope, request: Request, purpose: str
    ) -> tuple[session.Session, dict]:
        """统一处理来源校验、会话查找与信封解密（按接口用途取密钥）。"""
        guards.check_headers(request)
        return session_instance.open_envelope(
            envelope.model_dump(exclude_unset=True), _client_ip(request), purpose=purpose
        )

    def sealed(
        sess: session.Session, seq: int, purpose: str, payload: dict, status: int = 200
    ) -> JSONResponse:
        """把业务结果封装成服务端信封（密钥与 AAD 按接口用途区分）。"""
        return _no_store(session_instance.seal_response(sess, seq, payload, purpose=purpose), status)

    def sealed_failure(
        sess: session.Session,
        seq: int,
        purpose: str,
        code: str,
        message: str,
        status: int = 400,
        *,
        remaining: int | None = None,
        retry_after: int | None = None,
        detail: dict | None = None,
    ) -> JSONResponse:
        """封装业务失败；失败结构在 ``failure`` 字段里，成功时不存在。"""
        body = _failure_body(
            code,
            message,
            remaining=remaining,
            retry_after=retry_after,
            detail=detail,
        )
        if purpose == "verify":
            body["verified"] = False
        return sealed(sess, seq, purpose, body, status)

    def plain_failure(code: str, message: str, status: int) -> JSONResponse:
        """会话层失败时无法加密，返回明文错误结构。"""
        return _no_store(_failure_body(code, message, transport=True), status)

    def session_failure(exc: session.SessionError) -> JSONResponse:
        """把会话错误映射为明文响应，客户端据此决定是否重新握手。"""
        status = 409 if exc.code == "SEQ_MISMATCH" else 401 if exc.code == "SESSION_INVALID" else 400
        return plain_failure(exc.code, exc.message, status)

    @application.post("/api/captcha/handshake")
    def handshake(body: HandshakeRequest, request: Request) -> JSONResponse:
        """协商会话密钥并下发工作量证明种子。"""
        try:
            guards.check_headers(request)
            if body.v != crypto.PROTOCOL_VERSION:
                raise guards.GuardError("ENV_REJECTED", "协议版本不支持")
            if abs(int(time.time()) - body.ts) > crypto.MAX_CLOCK_SKEW:
                raise guards.GuardError("ENV_REJECTED", "时间戳超出允许范围")
            peer_public = crypto.b64d(body.pub)
            if len(crypto.b64d(body.nonce)) < 8:
                raise guards.GuardError("ENV_REJECTED", "握手随机数过短")
        except (guards.GuardError, crypto.CryptoError) as exc:
            message = exc.message if isinstance(exc, guards.GuardError) else "公钥编码错误"
            return plain_failure("ENV_REJECTED", message, 400)

        try:
            sess = session_instance.create(_client_ip(request), peer_public)
        except session.SessionError as exc:
            status = 429 if exc.code == "TOO_MANY_HANDSHAKE" else 400
            return plain_failure(exc.code, exc.message, status)
        except crypto.CryptoError:
            return plain_failure("ENV_REJECTED", "公钥无效", 400)

        return _no_store(
            {
                "result": "ok",
                "v": crypto.PROTOCOL_VERSION,
                "sid": sess.sid,
                "pub": crypto.b64e(session_instance.server_public),
                "pow": {"seed": crypto.b64e(sess.pow_seed), "bits": sess.pow_bits},
                "ts": int(time.time()),
                "ttl": session_instance.ttl,
            }
        )

    @application.post("/api/captcha/init")
    def init_captcha(envelope: Envelope, request: Request) -> JSONResponse:
        """下发一次新挑战（加密响应，成功时 challenge 字段存在）。"""
        purpose = "init"
        try:
            sess, payload = open_request(envelope, request, purpose)
        except guards.GuardError as exc:
            return plain_failure(exc.code, exc.message, 400)
        except session.SessionError as exc:
            return session_failure(exc)

        try:
            init_payload = InitPayload.model_validate(payload)
        except ValidationError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_PAYLOAD", "请求内容无效")

        try:
            pow_nonce = crypto.b64d(init_payload.pow)
        except crypto.CryptoError:
            return sealed_failure(sess, envelope.seq, purpose, "POW_INVALID", "工作量证明无效")
        if not session_instance.check_pow(sess, pow_nonce):
            return sealed_failure(sess, envelope.seq, purpose, "POW_INVALID", "工作量证明无效")

        try:
            fingerprint_hash = guards.normalize_fingerprint(init_payload.fp, request)
        except guards.GuardError as exc:
            return sealed_failure(sess, envelope.seq, purpose, exc.code, exc.message)
        session_instance.bind_fingerprint(sess, fingerprint_hash)

        ip = _client_ip(request)
        allowed, retry_after = store_instance.allow_init(ip)
        if not allowed:
            return sealed_failure(
                sess, envelope.seq, purpose,
                "TOO_MANY_ATTEMPTS", "请求过于频繁，请稍后再试", 429,
                retry_after=retry_after,
            )

        challenge_image = image.render_challenge()
        lot = secrets.token_urlsafe(12)
        challenge = store_instance.create(
            ip=ip,
            answer_x=challenge_image.answer_x,
            answer_y=challenge_image.answer_y,
            piece_x=challenge_image.piece_x,
            piece_y=challenge_image.piece_y,
            piece_w=challenge_image.piece_w,
            piece_h=challenge_image.piece_h,
            lot=lot,
        )
        expires_at = int(time.time()) + CHALLENGE_TTL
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
                    "expires_in": CHALLENGE_TTL,
                },
            },
        )

    @application.post("/api/captcha/verify")
    def verify_captcha(envelope: Envelope, request: Request) -> JSONResponse:
        """校验拖动结果（成功返回 ticket，失败返回 failure）。"""
        purpose = "verify"
        try:
            sess, payload = open_request(envelope, request, purpose)
        except guards.GuardError as exc:
            return plain_failure(exc.code, exc.message, 400)
        except session.SessionError as exc:
            return session_failure(exc)

        try:
            verify_payload = VerifyPayload.model_validate(payload)
        except ValidationError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_PAYLOAD", "请求内容无效")

        try:
            claim = token.verify(verify_payload.token, app_secret)
        except token.ExpiredToken:
            return sealed_failure(
                sess, envelope.seq, purpose, "CHALLENGE_EXPIRED", "验证已超时，请重新获取", 410
            )
        except token.TokenError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_TOKEN", "验证参数无效")

        if claim.get("cid") != verify_payload.challenge_id:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_TOKEN", "验证参数无效")

        # 取出即删除：同一挑战只允许校验一次，天然防重放
        challenge = store_instance.take(verify_payload.challenge_id)
        if challenge is None:
            return sealed_failure(
                sess, envelope.seq, purpose, "CHALLENGE_CONSUMED", "验证已使用，请重新获取", 409
            )

        ip = _client_ip(request)
        detail: dict = {
            "answer_x": challenge.answer_x,
            "x_end": round(verify_payload.x_end, 1),
            "duration": verify_payload.duration,
            "points": len(verify_payload.track),
        }

        def reject(code: str, message: str, remaining: int | None = None, extra: dict | None = None):
            """记录一次失败并返回统一的失败结构。"""
            failures = store_instance.record_failure(ip)
            merged = dict(detail)
            if extra:
                merged.update(extra)
            return sealed_failure(
                sess,
                envelope.seq,
                purpose,
                code,
                message,
                remaining=remaining if remaining is not None else max(0, store_instance.fail_limit - failures),
                detail=merged,
            )

        # 合成事件（isTrusted=false）或被篡改的可信标记
        if not verify_payload.trusted and not DEMO_ALLOW_UNTRUSTED:
            return reject("UNTRUSTED_EVENT", "交互来源不可信")

        if claim.get("lot") != challenge.lot:
            return reject("INVALID_TOKEN", "验证参数无效", remaining=0)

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
            return reject("INTEGRITY_FAILED", "轨迹完整性校验失败")

        if abs(verify_payload.x_end - challenge.answer_x) > POSITION_TOLERANCE:
            return reject(
                "POSITION_MISMATCH",
                "拼图位置不正确",
                extra={"delta": round(verify_payload.x_end - challenge.answer_x, 1)},
            )

        pre_info = verify_payload.pre or {}
        try:
            pre_moves = int(pre_info.get("moves", 0))
        except (TypeError, ValueError):
            pre_moves = 0
        result = behavior.evaluate(
            [behavior.TrackPoint(point.x, point.y, point.t) for point in verify_payload.track],
            {"pointer": str(pre_info.get("pointer", "")), "moves": pre_moves},
        )
        detail.update(score=result.score, reasons=list(result.reasons), metrics=result.metrics)
        if not result.passed:
            return reject("BEHAVIOR_REJECTED", "轨迹校验未通过")

        store_instance.soften_failures(ip)
        ticket = store_instance.issue_ticket(ip)
        body: dict = {
            "result": "ok",
            "verified": True,
            "ticket": {"value": ticket, "expires_in": TICKET_TTL, "scope": "demo.login"},
        }
        if DEMO_SHOW_SCORE:
            body["detail"] = detail
        return sealed(sess, envelope.seq, purpose, body)

    @application.post("/api/demo/login")
    def demo_login(envelope: Envelope, request: Request) -> JSONResponse:
        """演示业务接口：凭一次性凭据放行。"""
        purpose = "login"
        try:
            sess, payload = open_request(envelope, request, purpose)
        except guards.GuardError as exc:
            return plain_failure(exc.code, exc.message, 400)
        except session.SessionError as exc:
            return session_failure(exc)

        try:
            login_payload = LoginPayload.model_validate(payload)
        except ValidationError:
            return sealed_failure(sess, envelope.seq, purpose, "INVALID_PAYLOAD", "请求内容无效")

        if not store_instance.use_ticket(login_payload.ticket, _client_ip(request)):
            return sealed_failure(
                sess, envelope.seq, purpose, "INVALID_TICKET", "验证凭据无效或已被使用", 403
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