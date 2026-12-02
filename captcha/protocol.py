"""滑块 v3 的接口契约。密文打开后，只有对应接口的字段才能进入业务处理。"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, PositiveInt, model_validator

from captcha import image

@dataclass(frozen=True)
class Endpoint:
    """定义一个加密接口的路由、双向密文字段及明文填充粒度。"""

    path: str
    request: str
    response: str
    bucket: int
    max_request: int


# 两端使用同一份公开协议表，错误动作和密文字段不会各自演化。
SPEC = json.loads((Path(__file__).resolve().parent.parent / "static" / "protocol-v3.json").read_text("utf-8"))
ENDPOINTS = {name: Endpoint(**profile) for name, profile in SPEC["endpoints"].items()}
ERRORS = SPEC["errors"]

MAX_TRACK_POINTS = 2000
# 线上整数在 Python 与浏览器间往返时必须能被 JavaScript 精确表示。
SafeInt = Annotated[int, Field(ge=0, le=2**53 - 1)]
Identifier = Annotated[str, Field(min_length=1, max_length=64)]
# ticket 使用 24 字节随机数的无填充 Base64URL，图片必须是本应用输出的 PNG。
TicketValue = Annotated[str, Field(pattern=r"^t_[A-Za-z0-9_-]{32}$")]
PngUrl = Annotated[str, Field(pattern=r"^data:image/png;base64,iVBORw0KGgo")]
Version = Literal[3]


class Message(BaseModel):
    """拒绝额外字段、隐式类型转换和非有限数值的协议对象。"""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class HandshakeRequest(Message):
    """明文握手携带临时公钥、时间戳和用于关联响应的 16 字节随机数。"""

    v: Version
    pub: str = Field(min_length=87, max_length=87)
    ts: SafeInt
    nonce: str = Field(min_length=22, max_length=22)


class WorkProof(Message):
    """本轮工作量证明的种子与浏览器支持的难度。"""

    seed: str = Field(min_length=22, max_length=22)
    bits: int = Field(ge=1, le=16)


class HandshakeReply(HandshakeRequest):
    """握手成功时返回服务端公钥、会话寿命、PoW 和原样回显的 nonce。"""

    result: Literal["ok"]
    sid: Identifier
    ttl: PositiveInt
    pow: WorkProof


class Envelope(Message):
    """三个接口共有的认证头，密文字段由具体接口声明。"""

    v: Version
    sid: Identifier
    seq: SafeInt = Field(gt=0)
    ts: SafeInt
    iv: str = Field(min_length=16, max_length=16)


class InitEnvelope(Envelope):
    """取题信封只接受环境信息与工作量证明密文。"""

    op: Literal["init"]
    challenge_request: str = Field(min_length=1, max_length=ENDPOINTS["init"].max_request)


class VerifyEnvelope(Envelope):
    """拖动信封为最多 2000 个采样点预留空间。"""

    op: Literal["verify"]
    attempt: str = Field(min_length=1, max_length=ENDPOINTS["verify"].max_request)


class LoginEnvelope(Envelope):
    """登录信封只承载一次性票据。"""

    op: Literal["login"]
    credential: str = Field(min_length=1, max_length=ENDPOINTS["login"].max_request)


class InitReply(Envelope):
    """取题响应信封，明文遵循 InitSuccess 或业务拒绝契约。"""

    op: Literal["init"]
    challenge_reply: str


class VerifyReply(Envelope):
    """判定响应信封，成功和拒绝均通过 decision 认证。"""

    op: Literal["verify"]
    decision: str


class LoginReply(Envelope):
    """业务响应信封，授权结果仅允许出现在 authorization 内。"""

    op: Literal["login"]
    authorization: str


class FailureInfo(Message):
    """错误码决定的阶段和处置，等待时附正整数秒数。"""

    code: str
    message: str
    stage: str
    action: Literal["wait", "new_challenge", "stop"]
    retry_after: PositiveInt | None = None


class TransportError(Message):
    """未取得业务判定时允许返回的明文结构。"""

    result: Literal["error"]
    failure: FailureInfo


class InitPayload(Message):
    """取题明文；fp 的字段集合和请求头一致性由环境检查负责。"""

    pow: str = Field(min_length=1, max_length=64)
    fp: dict


class TrackPoint(Message):
    """相对起点的原图位移和毫秒时间，坐标须处于浏览器可表示范围内。"""

    x: float = Field(ge=0, le=image.IMAGE_W)
    y: float = Field(ge=-(2**31), le=2**31 - 1)
    t: SafeInt


class PointerInfo(Message):
    """拖动前的指针种类和有限计数。"""

    pointer: Literal["mouse", "touch", "pen", ""]
    moves: int = Field(ge=0, le=1000)


class VerifyPayload(Message):
    """待验证的挑战凭证、终点、采样证据与链式摘要。"""

    challenge_id: Identifier
    token: str = Field(min_length=1, max_length=2048)
    track: list[TrackPoint] = Field(min_length=1, max_length=MAX_TRACK_POINTS)
    x_end: float = Field(ge=0, le=image.IMAGE_W)
    chain: str = Field(min_length=43, max_length=43)
    trusted: bool
    pre: PointerInfo


class LoginPayload(Message):
    """登录只接受 verify 为当前会话签发的票据值。"""

    ticket: TicketValue


class Puzzle(Message):
    """允许下发给浏览器的图片、初始几何参数和短期挑战凭证。"""

    challenge_id: Identifier
    token: str = Field(min_length=1, max_length=2048)
    lot: Identifier
    bg: PngUrl
    piece: PngUrl
    image_w: PositiveInt
    image_h: PositiveInt
    piece_w: PositiveInt
    piece_h: PositiveInt
    piece_x: SafeInt
    piece_y: SafeInt
    max_offset: PositiveInt
    expires_in: PositiveInt

    @model_validator(mode="after")
    def check_bounds(self) -> "Puzzle":
        """检查本题所有可拖动位置均在原图内，返回题目；越界抛 ValueError。"""
        if self.piece_x + self.piece_w + self.max_offset > self.image_w or self.piece_y + self.piece_h > self.image_h:
            raise ValueError("拼图几何参数越界")
        return self


class Ticket(Message):
    """仅可在 demo.login 使用的限时凭据。"""

    value: TicketValue
    scope: Literal["demo.login"]
    expires_in: PositiveInt


class Grant(Message):
    """业务后台核销票据后返回的演示授权。"""

    subject: Literal["demo"]
    message: str = Field(min_length=1)


class Diagnostics(Message):
    """仅在本地教学模式下可回传的诊断字段白名单。"""

    x_end: float
    points: int
    reason_code: str | None = None
    score: int | None = Field(default=None, ge=0, le=100)
    reasons: list[str] | None = None
    metrics: dict[str, float] | None = None


class InitSuccess(Message):
    """取题成功只返回题目。"""

    result: Literal["ok"]
    challenge: Puzzle


class VerifySuccess(Message):
    """通过校验必须同时给出肯定判定和可核销票据。"""

    result: Literal["ok"]
    verified: Literal[True]
    ticket: Ticket
    detail: Diagnostics | None = None


class LoginSuccess(Message):
    """登录成功必须给出授权对象。"""

    result: Literal["ok"]
    grant: Grant


SUCCESS = {"init": InitSuccess, "verify": VerifySuccess, "login": LoginSuccess}


def error_responses(op: str, reply: type[Message]) -> dict:
    """从协议表为 op 生成 OpenAPI 错误响应；reply 是该接口的加密响应类型。"""
    clear_status = {ERRORS[code][0] for code in SPEC["transport_errors"]}
    responses = {status: {"model": TransportError} for status in clear_status}
    for code in SPEC["business_errors"].get(op, []):
        status = ERRORS[code][0]
        # 同一 HTTP 状态可以来自入口层或业务层，两种线上结构都要发布给调用方。
        responses[status] = {"model": reply | TransportError if status in clear_status else reply}
    return responses
