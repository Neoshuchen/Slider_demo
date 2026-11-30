"""挑战、失败计数与凭据的进程内存储。

演示实现：单进程 + 互斥锁。生产环境多 worker / 多实例部署时必须换成
Redis 之类的共享存储，否则挑战与失败计数会在不同进程间不一致。
"""

from __future__ import annotations

import math
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field

CHALLENGE_TTL = 120        # 挑战有效期（秒）
TICKET_TTL = 300           # 通过后凭据有效期（秒）
FAIL_WINDOW = 600          # 失败计数窗口（秒）
FAIL_LIMIT = 3             # 达到该失败次数后，获取新题需要冷却
FAIL_HARD_LIMIT = 5        # 达到该失败次数后直接封禁
COOLDOWN_SECONDS = 5       # 软上限后的冷却时间
BAN_SECONDS = 1800         # 封禁时长
INIT_LIMIT = 20            # 单个 IP 在窗口内允许的取题次数
INIT_WINDOW = 60           # 取题频率窗口（秒）


@dataclass(frozen=True)
class Challenge:
    """一次待验证的挑战，坐标全部留在服务端。"""

    challenge_id: str
    answer_x: int
    answer_y: int
    piece_x: int
    piece_y: int
    piece_w: int
    piece_h: int
    lot: str
    ip: str
    expires_at: float


@dataclass
class _FailureState:
    """单个 IP 的失败记录。"""

    hits: deque[float] = field(default_factory=deque)
    last_failure: float = 0.0
    banned_until: float = 0.0


class ChallengeStore:
    """带 TTL 与频控的进程内存储。"""

    def __init__(
        self,
        *,
        clock=time.monotonic,
        challenge_ttl: int = CHALLENGE_TTL,
        ticket_ttl: int = TICKET_TTL,
        fail_window: int = FAIL_WINDOW,
        fail_limit: int = FAIL_LIMIT,
        fail_hard_limit: int = FAIL_HARD_LIMIT,
        cooldown: int = COOLDOWN_SECONDS,
        ban_seconds: int = BAN_SECONDS,
        init_limit: int = INIT_LIMIT,
        init_window: int = INIT_WINDOW,
    ) -> None:
        # clock 可注入，便于测试时间窗口而不依赖真实等待
        self._clock = clock
        self.challenge_ttl = challenge_ttl
        self.ticket_ttl = ticket_ttl
        self.fail_window = fail_window
        self.fail_limit = fail_limit
        self.fail_hard_limit = fail_hard_limit
        self.cooldown = cooldown
        self.ban_seconds = ban_seconds
        self.init_limit = init_limit
        self.init_window = init_window

        self._lock = threading.Lock()
        self._challenges: dict[str, Challenge] = {}
        self._failures: dict[str, _FailureState] = {}
        self._init_hits: dict[str, deque[float]] = {}
        self._tickets: dict[str, tuple[str, float]] = {}

    def create(
        self,
        *,
        ip: str,
        answer_x: int,
        answer_y: int,
        piece_x: int,
        piece_y: int,
        piece_w: int,
        piece_h: int,
        lot: str,
    ) -> Challenge:
        """登记一次新挑战并返回记录。

        ``lot`` 是一次性随机串，用于绑定轨迹摘要与签名 token。
        """
        now = self._clock()
        challenge = Challenge(
            challenge_id="c_" + secrets.token_urlsafe(12),
            answer_x=answer_x,
            answer_y=answer_y,
            piece_x=piece_x,
            piece_y=piece_y,
            piece_w=piece_w,
            piece_h=piece_h,
            lot=lot,
            ip=ip,
            expires_at=now + self.challenge_ttl,
        )
        with self._lock:
            self._purge_challenges(now)
            self._challenges[challenge.challenge_id] = challenge
        return challenge

    def take(self, challenge_id: str) -> Challenge | None:
        """取出并删除挑战，天然保证一次请求只能校验一次。"""
        now = self._clock()
        with self._lock:
            self._purge_challenges(now)
            return self._challenges.pop(challenge_id, None)

    def allow_init(self, ip: str) -> tuple[bool, int]:
        """判断该 IP 能否获取新题。

        :return: (是否允许, 需要等待的秒数)；允许时秒数为 0。
        """
        now = self._clock()
        with self._lock:
            state = self._failures.get(ip)
            if state is not None:
                while state.hits and now - state.hits[0] > self.fail_window:
                    state.hits.popleft()
                if state.banned_until > now:
                    return False, max(1, math.ceil(state.banned_until - now))
                if len(state.hits) >= self.fail_limit and state.last_failure:
                    remaining = self.cooldown - (now - state.last_failure)
                    if remaining > 0:
                        return False, max(1, math.ceil(remaining))

            hits = self._init_hits.setdefault(ip, deque())
            while hits and now - hits[0] > self.init_window:
                hits.popleft()
            if len(hits) >= self.init_limit:
                return False, max(1, math.ceil(self.init_window - (now - hits[0])))
            hits.append(now)
            return True, 0

    def record_failure(self, ip: str) -> int:
        """记录一次失败，返回窗口内的累计失败次数。"""
        now = self._clock()
        with self._lock:
            state = self._failures.setdefault(ip, _FailureState())
            state.hits.append(now)
            state.last_failure = now
            while state.hits and now - state.hits[0] > self.fail_window:
                state.hits.popleft()
            if len(state.hits) >= self.fail_hard_limit:
                state.banned_until = now + self.ban_seconds
            return len(state.hits)

    def soften_failures(self, ip: str) -> None:
        """验证通过后失败计数减半，避免“猜中一次即清零”被反复消耗。"""
        with self._lock:
            state = self._failures.get(ip)
            if state is None:
                return
            keep = len(state.hits) // 2
            state.hits = deque(list(state.hits)[-keep:]) if keep else deque()

    def issue_ticket(self, ip: str) -> str:
        """签发绑定 IP 的一次性凭据。"""
        now = self._clock()
        ticket = "t_" + secrets.token_urlsafe(24)
        with self._lock:
            self._purge_tickets(now)
            self._tickets[ticket] = (ip, now + self.ticket_ttl)
        return ticket

    def use_ticket(self, ticket: str, ip: str) -> bool:
        """消费凭据，只有首次且 IP 匹配时返回 True。"""
        now = self._clock()
        with self._lock:
            item = self._tickets.pop(ticket, None)
            return item is not None and item[0] == ip and item[1] > now

    def _purge_challenges(self, now: float) -> None:
        expired = [cid for cid, item in self._challenges.items() if item.expires_at <= now]
        for cid in expired:
            del self._challenges[cid]

    def _purge_tickets(self, now: float) -> None:
        expired = [key for key, (_, exp) in self._tickets.items() if exp <= now]
        for key in expired:
            del self._tickets[key]