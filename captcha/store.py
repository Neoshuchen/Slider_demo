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
REQUEST_LIMIT = 120        # 每 IP 每分钟的全部 API 请求，包含无效请求
REQUEST_WINDOW = 60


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
    sid: str
    issued_at: float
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
        request_limit: int = REQUEST_LIMIT,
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
        self.request_limit = request_limit

        self._lock = threading.Lock()
        self._challenges: dict[str, Challenge] = {}
        self._failures: dict[str, _FailureState] = {}
        self._init_hits: dict[str, deque[float]] = {}
        self._request_hits: dict[str, deque[float]] = {}
        self._next_cleanup = 0.0
        self._tickets: dict[str, tuple[str, float]] = {}

    def create(
        self,
        *,
        sid: str,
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
            sid=sid,
            issued_at=now,
            expires_at=now + self.challenge_ttl,
        )
        with self._lock:
            self._purge_challenges(now)
            self._challenges[challenge.challenge_id] = challenge
        return challenge

    def age_ms(self, challenge: Challenge) -> int:
        """用出题时的单调时钟返回 challenge 已存在的毫秒数，用于核对拖动耗时。"""
        return int((self._clock() - challenge.issued_at) * 1000)

    def take(self, challenge_id: str, sid: str) -> Challenge | None:
        """仅为签发时的 sid 原子消费 challenge_id，过期、已用或归属不符时返回 None。"""
        now = self._clock()
        with self._lock:
            self._purge_challenges(now)
            record = self._challenges.get(challenge_id)
            if record is None or record.sid != sid:
                return None
            return self._challenges.pop(challenge_id)

    @staticmethod
    def _reserve(hits: deque[float], now: float, window: int, limit: int) -> int:
        """在锁内预留一个滑动窗口名额，满额返回最短等待秒数。"""
        while hits and now - hits[0] >= window:
            hits.popleft()
        if len(hits) >= limit:
            return max(1, math.ceil(window - (now - hits[0])))
        hits.append(now)
        return 0

    def request_wait(self, ip: str) -> int:
        """预留 ip 的 API 请求额度，返回等待秒数；零表示可继续读取请求体。"""
        now = self._clock()
        with self._lock:
            # 回收不再访问的 IP，保留仍在封禁期内的记录。
            if now >= self._next_cleanup:
                for table, window in ((self._request_hits, REQUEST_WINDOW), (self._init_hits, self.init_window)):
                    stale = [key for key, hits in table.items() if not hits or now - hits[-1] >= window]
                    for key in stale:
                        del table[key]
                for key, state in list(self._failures.items()):
                    if now - state.last_failure >= self.fail_window and now >= state.banned_until:
                        del self._failures[key]
                self._next_cleanup = now + REQUEST_WINDOW
            return self._reserve(self._request_hits.setdefault(ip, deque()), now, REQUEST_WINDOW, self.request_limit)

    def failure_wait(self, ip: str) -> int:
        """返回 ip 的失败冷却或封禁剩余秒数，取题和校验都受此限制。"""
        with self._lock:
            return self._failure_wait(ip, self._clock())

    def _failure_wait(self, ip: str, now: float) -> int:
        """在调用方持锁时计算等待时间，以便与取题配额在同一临界区内核对。"""
        state = self._failures.get(ip)
        if state is None:
            return 0
        while state.hits and now - state.hits[0] >= self.fail_window:
            state.hits.popleft()
        until = state.banned_until
        if len(state.hits) >= self.fail_limit:
            until = max(until, state.last_failure + self.cooldown)
        return max(0, math.ceil(until - now))

    def allow_init(self, ip: str) -> tuple[bool, int]:
        """判断该 IP 能否获取新题。

        :return: (是否允许, 需要等待的秒数)；允许时秒数为 0。
        """
        with self._lock:
            now = self._clock()
            wait = self._failure_wait(ip, now)
            if not wait:
                wait = self._reserve(self._init_hits.setdefault(ip, deque()), now, self.init_window, self.init_limit)
            return wait == 0, wait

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

    def issue_ticket(self, sid: str) -> str:
        """返回为 sid 签发的单次登录票据。"""
        now = self._clock()
        ticket = "t_" + secrets.token_urlsafe(24)
        with self._lock:
            self._purge_tickets(now)
            self._tickets[ticket] = (sid, now + self.ticket_ttl)
        return ticket

    def use_ticket(self, ticket: str, sid: str) -> bool:
        """在锁内核对 ticket 的所有者和期限，仅在 sid 首次成功兑换时返回 True。"""
        now = self._clock()
        with self._lock:
            item = self._tickets.get(ticket)
            if item is None or item[0] != sid or item[1] <= now:
                return False
            del self._tickets[ticket]
            return True

    def _purge_challenges(self, now: float) -> None:
        expired = [cid for cid, item in self._challenges.items() if item.expires_at <= now]
        for cid in expired:
            del self._challenges[cid]

    def _purge_tickets(self, now: float) -> None:
        expired = [key for key, (_, exp) in self._tickets.items() if exp <= now]
        for key in expired:
            del self._tickets[key]
