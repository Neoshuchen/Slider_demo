"""挑战存储、频控与凭据的单元测试。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from captcha.store import ChallengeStore


class FakeClock:
    """可手动推进的单调时钟，避免测试里真实等待。"""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _new_challenge(store: ChallengeStore):
    return store.create(
        sid="s_owner",
        answer_x=200,
        answer_y=50,
        piece_x=6,
        piece_y=50,
        piece_w=60,
        piece_h=72,
        lot="lot-test",
    )


def test_challenge_is_single_use() -> None:
    store = ChallengeStore(clock=FakeClock())
    challenge = _new_challenge(store)
    assert store.take(challenge.challenge_id, "s_other") is None
    assert store.take(challenge.challenge_id, "s_owner") == challenge
    assert store.take(challenge.challenge_id, "s_owner") is None


def test_challenge_expires() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock, challenge_ttl=120)
    challenge = _new_challenge(store)
    clock.advance(121)
    assert store.take(challenge.challenge_id, "s_owner") is None


def test_init_rate_limit_per_ip() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock, init_limit=3, init_window=60)
    assert store.allow_init("2.2.2.2")[0] is True
    assert store.allow_init("2.2.2.2")[0] is True
    assert store.allow_init("2.2.2.2")[0] is True
    allowed, wait = store.allow_init("2.2.2.2")
    assert allowed is False
    assert wait > 0
    clock.advance(61)
    assert store.allow_init("2.2.2.2")[0] is True
    # 其他 IP 不受影响
    assert store.allow_init("3.3.3.3")[0] is True


def test_failure_cooldown_then_ban() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock)
    for _ in range(3):
        store.record_failure("4.4.4.4")

    allowed, wait = store.allow_init("4.4.4.4")
    assert allowed is False
    assert 0 < wait <= store.cooldown
    clock.advance(store.cooldown + 1)
    assert store.allow_init("4.4.4.4")[0] is True

    for _ in range(3):
        store.record_failure("4.4.4.4")
    allowed, wait = store.allow_init("4.4.4.4")
    assert allowed is False
    assert wait >= 1799

    clock.advance(store.ban_seconds + 1)
    assert store.allow_init("4.4.4.4")[0] is True


def test_success_halves_failures() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock)
    for _ in range(4):
        store.record_failure("5.5.5.5")
    store.soften_failures("5.5.5.5")
    # 剩余 2 次，低于软上限，且冷却已过，允许重新获取挑战
    clock.advance(1)
    assert store.allow_init("5.5.5.5")[0] is True


def test_ticket_single_use_and_session_binding() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock)
    ticket = store.issue_ticket("s_owner")
    assert store.use_ticket(ticket, "s_owner") is True
    assert store.use_ticket(ticket, "s_owner") is False

    other = store.issue_ticket("s_owner")
    assert store.use_ticket(other, "s_other") is False
    assert store.use_ticket(other, "s_owner") is True

    expiring = store.issue_ticket("s_owner")
    clock.advance(store.ticket_ttl + 1)
    assert store.use_ticket(expiring, "s_owner") is False


def test_concurrent_redemptions_have_one_winner() -> None:
    """并发的同主体请求只能成功消费一次对应资源。"""
    store = ChallengeStore(clock=FakeClock())
    challenge = _new_challenge(store)
    ticket = store.issue_ticket("s_owner")
    ready = Barrier(4)

    def redeem(_):
        ready.wait()
        return store.take(challenge.challenge_id, "s_owner") is not None, store.use_ticket(ticket, "s_owner")

    with ThreadPoolExecutor(max_workers=4) as workers:
        challenge_results, ticket_results = zip(*workers.map(redeem, range(4)))
    assert sum(challenge_results) == 1
    assert sum(ticket_results) == 1


def test_inactive_ip_records_expire_without_forgetting_active_bans() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock, request_limit=1)
    assert store.request_wait("a") == 0
    assert store.request_wait("a") > 0
    store.allow_init("a")
    for _ in range(store.fail_hard_limit):
        store.record_failure("a")
    clock.advance(store.fail_window + 1)
    store.request_wait("b")
    assert "a" not in store._request_hits and "a" not in store._init_hits
    assert store.failure_wait("a") > 0
    clock.advance(store.ban_seconds)
    assert store.request_wait("a") == 0 and store.failure_wait("a") == 0
