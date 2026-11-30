"""挑战存储、频控与凭据的单元测试。"""

from __future__ import annotations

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
        ip="1.1.1.1",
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
    assert store.take(challenge.challenge_id) == challenge
    assert store.take(challenge.challenge_id) is None


def test_challenge_expires() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock, challenge_ttl=120)
    challenge = _new_challenge(store)
    clock.advance(121)
    assert store.take(challenge.challenge_id) is None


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


def test_ticket_single_use_and_ip_binding() -> None:
    clock = FakeClock()
    store = ChallengeStore(clock=clock)
    ticket = store.issue_ticket("6.6.6.6")
    assert store.use_ticket(ticket, "6.6.6.6") is True
    assert store.use_ticket(ticket, "6.6.6.6") is False

    other = store.issue_ticket("6.6.6.6")
    assert store.use_ticket(other, "7.7.7.7") is False

    expiring = store.issue_ticket("6.6.6.6")
    clock.advance(store.ticket_ttl + 1)
    assert store.use_ticket(expiring, "6.6.6.6") is False