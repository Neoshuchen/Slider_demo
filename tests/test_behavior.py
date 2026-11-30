"""轨迹评分的单元测试。"""

from __future__ import annotations

from captcha.behavior import TrackPoint, evaluate
from helpers import bot_track, human_track


def test_human_track_passes() -> None:
    result = evaluate(human_track(200, 1100))
    assert result.passed is True, result
    assert result.score >= 80


def test_bot_track_rejected() -> None:
    result = evaluate(bot_track(200))
    assert result.passed is False
    # 等间隔 + 零垂直抖动会命中硬性规则，直接 0 分
    assert result.score == 0
    assert "采样间隔" in "".join(result.reasons)


def test_too_fast_rejected() -> None:
    result = evaluate(bot_track(200, steps=20, step_ms=5))
    assert result.passed is False
    assert result.score == 0


def test_too_few_points_rejected() -> None:
    result = evaluate(human_track(200, 1100, points=4))
    assert result.passed is False
    assert result.score == 0


def test_zero_displacement_rejected() -> None:
    points = [TrackPoint(0, 0, index * 20) for index in range(12)]
    result = evaluate(points)
    assert result.passed is False


def test_unsorted_track_is_normalized() -> None:
    track = human_track(200, 1100)
    reordered = list(reversed(track))
    assert evaluate(reordered).passed is True


def test_non_finite_values_ignored() -> None:
    track = human_track(200, 1100)
    track.insert(3, TrackPoint(float("nan"), 0, 10))
    assert evaluate(track).passed is True