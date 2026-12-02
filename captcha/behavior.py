"""拖动轨迹评分。

服务端以拖动和拖动前的指针活动评分：
- 总时长、采样点数量、采样间隔抖动
- 水平位移的单调性与回退修正
- 速度曲线（起步加速、收尾减速）
- 垂直方向的自然抖动

服务端用通过分数决定能否签发票据，分项指标仅供教学调试。
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import pstdev
from typing import Sequence

MIN_POINTS = 8             # 少于该采样数无法进行统计，直接拒绝
MIN_DURATION_MS = 250      # 人手完成一次拖动的最短物理时间
PASS_SCORE = 65            # 满分 100，达到该分数视为通过

# 各维度权重，合计 100
WEIGHTS = {
    "duration": 18,
    "points": 8,
    "cadence": 18,
    "monotonic": 14,
    "velocity": 18,
    "vertical": 14,
    "pre": 10,
}


@dataclass(frozen=True)
class TrackPoint:
    """一次指针采样：x/y 为相对起点的原图像素位移，t 为相对按下时刻的毫秒数。"""

    x: float
    y: float
    t: int


@dataclass(frozen=True)
class BehaviorResult:
    """轨迹评分结果。"""

    score: int
    passed: bool
    reasons: tuple[str, ...]
    metrics: dict[str, float]


def _clean(points: Sequence[TrackPoint]) -> list[TrackPoint]:
    """过滤非有限值并按时间排序，防止乱序数据影响统计。"""
    valid = [
        point
        for point in points
        if math.isfinite(point.x) and math.isfinite(point.y) and math.isfinite(point.t)
    ]
    valid.sort(key=lambda point: point.t)
    return valid


def _average_speed(points: list[TrackPoint], start_t: float, end_t: float) -> float:
    """取时间窗内的平均水平速度（像素/毫秒）。"""
    window = [point for point in points if start_t <= point.t <= end_t]
    if len(window) < 2:
        return 0.0
    elapsed = window[-1].t - window[0].t
    return (window[-1].x - window[0].x) / elapsed if elapsed > 0 else 0.0


def evaluate(points: Sequence[TrackPoint], pre: dict | None = None) -> BehaviorResult:
    """对一次拖动轨迹打分。

    :param points: 客户端上报的采样点，允许乱序与少量脏数据。
    :param pre: 拖动前的指针活动统计，形如 ``{"pointer": "mouse", "moves": 5}``。
        鼠标用户通常在页面上已有移动轨迹，脚本往往是「瞬移即拖」。
    :return: 分数（0-100）、是否通过、拒绝原因与统计指标。
    """
    cleaned = _clean(points)
    if len(cleaned) < MIN_POINTS:
        return BehaviorResult(0, False, ("采样点数量不足",), {})

    duration = cleaned[-1].t - cleaned[0].t
    if duration < MIN_DURATION_MS:
        return BehaviorResult(0, False, ("拖动耗时过短",), {"duration": duration})

    deltas_t = [later.t - earlier.t for earlier, later in zip(cleaned, cleaned[1:])]
    deltas_x = [later.x - earlier.x for earlier, later in zip(cleaned, cleaned[1:])]

    # 位移为 0 或反向，说明上报数据不构成一次有效拖动
    total_dx = cleaned[-1].x - cleaned[0].x
    if total_dx <= 0:
        return BehaviorResult(0, False, ("水平位移方向异常",), {"total_dx": total_dx})

    positive_dt = [delta for delta in deltas_t if delta > 0]
    mean_dt = sum(positive_dt) / len(positive_dt) if positive_dt else 0.0
    cadence = pstdev(positive_dt) / mean_dt if mean_dt else 0.0
    vertical = pstdev([point.y for point in cleaned])
    monotonic = sum(1 for delta in deltas_x if delta >= 0) / len(deltas_x)
    backtrack = sum(-delta for delta in deltas_x if delta < 0)

    # 采样间隔几乎恒定且垂直方向零抖动，是脚本合成事件的典型特征
    if cadence < 0.04 and vertical < 0.2:
        return BehaviorResult(
            0,
            False,
            ("采样间隔恒定且无垂直抖动",),
            {"duration": duration, "cadence": round(cadence, 3), "vertical": round(vertical, 3)},
        )

    start_t, end_t = cleaned[0].t, cleaned[-1].t
    span = end_t - start_t
    speed_start = _average_speed(cleaned, start_t, start_t + span * 0.2)
    speed_mid = _average_speed(cleaned, start_t + span * 0.25, start_t + span * 0.8)
    speed_end = _average_speed(cleaned, start_t + span * 0.8, end_t)

    # 各维度的得分系数（0~1），乘以权重后累加
    factors: dict[str, float] = {}
    if 400 <= duration <= 4000:
        factors["duration"] = 1.0
    elif 250 <= duration < 8000:
        factors["duration"] = 0.6
    else:
        factors["duration"] = 0.2

    factors["points"] = 1.0 if len(cleaned) >= 12 else 0.7

    if cadence >= 0.12:
        factors["cadence"] = 1.0
    elif cadence >= 0.05:
        factors["cadence"] = 0.6
    else:
        factors["cadence"] = 0.2

    if 0.75 <= monotonic < 0.985:
        factors["monotonic"] = 1.0
    elif monotonic >= 0.985:
        factors["monotonic"] = 0.7
    elif monotonic >= 0.6:
        factors["monotonic"] = 0.5
    else:
        factors["monotonic"] = 0.2

    # 人通常起步和收尾都慢于中段；匀速直线是脚本的典型特征
    accelerates = speed_start < speed_mid * 0.95
    decelerates = speed_end < speed_mid * 0.95
    if accelerates and decelerates:
        factors["velocity"] = 1.0
    elif accelerates or decelerates:
        factors["velocity"] = 0.6
    else:
        factors["velocity"] = 0.2

    if 0.4 <= vertical <= 12:
        factors["vertical"] = 1.0
    elif 0.1 <= vertical < 0.4:
        factors["vertical"] = 0.6
    else:
        factors["vertical"] = 0.2

    # 拖前指针活动只在鼠标设备上计分；触摸设备点击前本来就没有 hover 轨迹
    pre_info = pre or {}
    pre_moves = int(pre_info.get("moves", 0) or 0)
    if pre_info.get("pointer") == "mouse":
        if pre_moves >= 3:
            factors["pre"] = 1.0
        elif pre_moves >= 1:
            factors["pre"] = 0.6
        else:
            factors["pre"] = 0.2
    else:
        factors["pre"] = 1.0

    score = round(sum(WEIGHTS[name] * factor for name, factor in factors.items()))
    reasons = [
        label
        for name, label in (
            ("duration", "拖动时长分布异常"),
            ("points", "采样点数量偏少"),
            ("cadence", "采样间隔过于规律"),
            ("monotonic", "水平轨迹缺少人类特征"),
            ("velocity", "速度曲线过于匀速"),
            ("vertical", "垂直方向没有自然抖动"),
            ("pre", "拖动前缺少指针活动"),
        )
        if factors[name] < 1.0
    ]

    metrics = {
        "duration": duration,
        "points": len(cleaned),
        "cadence": round(cadence, 3),
        "monotonic": round(monotonic, 3),
        "backtrack": round(backtrack, 1),
        "vertical": round(vertical, 2),
        "speed_start": round(speed_start, 3),
        "speed_mid": round(speed_mid, 3),
        "speed_end": round(speed_end, 3),
        "pre_moves": pre_moves,
    }
    return BehaviorResult(score, score >= PASS_SCORE, tuple(reasons), metrics)
