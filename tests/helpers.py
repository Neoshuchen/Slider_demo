"""测试用轨迹生成器：一条人类轨迹、一条脚本轨迹。"""

from __future__ import annotations

import math
import random

from captcha.behavior import TrackPoint


def human_track(
    total: float,
    duration: int = 1100,
    *,
    seed: int = 1,
    points: int = 26,
) -> list[TrackPoint]:
    """生成带人类特征的轨迹：加减速、轻微回退、垂直抖动。

    :param total: 水平总位移（原图像素）。
    :param duration: 期望的总耗时（毫秒）。
    """
    rng = random.Random(seed)
    track: list[TrackPoint] = []
    elapsed = 0
    for index in range(points + 1):
        progress = index / points
        # 余弦缓动：起步与收尾慢、中段快
        eased = 0.5 - 0.5 * math.cos(math.pi * progress)
        x = total * eased
        # 中段抬升后回落，制造一次真实人手常见的过冲修正
        if 0.72 < progress < 0.8:
            x -= total * 0.04
        if index:
            step = max(3, int(rng.gauss(duration / points, duration / points * 0.35)))
            elapsed += step
        track.append(TrackPoint(round(x, 1), round(rng.gauss(0, 1.1), 1), elapsed))
    return track


def bot_track(total: float, *, steps: int = 20, step_ms: int = 16) -> list[TrackPoint]:
    """生成脚本式轨迹：线性位移、等间隔采样、零垂直抖动。"""
    return [
        TrackPoint(round(total * index / steps, 1), 0.0, index * step_ms)
        for index in range(steps + 1)
    ]