"""挑战图片生成：背景图、缺口、滑块。

缺口位置只在服务端生成并保存在存储里，客户端图片里只有视觉上的灰色缺口。
滑块与缺口同高、停在图片左侧，拖动只改变水平位置。

视觉参考极验 4：高饱和抽象背景 + 灰色缺口剪影 + 磨砂质感滑块。
"""

from __future__ import annotations

import io
import math
import random
from dataclasses import dataclass

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageOps

# 与极验 4 的图片窗口同尺寸：302x201
IMAGE_W = 302
IMAGE_H = 201

# 拼图块：正方体 + 顶部凸起，四周留 2px 供白色描边使用
BODY_SIZE = 56
TAB_RADIUS = 12
PIECE_PAD = 2
PIECE_W = BODY_SIZE + PIECE_PAD * 2
PIECE_H = BODY_SIZE + TAB_RADIUS + PIECE_PAD * 2
PIECE_MARGIN = 6        # 滑块初始位置距图片左边
GAP_MARGIN = 8          # 缺口距图片右边缘的最小距离
TAB_MIN_X = 150         # 缺口左边缘的最小值，保证滑块能向右拖出足够距离

# 高饱和配色对：背景需要足够亮度和结构，缺口（中性灰）才能一眼辨认
PALETTES: tuple[tuple[tuple[int, int, int], tuple[int, int, int]], ...] = (
    ((36, 74, 152), (138, 206, 242)),
    ((24, 108, 132), (126, 234, 220)),
    ((86, 48, 158), (196, 152, 246)),
    ((132, 46, 96), (250, 162, 182)),
    ((34, 118, 96), (162, 232, 162)),
    ((158, 92, 34), (250, 204, 122)),
    ((46, 58, 84), (162, 184, 212)),
    ((122, 46, 38), (244, 152, 112)),
)


@dataclass(frozen=True)
class ChallengeImage:
    """一次挑战所需的图片与坐标（均为原图像素）。"""

    bg_png: bytes
    piece_png: bytes
    answer_x: int
    answer_y: int
    piece_x: int
    piece_y: int
    piece_w: int
    piece_h: int
    image_w: int
    image_h: int
    max_offset: int


def _mix(
    start: tuple[int, int, int], end: tuple[int, int, int], ratio: float
) -> tuple[int, int, int]:
    """按比例混合两个 RGB 颜色。"""
    return (
        round(start[0] + (end[0] - start[0]) * ratio),
        round(start[1] + (end[1] - start[1]) * ratio),
        round(start[2] + (end[2] - start[2]) * ratio),
    )


def _rotated_rect(
    center_x: float, center_y: float, half_w: float, half_h: float, angle: float
) -> list[tuple[float, float]]:
    """返回一个绕中心旋转的矩形四个顶点。"""
    cos_a, sin_a = math.cos(angle), math.sin(angle)
    points = []
    for dx, dy in ((-half_w, -half_h), (half_w, -half_h), (half_w, half_h), (-half_w, half_h)):
        points.append((center_x + dx * cos_a - dy * sin_a, center_y + dx * sin_a + dy * cos_a))
    return points


def _make_background(rng: random.Random) -> Image.Image:
    """生成一张带几何结构的高饱和抽象背景。

    结构顺序：斜向渐变 → 半透明几何色块 → 光斑 → 颗粒 → 暗角。
    色块和光斑让画面在缺口附近产生可辨认的纹理，滑块拖到位时才有“拼上”的感觉。
    """
    color_a, color_b = rng.choice(PALETTES)

    # 斜向渐变底图：低分辨率插值后放大，避免逐像素循环
    small = Image.new("RGB", (48, 32))
    small_px = small.load()
    for y in range(32):
        for x in range(48):
            ratio = (x / 47) * 0.62 + (y / 31) * 0.38
            small_px[x, y] = _mix(color_a, color_b, ratio)
    base = small.resize((IMAGE_W, IMAGE_H), Image.BICUBIC)

    # 半透明几何色块：模拟 3D 渲染里的玻璃平面，制造明暗结构
    structures = Image.new("RGBA", (IMAGE_W, IMAGE_H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(structures)
    for _ in range(rng.randint(4, 6)):
        center_x = rng.uniform(0, IMAGE_W)
        center_y = rng.uniform(0, IMAGE_H)
        thin = rng.random() < 0.35
        half_w = rng.uniform(40, 130) if thin else rng.uniform(26, 92)
        half_h = rng.uniform(3, 9) if thin else rng.uniform(14, 58)
        angle = rng.uniform(-0.85, 0.85)
        if rng.random() < 0.65:
            fill = _mix(color_b, (255, 255, 255), rng.uniform(0.25, 0.7))
        else:
            fill = _mix(color_a, (0, 0, 0), 0.3)
        draw.polygon(
            _rotated_rect(center_x, center_y, half_w, half_h, angle),
            fill=fill + (rng.randint(55, 115),),
        )
    structures = structures.filter(ImageFilter.GaussianBlur(1.4))
    base = Image.alpha_composite(base.convert("RGBA"), structures).convert("RGB")

    # 光斑：高光点，避免大面积平涂
    spots = Image.new("L", (IMAGE_W, IMAGE_H), 0)
    spot_draw = ImageDraw.Draw(spots)
    for _ in range(rng.randint(10, 16)):
        radius = rng.randint(3, 12)
        center_x = rng.randint(0, IMAGE_W)
        center_y = rng.randint(0, IMAGE_H)
        spot_draw.ellipse(
            [center_x - radius, center_y - radius, center_x + radius, center_y + radius],
            fill=rng.randint(30, 95),
        )
    spots = spots.filter(ImageFilter.GaussianBlur(1.6))
    base = Image.composite(Image.new("RGB", (IMAGE_W, IMAGE_H), (255, 255, 255)), base, spots)

    # 细颗粒与暗角
    grain = Image.effect_noise((IMAGE_W, IMAGE_H), 12).convert("RGB")
    base = Image.blend(base, grain, 0.045)
    vignette = Image.radial_gradient("L").resize((IMAGE_W, IMAGE_H))
    base = Image.composite(
        Image.new("RGB", (IMAGE_W, IMAGE_H), (0, 0, 0)),
        base,
        vignette.point(lambda value: int(value * 0.24)),
    )
    return base


def _jigsaw_mask(rng: random.Random) -> Image.Image:
    """为本题生成随机凸起与凹槽，拼图块和缺口共用这张遮罩。

    先在 4 倍尺寸下绘制再缩小，边缘更平滑；四周留 2px 空白，
    便于描边绘制而不被画布裁掉。
    """
    scale = 4
    pad = PIECE_PAD * scale
    body = BODY_SIZE * scale
    tab = TAB_RADIUS * scale
    width = PIECE_W * scale
    height = PIECE_H * scale

    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    # 主体：圆角正方形，顶部让出凸起所需的空间
    draw.rounded_rectangle(
        [pad, pad + tab, pad + body - 1, pad + tab + body - 1],
        radius=6 * scale,
        fill=255,
    )
    # 顶部凸起
    center_x = pad + rng.randint(body // 3, 2 * body // 3)
    draw.ellipse([center_x - tab, pad, center_x + tab, pad + 2 * tab], fill=255)
    # 右侧凹槽：以主体右边缘为圆心挖掉一个半圆
    center_y = pad + tab + rng.randint(body // 3, 2 * body // 3)
    notch = rng.randint(tab // 2, tab)
    edge_x = rng.choice((pad, pad + body))
    draw.ellipse([edge_x - notch, center_y - notch, edge_x + notch, center_y + notch], fill=0)
    if rng.getrandbits(1):
        mask = ImageOps.flip(mask)

    return mask.resize((PIECE_W, PIECE_H), Image.LANCZOS)


def _render_piece(background: Image.Image, mask: Image.Image, x: int, y: int) -> Image.Image:
    """裁出缺口处的纹理，做成磨砂玻璃质感的滑块。"""
    piece = background.crop((x, y, x + PIECE_W, y + PIECE_H)).convert("RGBA")
    piece.putalpha(mask)

    # 淡白蒙层：磨砂感，只作用在形状内部
    frost = Image.new("RGBA", (PIECE_W, PIECE_H), (255, 255, 255, 0))
    frost.putalpha(mask.point(lambda value: int(value * 0.10)))
    piece = Image.alpha_composite(piece, frost)

    # 顶部高光：从上往下渐隐，模拟弧面反光
    shine_gradient = ImageOps.invert(Image.linear_gradient("L").resize((PIECE_W, PIECE_H)))
    shine = Image.new("RGBA", (PIECE_W, PIECE_H), (255, 255, 255, 0))
    shine.putalpha(
        ImageChops.multiply(shine_gradient, mask).point(lambda value: int(value * 0.18))
    )
    piece = Image.alpha_composite(piece, shine)

    # 2px 白色描边
    outline = ImageChops.subtract(mask.filter(ImageFilter.MaxFilter(5)), mask)
    edge = Image.new("RGBA", (PIECE_W, PIECE_H), (255, 255, 255, 0))
    edge.putalpha(outline.point(lambda value: int(value * 0.94)))
    return Image.alpha_composite(piece, edge)


def _render_hole(background: Image.Image, mask: Image.Image, x: int, y: int) -> Image.Image:
    """把缺口做成“抠图”效果：压暗并轻微去饱和的底层纹理 + 内阴影。

    不做灰色填充，缺口仍然是这张图的一部分，只是被挖掉后透出的暗面，
    这样拖动时才有把块拼回原位的感觉。
    """
    hole = background.copy()
    full_mask = Image.new("L", (IMAGE_W, IMAGE_H), 0)
    full_mask.paste(mask, (x, y))

    # 外投影：形状外扩后模糊，整体下移 2px
    spread = mask.filter(ImageFilter.MaxFilter(7))
    outer = ImageChops.subtract(spread, mask).filter(ImageFilter.GaussianBlur(3))
    canvas_outer = Image.new("L", (IMAGE_W, IMAGE_H), 0)
    canvas_outer.paste(outer, (x, y))
    hole.paste(
        Image.new("RGB", (IMAGE_W, IMAGE_H), (0, 0, 0)),
        (0, 2),
        canvas_outer.point(lambda value: int(value * 0.45)),
    )

    # 抠图区域：压暗并混入少量灰度，保留原有的光影与纹理
    darkened = background.point(lambda value: int(value * 0.5))
    desaturated = ImageOps.grayscale(darkened).convert("RGB")
    cutout = Image.blend(darkened, desaturated, 0.25)
    hole = Image.composite(cutout, hole, full_mask)

    # 内阴影：内缩 3px 后与原形状相减，模糊压暗，形成凹陷感
    inner = mask.filter(ImageFilter.MinFilter(7))
    ring = ImageChops.subtract(mask, inner).filter(ImageFilter.GaussianBlur(2))
    canvas_ring = Image.new("L", (IMAGE_W, IMAGE_H), 0)
    canvas_ring.paste(ring, (x, y))
    hole.paste(
        Image.new("RGB", (IMAGE_W, IMAGE_H), (0, 0, 0)),
        (0, 0),
        canvas_ring.point(lambda value: int(value * 0.38)),
    )

    # 极细的高光边：只用于勾出轮廓，不抢视觉
    outline = ImageChops.subtract(mask.filter(ImageFilter.MaxFilter(3)), mask)
    canvas_outline = Image.new("L", (IMAGE_W, IMAGE_H), 0)
    canvas_outline.paste(outline, (x, y))
    hole.paste(
        Image.new("RGB", (IMAGE_W, IMAGE_H), (255, 255, 255)),
        (0, 0),
        canvas_outline.point(lambda value: int(value * 0.2)),
    )
    return hole


def _png(image: Image.Image) -> bytes:
    """把 PIL 图片编码成 PNG 字节。"""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


def render_challenge(rng: random.Random | None = None) -> ChallengeImage:
    """生成一次完整的挑战图片。

    :param rng: 随机数发生器，测试时可注入固定种子。
    :return: 带缺口剪影的背景图、磨砂滑块图以及服务端坐标。
    """
    rng = rng or random.SystemRandom()
    background = _make_background(rng)
    mask = _jigsaw_mask(rng)

    answer_x = rng.randint(TAB_MIN_X, IMAGE_W - PIECE_W - GAP_MARGIN)
    answer_y = rng.randint(8, IMAGE_H - PIECE_H - 8)
    piece_x = PIECE_MARGIN
    # 滑块与缺口同高：用户只能水平拖动，Y 轴对齐必须一开始就成立
    piece_y = answer_y

    piece = _render_piece(background, mask, answer_x, answer_y)
    hole = _render_hole(background, mask, answer_x, answer_y)

    return ChallengeImage(
        bg_png=_png(hole),
        piece_png=_png(piece),
        answer_x=answer_x,
        answer_y=answer_y,
        piece_x=piece_x,
        piece_y=piece_y,
        piece_w=PIECE_W,
        piece_h=PIECE_H,
        image_w=IMAGE_W,
        image_h=IMAGE_H,
        max_offset=IMAGE_W - PIECE_W - GAP_MARGIN - piece_x,
    )
