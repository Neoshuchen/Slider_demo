"""每题遮罩的形状与拼图画布约束。"""

import random

from captcha import image


def test_contours_vary_within_the_same_piece_dimensions() -> None:
    masks = [image._jigsaw_mask(random.Random(seed)) for seed in range(4)]
    assert all(mask.size == (image.PIECE_W, image.PIECE_H) for mask in masks)
    assert all(mask.getextrema() == (0, 255) for mask in masks)
    assert len({mask.tobytes() for mask in masks}) == len(masks)
