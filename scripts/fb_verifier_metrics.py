#!/usr/bin/env python3
"""Single-Frame RGB, Luminance, Contrast, Edge-Density & Aqua Window Classification Metrics."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import math
from pathlib import Path
from typing import Any

from PIL import Image, ImageChops

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from fb_verifier_qmp import (  # noqa: E402
    CENTER_X0, CENTER_X1, CENTER_Y0, CENTER_Y1,
    DEFAULT_HEIGHT, DEFAULT_WIDTH, MENUBAR_Y0, MENUBAR_Y1,
    _L1_CHANNEL_SUM_MATRIX,
)


def _luminance(r: int, g: int, b: int) -> float:
    return 0.299 * r + 0.587 * g + 0.114 * b


def _get_colors_fast(im: Image.Image, total: int) -> list[tuple[int, tuple[int, int, int]]]:
    """Fetches exact `(count, (r, g, b))` pairs in C using adaptive hash-table sizing."""
    if total <= 0:
        return []
    colors = im.getcolors(maxcolors=min(total, 16384))
    if colors is None:
        colors = im.getcolors(maxcolors=min(total, 131072))
    if colors is None:
        colors = im.getcolors(maxcolors=total)
    return colors or []


def _resolve_dominant_color(
    im: Image.Image,
    colors: list[tuple[int, tuple[int, int, int]]],
    raw_bytes: bytes | None = None,
) -> tuple[tuple[int, int, int], int]:
    """Returns `(dominant_rgb, max_count)` with raster-order tie-breaking matching `Counter`."""
    if not colors:
        return (0, 0, 0), 0
    dom_cnt = max(cnt for cnt, _ in colors)
    tied = [rgb for cnt, rgb in colors if cnt == dom_cnt]
    if len(tied) == 1:
        return tied[0], dom_cnt
    tied_set = set(tied)
    buf = raw_bytes if raw_bytes is not None else im.tobytes()
    for off in range(0, len(buf), 3):
        cand = (buf[off], buf[off + 1], buf[off + 2])
        if cand in tied_set:
            return cand, dom_cnt
    return tied[0], dom_cnt


def _edge_counts_fast(
    crop: Image.Image,
    rw: int,
    rh: int,
    edge_l1_threshold: int,
    strong_edge_l1_threshold: int,
) -> tuple[int, int]:
    """Computes exact L1 horizontal/vertical max-gradient edge pixel counts in Pillow C."""
    if rw <= 1 or rh <= 1:
        return 0, 0
    if max(edge_l1_threshold, strong_edge_l1_threshold) <= 255:
        tl = crop.crop((0, 0, rw - 1, rh - 1))
        tr = crop.crop((1, 0, rw, rh - 1))
        bl = crop.crop((0, 1, rw - 1, rh))
        dx = ImageChops.difference(tl, tr).convert("L", _L1_CHANNEL_SUM_MATRIX)
        dy = ImageChops.difference(tl, bl).convert("L", _L1_CHANNEL_SUM_MATRIX)
        grad_hist = ImageChops.lighter(dx, dy).histogram()
        t_edge = max(0, min(256, edge_l1_threshold))
        t_strong = max(0, min(256, strong_edge_l1_threshold))
        return sum(grad_hist[t_edge:]), sum(grad_hist[t_strong:])

    raw = crop.tobytes()
    edge_pixels = 0
    strong_edge_pixels = 0
    row_stride = rw * 3
    for y in range(rh - 1):
        base_row = y * row_stride
        next_row = base_row + row_stride
        for x in range(0, (rw - 1) * 3, 3):
            p = base_row + x
            pr = p + 3
            pd = next_row + x
            r0, g0, b0 = raw[p], raw[p + 1], raw[p + 2]
            dx_v = abs(r0 - raw[pr]) + abs(g0 - raw[pr + 1]) + abs(b0 - raw[pr + 2])
            dy_v = abs(r0 - raw[pd]) + abs(g0 - raw[pd + 1]) + abs(b0 - raw[pd + 2])
            grad = dx_v if dx_v >= dy_v else dy_v
            if grad >= edge_l1_threshold:
                edge_pixels += 1
                if grad >= strong_edge_l1_threshold:
                    strong_edge_pixels += 1
    return edge_pixels, strong_edge_pixels


def _region_stats(
    im: Image.Image,
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    edge_l1_threshold: int = 36,
    strong_edge_l1_threshold: int = 96,
) -> dict[str, Any]:
    w, h = im.size
    rx0 = max(0, min(w, x0))
    ry0 = max(0, min(h, y0))
    rx1 = max(rx0, min(w, x1))
    ry1 = max(ry0, min(h, y1))
    rw = rx1 - rx0
    rh = ry1 - ry0
    total = rw * rh
    if total == 0:
        return {
            "bounds": [rx0, ry0, rx1, ry1],
            "pixels": 0,
            "non_black_pct": 0.0,
            "unique_colors": 0,
            "dominant_color_rgb": [0, 0, 0],
            "dominant_color_pct": 100.0,
            "mean_rgb": [0.0, 0.0, 0.0],
            "mean_luminance": 0.0,
            "luminance_stddev": 0.0,
            "p95_p05_luminance_span": 0.0,
            "edge_density_pct": 0.0,
            "strong_edge_density_pct": 0.0,
        }

    crop = im if (rx0 == 0 and ry0 == 0 and rx1 == w and ry1 == h) else im.crop((rx0, ry0, rx1, ry1))
    colors = _get_colors_fast(crop, total)
    lum_hist = [0] * 256
    non_black = total
    sum_r = 0
    sum_g = 0
    sum_b = 0
    sum_lum = 0.0
    sum_lum_sq = 0.0

    for cnt, (r, g, b) in colors:
        if r == 0 and g == 0 and b == 0:
            non_black -= cnt
        sum_r += cnt * r
        sum_g += cnt * g
        sum_b += cnt * b
        lum = _luminance(r, g, b)
        sum_lum += cnt * lum
        sum_lum_sq += cnt * (lum * lum)
        lum_bin = int(round(lum))
        if lum_bin < 0:
            lum_bin = 0
        elif lum_bin > 255:
            lum_bin = 255
        lum_hist[lum_bin] += cnt

    mean_lum = sum_lum / total
    variance = max(0.0, (sum_lum_sq / total) - (mean_lum * mean_lum))
    std_lum = math.sqrt(variance)

    def percentile_from_hist(pct: float) -> int:
        target = total * pct
        acc = 0
        for bucket, cnt in enumerate(lum_hist):
            acc += cnt
            if acc >= target:
                return bucket
        return 255

    p05 = percentile_from_hist(0.05)
    p95 = percentile_from_hist(0.95)
    dom_rgb, dom_cnt = _resolve_dominant_color(crop, colors)

    interior_total = max(0, (rw - 1) * (rh - 1))
    edge_pixels, strong_edge_pixels = _edge_counts_fast(
        crop, rw, rh, edge_l1_threshold, strong_edge_l1_threshold
    )
    edge_pct = (100.0 * edge_pixels / interior_total) if interior_total else 0.0
    strong_edge_pct = (100.0 * strong_edge_pixels / interior_total) if interior_total else 0.0

    return {
        "bounds": [rx0, ry0, rx1, ry1],
        "pixels": total,
        "non_black_pixels": non_black,
        "non_black_pct": round(100.0 * non_black / total, 4),
        "unique_colors": len(colors),
        "dominant_color_rgb": list(dom_rgb),
        "dominant_color_pct": round(100.0 * dom_cnt / total, 4),
        "mean_rgb": [
            round(sum_r / total, 2),
            round(sum_g / total, 2),
            round(sum_b / total, 2),
        ],
        "mean_luminance": round(mean_lum, 3),
        "luminance_stddev": round(std_lum, 3),
        "p05_luminance": p05,
        "p95_luminance": p95,
        "p95_p05_luminance_span": p95 - p05,
        "edge_pixels": edge_pixels,
        "edge_density_pct": round(edge_pct, 4),
        "strong_edge_density_pct": round(strong_edge_pct, 4),
    }


def _menubar_border_gradient(im: Image.Image, bar_y1: int = MENUBAR_Y1) -> float:
    """Computes max horizontal-row vertical RGB transition near the bottom of the menu bar."""
    w, h = im.size
    if w == 0 or h <= bar_y1 + 2:
        return 0.0
    y_start = max(1, bar_y1 - 10)
    y_end = min(h - 1, bar_y1 + 4)
    if y_start >= y_end:
        return 0.0
    diff_strip = ImageChops.difference(
        im.crop((0, y_start - 1, w, y_end - 1)),
        im.crop((0, y_start, w, y_end)),
    )
    best = 0.0
    for ry in range(y_end - y_start):
        h_hist = diff_strip.crop((0, ry, w, ry + 1)).histogram()
        diff_sum = sum((idx & 255) * cnt for idx, cnt in enumerate(h_hist) if cnt)
        avg_l1 = diff_sum / w
        if avg_l1 > best:
            best = avg_l1
    return round(best, 3)


def analyze_framebuffer_image(
    im: Image.Image,
    expected_width: int = DEFAULT_WIDTH,
    expected_height: int = DEFAULT_HEIGHT,
) -> dict[str, Any]:
    """Computes full-frame, top menu-bar, and center window pixel metrics on an RGB image."""
    rgb = im if im.mode == "RGB" else im.convert("RGB")
    w, h = rgb.size
    raw = rgb.tobytes()
    total_pixels = w * h
    rgb_sha256 = hashlib.sha256(raw).hexdigest()

    colors = _get_colors_fast(rgb, total_pixels)
    non_black = total_pixels
    non_near_black = 0
    sum_lum = 0.0
    sum_lum_sq = 0.0

    for cnt, (r, g, b) in colors:
        if r == 0 and g == 0 and b == 0:
            non_black -= cnt
        elif r > 4 or g > 4 or b > 4:
            non_near_black += cnt
        lum = _luminance(r, g, b)
        sum_lum += cnt * lum
        sum_lum_sq += cnt * (lum * lum)

    mean_lum = (sum_lum / total_pixels) if total_pixels else 0.0
    std_lum = (
        math.sqrt(max(0.0, (sum_lum_sq / total_pixels) - (mean_lum * mean_lum)))
        if total_pixels
        else 0.0
    )
    dom_rgb, dom_cnt = _resolve_dominant_color(rgb, colors, raw_bytes=raw)
    non_black_pct = (100.0 * non_black / total_pixels) if total_pixels else 0.0
    non_near_black_pct = (100.0 * non_near_black / total_pixels) if total_pixels else 0.0
    unique_colors = len(colors)

    menubar = _region_stats(rgb, 0, MENUBAR_Y0, w, min(h, MENUBAR_Y1))
    menubar["boundary_vertical_l1_max"] = _menubar_border_gradient(rgb, MENUBAR_Y1)

    cx0 = CENTER_X0 if w >= DEFAULT_WIDTH else int(round(w * (CENTER_X0 / DEFAULT_WIDTH)))
    cx1 = CENTER_X1 if w >= DEFAULT_WIDTH else int(round(w * (CENTER_X1 / DEFAULT_WIDTH)))
    cy0 = CENTER_Y0 if h >= DEFAULT_HEIGHT else int(round(h * (CENTER_Y0 / DEFAULT_HEIGHT)))
    cy1 = CENTER_Y1 if h >= DEFAULT_HEIGHT else int(round(h * (CENTER_Y1 / DEFAULT_HEIGHT)))
    center = _region_stats(rgb, cx0, cy0, cx1, cy1)
    cascade = _region_stats(
        rgb,
        min(24, w // 4),
        min(40, h // 4),
        min(w, max(64, int(round(w * 0.54)))),
        min(h, max(96, int(round(h * 0.58)))),
    )
    region_has_window = any(
        reg["dominant_color_pct"] <= 99.2
        and reg["luminance_stddev"] >= 6.0
        and reg["edge_density_pct"] >= 0.15
        for reg in (center, cascade)
    )

    if non_black == 0 or unique_colors <= 1 and dom_rgb == (0, 0, 0):
        classification = "blank"
    elif unique_colors == 1 or (
        center["dominant_color_pct"] > 99.8
        and cascade["dominant_color_pct"] > 99.8
        and menubar["unique_colors"] == 1
    ):
        classification = "solid_fill"
    elif dom_rgb == (0, 0, 0) and (
        (100.0 * dom_cnt / max(1, total_pixels)) >= 90.0
        or ((100.0 * dom_cnt / max(1, total_pixels)) >= 82.0 and unique_colors <= 16)
    ):
        classification = "text_console_or_splash"
    elif unique_colors >= 16 and region_has_window and non_black_pct >= 5.0:
        classification = "gui_window"
    else:
        classification = "partial_or_splash_graphic"

    return {
        "width": w,
        "height": h,
        "total_pixels": total_pixels,
        "expected_size": [expected_width, expected_height],
        "expected_resolution_match": (w == expected_width and h == expected_height),
        "rgb_sha256": rgb_sha256,
        "non_black_pixels": non_black,
        "non_black_pct": round(non_black_pct, 4),
        "non_near_black_pct": round(non_near_black_pct, 4),
        "unique_colors": unique_colors,
        "dominant_bg_rgb": list(dom_rgb),
        "dominant_bg_pct": round(100.0 * dom_cnt / max(1, total_pixels), 4),
        "mean_luminance": round(mean_lum, 3),
        "luminance_stddev": round(std_lum, 3),
        "menubar_region": menubar,
        "center_window_region": center,
        "cascade_window_region": cascade,
        "classification": classification,
    }
