#!/usr/bin/env python3
"""Pillow C Cursor Frame-Diff & Dual-Head (`gop` vs `vgpu0`) Scanout Parity Evaluators."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
from typing import Any

from PIL import Image, ImageChops


def compute_cursor_frame_diff(
    before_im: Image.Image,
    after_im: Image.Image,
    channel_threshold: int = 6,
) -> dict[str, Any]:
    """Computes pixel difference & bounding box between two consecutive frames in Pillow C."""
    a = before_im if before_im.mode == "RGB" else before_im.convert("RGB")
    b = after_im if after_im.mode == "RGB" else after_im.convert("RGB")
    if a.size != b.size:
        return {
            "comparable": False,
            "reason": f"Frame size changed from {a.size} to {b.size}",
            "changed_pixels": 0,
            "changed_pct": 0.0,
            "cursor_moved_ok": False,
        }

    w, h = a.size
    raw_a, raw_b = a.tobytes(), b.tobytes()
    total = w * h
    sha_a = hashlib.sha256(raw_a).hexdigest()
    if raw_a == raw_b or total == 0:
        return {
            "comparable": True,
            "before_rgb_sha256": sha_a,
            "after_rgb_sha256": sha_a,
            "changed_pixels": 0,
            "changed_pct": 0.0,
            "max_channel_delta": 0,
            "diff_bbox": None,
            "diff_bbox_area": 0,
            "cursor_moved_ok": False,
        }

    sha_b = hashlib.sha256(raw_b).hexdigest()
    dr_im, dg_im, db_im = ImageChops.difference(a, b).split()
    max_ch = ImageChops.lighter(ImageChops.lighter(dr_im, dg_im), db_im)
    hist = max_ch.histogram()
    max_delta = next((idx for idx in range(255, -1, -1) if hist[idx]), 0)

    thr = max(0, channel_threshold)
    changed = sum(hist[thr:]) if thr <= 255 else 0
    if changed > 0:
        if thr <= 0:
            bbox: list[int] | None = [0, 0, w, h]
        else:
            raw_bbox = max_ch.point([0] * thr + [255] * (256 - thr)).getbbox()
            bbox = list(raw_bbox) if raw_bbox is not None else None
        bbox_area = ((bbox[2] - bbox[0]) * (bbox[3] - bbox[1])) if bbox is not None else 0
    else:
        bbox, bbox_area = None, 0

    return {
        "comparable": True,
        "before_rgb_sha256": sha_a,
        "after_rgb_sha256": sha_b,
        "changed_pixels": changed,
        "changed_pct": round(100.0 * changed / max(1, total), 4),
        "max_channel_delta": max_delta,
        "diff_bbox": bbox,
        "diff_bbox_area": bbox_area,
        "cursor_moved_ok": changed > 0,
    }


def compute_dual_head_parity(
    gop_im: Image.Image | None,
    vgpu_im: Image.Image | None,
    gop_metrics: dict[str, Any] | None = None,
    vgpu_metrics: dict[str, Any] | None = None,
    channel_tolerance: int = 6,
) -> dict[str, Any]:
    """Computes pixel-level dual-head Aqua scanout parity between `gop` and `vgpu0` in Pillow C."""
    tol = max(0, int(channel_tolerance))
    gop_size = (
        [int(gop_metrics["width"]), int(gop_metrics["height"])]
        if gop_metrics and "width" in gop_metrics and "height" in gop_metrics
        else (list(gop_im.size) if gop_im is not None else None)
    )
    vgpu_size = (
        [int(vgpu_metrics["width"]), int(vgpu_metrics["height"])]
        if vgpu_metrics and "width" in vgpu_metrics and "height" in vgpu_metrics
        else (list(vgpu_im.size) if vgpu_im is not None else None)
    )
    gop_nb = gop_metrics.get("non_black_pct") if gop_metrics else None
    vgpu_nb = vgpu_metrics.get("non_black_pct") if vgpu_metrics else None
    gop_uc = gop_metrics.get("unique_colors") if gop_metrics else None
    vgpu_uc = vgpu_metrics.get("unique_colors") if vgpu_metrics else None
    gop_cls = gop_metrics.get("classification") if gop_metrics else None
    vgpu_cls = vgpu_metrics.get("classification") if vgpu_metrics else None
    lum_delta = (
        round(abs(float(gop_metrics["mean_luminance"]) - float(vgpu_metrics["mean_luminance"])), 4)
        if gop_metrics and vgpu_metrics and "mean_luminance" in gop_metrics and "mean_luminance" in vgpu_metrics
        else None
    )

    def _base_uncomparable(
        reason: str,
        gs: list[int] | None,
        vs: list[int] | None,
        sha_g: str | None,
        sha_v: str | None,
        max_d: int | None = None,
        mean_d: float | None = None,
    ) -> dict[str, Any]:
        return {
            "comparable": False, "reason": reason, "gop_size": gs, "vgpu0_size": vs,
            "gop_rgb_sha256": sha_g, "vgpu0_rgb_sha256": sha_v, "exact_rgb_match": False,
            "channel_tolerance": tol, "total_pixels": 0, "matching_pixels": 0,
            "mismatched_pixels": 0, "matching_pixels_pct": 0.0, "mismatch_pct": 100.0,
            "max_channel_delta": max_d, "mean_max_channel_delta": mean_d, "diff_bbox": None,
            "gop_non_black_pct": gop_nb, "vgpu0_non_black_pct": vgpu_nb,
            "gop_unique_colors": gop_uc, "vgpu0_unique_colors": vgpu_uc,
            "gop_classification": gop_cls, "vgpu0_classification": vgpu_cls,
            "mean_luminance_delta": lum_delta,
        }

    if gop_im is None or vgpu_im is None:
        missing = "gop" if gop_im is None else "vgpu0"
        return _base_uncomparable(
            f"{missing} frame unavailable", gop_size, vgpu_size,
            gop_metrics.get("rgb_sha256") if gop_metrics else None,
            vgpu_metrics.get("rgb_sha256") if vgpu_metrics else None,
        )

    a = gop_im if gop_im.mode == "RGB" else gop_im.convert("RGB")
    b = vgpu_im if vgpu_im.mode == "RGB" else vgpu_im.convert("RGB")
    raw_a, raw_b = a.tobytes(), b.tobytes()
    sha_a = (gop_metrics or {}).get("rgb_sha256") or hashlib.sha256(raw_a).hexdigest()
    sha_b = (vgpu_metrics or {}).get("rgb_sha256") or hashlib.sha256(raw_b).hexdigest()

    if a.size != b.size:
        return _base_uncomparable(
            f"resolution mismatch: gop={a.width}x{a.height} vs vgpu0={b.width}x{b.height}",
            [a.width, a.height], [b.width, b.height], sha_a, sha_b,
        )

    w, h = a.size
    total = w * h
    if total == 0:
        return _base_uncomparable("zero-area framebuffer", [w, h], [w, h], sha_a, sha_b, 0, 0.0)

    if raw_a == raw_b:
        return {
            "comparable": True, "gop_size": [w, h], "vgpu0_size": [w, h],
            "gop_rgb_sha256": sha_a, "vgpu0_rgb_sha256": sha_b, "exact_rgb_match": True,
            "channel_tolerance": tol, "total_pixels": total, "matching_pixels": total,
            "mismatched_pixels": 0, "matching_pixels_pct": 100.0, "mismatch_pct": 0.0,
            "max_channel_delta": 0, "mean_max_channel_delta": 0.0, "diff_bbox": None,
            "gop_non_black_pct": gop_nb, "vgpu0_non_black_pct": vgpu_nb,
            "gop_unique_colors": gop_uc, "vgpu0_unique_colors": vgpu_uc,
            "gop_classification": gop_cls, "vgpu0_classification": vgpu_cls,
            "mean_luminance_delta": lum_delta if lum_delta is not None else 0.0,
        }

    dr_im, dg_im, db_im = ImageChops.difference(a, b).split()
    max_ch = ImageChops.lighter(ImageChops.lighter(dr_im, dg_im), db_im)
    hist = max_ch.histogram()
    max_delta = next((idx for idx in range(255, -1, -1) if hist[idx]), 0)
    mean_max_delta = round(sum(idx * cnt for idx, cnt in enumerate(hist)) / total, 4)
    mismatched = sum(hist[tol + 1 :]) if tol < 255 else 0
    matching = total - mismatched
    if mismatched > 0 and tol < 255:
        raw_bbox = max_ch.point([0] * (tol + 1) + [255] * (255 - tol)).getbbox()
        bbox: list[int] | None = list(raw_bbox) if raw_bbox is not None else None
    else:
        bbox = None

    return {
        "comparable": True, "gop_size": [w, h], "vgpu0_size": [w, h],
        "gop_rgb_sha256": sha_a, "vgpu0_rgb_sha256": sha_b, "exact_rgb_match": False,
        "channel_tolerance": tol, "total_pixels": total, "matching_pixels": matching,
        "mismatched_pixels": mismatched, "matching_pixels_pct": round(100.0 * matching / total, 4),
        "mismatch_pct": round(100.0 * mismatched / total, 4), "max_channel_delta": max_delta,
        "mean_max_channel_delta": mean_max_delta, "diff_bbox": bbox,
        "gop_non_black_pct": gop_nb, "vgpu0_non_black_pct": vgpu_nb,
        "gop_unique_colors": gop_uc, "vgpu0_unique_colors": vgpu_uc,
        "gop_classification": gop_cls, "vgpu0_classification": vgpu_cls,
        "mean_luminance_delta": lum_delta,
    }


__all__ = ["compute_cursor_frame_diff", "compute_dual_head_parity"]
