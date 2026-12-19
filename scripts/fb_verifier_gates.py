#!/usr/bin/env python3
"""Cursor Frame-Diff, Dual-Head Scanout Parity, Assertion Gate Evaluators & Human Summary."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from fb_verifier_dual_head import (  # noqa: E402
    compute_cursor_frame_diff,
    compute_dual_head_parity,
)


def evaluate_gates(
    metrics: dict[str, Any],
    cursor_diff: dict[str, Any] | None,
    args: argparse.Namespace,
) -> tuple[bool, list[str]]:
    """Evaluates `--assert-nonblank`, `--assert-gui-window`, and `--assert-cursor-move` gates."""
    failures: list[str] = []

    if (args.assert_nonblank or args.assert_gui_window) and not args.allow_any_size:
        if not metrics["expected_resolution_match"]:
            failures.append(
                f"resolution {metrics['width']}x{metrics['height']} != expected "
                f"{metrics['expected_size'][0]}x{metrics['expected_size'][1]}"
            )

    if args.assert_nonblank or args.assert_gui_window:
        if metrics["non_black_pct"] < args.min_nonblack_pct:
            failures.append(
                f"non_black_pct {metrics['non_black_pct']:.4f}% < min {args.min_nonblack_pct:.4f}%"
            )
        if metrics["unique_colors"] < args.min_unique_colors:
            failures.append(
                f"unique_colors {metrics['unique_colors']} < min {args.min_unique_colors}"
            )

    if args.assert_gui_window:
        center = metrics["center_window_region"]
        cascade = metrics.get("cascade_window_region", center)
        best_solid = min(center["dominant_color_pct"], cascade["dominant_color_pct"])
        best_contrast = max(center["luminance_stddev"], cascade["luminance_stddev"])
        best_edges = max(center["edge_density_pct"], cascade["edge_density_pct"])
        if metrics["non_black_pct"] < args.min_gui_nonblack_pct:
            failures.append(
                f"gui non_black_pct {metrics['non_black_pct']:.4f}% < min {args.min_gui_nonblack_pct:.4f}%"
            )
        if metrics["unique_colors"] < args.min_gui_colors:
            failures.append(
                f"gui unique_colors {metrics['unique_colors']} < min {args.min_gui_colors}"
            )
        if best_solid > args.max_center_solid_pct:
            failures.append(
                f"window dominant_color_pct {best_solid:.4f}% > "
                f"max {args.max_center_solid_pct:.4f}% (solid fill detected)"
            )
        if best_contrast < args.min_center_contrast:
            failures.append(
                f"window luminance_stddev {best_contrast:.3f} < min {args.min_center_contrast:.3f}"
            )
        if best_edges < args.min_center_edge_pct:
            failures.append(
                f"window edge_density_pct {best_edges:.4f}% < min {args.min_center_edge_pct:.4f}%"
            )

    if args.assert_cursor_move:
        if cursor_diff is None:
            failures.append("--assert-cursor-move requested without --cursor-diff or --after-image")
        elif not cursor_diff.get("cursor_moved_ok"):
            failures.append("cursor_diff changed_pixels == 0 after QMP pointer motion")

    return (len(failures) == 0, failures)


def evaluate_dual_head_gates(
    secondary_heads: dict[str, Any],
    dual_head_parity: dict[str, Any] | None,
    cursor_diffs_by_head: dict[str, dict[str, Any] | None] | None,
    args: argparse.Namespace,
) -> tuple[bool, list[str]]:
    """Evaluates strict `--device both` dual-head live Aqua parity gates across `gop` and `vgpu0`."""
    failures: list[str] = []
    any_assert = bool(
        getattr(args, "assert_nonblank", False)
        or getattr(args, "assert_gui_window", False)
        or getattr(args, "assert_cursor_move", False)
    )
    check_visual = bool(
        getattr(args, "assert_nonblank", False)
        or getattr(args, "assert_gui_window", False)
    )
    min_both_nb = float(getattr(args, "min_both_nonblack_pct", 10.0))
    min_both_uc = int(getattr(args, "min_both_unique_colors", 250))
    max_diff_pct = float(getattr(args, "max_both_head_diff_pct", 8.0))

    for head_name in ("gop", "vgpu0"):
        head_entry = secondary_heads.get(head_name) if secondary_heads else None
        if head_entry is None:
            if any_assert:
                failures.append(f"[{head_name}] capture error: head not captured")
            continue
        if head_entry.get("error"):
            if any_assert:
                raw_err = str(head_entry["error"])
                prefix = f"[{head_name}] capture error:"
                failures.append(raw_err if raw_err.startswith(prefix) else f"{prefix} {raw_err}")
            continue

        head_analysis = head_entry.get("analysis")
        if head_analysis is None and "width" in head_entry and "non_black_pct" in head_entry:
            head_analysis = head_entry
        if head_analysis is None:
            if any_assert:
                failures.append(f"[{head_name}] capture error: missing analysis metrics")
            continue

        head_cd = (
            cursor_diffs_by_head.get(head_name)
            if cursor_diffs_by_head is not None
            else head_entry.get("cursor_diff")
        )
        if getattr(args, "assert_cursor_move", False) and isinstance(head_cd, dict) and head_cd.get("error"):
            failures.append(f"[{head_name}] cursor_diff capture error: {head_cd['error']}")
        _, head_failures = evaluate_gates(head_analysis, head_cd, args)
        for msg in head_failures:
            failures.append(f"[{head_name}] {msg}")

        if check_visual:
            if head_analysis["non_black_pct"] < min_both_nb:
                failures.append(
                    f"[{head_name}] dual-head non_black_pct "
                    f"{head_analysis['non_black_pct']:.4f}% < min {min_both_nb:.4f}%"
                )
            if head_analysis["unique_colors"] < min_both_uc:
                failures.append(
                    f"[{head_name}] dual-head unique_colors "
                    f"{head_analysis['unique_colors']} < min {min_both_uc}"
                )

    if any_assert:
        if dual_head_parity is None:
            failures.append("[dual-head] dual_head_parity missing for [gop] vs [vgpu0]")
        elif not dual_head_parity.get("comparable", False):
            reason = dual_head_parity.get("reason", "heads not comparable")
            failures.append(f"[dual-head] [gop] vs [vgpu0] parity not comparable: {reason}")
        elif float(dual_head_parity.get("mismatch_pct", 100.0)) > max_diff_pct:
            failures.append(
                f"[dual-head] [gop] vs [vgpu0] pixel mismatch "
                f"{dual_head_parity['mismatch_pct']:.4f}% > max {max_diff_pct:.4f}% "
                f"(matching_pixels_pct={dual_head_parity.get('matching_pixels_pct', 0.0):.4f}%)"
            )

    return (len(failures) == 0, failures)


def _format_human_summary(report: dict[str, Any]) -> str:
    m = report["analysis"]
    mb, cw = m["menubar_region"], m["center_window_region"]
    lines = [
        (
            f"[FB-VERIFY] status={'PASS' if report['passed'] else 'FAIL'} "
            f"class={m['classification']} size={m['width']}x{m['height']} "
            f"non_black={m['non_black_pct']:.2f}% unique_colors={m['unique_colors']} "
            f"rgb_sha256={m['rgb_sha256'][:16]}..."
        ),
        (
            f"[FB-MENUBAR y=0..32] mean_lum={mb['mean_luminance']:.2f} "
            f"std_lum={mb['luminance_stddev']:.2f} colors={mb['unique_colors']} "
            f"border_grad={mb['boundary_vertical_l1_max']:.2f}"
        ),
        (
            f"[FB-CENTER x=240..1040,y=120..680] mean_lum={cw['mean_luminance']:.2f} "
            f"contrast_std={cw['luminance_stddev']:.2f} edge_density={cw['edge_density_pct']:.3f}% "
            f"dominant_fill={cw['dominant_color_pct']:.2f}% colors={cw['unique_colors']}"
        ),
    ]
    if report.get("dual_head_parity") is not None:
        dhp = report["dual_head_parity"]
        gs, vs = dhp.get("gop_size"), dhp.get("vgpu0_size")
        gop_dim = f"{gs[0]}x{gs[1]}" if isinstance(gs, list) and len(gs) == 2 else "none"
        vgpu_dim = f"{vs[0]}x{vs[1]}" if isinstance(vs, list) and len(vs) == 2 else "none"
        gop_nb, vgpu_nb = dhp.get("gop_non_black_pct"), dhp.get("vgpu0_non_black_pct")
        gop_nb_s = f"{gop_nb:.2f}%" if isinstance(gop_nb, (int, float)) else "n/a"
        vgpu_nb_s = f"{vgpu_nb:.2f}%" if isinstance(vgpu_nb, (int, float)) else "n/a"
        dh_line = (
            f"[FB-DUAL-HEAD] comparable={dhp.get('comparable')} "
            f"gop={gop_dim}(colors={dhp.get('gop_unique_colors')},non_black={gop_nb_s}) "
            f"vgpu0={vgpu_dim}(colors={dhp.get('vgpu0_unique_colors')},non_black={vgpu_nb_s}) "
            f"matching_pixels_pct={dhp.get('matching_pixels_pct', 0.0):.4f}% "
            f"mismatch_pct={dhp.get('mismatch_pct', 100.0):.4f}% "
            f"exact_rgb={dhp.get('exact_rgb_match')}"
        )
        if not dhp.get("comparable") and dhp.get("reason"):
            dh_line += f" reason={dhp.get('reason')!r}"
        lines.append(dh_line)
    if report.get("cursor_diff") is not None:
        cd = report["cursor_diff"]
        lines.append(
            f"[FB-CURSOR-DIFF] moved={cd.get('cursor_moved_ok')} "
            f"changed_pixels={cd.get('changed_pixels')} ({cd.get('changed_pct', 0.0):.4f}%) "
            f"bbox={cd.get('diff_bbox')}"
        )
    for fail in report["failures"]:
        lines.append(f"[FB-GATE-FAIL] {fail}")
    return "\n".join(lines)


__all__ = [
    "_format_human_summary",
    "compute_cursor_frame_diff",
    "compute_dual_head_parity",
    "evaluate_dual_head_gates",
    "evaluate_gates",
]
