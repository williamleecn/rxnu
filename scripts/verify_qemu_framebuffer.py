#!/usr/bin/env python3
"""Automated QEMU QMP Framebuffer Capture & WindowServer / Recovery Springboard Pixel Verifier.

Connects to a running QEMU QMP Unix domain socket (or analyzes an offline PPM/PNG frame),
captures multi-head graphic scanouts (`AppleGOPFramebuffer@0` on `-vga std` / `console[0]`
and `VirtIO-GPU 2D` on `vgpu0` / `console[1]`) via QMP `screendump` (PPM -> PNG via Pillow),
computes full-frame, top menu-bar (`y in 0..32`), and center window (`x in 240..1040,
y in 120..680`) pixel/luminance/contrast/edge-density metrics, optionally injects QMP
`input-send-event` mouse movements to measure live cursor-region diffs across consecutive
frames, and enforces `--assert-nonblank`, `--assert-gui-window`, `--assert-cursor-move`,
and strict `--device both` dual-head live Aqua parity CI verification gates.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from PIL import Image

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from fb_verifier_cli import (  # noqa: E402
    _run_cursor_diff_capture,
    build_arg_parser,
    parse_size,
)
from fb_verifier_gates import (  # noqa: E402
    _format_human_summary,
    compute_cursor_frame_diff,
    compute_dual_head_parity,
    evaluate_dual_head_gates,
    evaluate_gates,
)
from fb_verifier_metrics import (  # noqa: E402
    _edge_counts_fast,
    _get_colors_fast,
    _luminance,
    _menubar_border_gradient,
    _region_stats,
    _resolve_dominant_color,
    analyze_framebuffer_image,
)
from fb_verifier_qmp import (  # noqa: E402
    CENTER_X0,
    CENTER_X1,
    CENTER_Y0,
    CENTER_Y1,
    DEFAULT_HEIGHT,
    DEFAULT_WIDTH,
    EXIT_ASSERTION_FAILED,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    MENUBAR_Y0,
    MENUBAR_Y1,
    TABLET_ABS_MAX,
    QmpError,
    QmpSession,
    _L1_CHANNEL_SUM_MATRIX,
    capture_gop_pmemsave_to_png,
    capture_qmp_frame_to_png,
    discover_qom_consoles,
    resolve_screendump_target,
    send_qmp_pointer_move,
)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    exp_w, exp_h = args.expected_size

    is_both = False
    secondary_heads: dict[str, Any] = {}
    dual_head_parity: dict[str, Any] | None = None
    cursor_diff: dict[str, Any] | None = None
    cursor_diffs_by_head: dict[str, dict[str, Any] | None] = {}
    pointer_injection: dict[str, Any] | None = None
    consoles: list[dict[str, Any]] = []
    capture_meta: dict[str, Any] = {}

    try:
        if args.input_image is not None:
            if not args.input_image.exists():
                raise QmpError(f"Input image does not exist: {args.input_image}")
            with Image.open(args.input_image) as src_im:
                primary_im = src_im.convert("RGB")
                primary_im.load()
            capture_meta = {"capture_method": "offline_image", "input_image": str(args.input_image)}
            if args.out_png is not None:
                args.out_png.parent.mkdir(parents=True, exist_ok=True)
                primary_im.save(args.out_png, format="PNG")
                capture_meta["out_png"] = str(args.out_png)
                capture_meta["png_sha256"] = hashlib.sha256(args.out_png.read_bytes()).hexdigest()
            if args.after_image is not None:
                with Image.open(args.after_image) as after_src:
                    after_im = after_src.convert("RGB")
                    after_im.load()
                cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
        else:
            out_png = args.out_png
            temp_out: Path | None = None
            temp_vgpu_out: Path | None = None
            if out_png is None:
                fd, raw_png = tempfile.mkstemp(prefix="rxnu_fb_", suffix=".png")
                os.close(fd)
                temp_out = Path(raw_png)
                out_png = temp_out

            gop_im: Image.Image | None = None
            vgpu_im: Image.Image | None = None
            try:
                with QmpSession(args.qmp, timeout_sec=args.qmp_timeout) as qmp:
                    consoles = discover_qom_consoles(qmp)

                    if args.pmemsave_gop:
                        primary_im, capture_meta = capture_gop_pmemsave_to_png(
                            qmp, out_png=out_png, vram_phys=args.vram_phys, width=exp_w, height=exp_h
                        )
                        capture_device_for_after = "gop"
                    elif args.device.strip().lower() == "both":
                        is_both = True
                        base_stem = out_png.with_suffix("")
                        gop_png = Path(f"{base_stem}_gop.png") if args.out_png else out_png
                        gop_im, gop_meta = capture_qmp_frame_to_png(
                            qmp, out_png=gop_png, device="gop", head=args.head,
                            keep_ppm=args.keep_ppm, consoles=consoles,
                        )
                        gop_analysis = analyze_framebuffer_image(gop_im, exp_w, exp_h)
                        secondary_heads["gop"] = {"capture": gop_meta, "analysis": gop_analysis}

                        if args.out_png:
                            vgpu_png = Path(f"{base_stem}_vgpu0.png")
                        else:
                            temp_vgpu_out = Path(f"{out_png}_vgpu0.png")
                            vgpu_png = temp_vgpu_out

                        vgpu_analysis: dict[str, Any] | None = None
                        try:
                            vgpu_im, vgpu_meta = capture_qmp_frame_to_png(
                                qmp, out_png=vgpu_png, device="vgpu0", head=args.head, consoles=consoles
                            )
                            vgpu_analysis = analyze_framebuffer_image(vgpu_im, exp_w, exp_h)
                            secondary_heads["vgpu0"] = {"capture": vgpu_meta, "analysis": vgpu_analysis}
                        except QmpError as vgpu_err:
                            vgpu_im = None
                            vgpu_analysis = None
                            secondary_heads["vgpu0"] = {"error": f"[vgpu0] capture error: {vgpu_err}"}
                            if not args.out_png and vgpu_png.exists():
                                vgpu_png.unlink(missing_ok=True)

                        dual_head_parity = compute_dual_head_parity(gop_im, vgpu_im, gop_analysis, vgpu_analysis)

                        if (
                            vgpu_im is not None
                            and vgpu_analysis is not None
                            and vgpu_analysis["unique_colors"] > gop_analysis["unique_colors"]
                        ):
                            primary_im = vgpu_im
                            capture_meta = secondary_heads["vgpu0"]["capture"]
                            capture_device_for_after = "vgpu0"
                        else:
                            primary_im = gop_im
                            capture_meta = gop_meta
                            capture_device_for_after = "gop"

                        if args.out_png is not None and Path(capture_meta["out_png"]) != args.out_png:
                            primary_im.save(args.out_png, format="PNG")
                            capture_meta = {**capture_meta, "primary_copied_to_out_png": str(args.out_png)}
                    else:
                        primary_im, capture_meta = capture_qmp_frame_to_png(
                            qmp, out_png=out_png, device=args.device, head=args.head,
                            keep_ppm=args.keep_ppm, consoles=consoles,
                        )
                        capture_device_for_after = args.device

                    if args.cursor_diff:
                        pointer_injection, cursor_diff, cursor_diffs_by_head = _run_cursor_diff_capture(
                            qmp, args, is_both, primary_im, gop_im, vgpu_im,
                            capture_device_for_after, consoles, secondary_heads, exp_w, exp_h,
                        )
            finally:
                if temp_out is not None and temp_out.exists():
                    temp_out.unlink(missing_ok=True)
                    capture_meta.pop("out_png", None)
                    if "gop" in secondary_heads and "capture" in secondary_heads["gop"]:
                        secondary_heads["gop"]["capture"].pop("out_png", None)
                if temp_vgpu_out is not None and temp_vgpu_out.exists():
                    temp_vgpu_out.unlink(missing_ok=True)
                    if "vgpu0" in secondary_heads and "capture" in secondary_heads["vgpu0"]:
                        secondary_heads["vgpu0"]["capture"].pop("out_png", None)

    except (QmpError, OSError) as exc:
        err_report = {"passed": False, "error": str(exc), "failures": [str(exc)]}
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(err_report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(err_report, indent=2))
        print(f"[FB-VERIFY] ERROR: {exc}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR

    if is_both:
        analysis = secondary_heads[capture_device_for_after]["analysis"]
        passed, failures = evaluate_dual_head_gates(
            secondary_heads, dual_head_parity, cursor_diffs_by_head if args.cursor_diff else None, args
        )
    else:
        analysis = analyze_framebuffer_image(primary_im, exp_w, exp_h)
        passed, failures = evaluate_gates(analysis, cursor_diff, args)

    report: dict[str, Any] = {
        "passed": passed, "failures": failures, "qom_consoles": consoles,
        "capture": capture_meta, "analysis": analysis,
    }
    if secondary_heads:
        report["heads"] = secondary_heads
    if dual_head_parity is not None:
        report["dual_head_parity"] = dual_head_parity
    if pointer_injection is not None:
        report["pointer_injection"] = pointer_injection
    if cursor_diff is not None:
        report["cursor_diff"] = cursor_diff

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    print(_format_human_summary(report), file=sys.stderr)
    return EXIT_OK if passed else EXIT_ASSERTION_FAILED


__all__ = [
    "EXIT_OK", "EXIT_RUNTIME_ERROR", "EXIT_ASSERTION_FAILED",
    "DEFAULT_WIDTH", "DEFAULT_HEIGHT", "MENUBAR_Y0", "MENUBAR_Y1",
    "CENTER_X0", "CENTER_X1", "CENTER_Y0", "CENTER_Y1",
    "TABLET_ABS_MAX", "_L1_CHANNEL_SUM_MATRIX",
    "QmpError", "QmpSession",
    "discover_qom_consoles", "resolve_screendump_target",
    "capture_qmp_frame_to_png", "capture_gop_pmemsave_to_png", "send_qmp_pointer_move",
    "_luminance", "_get_colors_fast", "_resolve_dominant_color",
    "_edge_counts_fast", "_region_stats", "_menubar_border_gradient", "analyze_framebuffer_image",
    "compute_cursor_frame_diff", "compute_dual_head_parity",
    "evaluate_gates", "evaluate_dual_head_gates", "_format_human_summary",
    "parse_size", "build_arg_parser", "_run_cursor_diff_capture", "main",
]


if __name__ == "__main__":
    sys.exit(main())
