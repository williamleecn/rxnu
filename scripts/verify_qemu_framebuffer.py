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

QEMU 7.2+ Multi-Head `screendump` Ground Truth (with `-display none`):
  - `/backend/console[0]` binds `-vga std` (`00:01.0` `1234:1111`, `BAR0 = 0xc000_0000`
    UEFI GOP `AppleGOPFramebuffer@0`). Because `-vga std` creates an unattached QDev with
    an empty `id` (`""`), QMP `screendump` with `"device": "VGA"` fails with
    `Device 'VGA' not found`; omitting `"device"` (or passing `--device VGA` / `--device gop`
    in this tool, which automatically resolves `/backend/console[0]`) captures `console[0]`
    cleanly. If QEMU was launched with `-vga none -device VGA,id=vga0`, this tool detects
    `vga0` via QOM and addresses `"device": "vga0"`.
  - `/backend/console[1]` binds `virtio-gpu-pci` (`1af4:1050` `VirtIO-GPU 2D`). To capture
    `console[1]` via QMP `screendump`, QEMU must attach `id=vgpu0` on the device flag
    (`-device virtio-gpu-pci,id=vgpu0,...`), enabling `{"device": "vgpu0", "head": 0}`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any

from PIL import Image

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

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


def parse_size(spec: str) -> tuple[int, int]:
    parts = spec.lower().split("x")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(f"Expected WIDTHxHEIGHT (e.g. 1280x800), got {spec!r}")
    try:
        w = int(parts[0])
        h = int(parts[1])
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid dimensions in {spec!r}") from exc
    if w <= 0 or h <= 0:
        raise argparse.ArgumentTypeError(f"Dimensions must be positive, got {spec!r}")
    return (w, h)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Capture QEMU multi-head framebuffers (`AppleGOPFramebuffer@0` VGA GOP & `vgpu0` "
            "VirtIO-GPU) over QMP and verify rendered WindowServer / Recovery Springboard pixels."
        )
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--qmp", type=Path, help="Path to QEMU QMP Unix domain socket (e.g. qmp.sock)")
    src.add_argument(
        "--input-image", type=Path,
        help="Analyze an existing PNG/PPM framebuffer dump offline without connecting to QMP",
    )

    p.add_argument(
        "--after-image", type=Path,
        help="Optional second offline PNG/PPM frame for offline cursor-region diff testing",
    )
    p.add_argument(
        "--device", default="gop",
        help=(
            "QEMU graphic head to capture: 'gop'/'VGA' (default, console[0] AppleGOPFramebuffer@0), "
            "'vgpu0' (console[1] VirtIO-GPU 2D, requires id=vgpu0 on virtio-gpu-pci), "
            "'both' (captures both GOP and vgpu0 with dual-head parity check), or an explicit QDev id"
        ),
    )
    p.add_argument("--head", type=int, default=0, help="Graphic head index on device (default: 0)")
    p.add_argument(
        "--pmemsave-gop", action="store_true",
        help="Capture GOP framebuffer directly from physical VRAM (--vram-phys) via QMP pmemsave",
    )
    p.add_argument(
        "--vram-phys", type=lambda s: int(s, 0), default=0xC0000000,
        help="Physical address of UEFI GOP linear VRAM for --pmemsave-gop (default: 0xc0000000)",
    )
    p.add_argument("--out-png", type=Path, help="Output PNG path for the captured (or converted) primary frame")
    p.add_argument("--keep-ppm", type=Path, help="Optional path to retain the raw QMP screendump PPM artifact")
    p.add_argument(
        "--json-out", "--out-json", dest="json_out", type=Path,
        help="Optional path to write the structured JSON verification report",
    )
    p.add_argument("--qmp-timeout", type=float, default=10.0, help="QMP socket timeout in seconds (default: 10.0)")

    p.add_argument(
        "--expected-size", type=parse_size, default=(DEFAULT_WIDTH, DEFAULT_HEIGHT),
        help="Expected framebuffer WxH resolution (default: 1280x800)",
    )
    p.add_argument(
        "--allow-any-size", action="store_true",
        help="Do not fail assertion gates when framebuffer size differs from --expected-size",
    )

    p.add_argument(
        "--cursor-diff", action="store_true",
        help="Inject QMP input-send-event pointer motion and diff two consecutive frames",
    )
    p.add_argument(
        "--cursor-input-mode", choices=("both", "abs", "rel"), default="both",
        help="Pointer event type for --cursor-diff: 'abs' (tablet), 'rel' (mouse), or 'both'",
    )
    p.add_argument("--cursor-dx", type=int, default=48, help="Relative mouse dx for --cursor-diff")
    p.add_argument("--cursor-dy", type=int, default=32, help="Relative mouse dy for --cursor-diff")
    p.add_argument(
        "--cursor-abs-x", type=int, default=720,
        help="Target absolute screen X pixel (scaled to 0..32767) for --cursor-diff",
    )
    p.add_argument(
        "--cursor-abs-y", type=int, default=440,
        help="Target absolute screen Y pixel (scaled to 0..32767) for --cursor-diff",
    )
    p.add_argument(
        "--cursor-settle-ms", type=int, default=250,
        help="Milliseconds to wait after QMP input-send-event before second screendump (default: 250)",
    )
    p.add_argument(
        "--out-after-png", type=Path,
        help="Optional PNG path for the post-pointer-move frame during --cursor-diff",
    )

    p.add_argument("--assert-nonblank", action="store_true", help="Exit non-zero (code 2) if frame is blank / black")
    p.add_argument(
        "--assert-gui-window", action="store_true",
        help="Exit non-zero (code 2) unless frame exhibits rendered GUI window contrast & edges",
    )
    p.add_argument(
        "--assert-cursor-move", action="store_true",
        help="Exit non-zero (code 2) unless cursor-diff detects pixel movement across frames",
    )
    p.add_argument("--min-nonblack-pct", type=float, default=0.5)
    p.add_argument("--min-unique-colors", type=int, default=1)
    p.add_argument("--min-gui-nonblack-pct", type=float, default=5.0)
    p.add_argument("--min-gui-colors", type=int, default=16)
    p.add_argument("--max-center-solid-pct", type=float, default=99.2)
    p.add_argument("--min-center-contrast", type=float, default=6.0)
    p.add_argument("--min-center-edge-pct", type=float, default=0.15)
    p.add_argument(
        "--min-both-nonblack-pct", type=float, default=10.0,
        help="Minimum non-black pixel percentage required on BOTH gop and vgpu0 for --device both (default: 10.0)",
    )
    p.add_argument(
        "--min-both-unique-colors", type=int, default=250,
        help="Minimum unique RGB colors required on BOTH gop and vgpu0 for --device both (default: 250)",
    )
    p.add_argument(
        "--max-both-head-diff-pct", type=float, default=8.0,
        help="Maximum allowed pixel mismatch percentage between gop and vgpu0 for --device both (default: 8.0)",
    )
    return p


def _run_cursor_diff_capture(
    qmp: QmpSession,
    args: argparse.Namespace,
    is_both: bool,
    primary_im: Image.Image,
    gop_im: Image.Image | None,
    vgpu_im: Image.Image | None,
    capture_device_for_after: str,
    consoles: list[dict[str, Any]],
    secondary_heads: dict[str, Any],
    exp_w: int,
    exp_h: int,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, dict[str, Any] | None]]:
    """Injects QMP pointer motion and captures post-move frame(s) for `--cursor-diff`."""
    w_now, h_now = primary_im.size
    pointer_injection = send_qmp_pointer_move(
        qmp,
        mode=args.cursor_input_mode,
        rel_dx=args.cursor_dx,
        rel_dy=args.cursor_dy,
        abs_x_px=args.cursor_abs_x,
        abs_y_px=args.cursor_abs_y,
        screen_w=w_now,
        screen_h=h_now,
    )
    time.sleep(max(0, args.cursor_settle_ms) / 1000.0)
    cursor_diff: dict[str, Any] | None = None
    cursor_diffs_by_head: dict[str, dict[str, Any] | None] = {}

    temp_after: Path | None = None
    temp_after_vgpu: Path | None = None
    after_png = args.out_after_png
    if after_png is None:
        fd2, raw_after = tempfile.mkstemp(prefix="rxnu_fb_after_", suffix=".png")
        os.close(fd2)
        temp_after = Path(raw_after)
        after_png = temp_after

    try:
        if args.pmemsave_gop:
            after_im, after_meta = capture_gop_pmemsave_to_png(
                qmp, out_png=after_png, vram_phys=args.vram_phys, width=exp_w, height=exp_h
            )
            cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
            if args.out_after_png is not None:
                cursor_diff["after_png"] = after_meta["out_png"]
        elif is_both:
            assert gop_im is not None
            after_stem = after_png.with_suffix("")
            gop_after_png = Path(f"{after_stem}_gop.png") if args.out_after_png is not None else after_png
            gop_after_im, gop_after_meta = capture_qmp_frame_to_png(
                qmp, out_png=gop_after_png, device="gop", head=args.head, consoles=consoles
            )
            gop_cd = compute_cursor_frame_diff(gop_im, gop_after_im)
            if args.out_after_png is not None:
                gop_cd["after_png"] = gop_after_meta["out_png"]
            cursor_diffs_by_head["gop"] = gop_cd
            secondary_heads["gop"]["cursor_diff"] = gop_cd

            vgpu_after_im: Image.Image | None = None
            if vgpu_im is not None:
                if args.out_after_png is not None:
                    vgpu_after_png = Path(f"{after_stem}_vgpu0.png")
                else:
                    temp_after_vgpu = Path(f"{after_png}_vgpu0.png")
                    vgpu_after_png = temp_after_vgpu
                try:
                    vgpu_after_im, vgpu_after_meta = capture_qmp_frame_to_png(
                        qmp, out_png=vgpu_after_png, device="vgpu0", head=args.head, consoles=consoles
                    )
                    vgpu_cd = compute_cursor_frame_diff(vgpu_im, vgpu_after_im)
                    if args.out_after_png is not None:
                        vgpu_cd["after_png"] = vgpu_after_meta["out_png"]
                    cursor_diffs_by_head["vgpu0"] = vgpu_cd
                    secondary_heads["vgpu0"]["cursor_diff"] = vgpu_cd
                except QmpError as vgpu_after_err:
                    err_cd: dict[str, Any] = {
                        "comparable": False,
                        "reason": str(vgpu_after_err),
                        "error": str(vgpu_after_err),
                        "changed_pixels": 0,
                        "changed_pct": 0.0,
                        "cursor_moved_ok": False,
                    }
                    cursor_diffs_by_head["vgpu0"] = err_cd
                    secondary_heads["vgpu0"]["cursor_diff"] = err_cd

            chosen_after_im = (
                vgpu_after_im
                if (
                    capture_device_for_after == "vgpu0"
                    and vgpu_after_im is not None
                    and "vgpu0" in cursor_diffs_by_head
                    and not (cursor_diffs_by_head["vgpu0"] or {}).get("error")
                )
                else gop_after_im
            )
            if args.out_after_png is not None:
                chosen_after_im.save(args.out_after_png, format="PNG")
            cursor_diff = cursor_diffs_by_head.get(capture_device_for_after) or gop_cd
        else:
            after_im, after_meta = capture_qmp_frame_to_png(
                qmp, out_png=after_png, device=capture_device_for_after, head=args.head, consoles=consoles
            )
            cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
            if args.out_after_png is not None:
                cursor_diff["after_png"] = after_meta["out_png"]
    finally:
        if temp_after is not None and temp_after.exists():
            temp_after.unlink(missing_ok=True)
        if temp_after_vgpu is not None and temp_after_vgpu.exists():
            temp_after_vgpu.unlink(missing_ok=True)

    return pointer_injection, cursor_diff, cursor_diffs_by_head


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
            capture_meta = {
                "capture_method": "offline_image",
                "input_image": str(args.input_image),
            }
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
                            capture_meta = {
                                **capture_meta,
                                "primary_copied_to_out_png": str(args.out_png),
                            }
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
            secondary_heads,
            dual_head_parity,
            cursor_diffs_by_head if args.cursor_diff else None,
            args,
        )
    else:
        analysis = analyze_framebuffer_image(primary_im, exp_w, exp_h)
        passed, failures = evaluate_gates(analysis, cursor_diff, args)

    report: dict[str, Any] = {
        "passed": passed,
        "failures": failures,
        "qom_consoles": consoles,
        "capture": capture_meta,
        "analysis": analysis,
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
    "parse_size", "build_arg_parser", "main",
]


if __name__ == "__main__":
    sys.exit(main())
