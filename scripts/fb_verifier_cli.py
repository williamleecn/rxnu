#!/usr/bin/env python3
"""CLI Argument Parser & Multi-Head Cursor-Diff Capture Helpers for `verify_qemu_framebuffer.py`.

Extracted from `verify_qemu_framebuffer.py` for Phase LXIII `< 500`-line Python modularity (`v62.0.0` GA).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import os
from pathlib import Path
import tempfile
import time
from typing import Any

from PIL import Image

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from fb_verifier_gates import compute_cursor_frame_diff  # noqa: E402
from fb_verifier_qmp import (  # noqa: E402
    DEFAULT_HEIGHT,
    DEFAULT_WIDTH,
    QmpError,
    QmpSession,
    capture_gop_pmemsave_to_png,
    capture_qmp_frame_to_png,
    send_qmp_pointer_move,
)


def parse_size(spec: str) -> tuple[int, int]:
    parts = spec.lower().split("x")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(f"Expected WIDTHxHEIGHT (e.g. 1280x800), got {spec!r}")
    try:
        w, h = int(parts[0]), int(parts[1])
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
    src.add_argument("--input-image", type=Path, help="Analyze an existing PNG/PPM framebuffer dump offline without connecting to QMP")
    p.add_argument("--after-image", type=Path, help="Optional second offline PNG/PPM frame for offline cursor-region diff testing")
    p.add_argument(
        "--device", default="gop",
        help=(
            "QEMU graphic head to capture: 'gop'/'VGA' (default, console[0] AppleGOPFramebuffer@0), "
            "'vgpu0' (console[1] VirtIO-GPU 2D, requires id=vgpu0 on virtio-gpu-pci), "
            "'both' (captures both GOP and vgpu0 with dual-head parity check), or an explicit QDev id"
        ),
    )
    p.add_argument("--head", type=int, default=0, help="Graphic head index on device (default: 0)")
    p.add_argument("--pmemsave-gop", action="store_true", help="Capture GOP framebuffer directly from physical VRAM (--vram-phys) via QMP pmemsave")
    p.add_argument("--vram-phys", type=lambda s: int(s, 0), default=0xC0000000, help="Physical address of UEFI GOP linear VRAM for --pmemsave-gop (default: 0xc0000000)")
    p.add_argument("--out-png", type=Path, help="Output PNG path for the captured (or converted) primary frame")
    p.add_argument("--keep-ppm", type=Path, help="Optional path to retain the raw QMP screendump PPM artifact")
    p.add_argument("--json-out", "--out-json", dest="json_out", type=Path, help="Optional path to write the structured JSON verification report")
    p.add_argument("--qmp-timeout", type=float, default=10.0, help="QMP socket timeout in seconds (default: 10.0)")
    p.add_argument("--expected-size", type=parse_size, default=(DEFAULT_WIDTH, DEFAULT_HEIGHT), help="Expected framebuffer WxH resolution (default: 1280x800)")
    p.add_argument("--allow-any-size", action="store_true", help="Do not fail assertion gates when framebuffer size differs from --expected-size")
    p.add_argument("--cursor-diff", action="store_true", help="Inject QMP input-send-event pointer motion and diff two consecutive frames")
    p.add_argument("--cursor-input-mode", choices=("both", "abs", "rel"), default="both", help="Pointer event type for --cursor-diff: 'abs' (tablet), 'rel' (mouse), or 'both'")
    p.add_argument("--cursor-dx", type=int, default=48, help="Relative mouse dx for --cursor-diff")
    p.add_argument("--cursor-dy", type=int, default=32, help="Relative mouse dy for --cursor-diff")
    p.add_argument("--cursor-abs-x", type=int, default=720, help="Target absolute screen X pixel (scaled to 0..32767) for --cursor-diff")
    p.add_argument("--cursor-abs-y", type=int, default=440, help="Target absolute screen Y pixel (scaled to 0..32767) for --cursor-diff")
    p.add_argument("--cursor-settle-ms", type=int, default=250, help="Milliseconds to wait after QMP input-send-event before second screendump (default: 250)")
    p.add_argument("--out-after-png", type=Path, help="Optional PNG path for the post-pointer-move frame during --cursor-diff")
    p.add_argument("--assert-nonblank", action="store_true", help="Exit non-zero (code 2) if frame is blank / black")
    p.add_argument("--assert-gui-window", action="store_true", help="Exit non-zero (code 2) unless frame exhibits rendered GUI window contrast & edges")
    p.add_argument("--assert-cursor-move", action="store_true", help="Exit non-zero (code 2) unless cursor-diff detects pixel movement across frames")
    p.add_argument("--min-nonblack-pct", type=float, default=0.5)
    p.add_argument("--min-unique-colors", type=int, default=1)
    p.add_argument("--min-gui-nonblack-pct", type=float, default=5.0)
    p.add_argument("--min-gui-colors", type=int, default=16)
    p.add_argument("--max-center-solid-pct", type=float, default=99.2)
    p.add_argument("--min-center-contrast", type=float, default=6.0)
    p.add_argument("--min-center-edge-pct", type=float, default=0.15)
    p.add_argument("--min-both-nonblack-pct", type=float, default=10.0, help="Minimum non-black pixel percentage required on BOTH gop and vgpu0 for --device both")
    p.add_argument("--min-both-unique-colors", type=int, default=250, help="Minimum unique RGB colors required on BOTH gop and vgpu0 for --device both")
    p.add_argument("--max-both-head-diff-pct", type=float, default=8.0, help="Maximum allowed pixel mismatch percentage between gop and vgpu0 for --device both")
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
        qmp, mode=args.cursor_input_mode, rel_dx=args.cursor_dx, rel_dy=args.cursor_dy,
        abs_x_px=args.cursor_abs_x, abs_y_px=args.cursor_abs_y, screen_w=w_now, screen_h=h_now,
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
            after_im, after_meta = capture_gop_pmemsave_to_png(qmp, out_png=after_png, vram_phys=args.vram_phys, width=exp_w, height=exp_h)
            cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
            if args.out_after_png is not None:
                cursor_diff["after_png"] = after_meta["out_png"]
        elif is_both:
            assert gop_im is not None
            after_stem = after_png.with_suffix("")
            gop_after_png = Path(f"{after_stem}_gop.png") if args.out_after_png is not None else after_png
            gop_after_im, gop_after_meta = capture_qmp_frame_to_png(qmp, out_png=gop_after_png, device="gop", head=args.head, consoles=consoles)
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
                    vgpu_after_im, vgpu_after_meta = capture_qmp_frame_to_png(qmp, out_png=vgpu_after_png, device="vgpu0", head=args.head, consoles=consoles)
                    vgpu_cd = compute_cursor_frame_diff(vgpu_im, vgpu_after_im)
                    if args.out_after_png is not None:
                        vgpu_cd["after_png"] = vgpu_after_meta["out_png"]
                    cursor_diffs_by_head["vgpu0"] = vgpu_cd
                    secondary_heads["vgpu0"]["cursor_diff"] = vgpu_cd
                except QmpError as vgpu_after_err:
                    err_cd: dict[str, Any] = {
                        "comparable": False, "reason": str(vgpu_after_err), "error": str(vgpu_after_err),
                        "changed_pixels": 0, "changed_pct": 0.0, "cursor_moved_ok": False,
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
            after_im, after_meta = capture_qmp_frame_to_png(qmp, out_png=after_png, device=capture_device_for_after, head=args.head, consoles=consoles)
            cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
            if args.out_after_png is not None:
                cursor_diff["after_png"] = after_meta["out_png"]
    finally:
        if temp_after is not None and temp_after.exists():
            temp_after.unlink(missing_ok=True)
        if temp_after_vgpu is not None and temp_after_vgpu.exists():
            temp_after_vgpu.unlink(missing_ok=True)

    return pointer_injection, cursor_diff, cursor_diffs_by_head
