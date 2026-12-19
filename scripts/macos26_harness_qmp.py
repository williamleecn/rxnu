#!/usr/bin/env python3
"""QMP Input Injection, Framebuffer Verifier Runner & Aqua Window/Sheet Pixel Detectors.

Extracted from `macos26_harness_core.py` for Phase LXIII `< 500`-line Python modularity (`v62.0.0` GA).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import contextlib, io, json, subprocess, time  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from verify_qemu_framebuffer import QmpSession, compute_cursor_frame_diff, main as _fb_verifier_main  # noqa: E402

SCREEN_W, SCREEN_H, TABLET_ABS_MAX = 1280, 800, 32767
TERMINAL_TTVIEW_CENTER, ALERT_QUIT_BUTTON_DEFAULT, TAHOE_SHEET_QUIT_DEFAULT = (220, 240), (640, 446), (640, 493)

ASCII_TO_QCODE: dict[str, tuple[bool, str]] = {
    " ": (False, "spc"), "\r": (False, "ret"), "\n": (False, "ret"),
    "\t": (False, "tab"), "\b": (False, "backspace"), "\x1b": (False, "esc"),
}
for _p, _q in (
    ("1!", "1"), ("2@", "2"), ("3#", "3"), ("4$", "4"), ("5%", "5"), ("6^", "6"), ("7&", "7"), ("8*", "8"),
    ("9(", "9"), ("0)", "0"), ("-_", "minus"), ("=+", "equal"), ("[{", "bracket_left"), ("]}", "bracket_right"),
    ("\\|", "backslash"), (";:", "semicolon"), ("'\"", "apostrophe"), ("`~", "grave_accent"),
    (",<", "comma"), (".>", "dot"), ("/?", "slash"),
):
    ASCII_TO_QCODE[_p[0]], ASCII_TO_QCODE[_p[1]] = (False, _q), (True, _q)
for _c in "abcdefghijklmnopqrstuvwxyz":
    ASCII_TO_QCODE[_c], ASCII_TO_QCODE[_c.upper()] = (False, _c), (True, _c)


def qmp_key_event(qmp: QmpSession, qcode: str, down: bool) -> None:
    qmp.execute("input-send-event", {"events": [{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}]})


def qmp_send_key_chord(
    qmp: QmpSession, base_qcode: str, modifiers: tuple[str, ...] = (), mod_lead_ms: int = 20, hold_ms: int = 35, inter_delay_ms: int = 40,
) -> None:
    pressed: list[str] = []
    try:
        for mod in modifiers:
            qmp_key_event(qmp, mod, True)
            pressed.append(mod)
            time.sleep(mod_lead_ms / 1000.0)
        qmp_key_event(qmp, base_qcode, True)
        time.sleep(hold_ms / 1000.0)
        qmp_key_event(qmp, base_qcode, False)
        if pressed:
            time.sleep(mod_lead_ms / 1000.0)
    finally:
        for mod in reversed(pressed):
            with contextlib.suppress(Exception):
                qmp_key_event(qmp, mod, False)
    time.sleep(max(0, inter_delay_ms) / 1000.0)


def qmp_send_ascii_string(qmp: QmpSession, text: str, inter_delay_ms: int = 45, hold_ms: int = 30) -> int:
    normalized = text.replace("\r\n", "\r")
    if bad := next((ch for ch in normalized if ch not in ASCII_TO_QCODE), None):
        raise ValueError(f"Unsupported non-US-ASCII character {bad!r} (ord={ord(bad)})")
    ev_transitions = 0
    for ch in normalized:
        needs_shift, qcode = ASCII_TO_QCODE[ch]
        qmp_send_key_chord(qmp, qcode, ("shift",) if needs_shift else (), hold_ms=hold_ms, inter_delay_ms=inter_delay_ms)
        ev_transitions += 4 if needs_shift else 2
    return ev_transitions


def qmp_move_and_click(
    qmp_sock: Path, px_x: int, px_y: int, click: bool = False, clicks: int = 1, move_lead_s: float = 0.15, hold_s: float = 0.09,
) -> None:
    sx = int(round(max(0, min(SCREEN_W - 1, px_x)) * TABLET_ABS_MAX / (SCREEN_W - 1)))
    sy = int(round(max(0, min(SCREEN_H - 1, px_y)) * TABLET_ABS_MAX / (SCREEN_H - 1)))
    with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
        qmp.execute("input-send-event", {"events": [{"type": "abs", "data": {"axis": "x", "value": sx}}, {"type": "abs", "data": {"axis": "y", "value": sy}}]})
        if click:
            time.sleep(max(0.05, move_lead_s))
            for idx in range(max(1, clicks)):
                if idx > 0:
                    time.sleep(0.08)
                qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
                time.sleep(max(0.04, hold_s))
                qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})


def run_fb_verifier(
    qmp_sock: Path, extra_args: list[str], json_out: Path, env: dict[str, str], logger: Any, label: str, repo_root: Path,
) -> tuple[int, dict[str, Any]]:
    fb_argv = [*(() if "--input-image" in extra_args else ("--qmp", str(qmp_sock))), *extra_args, "--json-out", str(json_out)]
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = int(_fb_verifier_main(fb_argv))
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    except Exception:
        rc = subprocess.run(
            [sys.executable, "-B", str(repo_root / "scripts/verify_qemu_framebuffer.py"), *fb_argv],
            cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=60,
        ).returncode
    data = json.loads(json_out.read_text(encoding="utf-8")) if json_out.is_file() else {}
    an, cd = data.get("analysis", {}), data.get("cursor_diff", {})
    logger.info(
        f"FB [{label}] rc={rc} passed={data.get('passed')} class={an.get('classification')} "
        f"colors={an.get('unique_colors')} menubar_edges={an.get('menubar_region', {}).get('edge_pixels')} "
        f"cursor_moved={cd.get('cursor_moved_ok')}"
    )
    return rc, data


def compare_png_frames(before_png: Path, after_png: Path) -> dict[str, Any]:
    with Image.open(before_png) as im_a, Image.open(after_png) as im_b:
        rgb_a, rgb_b = im_a.convert("RGB"), im_b.convert("RGB")
        rgb_a.load()
        rgb_b.load()
    return compute_cursor_frame_diff(rgb_a, rgb_b)


def compute_window_diff_bbox(before_png: Path, after_png: Path, min_y: int = 24) -> list[int] | None:
    with Image.open(before_png) as im_a, Image.open(after_png) as im_b:
        rgb_a, rgb_b = im_a.convert("RGB"), im_b.convert("RGB")
        if rgb_a.size != rgb_b.size or rgb_a.height <= min_y:
            return None
        sub = compute_cursor_frame_diff(rgb_a.crop((0, min_y, rgb_a.width, rgb_a.height)), rgb_b.crop((0, min_y, rgb_b.width, rgb_b.height)))
    return [int(b[0]), int(b[1]) + min_y, int(b[2]), int(b[3]) + min_y] if (b := sub.get("diff_bbox")) else None


def locate_window_close_traffic_light(before_png: Path, open_png: Path, fallback: tuple[int, int] = (43, 587)) -> tuple[int, int]:
    if not before_png.is_file() or not open_png.is_file():
        return fallback
    with Image.open(before_png) as im0, Image.open(open_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size != rgb1.size:
            return fallback
        reds = [
            (x, y) for y in range(24, rgb1.height) for x in range(0, min(401, rgb1.width))
            if (p1 := rgb1.getpixel((x, y)))[0] >= 190 and p1[1] <= 115 and p1[2] <= 110
            and (p1[0] - p1[1]) >= 85 and max(abs(a - b) for a, b in zip(p1, rgb0.getpixel((x, y)))) >= 18
        ]
    if len(reds) < 16:
        return fallback
    best: list[tuple[int, int]] = []
    for ax, ay in reds[:: max(1, len(reds) // 32)]:
        cand = [p for p in reds if abs(p[0] - ax) < 20 and abs(p[1] - ay) < 20]
        if len(cand) > len(best) and (max(p[0] for p in cand) - min(p[0] for p in cand)) < 20 and (max(p[1] for p in cand) - min(p[1] for p in cand)) < 20:
            best = cand
    return (sum(p[0] for p in best) // len(best), sum(p[1] for p in best) // len(best)) if len(best) >= 16 else fallback


def _pill_quit_xy(
    px1: Any, blue_pts: list[tuple[int, int]], center_ref_x: int, x_lo: int, y_cap: int, thr: int, min_q: int, pad_y: int,
) -> tuple[int, int]:
    bxs, bys = sorted(p[0] for p in blue_pts), sorted(p[1] for p in blue_pts)
    bx0, bx1, by0, by1 = bxs[len(bxs) // 16], bxs[(len(bxs) * 15) // 16], bys[len(bys) // 12], bys[(len(bys) * 11) // 12]
    bw, bh, bcx, bcy = max(1, bx1 - bx0), max(20, min(34, by1 - by0)), (bx0 + bx1) // 2, (by0 + by1) // 2
    if bw < 155 and bcx > center_ref_x + 24:
        return max(x_lo + 20, bx0 - 12 - bw // 2), bcy
    bg_x = max(16, bx0 - 16)
    q_ys = [y for y in range(by1 + 4, min(y_cap, by1 + 48)) if max(abs(c - b) for c, b in zip(px1[bcx, y], px1[bg_x, y])) >= thr]
    return bcx, ((q_ys[0] + q_ys[-1]) // 2 if len(q_ys) >= min_q else min(y_cap - 4, by1 + pad_y + bh // 2))


def locate_alert_quit_button(before_png: Path, sheet_png: Path, default: tuple[int, int] = ALERT_QUIT_BUTTON_DEFAULT) -> tuple[int, int]:
    if not before_png.is_file() or not sheet_png.is_file():
        return default
    with Image.open(before_png) as im0, Image.open(sheet_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size != rgb1.size:
            return default
        w, h, px0, px1 = rgb1.width, rgb1.height, rgb0.load(), rgb1.load()
        x_lo, x_hi, y_lo, y_hi = max(0, w // 2 - 260), min(w, w // 2 + 260), max(24, h // 5), min(h - 24, (h * 4) // 5)
        diff_xs, blue_pts = [], []
        for y in range(y_lo, y_hi, 2):
            for x in range(x_lo, x_hi, 2):
                r0, g0, b0 = px0[x, y]
                r1, g1, b1 = px1[x, y]
                if max(abs(r1 - r0), abs(g1 - g0), abs(b1 - b0)) >= 18:
                    diff_xs.append(x)
                    if r1 <= 58 and 75 <= g1 <= 178 and b1 >= 180 and (b1 - r1) >= 120:
                        blue_pts.append((x, y))
        if len(diff_xs) < 120 or len(blue_pts) < 45:
            return default
        diff_xs.sort()
        return _pill_quit_xy(px1, blue_pts, (diff_xs[len(diff_xs) // 20] + diff_xs[(len(diff_xs) * 19) // 20]) // 2, x_lo, h - 20, 12, 12, 8)


def measure_alert_sheet_interior_diff(before_png: Path, sheet_png: Path) -> tuple[int, list[tuple[int, int]], tuple[int, int]]:
    if not before_png.is_file() or not sheet_png.is_file():
        return 0, [], TAHOE_SHEET_QUIT_DEFAULT
    with Image.open(before_png) as im0, Image.open(sheet_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size != rgb1.size:
            return 0, [], TAHOE_SHEET_QUIT_DEFAULT
        w, h, px0, px1 = rgb1.width, rgb1.height, rgb0.load(), rgb1.load()
        x_lo, x_hi, y_lo, y_hi = max(0, w // 2 - 240), min(w - 1, w // 2 + 240), max(36, 140), min(560, h - 120)
        interior_changed, blue_pts = 0, []
        for y in range(y_lo, y_hi + 1):
            in_cy, in_by = (336 <= y <= 384), (340 <= y <= 520)
            for x in range(x_lo, x_hi + 1):
                if not (in_cy and 616 <= x <= 664):
                    r0, g0, b0 = px0[x, y]
                    r1, g1, b1 = px1[x, y]
                    if max(abs(r1 - r0), abs(g1 - g0), abs(b1 - b0)) >= 8:
                        interior_changed += 1
                        if in_by and r1 < 45 and 95 <= g1 <= 165 and b1 >= 215:
                            blue_pts.append((x, y))
        return (
            (interior_changed, blue_pts, TAHOE_SHEET_QUIT_DEFAULT)
            if len(blue_pts) < 45
            else (interior_changed, blue_pts, _pill_quit_xy(px1, blue_pts, w // 2, x_lo, 560, 10, 10, 10))
        )


def has_rendered_alert_sheet(before_png: Path, sheet_png: Path) -> tuple[bool, tuple[int, int]]:
    interior_changed, blue_pts, quit_xy = measure_alert_sheet_interior_diff(before_png, sheet_png)
    return (interior_changed >= 14000 and len(blue_pts) >= 45), quit_xy
