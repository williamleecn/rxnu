#!/usr/bin/env python3
"""macOS 26.7.3 Tahoe (`25G342`) Window Focus, GOP Cursor Gate, Settlement & Deterministic `Cmd+Q` Teardown.

Extracted from `macos26_gui_apps.py` for `< 450`-line universal Python modularity (`Phase LXIV`), providing:
  - `check_tahoe_sched_exits` across all 36 Tahoe Aqua stages (including `FileSystemUIAgent` & `Dwell Control`).
  - `pick_window_focus_xy`, `capture_gop_cursor_gate`, `wait_window_settled`, and `quit_app_and_verify_springboard`.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath, re, shutil, time  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from macos26_harness_core import (  # noqa: E402
    CRITICAL_TAHOE_COMMS, TAHOE_CLEAN_CHILD_PREFIXES, CrashWatchdog, GateAssertionError, PipelineContext,
    _fail_gate, compare_png_frames, compute_window_diff_bbox, has_rendered_alert_sheet, locate_alert_quit_button,
    locate_window_close_traffic_light, measure_alert_sheet_interior_diff, parse_sched_exit_code,
    parse_tag_int, qmp_key_event, qmp_move_and_click, qmp_send_key_chord, run_fb_verifier,
)
from macos26_gui_shims import GUEST_MUA_QUIT_FLAG, GUEST_VAR_TMP, seq_tokens  # noqa: E402
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402


def check_tahoe_sched_exits(sched_text: str, allowed_sigterm_pids: set[int]) -> None:
    CrashWatchdog.check_sched_exits(sched_text, allowed_sigterm_pids=allowed_sigterm_pids)
    extra_comms = (
        "Boot Recovery Assistant", "Lock", "FindMyMacMessenger", "eaptlstrust",
        "webdav_cert_ui", "DiskImages UI Agent", "WiFiAgent", "AccessibilityVisualsAgent",
        "DiskImageMounter", "TextInputSwitcher", "FontRegistryUIAgent", "NetAuthAgent",
        "Installer Progress", "AppSSOAgent", "FileSystemUIAgent", "Dwell Control",
    )
    helpers = (
        "osinstallersetupd", "osishelperd", "OSInstallerSetup",
        "InstallAssistant_springboard", "recoverydiagnosed", "startupdiskhelper",
    )
    for raw_ln in sched_text.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, code_v, comm = int(m.group(1)), int(m.group(2)), m.group(3)
            if code_v in (-15, -9) and (
                pid_v in allowed_sigterm_pids or comm.startswith(TAHOE_CLEAN_CHILD_PREFIXES)
                or any(h in comm for h in helpers)
            ):
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in (*CRITICAL_TAHOE_COMMS, *extra_comms)):
                raise GateAssertionError(f"Critical Tahoe GUI process fatal exit: {ln}")


def pick_window_focus_xy(
    before_png: Path, app_png: Path, fallback: tuple[int, int] = (220, 220), top_header: bool = False,
) -> tuple[int, int]:
    if not before_png.is_file() or not app_png.is_file():
        return fallback
    with Image.open(before_png) as im0, Image.open(app_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size == rgb1.size and rgb1.height > 100 and rgb1.width > 100:
            px0, px1 = rgb0.load(), rgb1.load()
            pts = [
                (x, y) for y in range(64, rgb1.height - 36, 4) for x in range(24, rgb1.width - 24, 4)
                if max(abs(a - b) for a, b in zip(px0[x, y], px1[x, y])) >= 16
            ]
            if len(pts) >= 40:
                top_y = sorted(p[1] for p in pts)[len(pts) // 20]
                body = (
                    [p for p in pts if top_y + 18 <= p[1] <= top_y + 44]
                    if top_header else [p for p in pts if p[1] >= top_y + 40]
                ) or pts
                bxs, bys = sorted(p[0] for p in body), sorted(p[1] for p in body)
                mx, my = bxs[len(bxs) // 2], bys[len(bys) // 2]
                bx, by = min(body, key=lambda p: (p[0] - mx) ** 2 + (p[1] - my) ** 2)
                return int(bx), int(by)
    bbox = compute_window_diff_bbox(before_png, app_png)
    if not bbox or (bbox[2] - bbox[0]) < 80 or (bbox[3] - bbox[1]) < 60:
        return fallback
    hy = min(bbox[3] - 24, bbox[1] + 28) if top_header else max(bbox[1] + 56, min(bbox[3] - 36, (bbox[1] + bbox[3]) // 2))
    return int((bbox[0] + bbox[2]) // 2), int(hy)


def capture_gop_cursor_gate(
    ctx: PipelineContext, slug: str, tag: str, pre_xy: tuple[int, int], dest_xy: tuple[int, int], extra_args: tuple[str, ...] = (),
) -> tuple[Path, Path, dict[str, Any]]:
    out_png, after_png, out_json = ctx.stage_out / f"{slug}_gop.png", ctx.stage_out / f"{slug}_after_cursor.png", ctx.stage_out / f"{slug}_gop.json"
    rc, rep = 1, {}
    for attempt, (dx, settle_mul) in enumerate(((0, 1.0), (28, 1.8), (-28, 2.5)), 1):
        px = (max(48, min(1220, pre_xy[0] + dx)), max(48, min(752, pre_xy[1] + dx)))
        tx = (max(48, min(1220, dest_xy[0] - dx)), max(48, min(752, dest_xy[1] - dx)))
        qmp_move_and_click(ctx.qmp_sock, px[0], px[1], click=False)
        time.sleep((0.55 if attempt == 1 else 1.1) if ctx.is_tcg else 0.35)
        settle_ms = max(int(ctx.cursor_settle_ms * settle_mul), ctx.cursor_settle_ms)
        args = [
            "--pmemsave-gop", *extra_args, "--cursor-diff", "--cursor-abs-x", str(tx[0]), "--cursor-abs-y", str(tx[1]),
            "--cursor-settle-ms", str(settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(out_png), "--out-after-png", str(after_png),
        ]
        lbl = tag if attempt == 1 else f"{tag}-retry{attempt - 1}"
        rc, rep = run_fb_verifier(ctx.qmp_sock, args, out_json, ctx.env, ctx.logger, lbl, ctx.repo_root)
        if rc == 0 and rep.get("passed"):
            return out_png, out_json, rep
        time.sleep(1.3 if ctx.is_tcg else 0.4)
    _fail_gate(ctx, f"{slug}_gop_gate", f"{slug} GOP/cursor gate failed: {rep.get('failures')}")
    return out_png, out_json, rep


def wait_window_settled(
    ctx: PipelineContext, slug: str, min_changed_px: int, ref_png: Path, base_sha: str, app_pid: int,
    max_polls: int = 84, nudge_hotkey: tuple[str, tuple[str, ...]] | None = None,
    min_unique_colors: int = 0, extra_fb_args: tuple[str, ...] = (),
) -> tuple[bool, int, Path]:
    poll_png, prev_png, poll_json = ctx.stage_out / f"{slug}_poll_gop.png", ctx.stage_out / f"{slug}_prev_gop.png", ctx.stage_out / f"{slug}_poll.json"
    lead_s, settle_s = (1.5, 1.0) if ctx.is_tcg else (0.55, 0.6)
    seen, settled, settle_polls, delta_px, prev_sha = False, False, 0, 0, ""
    fb_args = ["--pmemsave-gop", *(("--assert-gui-window", *extra_fb_args) if extra_fb_args else ()), "--out-png", str(poll_png)]
    for p_idx in range(1, max_polls + 1):
        ctx.check_alive(f"{slug}_window_poll")
        time.sleep(settle_s if seen else (lead_s if p_idx == 1 else ctx.poll_slice_s))
        _, rep = run_fb_verifier(ctx.qmp_sock, fb_args, poll_json, ctx.env, ctx.logger, f"{slug}-poll-{p_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        cur_sha = an.get("rgb_sha256", "")
        gui_ok = an.get("classification") == "gui_window" or bool(extra_fb_args and rep.get("passed"))
        if gui_ok and cur_sha and cur_sha != base_sha and poll_png.is_file():
            if seen and cur_sha == prev_sha:
                return True, delta_px, poll_png
            cur_d = int(compare_png_frames(ref_png, poll_png).get("changed_pixels", 0))
            if cur_d >= min_changed_px and (min_unique_colors <= 0 or int(an.get("unique_colors", 0)) >= min_unique_colors):
                delta_px = cur_d
                if not seen:
                    seen, prev_sha = True, cur_sha
                    shutil.copy2(poll_png, prev_png)
                    continue
                settle_polls += 1
                inter_d = int(compare_png_frames(prev_png, poll_png).get("changed_pixels", 0))
                prev_sha = cur_sha
                shutil.copy2(poll_png, prev_png)
                if inter_d <= 220 or settle_polls >= 2:
                    settled = True
                    break
        if not seen and p_idx in (14, 30, 48):
            if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{slug}_alive_{p_idx}", ctx.proc, timeout_s=25.0)[0] != 0:
                _fail_gate(ctx, f"{slug}_early_exit", f"{slug} process (pid={app_pid}) exited before rendering window")
            if p_idx == 14 and nudge_hotkey is not None:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, nudge_hotkey[0], modifiers=nudge_hotkey[1], hold_ms=90, inter_delay_ms=80)
    return (seen and settled), delta_px, poll_png


def quit_app_and_verify_springboard(
    ctx: PipelineContext, slug: str, app_name: str, app_pid: int, sb_pid: int,
    app_png: Path, app_sha: str, focus_xy: tuple[int, int] = (220, 220),
    modal_dismiss_keys: tuple[str, ...] = (), confirm_enter_on_retry: bool = False,
    agent_label: str | None = None, require_clean_cmd_q: bool = True, quit_strategy: str = "cmd_q",
    ref_png: Path | None = None,
) -> tuple[str, int, Path, str]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    plist_cleanup = f"(/bin/launchctl bootout gui/0/{agent_label} >/dev/null 2>&1 || true); /bin/rm -f {posixpath.join(GUEST_VAR_TMP, agent_label + '.plist')}; " if agent_label else ""
    sched_holder: list[str] = []

    def wait_exit_batched(polls: int, step_s: float, tag: str) -> bool:
        cmd = (
            f'(for _i in {seq_tokens(polls)}; do if ! kill -0 {app_pid} 2>/dev/null; then {plist_cleanup}'
            f'kill -0 {sb_pid} 2>/dev/null; echo "SB_RC=$?"; echo "APP_EXIT=1"; '
            f'/usr/sbin/sysctl kern.rxnu_sched_dump; exit 0; fi; /bin/sleep {step_s:.2f}; done; echo "APP_EXIT=0")'
        )
        _, out = ctx.serial.run_cmd(cmd, tag, ctx.proc, timeout_s=max(30.0, polls * step_s + 18.0))
        if parse_tag_int(out, "APP_EXIT") == 1:
            sched_holder[:] = [out]
            return True
        return False

    exited, quit_method = False, "cmd_q"
    if quit_strategy == "cmd_q_confirm_sheet":
        sheet_png, sheet_json = ctx.stage_out / f"{slug}_quit_sheet_gop.png", ctx.stage_out / f"{slug}_quit_sheet.json"
        qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.9 if ctx.is_tcg else 0.35)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        qb_x, qb_y = (640, 493)
        for sh_idx in range(1, 8):
            ctx.check_alive(f"{slug}_sheet_poll")
            time.sleep(1.3 if ctx.is_tcg else 0.5)
            run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(sheet_png)], sheet_json, ctx.env, ctx.logger, f"{slug}-sheet-{sh_idx}", ctx.repo_root)
            rendered, (qb_x, qb_y) = has_rendered_alert_sheet(app_png, sheet_png)
            if rendered:
                break
            if sh_idx == 4 and measure_alert_sheet_interior_diff(app_png, sheet_png)[0] < 2000:
                qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.75 if ctx.is_tcg else 0.3)
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_key_event(qmp, "meta_l", False)
                    qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        qmp_move_and_click(ctx.qmp_sock, qb_x, qb_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if wait_exit_batched(10 if ctx.is_tcg else 6, 0.65 if ctx.is_tcg else 0.35, f"{slug}_qsheet1"):
            exited, quit_method = True, "cmd_q_confirm_sheet_click"
        else:
            run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(sheet_png)], sheet_json, ctx.env, ctx.logger, f"{slug}-sheet-recheck", ctx.repo_root)
            rendered, (qb_x, qb_y) = has_rendered_alert_sheet(app_png, sheet_png)
            if not rendered:
                qb_x, qb_y = locate_alert_quit_button(app_png, sheet_png, default=(640, 493))
            qmp_move_and_click(ctx.qmp_sock, qb_x, qb_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.35 if ctx.is_tcg else 0.15)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "tab", hold_ms=75, inter_delay_ms=60)
                time.sleep(0.35 if ctx.is_tcg else 0.15)
                qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
            if wait_exit_batched(12 if ctx.is_tcg else 6, 0.7 if ctx.is_tcg else 0.35, f"{slug}_qsheet2"):
                exited, quit_method = True, "cmd_q_confirm_sheet_retry"
    elif quit_strategy == "mua_quit":
        qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.6 if ctx.is_tcg else 0.25)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        if wait_exit_batched(3, 0.55 if ctx.is_tcg else 0.3, f"{slug}_mua_cmdq"):
            exited, quit_method = True, "cmd_q"
        else:
            ctx.serial.run_cmd(f"printf '1\\n' > {GUEST_MUA_QUIT_FLAG}", f"{slug}_mua_flag", ctx.proc, timeout_s=15.0)
            if wait_exit_batched(12 if ctx.is_tcg else 6, 0.55 if ctx.is_tcg else 0.3, f"{slug}_mua_exit0"):
                exited, quit_method = True, "clean_exit0"
    elif quit_strategy == "cmd_q_or_close":
        qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.8 if ctx.is_tcg else 0.35)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        if wait_exit_batched(14 if ctx.is_tcg else 8, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q1"):
            exited, quit_method = True, "cmd_q"
        else:
            red_xy = locate_window_close_traffic_light(ref_png or app_png, app_png, fallback=(336, 198))
            qmp_move_and_click(ctx.qmp_sock, red_xy[0], red_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            if wait_exit_batched(14 if ctx.is_tcg else 8, 0.7 if ctx.is_tcg else 0.35, f"{slug}_close"):
                exited, quit_method = True, "traffic_light_close_terminate"
    else:
        qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.85 if ctx.is_tcg else 0.35)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            if modal_dismiss_keys:
                qmp_send_key_chord(qmp, modal_dismiss_keys[0], hold_ms=95, inter_delay_ms=80)
            else:
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        if confirm_enter_on_retry:
            exited = wait_exit_batched(3, 0.65 if ctx.is_tcg else 0.35, f"{slug}_q1a")
            if not exited:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
                exited = wait_exit_batched(16 if ctx.is_tcg else 10, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q1b")
        else:
            exited = wait_exit_batched(16 if ctx.is_tcg else 10, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q1")
        if not exited:
            alt_xy = (max(60, focus_xy[0] - 40), max(80, focus_xy[1] - 24)) if focus_xy != (180, 200) else (320, 260)
            qmp_move_and_click(ctx.qmp_sock, alt_xy[0], alt_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.85 if ctx.is_tcg else 0.35)
            if modal_dismiss_keys:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, modal_dismiss_keys[0], hold_ms=95, inter_delay_ms=80)
                if wait_exit_batched(10 if ctx.is_tcg else 6, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q2a"):
                    exited, quit_method = True, "cmd_q_retry"
            if not exited:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_key_event(qmp, "meta_l", False)
                    qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=100, inter_delay_ms=80)
                    if confirm_enter_on_retry:
                        time.sleep(0.6 if ctx.is_tcg else 0.25)
                        qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
                if wait_exit_batched(14 if ctx.is_tcg else 8, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q2"):
                    exited, quit_method = True, "cmd_q_retry"
            if not exited:
                qmp_move_and_click(ctx.qmp_sock, 480, 320, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.95 if ctx.is_tcg else 0.4)
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_key_event(qmp, "meta_l", False)
                    qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=105, inter_delay_ms=85)
                if wait_exit_batched(16 if ctx.is_tcg else 8, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q3_cmdq"):
                    exited, quit_method = True, "cmd_q_retry"

    if not exited and not require_clean_cmd_q:
        ctx.allowed_sigterm_pids.add(app_pid)
        ctx.serial.run_cmd(f"{plist_cleanup}kill -TERM {app_pid} 2>/dev/null || true", f"{slug}_sigterm", ctx.proc, timeout_s=25.0)
        if wait_exit_batched(14 if ctx.is_tcg else 8, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q3"):
            exited, quit_method = True, "bootout_sigterm_fallback"
    if not exited:
        _fail_gate(ctx, f"{slug}_exit_timeout", f"{app_name} (pid={app_pid}) did not exit cleanly via {quit_strategy}")

    sched_out = sched_holder[0]
    check_tahoe_sched_exits(sched_out, ctx.allowed_sigterm_pids)
    exit_code = parse_sched_exit_code(sched_out, app_pid)
    if (require_clean_cmd_q or quit_method != "bootout_sigterm_fallback") and exit_code is not None and exit_code != 0:
        _fail_gate(ctx, f"{slug}_exit_code", f"{app_name} exited with non-zero code={exit_code} after {quit_method}")
    if parse_tag_int(sched_out, "SB_RC") != 0:
        _fail_gate(ctx, f"{slug}_sb_dead", f"Recovery Springboard (pid={sb_pid}) died after quitting {app_name}")

    post_png, post_json, post_sha = ctx.stage_out / f"{slug}_restored_gop.png", ctx.stage_out / f"{slug}_restored.json", app_sha
    for r_idx in range(1, 36):
        ctx.check_alive(f"{slug}_restore_poll")
        time.sleep((1.0 if r_idx == 1 else ctx.poll_slice_s) if ctx.is_tcg else (0.45 if r_idx == 1 else 0.9))
        _, r_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(post_png)], post_json, ctx.env, ctx.logger, f"{slug}-restore-{r_idx}", ctx.repo_root)
        an_r = r_rep.get("analysis", {})
        cur_sha = an_r.get("rgb_sha256", "")
        if an_r.get("classification") == "gui_window" and cur_sha and cur_sha != app_sha and post_png.is_file():
            if int(an_r.get("unique_colors", 0)) >= 1400 and int(compare_png_frames(app_png, post_png).get("changed_pixels", 0)) >= 8000:
                post_sha = cur_sha
                break
    return quit_method, (exit_code if exit_code is not None else 0), (post_png if post_png.is_file() else app_png), post_sha


__all__ = [
    "capture_gop_cursor_gate",
    "check_tahoe_sched_exits",
    "pick_window_focus_xy",
    "quit_app_and_verify_springboard",
    "wait_window_settled",
]
