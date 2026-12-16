#!/usr/bin/env python3
"""Modular macOS 15.2 Sequoia Graphical RecoveryOS Stage Runners & Springboard UI Specs.

Provides Stage 3 `Recovery Log` (`IFXLogWindowController`) bottom-docked dual-window Aqua
compositing (`y = 562..781`, red close button `(43, 587)`), 1280x800 Recovery Springboard &
Menu Bar coordinates for all 6 official RecoveryOS utilities (`Disk Utility.app`, `Safari.app`,
`Time Machine System Restore.app`, `Install macOS Sequoia.app` `Cmd+Q` `NSAlert` Quit `exit_code == 0`,
`Startup Disk.app` post-`bless` `Cmd+Q`, `Startup Security Utility.app`), and Stage 10 `Terminal.app`
v2.14 (`TTView` `(220, 240)`) live Loopback HTTP `200 OK` (`nc -l` + `curl`) & `--device both` gates.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, NoReturn

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from recoveryos_gui_actions import (  # noqa: E402,F401
    ALERT_QUIT_BUTTON_DEFAULT, ASCII_TO_QCODE, GUEST_VAR_TMP_ROOT, SCREEN_H, SCREEN_W,
    TABLET_ABS_MAX, TERMINAL_TTVIEW_CENTER, compare_png_frames, compute_window_diff_bbox,
    dump_guest_diagnostics_on_failure, extract_marked_section, find_window_click_target,
    locate_alert_quit_button, locate_window_close_traffic_light, parse_all_pids,
    parse_first_pid, parse_hid_event_count, parse_sched_exit_code, parse_tag_int,
    qmp_key_event, qmp_move_and_click, qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier,
)
from verify_qemu_framebuffer import QmpSession, compute_cursor_frame_diff, main as _fb_verifier_main  # noqa: E402,F401

GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "aqua_term_proof.txt")
GUEST_TERM_LOG_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_term.log")
GUEST_HTTP_SCRIPT_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_http.sh")
GUEST_HTTP_RESP_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_http_resp.raw")
LOOPBACK_HTTP_TOKEN = "RXNU_LOOPBACK_HTTP_200_OK"

# Disassembly & NIB pixel-verified 1:1 GOP (1280x800) coordinates for Recovery Springboard.app
SPRINGBOARD_TITLEBAR_FOCUS_CENTER = (520, 118)
SPRINGBOARD_ROW1_TIME_MACHINE_CENTER = (640, 175)
SPRINGBOARD_ROW2_INSTALL_MACOS_CENTER = (640, 267)
SPRINGBOARD_ROW3_SAFARI_CENTER = (640, 359)
SPRINGBOARD_ROW4_DISK_UTILITY_CENTER = (640, 451)
SPRINGBOARD_CONTINUE_BUTTON_CENTER = (825, 522)
MENUBAR_APPLE_CENTER = (18, 12)
MENUBAR_APPLE_STARTUP_DISK_CENTER = (56, 86)
MENUBAR_UTILITIES_CENTER = (244, 12)
MENUBAR_UTILITIES_STARTUP_SECURITY_CENTER = (244, 40)
MENUBAR_UTILITIES_TERMINAL_CENTER = (244, 56)
MENUBAR_WINDOW_CENTER = (310, 12)
MENUBAR_WINDOW_RECOVERY_LOG_CENTER = (310, 40)
RECOVERY_LOG_VIEW_CENTER = (320, 660)
RECOVERY_LOG_CLOSE_BTN_FALLBACK = (43, 587)
TERMINAL_RETRY_TTVIEW_CENTER = (180, 200)

DISK_UTILITY_MACHO_PATH = "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"
SAFARI_MACHO_PATH = "/Applications/Safari.app/Contents/MacOS/Safari"
TIME_MACHINE_MACHO_PATH = "/System/Installation/CDIS/Time Machine System Restore.app/Contents/MacOS/Time Machine System Restore"
INSTALL_MACOS_MACHO_PATH = "/Install macOS Sequoia.app/Contents/MacOS/InstallAssistant"
STARTUP_DISK_MACHO_PATH = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk"
STARTUP_SECURITY_MACHO_PATH = "/System/Applications/Utilities/Startup Security Utility.app/Contents/MacOS/Startup Security Utility"
TERMINAL_MACHO_PATH = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
SAFARI_RECOVERY_HTML_URL = "file:///System/Installation/CDIS/Recovery%20Springboard.app/Contents/Resources/en.lproj/RecoveryInformationIntel.html"


class HarnessRuntimeError(RuntimeError):
    """Raised on missing prerequisites, build errors, socket failures, or QEMU timeouts."""


class GateAssertionError(RuntimeError):
    """Raised when a graphical, crash-watchdog, sysmond, utility app, or Terminal gate fails."""


def _fail_gate(ctx: Any, diag_label: str, message: str) -> NoReturn:
    dump_guest_diagnostics_on_failure(ctx, diag_label)
    raise GateAssertionError(message)


@dataclass
class PipelineContext:
    qmp_sock: Path
    serial: Any
    proc: subprocess.Popen[str]
    watchdog: Any
    logger: Any
    stage_out: Path
    env: dict[str, str]
    repo_root: Path
    is_tcg: bool
    poll_slice_s: float
    cursor_settle_ms: int
    key_delay_ms: int
    boot_t0: float
    check_alive: Callable[[str], float]
    allowed_sigterm_pids: set[int]
    artifact_dir: Path | None = None

    @property
    def serial_sock(self) -> Any:
        return getattr(self.serial, "sock", None)


@dataclass(frozen=True)
class SpringboardUtilitySpec:
    slug: str
    summary_key: str
    display_name: str
    proc_exact: str
    macho_path: str
    bsexec_args: str
    pid_field_name: str
    ui_kind: str
    primary_click_xy: tuple[int, int]
    secondary_click_xy: tuple[int, int]
    ui_launch_label: str
    tab_steps_from_row1: int
    min_changed_pixels: int
    cursor_start_xy: tuple[int, int]
    cursor_target_xy: tuple[int, int]
    focus_quit_xy: tuple[int, int] = (640, 360)
    modal_dismiss_keys: tuple[str, ...] = ()
    quit_strategy: str = "cmd_q"


DISK_UTILITY_SPEC = SpringboardUtilitySpec(
    "disk_utility", "stage_disk_utility", "Disk Utility.app", "Disk Utility", DISK_UTILITY_MACHO_PATH,
    "-NSDisabledCharacterPaletteMenuItem YES -AppleKeyboardUIMode 2 -ApplePersistenceIgnoreState YES",
    "disk_utility_pid", "springboard_row", SPRINGBOARD_ROW4_DISK_UTILITY_CENTER, SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    "springboard_row4_continue", 3, 160000, (500, 330), (680, 420),
)
SAFARI_SPEC = SpringboardUtilitySpec(
    "safari", "stage_safari", "Safari.app", "Safari", SAFARI_MACHO_PATH,
    f"-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES '{SAFARI_RECOVERY_HTML_URL}'",
    "safari_pid", "springboard_row", SPRINGBOARD_ROW3_SAFARI_CENTER, SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    "springboard_row3_continue", 2, 160000, (510, 320), (690, 420),
)
TIME_MACHINE_SPEC = SpringboardUtilitySpec(
    "time_machine", "stage_time_machine", "Time Machine System Restore.app", "Time Machine System Restore",
    TIME_MACHINE_MACHO_PATH, "-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    "time_machine_pid", "springboard_row", SPRINGBOARD_ROW1_TIME_MACHINE_CENTER, SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    "springboard_row1_continue", 0, 160000, (510, 330), (690, 420),
)
INSTALL_MACOS_SPEC = SpringboardUtilitySpec(
    "install_macos", "stage_install_macos", "Install macOS Sequoia.app", "InstallAssistant", INSTALL_MACOS_MACHO_PATH,
    "-RunInOSIEnv -NSDisabledCharacterPaletteMenuItem YES -AppleKeyboardUIMode 2 -ApplePersistenceIgnoreState YES",
    "install_macos_pid", "springboard_row", SPRINGBOARD_ROW2_INSTALL_MACOS_CENTER, SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    "springboard_row2_continue", 1, 160000, (510, 330), (690, 420),
    modal_dismiss_keys=(), quit_strategy="cmd_q_confirm_sheet",
)
STARTUP_DISK_SPEC = SpringboardUtilitySpec(
    "startup_disk", "stage_startup_disk", "Startup Disk.app", "Startup Disk", STARTUP_DISK_MACHO_PATH,
    "-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    "startup_disk_pid", "apple_menu", MENUBAR_APPLE_CENTER, MENUBAR_APPLE_STARTUP_DISK_CENTER,
    "menubar_apple_startup_disk", -1, 85000, (510, 330), (690, 420), focus_quit_xy=(500, 204),
)
STARTUP_SECURITY_SPEC = SpringboardUtilitySpec(
    "startup_security", "stage_startup_security", "Startup Security Utility.app", "Startup Security Utility",
    STARTUP_SECURITY_MACHO_PATH, "-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    "startup_security_pid", "utilities_menu", MENUBAR_UTILITIES_CENTER, MENUBAR_UTILITIES_STARTUP_SECURITY_CENTER,
    "menubar_utilities_startup_security", -1, 95000, (510, 330), (690, 420), modal_dismiss_keys=("ret", "spc"),
)

ALL_RECOVERY_UTILITY_SPECS: tuple[SpringboardUtilitySpec, ...] = (
    DISK_UTILITY_SPEC, SAFARI_SPEC, TIME_MACHINE_SPEC,
    INSTALL_MACOS_SPEC, STARTUP_DISK_SPEC, STARTUP_SECURITY_SPEC,
)
STAGE4_APP_SPECS: dict[str, SpringboardUtilitySpec] = {
    "safari": SAFARI_SPEC, "time-machine": TIME_MACHINE_SPEC, "time_machine": TIME_MACHINE_SPEC,
    "install-macos": INSTALL_MACOS_SPEC, "install_macos": INSTALL_MACOS_SPEC,
    "startup-disk": STARTUP_DISK_SPEC, "startup_disk": STARTUP_DISK_SPEC,
    "startup-security": STARTUP_SECURITY_SPEC, "startup_security": STARTUP_SECURITY_SPEC,
}
UTILITY_SPECS_BY_KEY: dict[str, SpringboardUtilitySpec] = {
    "disk-utility": DISK_UTILITY_SPEC, "disk_utility": DISK_UTILITY_SPEC, **STAGE4_APP_SPECS,
}


def _bracketed_pgrep_cmd(spec: SpringboardUtilitySpec) -> str:
    app_tail = "/".join(spec.macho_path.rsplit("/", 3)[-3:])
    return f'/usr/bin/pgrep -f "[{app_tail[0]}]{app_tail[1:]}"'


def run_stage3_recovery_log_compositing(
    ctx: PipelineContext, sb_pid: int, pre_log_png: Path, pre_log_sha: str,
    stage_label: str = "Stage 3 (Recovery Log)",
) -> tuple[dict[str, Any], Path, str]:
    """Verifies `IFXLogWindowController` (`Installer Log`, bottom-docked `y=562..781`) multi-window Aqua compositing."""
    click_lead_s, click_hold_s = (0.28, 0.11) if ctx.is_tcg else (0.15, 0.09)
    poll_wait_s, settle_s = (3.2, 2.4) if ctx.is_tcg else (0.9, 0.7)
    (tf_x, tf_y), (mw_x, mw_y), (ml_x, ml_y) = SPRINGBOARD_TITLEBAR_FOCUS_CENTER, MENUBAR_WINDOW_CENTER, MENUBAR_WINDOW_RECOVERY_LOG_CENTER
    ctx.logger.info(f"[{stage_label}] Focusing Recovery Springboard ({tf_x}, {tf_y}) + injecting Cmd+L...")
    qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.1 if ctx.is_tcg else 0.35)
    with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "l", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    poll_png, prev_png = ctx.stage_out / "stage3_recovery_log_poll_gop.png", ctx.stage_out / "stage3_recovery_log_prev_gop.png"
    poll_json = ctx.stage_out / "stage3_recovery_log_poll.json"
    open_method, log_seen, log_settled, settle_polls, open_delta, prev_sha = "hotkey_cmd_l", False, False, 0, 0, ""
    for o_poll in range(1, 19):
        ctx.check_alive("stage3_recovery_log_open_poll")
        time.sleep(settle_s if log_seen else poll_wait_s)
        _, o_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"stage3-log-open-{o_poll}", ctx.repo_root)
        an_o = o_rep.get("analysis", {})
        cur_sha = an_o.get("rgb_sha256", "")
        if an_o.get("classification") == "gui_window" and cur_sha and cur_sha != pre_log_sha and poll_png.is_file():
            cur_delta = open_delta if (log_seen and cur_sha == prev_sha) else int(compare_png_frames(pre_log_png, poll_png).get("changed_pixels", 0))
            if cur_delta >= 16000:
                open_delta = cur_delta
                if not log_seen:
                    log_seen, prev_sha = True, cur_sha
                    shutil.copy2(poll_png, prev_png)
                    continue
                settle_polls += 1
                inter_d = 0 if cur_sha == prev_sha else int(compare_png_frames(prev_png, poll_png).get("changed_pixels", 0))
                prev_sha = cur_sha
                shutil.copy2(poll_png, prev_png)
                if inter_d <= 200 or settle_polls >= 2:
                    log_settled = True
                    break
        if not log_seen and o_poll in (4, 10):
            ctx.logger.info(f"[{stage_label}] changed_pixels={open_delta} (< 16000); falling back to Window menu ({mw_x}, {mw_y}) -> ({ml_x}, {ml_y})...")
            qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.3)
            qmp_move_and_click(ctx.qmp_sock, mw_x, mw_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.8 if ctx.is_tcg else 0.5)
            qmp_move_and_click(ctx.qmp_sock, ml_x, ml_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            open_method = "menubar_window_recovery_log"
    if not log_seen or not log_settled:
        _fail_gate(ctx, "stage3_recovery_log_open_timeout", f"{stage_label} failed: Installer Log window never settled (delta={open_delta})")
    if ctx.serial.run_cmd(f"kill -0 {sb_pid} 2>/dev/null", "s3_log_sb_open_alive", ctx.proc, timeout_s=25.0)[0] != 0:
        _fail_gate(ctx, "stage3_recovery_log_sb_open_dead", f"{stage_label} failed: Recovery Springboard (pid={sb_pid}) died while opening Installer Log")

    log_png, log_after_png, log_json = ctx.stage_out / "stage3_recovery_log_gop.png", ctx.stage_out / "stage3_recovery_log_after_cursor.png", ctx.stage_out / "stage3_recovery_log.json"
    qmp_move_and_click(ctx.qmp_sock, 280, 660, click=False)
    time.sleep(1.1 if ctx.is_tcg else 0.45)
    log_gate_args = ["--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "460", "--cursor-abs-y", "660", "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move", "--out-png", str(log_png), "--out-after-png", str(log_after_png)]
    log_rc, log_rep = run_fb_verifier(ctx.qmp_sock, log_gate_args, log_json, ctx.env, ctx.logger, "stage3-recovery-log-gate", ctx.repo_root)
    if log_rc != 0 or not log_rep.get("passed"):
        _fail_gate(ctx, "stage3_recovery_log_gop_gate", f"{stage_label} GOP framebuffer/cursor gate failed: {log_rep.get('failures')}")
    open_changed_pixels = int(compare_png_frames(pre_log_png, log_png).get("changed_pixels", 0))
    if not (16000 <= open_changed_pixels <= 620000):
        _fail_gate(ctx, "stage3_recovery_log_compositing_bounds", f"{stage_label} dual-window compositing bounds failed: open_changed_pixels={open_changed_pixels} not in [16000, 620000]")
    open_bbox = compute_window_diff_bbox(pre_log_png, log_png, min_y=24)
    red_close_xy = locate_window_close_traffic_light(pre_log_png, log_png, fallback=RECOVERY_LOG_CLOSE_BTN_FALLBACK)

    lv_x, lv_y = RECOVERY_LOG_VIEW_CENTER
    ctx.logger.info(f"[{stage_label}] Focusing Installer Log ({lv_x}, {lv_y}) [red_close={red_close_xy}] + injecting Cmd+W...")
    qmp_move_and_click(ctx.qmp_sock, lv_x, lv_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.1 if ctx.is_tcg else 0.35)
    with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "w", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    close_png, close_json = ctx.stage_out / "stage3_recovery_log_closed_gop.png", ctx.stage_out / "stage3_recovery_log_closed.json"
    close_method, close_changed_pixels, residual_pixels, close_sha = "hotkey_cmd_w", 0, 999999, ""
    for c_poll in range(1, 13):
        ctx.check_alive("stage3_recovery_log_close_poll")
        time.sleep(poll_wait_s)
        _, c_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(close_png)], close_json, ctx.env, ctx.logger, f"stage3-log-close-{c_poll}", ctx.repo_root)
        an_c = c_rep.get("analysis", {})
        if an_c.get("classification") == "gui_window" and close_png.is_file():
            close_sha = an_c.get("rgb_sha256", "")
            close_changed_pixels = int(compare_png_frames(log_png, close_png).get("changed_pixels", 0))
            residual_pixels = int(compare_png_frames(pre_log_png, close_png).get("changed_pixels", 0))
            if close_changed_pixels >= 14000 and residual_pixels <= 4500:
                break
            if close_changed_pixels >= 14000 and residual_pixels > 4500:
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if c_poll == 3 and close_changed_pixels < 14000:
            # Safety invariant: NEVER click File menu (item 1 is "Choose Language..." back:); click detected red traffic-light close button only.
            ctx.logger.info(f"[{stage_label}] close_changed_pixels={close_changed_pixels} (< 14000); clicking red traffic-light close button {red_close_xy}...")
            qmp_move_and_click(ctx.qmp_sock, red_close_xy[0], red_close_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            close_method = "traffic_light_close_button"
        elif c_poll == 6 and close_changed_pixels < 14000:
            ctx.logger.info(f"[{stage_label}] Re-clicking red close button {red_close_xy} + re-focusing ({lv_x}, {lv_y}) + Cmd+W...")
            qmp_move_and_click(ctx.qmp_sock, red_close_xy[0], red_close_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.3)
            qmp_move_and_click(ctx.qmp_sock, lv_x, lv_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.3)
            with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "w", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
            close_method = "traffic_light_close_and_cmd_w"
    if close_changed_pixels < 14000 or residual_pixels > 4500:
        _fail_gate(ctx, "stage3_recovery_log_close_gate", f"{stage_label} close gate failed: close_changed={close_changed_pixels} (<14000) or residual={residual_pixels} (>4500)")
    if ctx.serial.run_cmd(f"kill -0 {sb_pid} 2>/dev/null", "s3_log_sb_close_alive", ctx.proc, timeout_s=25.0)[0] != 0:
        _fail_gate(ctx, "stage3_recovery_log_sb_close_dead", f"{stage_label} failed: Recovery Springboard (pid={sb_pid}) not alive after closing Installer Log")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), "springboard_pid": sb_pid,
        "open_method": open_method, "close_method": close_method, "open_changed_pixels": open_changed_pixels,
        "close_changed_pixels": close_changed_pixels, "residual_pixels": residual_pixels, "open_bbox": open_bbox,
        "red_close_xy": list(red_close_xy), "rgb_sha256": log_rep["analysis"]["rgb_sha256"],
        "restored_springboard_rgb_sha256": close_sha, "unique_colors": log_rep["analysis"]["unique_colors"],
        "cursor_changed_pixels": log_rep["cursor_diff"]["changed_pixels"], "gop_png": log_png.name,
        "png": log_png.name, "report": log_json.name,
    }, close_png, close_sha


def _run_mid_stage_utility_check(
    ctx: PipelineContext, spec: SpringboardUtilitySpec, diag_prefix: str, app_pid: int | None = None,
) -> dict[str, Any]:
    pg_expr = _bracketed_pgrep_cmd(spec)
    if spec.slug == "disk_utility":
        cmd = f'echo "__U_ALIVE__"; {pg_expr}; echo "U_ALIVE_RC=$?"; echo "__U_SK__"; (/usr/bin/pgrep -x storagekitd || true); echo "__U_DU__"; /usr/sbin/diskutil list 2>&1; echo "U_DU_RC=$?"; echo "__U_END__"'
        _, out = ctx.serial.run_cmd(cmd, "du_mid_batch", ctx.proc, timeout_s=80.0)
        alive_sec, sk_sec, du_sec = extract_marked_section(out, "__U_ALIVE__", "__U_SK__"), extract_marked_section(out, "__U_SK__", "__U_DU__"), extract_marked_section(out, "__U_DU__", "__U_END__")
        if parse_tag_int(alive_sec, "U_ALIVE_RC") != 0 or parse_first_pid(alive_sec) is None:
            _fail_gate(ctx, f"{diag_prefix}_mid_alive", "Stage Disk Utility failed: Disk Utility.app exited before GOP gate")
        du_rc = parse_tag_int(du_sec, "U_DU_RC")
        if du_rc != 0 or "disk0" not in du_sec or "Apple_HFS" not in du_sec:
            _fail_gate(ctx, f"{diag_prefix}_diskutil", f"Stage Disk Utility /usr/sbin/diskutil list failed (rc={du_rc}):\n{du_sec[-800:]}")
        return {"storagekitd_pid": parse_first_pid(sk_sec), "diskutil_list_rc": 0}

    if spec.slug in ("safari", "install_macos"):
        alive_probe = f"kill -0 {app_pid} 2>/dev/null" if app_pid is not None else pg_expr
        hdik_wait = "for _i in 1 2 3 4 5 6; do /usr/bin/pgrep -x hdik >/dev/null 2>&1 || break; /bin/sleep 1; done; " if spec.slug == "install_macos" else ""
        _, out = ctx.serial.run_cmd(f'{hdik_wait}echo "__U_ALIVE__"; {alive_probe}; echo "U_ALIVE_RC=$?"; echo "__U_SCHED__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__U_END__"', f"{spec.slug}_mid_batch", ctx.proc, timeout_s=180.0 if spec.slug == "safari" else 120.0)
        alive_sec, sched_sec = extract_marked_section(out, "__U_ALIVE__", "__U_SCHED__"), extract_marked_section(out, "__U_SCHED__", "__U_END__")
        wk_roles: dict[str, list[int]] = {"WebContent": [], "Networking": [], "SandboxBroker": []}
        helper_set: set[int] = set()
        main_in_sched, in_exited = False, False
        main_tok = "/Safari.app/Contents/MacOS/Safari" if spec.slug == "safari" else "InstallAssistant"
        for raw_ln in sched_sec.splitlines():
            ln_s = raw_ln.strip()
            if ln_s.startswith("=== LAST_EXITED"):
                in_exited = True
                continue
            if in_exited:
                if spec.slug == "install_macos" and ("osinstallersetupd" in ln_s or "OSInstallerSetup" in ln_s) and (m_ex := re.match(r"^EXIT\s+pid=(\d+)\b", ln_s)):
                    helper_set.add(int(m_ex.group(1)))
                continue
            cols = ln_s.split()
            pid_v = (int(cols[0]) if cols[0].isdigit() else (int(cols[1]) if cols[1].isdigit() else None)) if len(cols) >= 5 else None
            if pid_v is None or pid_v <= 1:
                continue
            if (app_pid is not None and pid_v == app_pid) or main_tok in ln_s:
                main_in_sched = True
            if spec.slug == "safari":
                for role, marker in (("WebContent", "com.apple.WebKit.WebContent"), ("Networking", "com.apple.WebKit.Networking"), ("SandboxBroker", "com.apple.Safari.SandboxBroker")):
                    if marker in ln_s:
                        wk_roles[role].append(pid_v)
                        helper_set.add(pid_v)
                if "com.apple.WebKit." in ln_s:
                    helper_set.add(pid_v)
            elif "osinstallersetupd" in ln_s or "OSInstallerSetup" in ln_s:
                helper_set.add(pid_v)
        if parse_tag_int(alive_sec, "U_ALIVE_RC") != 0 and not main_in_sched:
            _fail_gate(ctx, f"{diag_prefix}_mid_alive", f"Stage {spec.display_name} failed: process exited unexpectedly before GOP gate")
        helper_pids = sorted(helper_set)
        ctx.allowed_sigterm_pids.update(helper_pids)
        if spec.slug == "safari":
            ctx.logger.info(f"[Stage Safari] Alive check OK; spawned WebKit/SandboxBroker XPC PIDs={helper_pids}")
            return {"webkit_pids": helper_pids, "webkit_processes": {k: sorted(set(v)) for k, v in wk_roles.items() if v}, "start_page_url": SAFARI_RECOVERY_HTML_URL}
        ctx.logger.info(f"[Stage Install macOS] Alive check OK; OSInstallerSetup helper PIDs={helper_pids}")
        return {"osinstallersetup_pids": helper_pids}

    alive_probe = f"kill -0 {app_pid} 2>/dev/null" if app_pid is not None else pg_expr
    bless_wait = "for _i in 1 2 3 4 5 6; do /usr/bin/pgrep -x bless >/dev/null 2>&1 || break; /bin/sleep 1; done; " if spec.slug == "startup_disk" else ""
    _, out = ctx.serial.run_cmd(f'{bless_wait}echo "__U_ALIVE__"; {alive_probe}; echo "U_ALIVE_RC=$?"; echo "__U_END__"', f"{spec.slug}_mid_batch", ctx.proc, timeout_s=45.0)
    if parse_tag_int(extract_marked_section(out, "__U_ALIVE__", "__U_END__"), "U_ALIVE_RC") != 0:
        _fail_gate(ctx, f"{diag_prefix}_mid_alive", f"Stage {spec.display_name} failed: process exited unexpectedly before GOP gate")
    return {}


def _check_springboard_row_highlight(png_path: Path, row_y: int) -> tuple[bool, tuple[int, int, int]]:
    if not png_path.is_file():
        return False, (0, 0, 0)
    with Image.open(png_path) as im:
        px = im.convert("RGB").getpixel((425, max(0, min(SCREEN_H - 1, row_y))))[:3]
    return max(px) >= 52, (int(px[0]), int(px[1]), int(px[2]))


def run_springboard_utility_cycle(
    ctx: PipelineContext, spec: SpringboardUtilitySpec, stage_label: str, launch_mode: str,
    sb_pid: int, baseline_png: Path, baseline_sha: str, stage2_png: Path,
) -> tuple[dict[str, Any], Path, str]:
    stage_num_m = re.search(r"Stage\s+(\d+)", stage_label)
    diag_prefix = f"stage{stage_num_m.group(1)}_{spec.slug}" if stage_num_m else f"stage_{spec.slug}"
    ui1_budget_s, retry_budget_s, bsexec_budget_s = (9.5, 18.0, 32.0) if ctx.is_tcg else (3.5, 6.0, 10.0)
    click_lead_s, click_hold_s = (0.28, 0.11) if ctx.is_tcg else (0.15, 0.09)
    settle_slice_s = 2.8 if ctx.is_tcg else 1.0
    guest_log = posixpath.join(GUEST_VAR_TMP_ROOT, f"rxnu_{spec.slug}.log")
    pg_cmd = _bracketed_pgrep_cmd(spec)

    def poll_pid(wait_budget_s: float, prefix: str, max_attempts: int = 0) -> int | None:
        t_end, attempt = time.monotonic() + wait_budget_s, 0
        while time.monotonic() < t_end and (max_attempts <= 0 or attempt < max_attempts):
            ctx.check_alive(f"{spec.slug}_poll_pid")
            time.sleep((2.0 if attempt == 0 else 3.2) if ctx.is_tcg else (0.55 if attempt == 0 else 0.9))
            attempt += 1
            rc_q, out_q = ctx.serial.run_cmd(pg_cmd, f"{prefix}_{attempt}", ctx.proc, timeout_s=25.0)
            if rc_q == 0 and (found := parse_first_pid(out_q)) is not None:
                return found
        return None

    app_pid, launch_used = None, ""
    win_base_png, win_base_sha = baseline_png, baseline_sha
    (px1, py1), (px2, py2) = spec.primary_click_xy, spec.secondary_click_xy
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_FOCUS_CENTER
    if launch_mode in ("auto", "springboard-ui") and app_pid is None:
        if spec.ui_kind == "springboard_row":
            row_sel_png, row_sel_json = ctx.stage_out / f"stage_{spec.slug}_rowsel_gop.png", ctx.stage_out / f"stage_{spec.slug}_rowsel.json"
            ctx.logger.info(f"[{stage_label}] Focusing Springboard ({tf_x}, {tf_y}) -> single-click UI row select {spec.display_name} at ({px1}, {py1})...")
            qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.9 if ctx.is_tcg else 0.3)
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(2.1 if ctx.is_tcg else 0.55)
            _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(row_sel_png)], row_sel_json, ctx.env, ctx.logger, f"stage-{spec.slug}-rowsel-1", ctx.repo_root)
            row_ok, row_rgb = _check_springboard_row_highlight(row_sel_png, py1)
            if not row_ok:
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(2.4 if ctx.is_tcg else 0.65)
                _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(row_sel_png)], row_sel_json, ctx.env, ctx.logger, f"stage-{spec.slug}-rowsel-2", ctx.repo_root)
                row_ok, row_rgb = _check_springboard_row_highlight(row_sel_png, py1)
            if row_sel_png.is_file():
                win_base_png, win_base_sha = row_sel_png, rs_rep.get("analysis", {}).get("rgb_sha256", "") or win_base_sha
            ctx.logger.info(f"[{stage_label}] Row highlight check at (425, {py1}): highlighted={row_ok} rgb={row_rgb}; clicking Continue ({px2}, {py2})...")
            qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            if (app_pid := poll_pid(ui1_budget_s, f"{spec.slug}_ui1", max_attempts=1)) is not None:
                launch_used = spec.ui_launch_label
            if app_pid is None:
                ctx.logger.info(f"[{stage_label}] Direct double-click fallback ({px1}, {py1}) + Continue ({px2}, {py2})...")
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, clicks=2, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.35 if ctx.is_tcg else 0.15)
                qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
                if (app_pid := poll_pid(retry_budget_s, f"{spec.slug}_dbl")) is not None:
                    launch_used = f"springboard_{spec.slug}_double_click"
                elif spec.tab_steps_from_row1 >= 0:
                    r1_x, r1_y = SPRINGBOARD_ROW1_TIME_MACHINE_CENTER
                    qmp_move_and_click(ctx.qmp_sock, r1_x, r1_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                    time.sleep(1.2 if ctx.is_tcg else 0.4)
                    with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                        for _ in range(spec.tab_steps_from_row1):
                            qmp_send_key_chord(qmp, "tab", hold_ms=70, inter_delay_ms=130 if ctx.is_tcg else 45)
                        qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
                    if (app_pid := poll_pid(retry_budget_s, f"{spec.slug}_tab")) is not None:
                        launch_used = f"springboard_tab{spec.tab_steps_from_row1}_space"
        elif spec.ui_kind == "apple_menu":
            # Safety invariant: NEVER click y < 78 inside Apple Menu (Restart y~40, Shut Down y~58).
            ctx.logger.info(f"[{stage_label}] Focusing Springboard ({tf_x}, {tf_y}) -> Apple Menu ({px1}, {py1}) + type-select 'sta' + Return...")
            for att_idx in range(2):
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.7 if ctx.is_tcg else 0.3)
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(1.0 if ctx.is_tcg else 0.35)
                with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    if att_idx == 0:
                        for k_ch in ("s", "t", "a"):
                            qmp_send_key_chord(qmp, k_ch, hold_ms=45, inter_delay_ms=80)
                        time.sleep(0.25 if ctx.is_tcg else 0.10)
                    else:
                        qmp_send_key_chord(qmp, "up", hold_ms=60, inter_delay_ms=120 if ctx.is_tcg else 60)
                    qmp_send_key_chord(qmp, "ret", hold_ms=80, inter_delay_ms=80)
                if (app_pid := poll_pid(ui1_budget_s if att_idx == 0 else retry_budget_s, f"{spec.slug}_apple{att_idx + 1}")) is not None:
                    launch_used = spec.ui_launch_label if att_idx == 0 else f"{spec.ui_launch_label}_up_arrow"
                    break
        else:
            ctx.logger.info(f"[{stage_label}] Focusing Springboard ({tf_x}, {tf_y}) -> Menu ({px1}, {py1}) -> ({px2}, {py2})...")
            for att_idx in range(2):
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.8 if ctx.is_tcg else 0.3)
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(1.9 if ctx.is_tcg else 0.55)
                qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                if (app_pid := poll_pid(ui1_budget_s if att_idx == 0 else retry_budget_s, f"{spec.slug}_menu{att_idx + 1}")) is not None:
                    launch_used = spec.ui_launch_label if att_idx == 0 else f"{spec.ui_launch_label}_retry"
                    break
    if launch_mode in ("auto", "aqua-exec") and app_pid is None:
        ctx.logger.info(f"[{stage_label}] Launching {spec.display_name} inside Aqua bootstrap (bsexec {sb_pid})...")
        ctx.serial.run_cmd(f"/bin/launchctl bsexec {sb_pid} '{spec.macho_path}' {spec.bsexec_args} </dev/null >{guest_log} 2>&1 &", f"{spec.slug}_bsexec", ctx.proc, timeout_s=25.0)
        if (app_pid := poll_pid(bsexec_budget_s, f"{spec.slug}_bs")) is not None:
            launch_used = f"launchctl_bsexec_{sb_pid}"
    if app_pid is None:
        _fail_gate(ctx, f"{diag_prefix}_start_timeout", f"{stage_label} failed: {spec.display_name} did not start (mode={launch_mode})")

    poll_png, prev_png = ctx.stage_out / f"stage_{spec.slug}_poll_gop.png", ctx.stage_out / f"stage_{spec.slug}_prev_gop.png"
    poll_json = ctx.stage_out / f"stage_{spec.slug}_poll.json"
    win_seen, win_settled, settle_polls, base_delta, prev_sha = False, False, 0, 0, ""
    for u_poll in range(1, 56):
        ctx.check_alive(f"{spec.slug}_window_poll")
        time.sleep(settle_slice_s if win_seen else ctx.poll_slice_s)
        _, u_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"stage-{spec.slug}-poll-{u_poll}", ctx.repo_root)
        an_u = u_rep.get("analysis", {})
        cur_sha = an_u.get("rgb_sha256", "")
        if an_u.get("classification") == "gui_window" and cur_sha and cur_sha != win_base_sha and poll_png.is_file():
            cur_delta = base_delta if (win_seen and cur_sha == prev_sha) else int(compare_png_frames(win_base_png, poll_png).get("changed_pixels", 0))
            if cur_delta >= spec.min_changed_pixels:
                base_delta = cur_delta
                if not win_seen:
                    win_seen, prev_sha = True, cur_sha
                    shutil.copy2(poll_png, prev_png)
                    ctx.logger.info(f"[{stage_label}] {spec.display_name} rendered (delta={cur_delta} px); waiting frame settle...")
                    continue
                settle_polls += 1
                inter_delta = 0 if cur_sha == prev_sha else (int(compare_png_frames(prev_png, poll_png).get("changed_pixels", 0)) if prev_png.is_file() else 0)
                prev_sha = cur_sha
                shutil.copy2(poll_png, prev_png)
                if inter_delta <= 180 or settle_polls >= 3:
                    win_settled = True
                    break
        if not win_seen and u_poll in (6, 14, 24) and (ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{spec.slug}_alive_{u_poll}", ctx.proc, timeout_s=25.0)[0] != 0):
            if launch_mode == "auto" and not launch_used.startswith("launchctl_bsexec_"):
                ctx.serial.run_cmd(f"/bin/launchctl bsexec {sb_pid} '{spec.macho_path}' {spec.bsexec_args} </dev/null >{guest_log} 2>&1 &", f"{spec.slug}_bsexec_fb", ctx.proc, timeout_s=25.0)
                if (fb_pid := poll_pid(bsexec_budget_s, f"{spec.slug}_bsfb")) is not None:
                    app_pid, launch_used = fb_pid, f"launchctl_bsexec_{sb_pid}"
                    continue
            _fail_gate(ctx, f"{diag_prefix}_early_exit", f"{stage_label} failed: {spec.display_name} exited before rendering window")
    if not win_seen or not win_settled:
        _fail_gate(ctx, f"{diag_prefix}_settle_timeout", f"{stage_label} failed: {spec.display_name} window never settled (seen={win_seen}, delta={base_delta})")

    hook_meta = _run_mid_stage_utility_check(ctx, spec, diag_prefix, app_pid=app_pid)
    gate_png, after_png, gate_json = ctx.stage_out / f"stage_{spec.slug}_gop.png", ctx.stage_out / f"stage_{spec.slug}_after_cursor.png", ctx.stage_out / f"stage_{spec.slug}.json"
    (cs_x, cs_y), (ct_x, ct_y) = spec.cursor_start_xy, spec.cursor_target_xy
    qmp_move_and_click(ctx.qmp_sock, cs_x, cs_y, click=False)
    time.sleep(1.1 if ctx.is_tcg else 0.45)
    u_gate_args = ["--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", str(ct_x), "--cursor-abs-y", str(ct_y), "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move", "--out-png", str(gate_png), "--out-after-png", str(after_png)]
    u_rc, u_gate_rep = run_fb_verifier(ctx.qmp_sock, u_gate_args, gate_json, ctx.env, ctx.logger, f"stage-{spec.slug}-gate", ctx.repo_root)
    if u_rc != 0 or not u_gate_rep.get("passed"):
        _fail_gate(ctx, f"{diag_prefix}_gop_gate", f"{stage_label} GOP framebuffer/cursor gate failed: {u_gate_rep.get('failures')}")
    app_sha = u_gate_rep["analysis"]["rgb_sha256"]
    base_delta = int(compare_png_frames(win_base_png, gate_png).get("changed_pixels", 0))
    s2_delta = int(compare_png_frames(stage2_png, gate_png).get("changed_pixels", 0))
    if app_sha == win_base_sha or base_delta < spec.min_changed_pixels:
        _fail_gate(ctx, f"{diag_prefix}_visual_diff", f"{stage_label} frame failed visual diff vs baseline (changed={base_delta} < {spec.min_changed_pixels})")

    out_sched_holder: list[str] = []

    def wait_app_exit(wait_budget_s: float, prefix: str, max_probes: int = 0) -> bool:
        t_end, idx = time.monotonic() + wait_budget_s, 0
        probe_cmd = f'if kill -0 {app_pid} 2>/dev/null; then echo "APP_EXIT=0"; else echo "APP_EXIT=1"; /usr/sbin/sysctl kern.rxnu_sched_dump; fi'
        while time.monotonic() < t_end and (max_probes <= 0 or idx < max_probes):
            ctx.check_alive(f"{spec.slug}_wait_exit")
            time.sleep((2.0 if idx == 0 else 3.2) if ctx.is_tcg else (0.5 if idx == 0 else 0.9))
            idx += 1
            _, p_out = ctx.serial.run_cmd(probe_cmd, f"{prefix}_{idx}", ctx.proc, timeout_s=30.0)
            if parse_tag_int(p_out, "APP_EXIT") == 1:
                out_sched_holder[:] = [p_out]
                return True
        return False

    fq_x, fq_y = spec.focus_quit_xy
    exited, quit_method = False, "cmd_q"
    if spec.quit_strategy == "cmd_q_confirm_sheet":
        # InstallAssistant -[IASetupController applicationShouldTerminate:] opens an NSAlert sheet where
        # buttons[0]="Continue Installing" (Return, code=1000) and buttons[1]="Quit" (Tab+Space, code=1001).
        sheet_png, sheet_json = ctx.stage_out / f"stage_{spec.slug}_quit_sheet_gop.png", ctx.stage_out / f"stage_{spec.slug}_quit_sheet.json"
        ctx.logger.info(f"[{stage_label}] Focusing {spec.display_name} ({fq_x}, {fq_y}) + Cmd+Q -> polling NSAlert sheet (>=6000 px)...")
        qmp_move_and_click(ctx.qmp_sock, fq_x, fq_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.5 if ctx.is_tcg else 0.4)
        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        sheet_delta = 0
        for sh_poll in range(1, 5):
            ctx.check_alive(f"{spec.slug}_sheet_mount_poll")
            time.sleep(2.5 if ctx.is_tcg else 0.65)
            run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(sheet_png)], sheet_json, ctx.env, ctx.logger, f"stage-{spec.slug}-quit-sheet-{sh_poll}", ctx.repo_root)
            sheet_delta = int(compare_png_frames(gate_png, sheet_png).get("changed_pixels", 0)) if sheet_png.is_file() else 0
            if sheet_delta >= 6000:
                break
        if sheet_delta < 1500:
            qmp_move_and_click(ctx.qmp_sock, fq_x, fq_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.2 if ctx.is_tcg else 0.35)
            with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
            for sh_poll in range(5, 8):
                time.sleep(2.5 if ctx.is_tcg else 0.65)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(sheet_png)], sheet_json, ctx.env, ctx.logger, f"stage-{spec.slug}-quit-sheet-{sh_poll}", ctx.repo_root)
                sheet_delta = int(compare_png_frames(gate_png, sheet_png).get("changed_pixels", 0)) if sheet_png.is_file() else 0
                if sheet_delta >= 6000:
                    break
        ctx.logger.info(f"[{stage_label}] NSAlert sheet diff={sheet_delta} px; sending Tab + Space...")
        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_send_key_chord(qmp, "tab", hold_ms=75, inter_delay_ms=60)
            time.sleep(0.45 if ctx.is_tcg else 0.15)
            qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
        exited = wait_app_exit(10.0 if ctx.is_tcg else 3.0, f"{spec.slug}_q1", max_probes=2)
        if not exited:
            qb_x, qb_y = locate_alert_quit_button(gate_png, sheet_png)
            ctx.logger.info(f"[{stage_label}] Clicking NSAlert sheet Quit button at ({qb_x}, {qb_y})...")
            qmp_move_and_click(ctx.qmp_sock, qb_x, qb_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            exited = wait_app_exit(14.0 if ctx.is_tcg else 4.0, f"{spec.slug}_qsheet", max_probes=3)
            if not exited:
                with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    with contextlib.suppress(Exception):
                        qmp_send_key_chord(qmp, "f7", modifiers=("ctrl",), hold_ms=70, inter_delay_ms=80)
                    time.sleep(0.45 if ctx.is_tcg else 0.15)
                    qmp_send_key_chord(qmp, "tab", hold_ms=75, inter_delay_ms=60)
                    time.sleep(0.45 if ctx.is_tcg else 0.15)
                    qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
                exited = wait_app_exit(10.0 if ctx.is_tcg else 3.0, f"{spec.slug}_qfka", max_probes=2)
                if not exited:
                    qmp_move_and_click(ctx.qmp_sock, qb_x, qb_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                    exited = wait_app_exit(14.0 if ctx.is_tcg else 4.0, f"{spec.slug}_qclick2", max_probes=3)
    else:
        ctx.logger.info(f"[{stage_label}] Focusing {spec.display_name} ({fq_x}, {fq_y}) + injecting Cmd+Q...")
        qmp_move_and_click(ctx.qmp_sock, fq_x, fq_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.5 if ctx.is_tcg else 0.4)
        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
            if spec.modal_dismiss_keys:
                time.sleep(1.0 if ctx.is_tcg else 0.35)
                qmp_send_key_chord(qmp, spec.modal_dismiss_keys[0], hold_ms=90, inter_delay_ms=80)
                time.sleep(0.6 if ctx.is_tcg else 0.2)
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        exited = wait_app_exit(22.0 if ctx.is_tcg else 6.0, f"{spec.slug}_q1")
        if not exited:
            rq_x, rq_y = (fq_x, fq_y) if (fq_x, fq_y) != (640, 360) else (480, 220)
            qmp_move_and_click(ctx.qmp_sock, rq_x, rq_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.5 if ctx.is_tcg else 0.4)
            with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                for m_key in spec.modal_dismiss_keys:
                    qmp_send_key_chord(qmp, m_key, hold_ms=90, inter_delay_ms=90)
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=110, inter_delay_ms=80)
            if wait_app_exit(22.0 if ctx.is_tcg else 6.0, f"{spec.slug}_q2"):
                exited, quit_method = True, "cmd_q_retry"

    if not exited:
        ctx.logger.info(f"[{stage_label}] Sending SIGTERM to pid={app_pid} ('{spec.proc_exact}') fallback...")
        ctx.allowed_sigterm_pids.add(app_pid)
        ctx.serial.run_cmd(f'kill -TERM {app_pid} 2>/dev/null || /usr/bin/pkill -TERM -f "[{spec.proc_exact[0]}]{spec.proc_exact[1:]}" || true', f"{spec.slug}_pkill", ctx.proc, timeout_s=25.0)
        if wait_app_exit(18.0 if ctx.is_tcg else 5.0, f"{spec.slug}_q3"):
            exited, quit_method = True, "pkill_term_fallback"
    if not exited:
        _fail_gate(ctx, f"{diag_prefix}_exit_timeout", f"{stage_label} failed: {spec.display_name} (pid={app_pid}) did not exit after Cmd+Q")

    out_sched = out_sched_holder[0] if out_sched_holder else ctx.serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", f"{spec.slug}_sched_audit", ctx.proc, timeout_s=30.0)[1]
    ctx.watchdog.check_sched_exits(out_sched, allowed_sigterm_pids=ctx.allowed_sigterm_pids)
    exit_code = parse_sched_exit_code(out_sched, app_pid)
    if quit_method != "pkill_term_fallback" and exit_code is not None and exit_code != 0:
        _fail_gate(ctx, f"{diag_prefix}_exit_code", f"{stage_label} {spec.display_name} exited with non-zero code={exit_code} after {quit_method}")

    post_png, post_json = ctx.stage_out / f"stage_post_{spec.slug}_springboard_gop.png", ctx.stage_out / f"stage_post_{spec.slug}_springboard.json"
    sb_restored, restore_delta, post_sha = False, 0, ""
    for rs_poll in range(1, 34):
        ctx.check_alive(f"{spec.slug}_restore_springboard_poll")
        time.sleep((1.8 if rs_poll == 1 else ctx.poll_slice_s) if ctx.is_tcg else (0.6 if rs_poll == 1 else ctx.poll_slice_s))
        _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(post_png)], post_json, ctx.env, ctx.logger, f"stage-{spec.slug}-restore-{rs_poll}", ctx.repo_root)
        an_rs = rs_rep.get("analysis", {})
        rs_sha, rs_colors, rs_mb_edges = an_rs.get("rgb_sha256", ""), int(an_rs.get("unique_colors", 0)), int(an_rs.get("menubar_region", {}).get("edge_pixels", 0))
        if an_rs.get("classification") == "gui_window" and rs_sha and rs_sha != app_sha and post_png.is_file():
            restore_delta = int(compare_png_frames(gate_png, post_png).get("changed_pixels", 0))
            if restore_delta >= min(20000, spec.min_changed_pixels) and (rs_colors >= 1500 or rs_mb_edges >= 80):
                sb_restored, post_sha = True, rs_sha
                break
    if not sb_restored:
        _fail_gate(ctx, f"{diag_prefix}_restore_timeout", f"{stage_label} handoff failed: Recovery Springboard did not restore after Cmd+Q (delta={restore_delta})")
    return {"passed": True, "app": spec.display_name, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), spec.pid_field_name: app_pid, **hook_meta, "launch_method": launch_used, "quit_method": quit_method, "exit_code": exit_code if exit_code is not None else 0, "changed_pixels_vs_stage2": s2_delta, "changed_pixels_vs_prev_stage": base_delta, "restored_springboard_changed_pixels": restore_delta, "restored_springboard_rgb_sha256": post_sha, "rgb_sha256": app_sha, "unique_colors": u_gate_rep["analysis"]["unique_colors"], "cursor_changed_pixels": u_gate_rep["cursor_diff"]["changed_pixels"], "png": gate_png.name, "report": gate_json.name}, post_png, post_sha


def run_final_stage_terminal_aqua(
    ctx: PipelineContext, stage_label: str, launch_mode: str, proof_token: str,
    ws_pid: int, sb_pid: int, pre_terminal_png: Path, pre_terminal_sha: str,
) -> dict[str, Any]:
    prep_cmd = (
        f"/bin/rm -f {GUEST_PROOF_PATH} {GUEST_HTTP_SCRIPT_PATH} {GUEST_HTTP_RESP_PATH} && "
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_HTTP_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_HTTP_TOKEN}' > {GUEST_HTTP_RESP_PATH} && "
        f"printf '%s\\n' '#!/bin/sh' '/usr/bin/pkill -f \"127.0.0.1 18080\" 2>/dev/null || true' "
        f"'/usr/bin/nc -l 127.0.0.1 18080 < {GUEST_HTTP_RESP_PATH} >/dev/null 2>&1 &' 'NP=$!' 'B=\"\"' "
        f"'for _i in 1 2 3 4 5; do /bin/sleep 0.3; B=$(/usr/bin/curl -fsS --max-time 8 http://127.0.0.1:18080/ 2>/dev/null) && [ -n \"$B\" ] && break; done' "
        f"'wait \"$NP\" && [ -n \"$B\" ] && printf \"%s:%s\\n\" \"$B\" \"$1\"' "
        f"> {GUEST_HTTP_SCRIPT_PATH} && /bin/chmod +x {GUEST_HTTP_SCRIPT_PATH} && /usr/sbin/sysctl kern.hid_input_summary"
    )
    rc_prep, out_prep = ctx.serial.run_cmd(prep_cmd, "s_term_prep", ctx.proc, timeout_s=30.0)
    if rc_prep != 0:
        raise HarnessRuntimeError(f"Failed to prepare {stage_label} loopback HTTP script before Terminal launch")
    hid_events_before = parse_hid_event_count(out_prep)
    click_lead_s, click_hold_s = (0.28, 0.11) if ctx.is_tcg else (0.15, 0.09)
    settle_slice_s = 2.8 if ctx.is_tcg else 1.0
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_FOCUS_CENTER

    def poll_terminal_pid(wait_budget_s: float) -> int | None:
        t_end, attempt = time.monotonic() + wait_budget_s, 0
        while time.monotonic() < t_end:
            ctx.check_alive("stage_term_poll_pid")
            time.sleep((2.0 if attempt == 0 else 3.2) if ctx.is_tcg else (0.55 if attempt == 0 else 0.9))
            attempt += 1
            rc_t, out_t = ctx.serial.run_cmd('/usr/bin/pgrep -f "[C]ontents/MacOS/Terminal"', "s_term_pgrep", ctx.proc, timeout_s=25.0)
            if rc_t == 0 and (t_pid := parse_first_pid(out_t)) is not None:
                return t_pid
        return None

    term_pid, launch_used = None, ""
    if launch_mode in ("auto", "hotkey") and term_pid is None:
        ctx.logger.info(f"[{stage_label}] Focusing Recovery Springboard ({tf_x}, {tf_y}) + injecting Cmd+Shift+T...")
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.4 if ctx.is_tcg else 0.55)
        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
        if (term_pid := poll_terminal_pid(22.0 if ctx.is_tcg else 8.0)) is not None:
            launch_used = "hotkey_cmd_shift_t"
    if launch_mode in ("auto", "utilities-menu") and term_pid is None:
        mb_ux, mb_uy = MENUBAR_UTILITIES_CENTER
        _, term_my = MENUBAR_UTILITIES_TERMINAL_CENTER
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.9 if ctx.is_tcg else 0.3)
        qmp_move_and_click(ctx.qmp_sock, mb_ux, mb_uy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(2.0 if ctx.is_tcg else 0.65)
        qmp_move_and_click(ctx.qmp_sock, mb_ux, term_my, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (term_pid := poll_terminal_pid(22.0 if ctx.is_tcg else 8.0)) is not None:
            launch_used = "menubar_utilities_click"
    if launch_mode in ("auto", "aqua-exec") and term_pid is None:
        ctx.serial.run_cmd(f"/bin/launchctl bsexec {sb_pid} '{TERMINAL_MACHO_PATH}' -StartupAction 1 -ApplePersistenceIgnoreState YES </dev/null >{GUEST_TERM_LOG_PATH} 2>&1 &", "s_term_bsexec", ctx.proc, timeout_s=25.0)
        if (term_pid := poll_terminal_pid(26.0 if ctx.is_tcg else 10.0)) is not None:
            launch_used = f"launchctl_bsexec_{sb_pid}"
    if term_pid is None:
        _fail_gate(ctx, "stage_terminal_start_timeout", f"{stage_label} failed: Terminal.app did not start (mode={launch_mode})")

    s3_pre_png, s3_prev_png, s3_pre_json = ctx.stage_out / "stage3_terminal_pre_input_gop.png", ctx.stage_out / "stage3_terminal_prev_gop.png", ctx.stage_out / "stage3_terminal_pre_input.json"
    pty_ready, win_seen, win_settled, settle_polls, pre_to_s3_pixels, prev_sha = False, False, False, 0, 0, ""
    for t_poll in range(1, 56):
        ctx.check_alive("stage_term_pty_and_window_poll")
        time.sleep(settle_slice_s if win_seen else ctx.poll_slice_s)
        _, rep3 = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s3_pre_png)], s3_pre_json, ctx.env, ctx.logger, f"stage3-window-poll-{t_poll}", ctx.repo_root)
        an3 = rep3.get("analysis", {})
        cur_sha = an3.get("rgb_sha256", "")
        if an3.get("classification") == "gui_window" and cur_sha and cur_sha != pre_terminal_sha and int(an3.get("unique_colors", 0)) >= 200 and s3_pre_png.is_file():
            cur_delta = pre_to_s3_pixels if (win_seen and cur_sha == prev_sha) else int(compare_png_frames(pre_terminal_png, s3_pre_png).get("changed_pixels", 0))
            if cur_delta >= 20000:
                pre_to_s3_pixels = cur_delta
                if not win_seen:
                    win_seen, prev_sha = True, cur_sha
                    shutil.copy2(s3_pre_png, s3_prev_png)
                else:
                    settle_polls += 1
                    inter_d = 0 if cur_sha == prev_sha else (int(compare_png_frames(s3_prev_png, s3_pre_png).get("changed_pixels", 0)) if s3_prev_png.is_file() else 0)
                    prev_sha = cur_sha
                    shutil.copy2(s3_pre_png, s3_prev_png)
                    if inter_d <= 220 or settle_polls >= 2:
                        win_settled = True
        if win_seen and not pty_ready and ctx.serial.run_cmd(f"([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ]) && /usr/bin/pgrep -P {term_pid}", f"s3_pty_{t_poll}", ctx.proc, timeout_s=30.0)[0] == 0:
            pty_ready = True
        if win_seen and (win_settled or pty_ready) and pty_ready:
            break
    if not win_seen:
        _fail_gate(ctx, "stage_terminal_window_timeout", f"{stage_label} failed: Terminal.app Aqua gui_window never composited (delta={pre_to_s3_pixels})")
    if not pty_ready:
        _fail_gate(ctx, "stage_terminal_pty_timeout", f"{stage_label} failed: Terminal.app child PTY (/dev/ttys000 / -bash) never materialized")

    term_cx, term_cy = TERMINAL_TTVIEW_CENTER
    typed_cmd = f"sh {GUEST_HTTP_SCRIPT_PATH} {proof_token} > {GUEST_PROOF_PATH}\r"
    expected_proof = f"{LOOPBACK_HTTP_TOKEN}:{proof_token}"
    ctx.logger.info(f"[{stage_label}] Clicking non-overlapping Terminal TTView ({term_cx}, {term_cy}) + streaming QMP keystrokes ({len(typed_cmd)} chars)...")
    qmp_move_and_click(ctx.qmp_sock, term_cx, term_cy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(2.0 if ctx.is_tcg else 0.65)
    with QmpSession(ctx.qmp_sock, timeout_sec=20.0) as qmp:
        sent_ev_count = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=ctx.key_delay_ms)
        time.sleep(0.9 if ctx.is_tcg else 0.3)
        sent_ev_count += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 75 if ctx.is_tcg else 25))
    proof_verified, retried_typing = False, False
    for p_idx in range(1, 20):
        ctx.check_alive("stage_term_proof_poll")
        time.sleep(5.5 if ctx.is_tcg else 1.5)
        rc_pf, out_pf = ctx.serial.run_cmd(f"[ -s {GUEST_PROOF_PATH} ] && /bin/cat {GUEST_PROOF_PATH}", f"s3_proof_{p_idx}", ctx.proc, timeout_s=25.0)
        pf_lines = [ln.strip() for ln in out_pf.splitlines()]
        if rc_pf == 0 and (expected_proof in pf_lines or any(LOOPBACK_HTTP_TOKEN in ln and proof_token in ln for ln in pf_lines)):
            proof_verified = True
            break
        if not retried_typing and p_idx == 9:
            retried_typing = True
            rt_x, rt_y = TERMINAL_RETRY_TTVIEW_CENTER
            ctx.logger.info(f"[{stage_label}] Re-focusing non-overlapping left Terminal TTView ({rt_x}, {rt_y}) + re-streaming command...")
            qmp_move_and_click(ctx.qmp_sock, rt_x, rt_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(2.0 if ctx.is_tcg else 0.65)
            with QmpSession(ctx.qmp_sock, timeout_sec=20.0) as qmp:
                sent_ev_count += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 85 if ctx.is_tcg else 25))
    if not proof_verified:
        _fail_gate(ctx, "stage_terminal_proof_timeout", f"{stage_label} failed: Terminal.app PTY shell did not write {expected_proof!r} to {GUEST_PROOF_PATH}")

    s3_png, s3_after_png, s3_json = ctx.stage_out / "stage3_terminal_aqua_gop.png", ctx.stage_out / "stage3_terminal_aqua_after_cursor.png", ctx.stage_out / "stage3_terminal_aqua.json"
    qmp_move_and_click(ctx.qmp_sock, 180, 220, click=False)
    time.sleep(1.1 if ctx.is_tcg else 0.45)
    s3_gate_args = ["--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "320", "--cursor-abs-y", "300", "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move", "--out-png", str(s3_png), "--out-after-png", str(s3_after_png)]
    s3_rc, s3_rep = run_fb_verifier(ctx.qmp_sock, s3_gate_args, s3_json, ctx.env, ctx.logger, "stage3-gop-gate", ctx.repo_root)
    if s3_rc != 0 or not s3_rep.get("passed"):
        _fail_gate(ctx, "stage_terminal_gop_gate", f"{stage_label} GOP framebuffer/cursor gate failed: {s3_rep.get('failures')}")
    s3_both_png, s3_both_json = ctx.stage_out / "stage3_screendump_both.png", ctx.stage_out / "stage3_screendump_both.json"
    s3_b_rc, s3_b_rep = run_fb_verifier(ctx.qmp_sock, ["--device", "both", "--assert-gui-window", "--out-png", str(s3_both_png)], s3_both_json, ctx.env, ctx.logger, "stage3-both-gate", ctx.repo_root)
    if s3_b_rc != 0 or not s3_b_rep.get("passed"):
        _fail_gate(ctx, "stage_terminal_multihead_gate", f"{stage_label} multi-head (--device both) gate failed: {s3_b_rep.get('failures')}")
    rc_end, out_end = ctx.serial.run_cmd("/usr/sbin/sysctl kern.hid_input_summary kern.rxnu_sched_dump", "s3_final_audit", ctx.proc, timeout_s=75.0)
    ctx.watchdog.check_sched_exits(out_end, allowed_sigterm_pids=ctx.allowed_sigterm_pids)
    sched_section = out_end.split("kern.rxnu_sched_dump:", 1)[1] if "kern.rxnu_sched_dump:" in out_end else ""
    alive_checks = (
        any(ln.startswith(f"{ws_pid}\t") and "WindowServer" in ln for ln in sched_section.splitlines())
        and any(ln.startswith(f"{sb_pid}\t") and "Recovery Springboard" in ln for ln in sched_section.splitlines())
        and any(ln.startswith(f"{term_pid}\t") and "Terminal" in ln for ln in sched_section.splitlines())
    )
    if rc_end != 0 or not alive_checks:
        _fail_gate(ctx, "stage_terminal_liveness", f"{stage_label} final process liveness audit failed (Terminal/Springboard/WindowServer)")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), "terminal_pid": term_pid,
        "launch_method": launch_used, "changed_pixels_vs_stage2": pre_to_s3_pixels,
        "changed_pixels_vs_pre_terminal": pre_to_s3_pixels, "sent_ev_key_transitions": sent_ev_count,
        "hid_events_delta": parse_hid_event_count(out_end) - hid_events_before,
        "proof_token": proof_token, "loopback_http_verified": True, "loopback_http_token": LOOPBACK_HTTP_TOKEN,
        "rgb_sha256": s3_rep["analysis"]["rgb_sha256"], "gop_png": s3_png.name,
        "gop_report": s3_json.name, "multihead_report": s3_both_json.name,
    }
