#!/usr/bin/env python3
"""Declarative macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) App Specs, Geometry & QMP Primitives.

Provides dynamic `Recovery Springboard` `-93 px` recentering detection (`detect_springboard_panel_dy`),
live `WebKit2` `http://127.0.0.1:18085/` `ShareableBitmap` HTML5 viewport metrics (`measure_webview_viewport_metrics`),
declarative `TahoeStageSpec` definitions for all 24 Tahoe RecoveryOS/CDIS/Aqua stages (including
`Installation Log.app`, `Boot Picker.app`, `macEACS.app`, `KeyRecoveryAssistant.app`, and optional
`StandardInPath` LaunchAgent plumbing for `eaptlstrust.app`), and deterministic `Cmd+Q` (`exit_code == 0`) teardown.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import plistlib, posixpath, re, shutil, time  # noqa: E401,E402
from dataclasses import dataclass  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from macos26_harness_core import (  # noqa: E402,F401
    CRITICAL_GUI_COMMS, CRITICAL_TAHOE_COMMS, TAHOE_CLEAN_CHILD_PREFIXES,
    CrashWatchdog, GateAssertionError, HarnessRuntimeError, PipelineContext, _fail_gate,
    compare_png_frames, compute_window_diff_bbox, has_rendered_alert_sheet, locate_alert_quit_button,
    locate_window_close_traffic_light, measure_alert_sheet_interior_diff, parse_sched_exit_code,
    parse_tag_int, qmp_key_event, qmp_move_and_click, qmp_send_key_chord, run_fb_verifier,
)
from macos26_gui_workloads import (  # noqa: E402,F401
    CPP20_THREADS_LINES, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE, EXPECTED_PRODUCT_VERSION,
    EXPECTED_PROOF_PREFIX, EXPECTED_ZSH_MAJOR_MINOR, GO_BUILD_HELLO_LINES, GUEST_BOOTPICKER_SHIM_DYLIB,
    GUEST_HELLO_BIN, GUEST_HELLO_C, GUEST_HELLO_CPP20, GUEST_HELLO_CPP20_BIN, GUEST_HELLO_GO,
    GUEST_HTTP_RESP, GUEST_INSTLOG_SHIM_DYLIB, GUEST_KRA_STUB, GUEST_MUA_QUIT_DYLIB,
    GUEST_MUA_QUIT_FLAG, GUEST_PROFILE_OUT, GUEST_PROFILE_SNIPPETS, GUEST_PROOF_PATH,
    GUEST_PROOF_SCRIPT, GUEST_TEXTEDIT_DOC, GUEST_VAR_TMP, GUEST_WB_HTML_PATH, GUEST_WB_PREFS_PLIST, GUEST_WB_SHIM_DYLIB,
    GUEST_XATTR_TMP, HELLO_CPP20_LINES, HELLO_TAHOE_C_LINES, HELLO_TAHOE_GO_LINES,
    LOOPBACK_HTTP_TOKEN, MUA_FENCE_SHUTDOWN_CMD, MUA_RESTORE_SHUTDOWN_CMD, PROFILING_8_SPECS,
    PROFILING_14_SPECS, PROFILING_20_SPECS, PROFILING_25_SPECS, PROFILING_35_SPECS,
    PY312_WAL_ASYNCIO_LINES, STAGE5_DATA_HTML_URI, STAGE5_HTML_BODY, STAGE5_HTTP_HOST, STAGE5_HTTP_PORT,
    STAGE5_HTTP_URL, STAGE5_OFFLINE_RES_HTML, TAHOE_PROOF_TOKEN, WEBKIT_SW_DEFAULTS_KEYS,
    WEBKIT_SW_PROGRAM_ARGS, seq_tokens, sh_quote_lines, sh_quote_word,
)
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402

# Stage 2 initial 1280x800 Springboard panel bbox is 400..879 x 205..650 (shifts by dy=-93 after utility quit)
SPRINGBOARD_BASE_TOP_Y = 205
SPRINGBOARD_TITLEBAR_XY, SPRINGBOARD_FOCUS_XY, SPRINGBOARD_CONTINUE_XY = (520, 214), (640, 214), (820, 618)
SPRINGBOARD_ROW1_TIMEMACHINE_XY, SPRINGBOARD_ROW2_INSTALL_TAHOE_XY = (640, 270), (640, 362)
SPRINGBOARD_ROW3_WEBBROWSER_XY, SPRINGBOARD_ROW4_DISKUTIL_XY = (640, 454), (640, 546)

TAHOE_APPLE_MENU_XY, TAHOE_MENUBAR_UTILITIES_XY = (26, 12), (243, 12)
TAHOE_MENUBAR_STARTUP_SECURITY_XY, TAHOE_MENUBAR_TERMINAL_XY = (243, 40), (243, 60)
TAHOE_MENUBAR_WINDOW_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY = (311, 12), (311, 40)
RECOVERY_LOG_VIEW_XY, RECOVERY_LOG_CLOSE_FALLBACK_XY = (320, 660), (44, 594)
WEB_BROWSER_UNIFIED_FIELD_XY, WEB_BROWSER_LOOPBACK_URL = (500, 56), STAGE5_HTTP_URL

SPRINGBOARD_MACHO = "/System/Installation/CDIS/Recovery Springboard.app/Contents/MacOS/Recovery Springboard"
DISK_UTILITY_MACHO = "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"
WEB_BROWSER_MACHO = "/System/Applications/Web Browser.app/Contents/MacOS/Web Browser"
TIME_MACHINE_MACHO = "/System/Installation/CDIS/Time Machine System Restore.app/Contents/MacOS/Time Machine System Restore"
INSTALL_TAHOE_MACHO = "/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant"
STARTUP_DISK_MACHO = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk"
STARTUP_SECURITY_MACHO = "/System/Applications/Utilities/Startup Security Utility.app/Contents/MacOS/Startup Security Utility"
TEXTEDIT_MACHO = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"
ACTIVITY_MONITOR_MACHO = "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor"
DEVICE_RECOVERY_MACHO = "/System/Installation/CDIS/Device Recovery Assistant.app/Contents/MacOS/Device Recovery Assistant"
SHARE_DISK_MACHO = "/System/Installation/CDIS/Share Disk.app/Contents/MacOS/Share Disk"
MACOS_UPDATE_ASSISTANT_MACHO = "/System/Installation/CDIS/macOS Update Assistant.app/Contents/MacOS/macOS Update Assistant"
RECOVERY_DIAGNOSE_MACHO = "/System/Installation/CDIS/Recovery Diagnose.app/Contents/MacOS/Recovery Diagnose"
INSTALLATION_LOG_MACHO = "/System/Installation/CDIS/Installation Log.app/Contents/MacOS/Installation Log"
BOOT_PICKER_MACHO = "/System/Installation/CDIS/Boot Picker.app/Contents/MacOS/Boot Picker"
MACEACS_MACHO = "/System/Installation/CDIS/macEACS.app/Contents/MacOS/macEACS"
KEY_RECOVERY_MACHO = "/System/Installation/CDIS/KeyRecoveryAssistant.app/Contents/MacOS/KeyRecoveryAssistant"
BOOT_RECOVERY_ASSISTANT_MACHO = "/System/Installation/CDIS/Boot Recovery Assistant.app/Contents/MacOS/Boot Recovery Assistant"
LOCK_APP_MACHO = "/System/Installation/CDIS/Lock.app/Contents/MacOS/Lock"
FINDMYMAC_MESSENGER_MACHO = "/System/Library/PrivateFrameworks/FindMyMac.framework/Versions/A/Resources/FindMyMacMessenger.app/Contents/MacOS/FindMyMacMessenger"
EAPTLSTRUST_MACHO = "/System/Library/PrivateFrameworks/EAP8021X.framework/Support/eaptlstrust.app/Contents/MacOS/eaptlstrust"
TERMINAL_MACHO = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
RECOVERY_DIAGNOSE_NVRAM_CMD = "/usr/sbin/nvram __RD_DIAGNOSTIC_UI=1"


@dataclass(frozen=True)
class TahoeStageSpec:
    slug: str
    app_name: str
    pid_key: str
    agent_label: str
    program_args: tuple[str, ...]
    pgrep_expr: str
    min_changed_px: int
    compare_against_s2: bool = False
    ui_kind: str = "bootstrap_only"
    primary_xy: tuple[int, int] = (0, 0)
    secondary_xy: tuple[int, int] = (0, 0)
    ui_label: str = ""
    focus_quit_xy: tuple[int, int] | None = None
    modal_dismiss_keys: tuple[str, ...] = ()
    nudge_hotkey: tuple[str, tuple[str, ...]] | None = None
    quit_strategy: str = "cmd_q"
    min_unique_colors: int = 0
    env_vars: tuple[tuple[str, str], ...] = ()
    extra_fb_args: tuple[str, ...] = ()
    stdin_path: str | None = None
    focus_top_header: bool = False


DISK_UTILITY_STAGE_SPEC = TahoeStageSpec(
    "stage4_disk_utility", "Disk Utility.app", "disk_utility_pid", "org.rxnu.tahoe.diskutility",
    (DISK_UTILITY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Disk Utility"', 130000, False,
    "springboard_row", SPRINGBOARD_ROW4_DISKUTIL_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row4_continue",
    min_unique_colors=550,
)
WEB_BROWSER_STAGE_SPEC = TahoeStageSpec(
    "stage5_web_browser", "Web Browser.app", "web_browser_pid", "org.rxnu.tahoe.webbrowser",
    (
        WEB_BROWSER_MACHO, "-HomePage", STAGE5_HTTP_URL, "-NewWindowBehavior", "0",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES",
        *WEBKIT_SW_PROGRAM_ARGS,
    ),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Web Browser"', 130000, False, "bootstrap_only",
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_WB_SHIM_DYLIB),),
)
TIME_MACHINE_STAGE_SPEC = TahoeStageSpec(
    "stage6_time_machine", "Time Machine System Restore.app", "time_machine_pid", "org.rxnu.tahoe.timemachine",
    (TIME_MACHINE_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Time Machine System Restore"', 160000, False,
    "springboard_row", SPRINGBOARD_ROW1_TIMEMACHINE_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row1_continue",
)
INSTALL_TAHOE_STAGE_SPEC = TahoeStageSpec(
    "stage7_install_tahoe", "Install macOS Tahoe.app", "install_tahoe_pid", "org.rxnu.tahoe.installtahoe",
    (INSTALL_TAHOE_MACHO, "-RunInOSIEnv", "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/InstallAssistant( |$)"', 160000, False,
    "springboard_row", SPRINGBOARD_ROW2_INSTALL_TAHOE_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row2_continue",
    focus_quit_xy=(640, 360), quit_strategy="cmd_q_confirm_sheet",
)
DEVICE_RECOVERY_STAGE_SPEC = TahoeStageSpec(
    "stage12_device_recovery", "Device Recovery Assistant.app", "device_recovery_pid", "org.rxnu.tahoe.devicerecovery",
    (DEVICE_RECOVERY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Device Recovery Assistant"', 16000,
)
SHARE_DISK_STAGE_SPEC = TahoeStageSpec(
    "stage13_share_disk", "Share Disk.app", "share_disk_pid", "org.rxnu.tahoe.sharedisk",
    (SHARE_DISK_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Share Disk"', 16000,
)
MACOS_UPDATE_ASSISTANT_STAGE_SPEC = TahoeStageSpec(
    "stage14_macos_update_assistant", "macOS Update Assistant.app", "macos_update_assistant_pid", "org.rxnu.tahoe.updateassistant",
    (MACOS_UPDATE_ASSISTANT_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/macOS Update Assistant"', 20000,
    focus_quit_xy=(640, 210), quit_strategy="mua_quit",
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_MUA_QUIT_DYLIB),),
)
RECOVERY_DIAGNOSE_STAGE_SPEC = TahoeStageSpec(
    "stage15_recovery_diagnose", "Recovery Diagnose.app", "recovery_diagnose_pid", "org.rxnu.tahoe.recoverydiagnose",
    (RECOVERY_DIAGNOSE_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Recovery Diagnose"', 25000, quit_strategy="cmd_q_or_close",
)
INSTALLATION_LOG_STAGE_SPEC = TahoeStageSpec(
    "stage16_installation_log", "Installation Log.app", "installation_log_pid", "org.rxnu.tahoe.instlog",
    (
        INSTALLATION_LOG_MACHO, "-SuppressMainWindow", "YES",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Installation Log"', 90000,
    focus_quit_xy=(320, 660), quit_strategy="cmd_q", min_unique_colors=240,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_INSTLOG_SHIM_DYLIB),),
)
BOOT_PICKER_STAGE_SPEC = TahoeStageSpec(
    "stage17_boot_picker", "Boot Picker.app", "boot_picker_pid", "org.rxnu.tahoe.bootpicker",
    (
        BOOT_PICKER_MACHO, "-SDRequireLocalAuthentication", "NO",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Boot Picker"', 220000,
    focus_quit_xy=(640, 560), quit_strategy="cmd_q", min_unique_colors=150,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_BOOTPICKER_SHIM_DYLIB),),
    extra_fb_args=("--min-gui-nonblack-pct", "0.5"),
)
MACEACS_STAGE_SPEC = TahoeStageSpec(
    "stage18_maceacs", "macEACS.app", "maceacs_pid", "org.rxnu.tahoe.maceacs",
    (
        MACEACS_MACHO, "-obliterationErrorCode", "1",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/macEACS"', 50000,
    focus_quit_xy=(640, 320), quit_strategy="cmd_q", min_unique_colors=220,
)
KEY_RECOVERY_STAGE_SPEC = TahoeStageSpec(
    "stage19_key_recovery_assistant", "KeyRecoveryAssistant.app", "key_recovery_assistant_pid", "org.rxnu.tahoe.keyrecovery",
    (
        KEY_RECOVERY_MACHO, "-reset",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/KeyRecoveryAssistant"', 60000,
    focus_quit_xy=(640, 260), quit_strategy="cmd_q", min_unique_colors=240,
)


def make_startup_disk_spec(slug: str) -> TahoeStageSpec:
    return TahoeStageSpec(
        slug, "Startup Disk.app", "startup_disk_pid", "org.rxnu.tahoe.startupdisk",
        (STARTUP_DISK_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Startup Disk"', 60000, False,
        focus_quit_xy=(500, 204),
    )


def make_startup_security_spec(slug: str) -> TahoeStageSpec:
    return TahoeStageSpec(
        slug, "Startup Security Utility.app", "startup_security_pid", "org.rxnu.tahoe.startupsecurity",
        (STARTUP_SECURITY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Startup Security Utility"', 60000, False,
        "utilities_menu", TAHOE_MENUBAR_UTILITIES_XY, TAHOE_MENUBAR_STARTUP_SECURITY_XY,
        "menubar_utilities_startup_security", focus_quit_xy=(640, 260), modal_dismiss_keys=("ret",),
    )


def parse_top_idle_pct(text: str) -> float | None:
    m = re.search(r"CPU usage:[^\n]*?([0-9]+(?:\.[0-9]+)?)%\s*idle", text, re.IGNORECASE)
    if not m:
        m = re.search(r"([0-9]+(?:\.[0-9]+)?)%\s*idle", text, re.IGNORECASE)
    return round(float(m.group(1)), 2) if m else None


def detect_springboard_panel_dy(png_path: Path) -> int:
    """Detects `Recovery Springboard` Y-shift `dy = panel_top_y - 205` (`0` initially, `-93` after recenter)."""
    if not png_path.is_file():
        return 0
    panel_top_y = SPRINGBOARD_BASE_TOP_Y
    with Image.open(png_path) as im:
        rgb = im.convert("RGB")
        if rgb.width > 640 and rgb.height > 300:
            for y in range(80, 301):
                if rgb.getpixel((640, y))[0] >= 28:
                    panel_top_y = max(90, min(240, y))
                    break
    return int(panel_top_y - SPRINGBOARD_BASE_TOP_Y)


def measure_webview_viewport_metrics(png_path: Path, ref_png: Path | None = None) -> tuple[int, int, int]:
    """Returns `(active_canvas_pixels, unique_colors, software_bitmap_colorful_pixels)` inside the `WKWebView` content viewport."""
    if not png_path.is_file():
        return 0, 0, 0
    bbox = compute_window_diff_bbox(ref_png, png_path) if (ref_png is not None and ref_png.is_file()) else None
    with Image.open(png_path) as im:
        rgb = im.convert("RGB")
        if bbox and (bbox[2] - bbox[0]) >= 240 and (bbox[3] - bbox[1]) >= 180:
            x0, y0 = max(0, bbox[0] + 24), max(82, bbox[1] + 82)
            x1, y1 = min(rgb.width, bbox[2] - 24), min(rgb.height, bbox[3] - 24)
        else:
            x0, y0, x1, y1 = 40, 108, min(1240, rgb.width - 24), min(760, rgb.height - 24)
        if x1 <= x0 or y1 <= y0:
            return 0, 0, 0
        crop = rgb.crop((x0, y0, x1, y1))
        px, (w, h), active_px, colorful_px, colors = crop.load(), crop.size, 0, 0, set()
        for y in range(h):
            for x in range(w):
                r, g, b = px[x, y]
                colors.add((r, g, b))
                hi, spread = max(r, g, b), max(r, g, b) - min(r, g, b)
                if not (spread <= 6 and hi < 60):
                    active_px += 1
                if spread >= 40:
                    colorful_px += 1
    return active_px, len(colors), colorful_px


def measure_webview_viewport_ink(png_path: Path) -> tuple[int, int]:
    active_px, u_cols, _ = measure_webview_viewport_metrics(png_path)
    return active_px, u_cols


def is_web_browser_key_window(png_path: Path) -> bool:
    if not png_path.is_file():
        return False
    with Image.open(png_path) as im:
        rgb = im.convert("RGB")
        if rgb.width <= 520 or rgb.height <= 80 or rgb.getpixel((500, 56))[0] < 74:
            return False
        px = rgb.load()
        return sum(1 for y in range(45, 75) for x in range(12, 36) if px[x, y][0] - px[x, y][1] >= 80) >= 40


def check_tahoe_sched_exits(sched_text: str, allowed_sigterm_pids: set[int]) -> None:
    CrashWatchdog.check_sched_exits(sched_text, allowed_sigterm_pids=allowed_sigterm_pids)
    extra_comms = ("Boot Recovery Assistant", "Lock", "FindMyMacMessenger", "eaptlstrust")
    for raw_ln in sched_text.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, code_v, comm = int(m.group(1)), int(m.group(2)), m.group(3)
            if code_v in (-15, -9) and (
                pid_v in allowed_sigterm_pids or comm.startswith(TAHOE_CLEAN_CHILD_PREFIXES)
                or any(
                    h in comm
                    for h in (
                        "osinstallersetupd", "osishelperd", "OSInstallerSetup",
                        "InstallAssistant_springboard", "recoverydiagnosed", "startupdiskhelper",
                    )
                )
            ):
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in (*CRITICAL_TAHOE_COMMS, *extra_comms)):
                raise GateAssertionError(f"Critical Tahoe GUI process fatal exit: {ln}")


def wait_pid_in_guest(ctx: PipelineContext, pgrep_cmd: str, label: str, polls: int, step_s: float = 0.65) -> int | None:
    cmd = f'(for _i in {seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; /bin/sleep {step_s:.2f}; done; exit 1)'
    rc, out = ctx.serial.run_cmd(cmd, label, ctx.proc, timeout_s=max(25.0, polls * step_s + 15.0))
    return parse_tag_int(out, "FOUND_PID") if rc == 0 else None


def bootstrap_aqua_and_wait_pid(
    ctx: PipelineContext, slug: str, app_name: str, label: str,
    program_args: tuple[str, ...], pgrep_cmd: str, pre_cmd: str = "", env_vars: tuple[tuple[str, str], ...] = (),
    stdin_path: str | None = None,
) -> int:
    plist_path, log_path = posixpath.join(GUEST_VAR_TMP, f"{label}.plist"), posixpath.join(GUEST_VAR_TMP, f"rxnu_{slug}_26.log")
    pdict: dict[str, Any] = {
        "Label": label, "LimitLoadToSessionType": "Aqua", "RunAtLoad": True,
        "ProgramArguments": list(program_args), "StandardOutPath": log_path, "StandardErrorPath": log_path,
    }
    if env_vars:
        pdict["EnvironmentVariables"] = dict(env_vars)
    if stdin_path:
        pdict["StandardInPath"] = stdin_path
    plist_xml = plistlib.dumps(pdict, fmt=plistlib.FMT_XML).decode("utf-8").replace("\t", "  ")
    polls = 40 if ctx.is_tcg else 18
    parts = [
        f"(/bin/launchctl bootout gui/0/{label} >/dev/null 2>&1 || true)", f"/bin/rm -f {plist_path} {log_path}",
        *([pre_cmd] if pre_cmd else []), f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {plist_path}",
        f"/bin/chmod 0644 {plist_path}", f"/bin/launchctl bootstrap gui/0 {plist_path}",
        f'(for _i in {seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; /bin/sleep 0.55; done; exit 1)',
    ]
    rc, out = ctx.serial.run_cmd(" && ".join(parts), f"{slug}_bootstrap", ctx.proc, timeout_s=65.0)
    pid = parse_tag_int(out, "FOUND_PID")
    if rc != 0 or pid is None:
        _fail_gate(ctx, f"{slug}_bootstrap", f"{slug} failed to bootstrap {label} for {app_name}:\n{out[-600:]}")
    return pid


def pick_window_focus_xy(
    before_png: Path, app_png: Path, fallback: tuple[int, int] = (220, 220), top_header: bool = False,
) -> tuple[int, int]:
    if not before_png.is_file() or not app_png.is_file():
        return fallback
    with Image.open(before_png) as im0, Image.open(app_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size == rgb1.size and rgb1.height > 100 and rgb1.width > 100:
            px0, px1 = rgb0.load(), rgb1.load()
            pts = [(x, y) for y in range(64, rgb1.height - 36, 4) for x in range(24, rgb1.width - 24, 4) if max(abs(a - b) for a, b in zip(px0[x, y], px1[x, y])) >= 16]
            if len(pts) >= 40:
                top_y = sorted(p[1] for p in pts)[len(pts) // 20]
                body = ([p for p in pts if top_y + 18 <= p[1] <= top_y + 44] if top_header else [p for p in pts if p[1] >= top_y + 40]) or pts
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


def _launch_tahoe_stage_app(
    ctx: PipelineContext, spec: TahoeStageSpec, launch_mode: str, base_png: Path, pre_cmd: str = "",
) -> tuple[int, str, bool, int]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    dy = detect_springboard_panel_dy(base_png)
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_XY[0], SPRINGBOARD_TITLEBAR_XY[1] + dy
    (px1, py1), (px2, py2) = spec.primary_xy, spec.secondary_xy
    if spec.ui_kind != "bootstrap_only" and launch_mode in ("auto", "springboard-ui"):
        ctx.logger.info(f"[{spec.slug}] Springboard dy={dy:+d}px; focusing ({tf_x}, {tf_y})...")
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.55 if ctx.is_tcg else 0.25)
        if spec.ui_kind == "springboard_row":
            qmp_move_and_click(ctx.qmp_sock, px1, py1 + dy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.35)
            qmp_move_and_click(ctx.qmp_sock, px2, py2 + dy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        elif spec.ui_kind == "apple_menu":
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.35)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                for ch in ("s", "t", "a"):
                    qmp_send_key_chord(qmp, ch, hold_ms=45, inter_delay_ms=70)
                time.sleep(0.2 if ctx.is_tcg else 0.1)
                qmp_send_key_chord(qmp, "ret", hold_ms=80, inter_delay_ms=80)
        elif spec.ui_kind == "utilities_menu":
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.2 if ctx.is_tcg else 0.5)
            qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (ui_pid := wait_pid_in_guest(ctx, spec.pgrep_expr, f"{spec.slug}_ui_pid", 14 if ctx.is_tcg else 6, step_s=0.55)) is not None:
            return ui_pid, spec.ui_label, False, dy
        if launch_mode == "springboard-ui":
            _fail_gate(ctx, f"{spec.slug}_ui_timeout", f"{spec.slug} failed to start {spec.app_name} via Springboard UI (dy={dy})")
    pid = bootstrap_aqua_and_wait_pid(
        ctx, spec.slug, spec.app_name, spec.agent_label, spec.program_args, spec.pgrep_expr,
        pre_cmd=pre_cmd, env_vars=spec.env_vars, stdin_path=spec.stdin_path,
    )
    return pid, f"launchctl_bootstrap_gui0:{spec.agent_label}", True, dy


def run_tahoe_utility_stage(
    ctx: PipelineContext, spec: TahoeStageSpec, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str,
    launch_mode: str = "auto", pre_cmd: str = "",
    mid_hook: Callable[[int, Path], dict[str, Any]] | None = None,
    gate_validator: Callable[[Path, dict[str, Any]], dict[str, Any]] | None = None,
    pre_quit_hook: Callable[[], None] | None = None,
) -> tuple[dict[str, Any], Path, str]:
    ctx.logger.info(f"[{spec.slug}] Launching {spec.app_name} (mode={launch_mode})...")
    app_pid, launch_method, used_agent, dy = _launch_tahoe_stage_app(ctx, spec, launch_mode, base_png, pre_cmd=pre_cmd)
    ref_png = s2_png if spec.compare_against_s2 else base_png
    ok_win, _, settled_png = wait_window_settled(
        ctx, spec.slug, spec.min_changed_px, ref_png, base_sha, app_pid,
        nudge_hotkey=spec.nudge_hotkey, min_unique_colors=spec.min_unique_colors, extra_fb_args=spec.extra_fb_args,
    )
    if not ok_win:
        _fail_gate(ctx, f"{spec.slug}_render", f"{spec.slug} failed: {spec.app_name} never settled with changed_pixels >= {spec.min_changed_px}")
    if mid_hook is not None:
        extra_fields = mid_hook(app_pid, settled_png)
        if "override_app_pid" in extra_fields:
            app_pid = int(extra_fields.pop("override_app_pid"))
    else:
        if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{spec.slug}_alive", ctx.proc, timeout_s=25.0)[0] != 0:
            _fail_gate(ctx, f"{spec.slug}_dead", f"{spec.slug} failed: {spec.app_name} (pid={app_pid}) exited before GOP gate")
        extra_fields = {}

    st_png, st_json, st_rep = capture_gop_cursor_gate(ctx, spec.slug, f"{spec.slug}-gate", (500, 320), (680, 420), spec.extra_fb_args)
    if spec.min_unique_colors > 0 and int(st_rep["analysis"]["unique_colors"]) < spec.min_unique_colors:
        _fail_gate(
            ctx, f"{spec.slug}_unique_colors",
            f"{spec.slug} {spec.app_name} unique_colors={st_rep['analysis']['unique_colors']} < {spec.min_unique_colors}",
        )
    if gate_validator is not None:
        extra_fields.update(gate_validator(st_png, st_rep))
    if pre_quit_hook is not None:
        pre_quit_hook()

    s2_delta = int(compare_png_frames(s2_png, st_png).get("changed_pixels", 0))
    prev_delta = int(compare_png_frames(base_png, st_png).get("changed_pixels", 0))
    eff_delta = s2_delta if spec.compare_against_s2 else max(prev_delta, s2_delta)
    if eff_delta < spec.min_changed_px:
        _fail_gate(ctx, f"{spec.slug}_diff", f"{spec.slug} {spec.app_name} changed_pixels={eff_delta} < {spec.min_changed_px}")
    st_sha = st_rep["analysis"]["rgb_sha256"]
    focus_xy = spec.focus_quit_xy or pick_window_focus_xy(ref_png, st_png, top_header=spec.focus_top_header)
    quit_method, exit_code, post_png, post_sha = quit_app_and_verify_springboard(
        ctx, spec.slug, spec.app_name, app_pid, sb_pid, st_png, st_sha, focus_xy=focus_xy,
        modal_dismiss_keys=spec.modal_dismiss_keys, agent_label=spec.agent_label if used_agent else None,
        require_clean_cmd_q=True, quit_strategy=spec.quit_strategy, ref_png=ref_png,
    )
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        spec.pid_key: app_pid, "springboard_pid": sb_pid, "springboard_panel_dy": dy,
        "launch_agent_label": spec.agent_label if used_agent else None,
        "launch_method": launch_method, **extra_fields,
        "changed_pixels_vs_stage2": s2_delta, "changed_pixels_vs_prev_stage": prev_delta,
        "non_black_pct": round(float(st_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": st_rep["analysis"]["unique_colors"],
        "quit_method": quit_method, "exit_code": exit_code, "rgb_sha256": st_sha,
        "cursor_changed_pixels": st_rep["cursor_diff"]["changed_pixels"], "png": st_png.name, "report": st_json.name,
    }, post_png, post_sha
