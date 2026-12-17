#!/usr/bin/env python3
"""Declarative macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) App Specs, Geometry & QMP Primitives.

Provides dynamic `Recovery Springboard` `-93 px` recentering detection (`detect_springboard_panel_dy`),
2-gate `WebKit` `ShareableBitmap` software HTML5 viewport metrics (`measure_webview_viewport_metrics`),
declarative `TahoeStageSpec` definitions for all 10 RecoveryOS/Aqua apps (`Device Recovery Assistant.app`,
`Share Disk.app`), the 20-tool Darwin 25 + `RXNUDEV1` Live `Clang` CLI matrix (`PROFILING_20_SPECS`),
and deterministic `Cmd+Q` / `has_rendered_alert_sheet` (`exit_code == 0`) teardown helpers.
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
from recoveryos_gui_actions import (  # noqa: E402
    compare_png_frames, compute_window_diff_bbox, has_rendered_alert_sheet, locate_alert_quit_button,
    measure_alert_sheet_interior_diff, parse_sched_exit_code, parse_tag_int, qmp_key_event,
    qmp_move_and_click, qmp_send_key_chord, run_fb_verifier,
)
from recoveryos_gui_stages import GateAssertionError, HarnessRuntimeError, PipelineContext, _fail_gate  # noqa: E402,F401
from verify_graphical_recoveryos import CrashWatchdog  # noqa: E402
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402

GUEST_VAR_TMP = posixpath.join("/private/var", "tmp")
GUEST_TEXTEDIT_DOC, GUEST_WB_HTML_PATH = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_26.txt"), posixpath.join(GUEST_VAR_TMP, "rx26.html")
GUEST_WB_PREFS_PLIST = posixpath.join(GUEST_VAR_TMP, "rx26_wb_prefs.plist")
GUEST_WB_HTTP_RAW, GUEST_WB_HTTP_FLAG = posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.raw"), posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.run")
GUEST_HTTP_RESP, GUEST_PROFILE_OUT = posixpath.join(GUEST_VAR_TMP, "rx26_http.raw"), posixpath.join(GUEST_VAR_TMP, "rx26_cli_profile.txt")
GUEST_PROFILE_SNIPPETS, GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP, "rx26_cli_snippets.txt"), posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_zsh_proof.txt")
GUEST_PROOF_SCRIPT = posixpath.join(GUEST_VAR_TMP, "rx26_p.zsh")
GUEST_HELLO_C, GUEST_HELLO_BIN = posixpath.join(GUEST_VAR_TMP, "hello_tahoe.c"), posixpath.join(GUEST_VAR_TMP, "hello_tahoe")

HELLO_TAHOE_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>", "#include <sys/utsname.h>",
    'int main(void){struct utsname u; uname(&u); printf("RXNU_TAHOE_CLANG_MACHO_OK darwin=%s\\n", u.release); return 0;}',
)

EXPECTED_PRODUCT_VERSION, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE = "26.7.3", "25G342", "25.6.0"
EXPECTED_ZSH_MAJOR_MINOR, LOOPBACK_HTTP_TOKEN, TAHOE_PROOF_TOKEN = "5.9", "RXNU_LOOPBACK_HTTP_200_OK", "RXNU_TAHOE_AQUA_OK"
EXPECTED_PROOF_PREFIX = f"{EXPECTED_PRODUCT_VERSION}:{EXPECTED_BUILD_VERSION}:{EXPECTED_DARWIN_RELEASE}:zsh-"

# Stage 2 initial 1280x800 Springboard panel bbox is 400..879 x 205..650 (shifts by dy=-93 after utility quit)
SPRINGBOARD_BASE_TOP_Y = 205
SPRINGBOARD_TITLEBAR_XY, SPRINGBOARD_FOCUS_XY, SPRINGBOARD_CONTINUE_XY = (520, 214), (640, 214), (820, 618)
SPRINGBOARD_ROW1_TIMEMACHINE_XY, SPRINGBOARD_ROW2_INSTALL_TAHOE_XY = (640, 270), (640, 362)
SPRINGBOARD_ROW3_WEBBROWSER_XY, SPRINGBOARD_ROW4_DISKUTIL_XY = (640, 454), (640, 546)

TAHOE_APPLE_MENU_XY, TAHOE_MENUBAR_UTILITIES_XY = (26, 12), (243, 12)
TAHOE_MENUBAR_STARTUP_SECURITY_XY, TAHOE_MENUBAR_TERMINAL_XY = (243, 40), (243, 60)
TAHOE_MENUBAR_WINDOW_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY = (311, 12), (311, 40)
RECOVERY_LOG_VIEW_XY, RECOVERY_LOG_CLOSE_FALLBACK_XY = (320, 660), (44, 594)
WEB_BROWSER_UNIFIED_FIELD_XY, WEB_BROWSER_LOOPBACK_URL = (500, 56), "http://127.0.0.1:18085/"

WEBKIT_SW_DEFAULTS_KEYS: tuple[str, ...] = (
    "WebKit2GPUProcessForDOMRendering", "WebKitUseGPUProcessForDOMRenderingEnabled",
    "WebKitAcceleratedDrawingEnabled", "WebKitCanvasUsesAcceleratedDrawing",
    "WebKitUseGPUProcessForCanvasRenderingEnabled", "WebKitAcceleratedCompositingEnabled",
)
WEBKIT_SW_PROGRAM_ARGS: tuple[str, ...] = tuple(tok for k in WEBKIT_SW_DEFAULTS_KEYS for tok in (f"-{k}", "NO"))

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
TERMINAL_MACHO = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"

# Single-line pure-ASCII multi-color HTML5 verification page (zero single quotes, zero % printf tokens)
STAGE5_HTML_BODY = (
    '<!doctype html><html><head><meta charset="utf-8"><title>RXNU macOS 26.7.3 Tahoe WebKit</title></head>'
    '<body style="margin:0;padding:24px;background:#0f172a;color:#f8fafc;font-family:-apple-system,sans-serif">'
    '<div style="background:#0284c7;padding:22px;border-radius:14px;margin-bottom:18px;border:4px solid #22d3ee">'
    '<h1 style="margin:0;font-size:34px;color:#ffffff">RXNU macOS 26.7.3 Tahoe (25G342) WebKit ShareableBitmap</h1>'
    '<p style="margin:8px 0 0;font-size:18px;color:#e0f2fe">Darwin 25.6.0 CARenderServer CompositorSW + Software CGImageRef HTML5</p></div>'
    '<div style="display:flex;gap:16px;margin-bottom:18px">'
    '<div style="flex:1;background:#059669;padding:20px;border-radius:12px;border:3px solid #34d399">'
    '<h2 style="margin:0;font-size:24px">APFS decmpfs Root</h2><p style="font-size:16px">disk4s1 macOS Base System</p></div>'
    '<div style="flex:1;background:#d97706;padding:20px;border-radius:12px;border:3px solid #fbbf24">'
    '<h2 style="margin:0;font-size:24px">WebKit XPC Backing</h2><p style="font-size:16px">ShareableBitmap CGImage</p></div>'
    '<div style="flex:1;background:#e11d48;padding:20px;border-radius:12px;border:3px solid #fb7185">'
    '<h2 style="margin:0;font-size:24px">SkyLight Aqua GUI</h2><p style="font-size:16px">1280x800x32bpp AppleGOP</p></div></div>'
    '<div style="background:#4f46e5;padding:22px;border-radius:12px;border:3px solid #a855f7;font-size:20px">'
    'Phase LV v54.0.0 Verification Active: 14 Tahoe Aqua Stages + 20 Native Darwin 25 & Clang CLIs</div></body></html>'
)

CLANG_MACHO_GIT_GO_CMD = (
    f"if [ -x /usr/local/bin/clang ]; then /usr/local/bin/clang -target x86_64-apple-macos15.2 "
    f"-isysroot /usr/local/sdk/MacOSX15.2.sdk -B/usr/local/bin -fuse-ld=lld -Wl,-adhoc_codesign "
    f"{GUEST_HELLO_C} -o {GUEST_HELLO_BIN} && /usr/bin/codesign -v -v {GUEST_HELLO_BIN} && {GUEST_HELLO_BIN} && "
    f"/usr/local/bin/git --version && /usr/local/bin/go version; else /usr/sbin/taskpolicy -b /bin/df -h / && /usr/bin/uname -a; fi"
)

PROFILING_20_SPECS: tuple[tuple[str, str], ...] = (
    ("vm_stat", "/usr/bin/vm_stat"), ("lsmp", "/usr/bin/lsmp -p 1"), ("vmmap", "/usr/bin/vmmap -summary 1"),
    ("top", "/usr/bin/top -l 1 -n 5 -s 0"), ("otool", "/usr/bin/otool -hv /bin/zsh"),
    ("nm", "/usr/bin/nm -g /usr/libexec/sysmond"), ("dyld_info", "/usr/bin/dyld_info -platform /bin/zsh"),
    ("hyperfine", "/usr/local/bin/hyperfine --warmup 0 --runs 1 '/bin/echo ok'"),
    ("zprint", "/usr/bin/zprint"), ("diskutil_apfs", "/usr/sbin/diskutil apfs list"),
    ("atos", "/usr/bin/atos -o /usr/libexec/sysmond -l 0x100000000 0x1000006e0"),
    ("symbols", "/usr/bin/symbols /usr/libexec/sysmond"),
    ("codesign_plutil", "/usr/bin/codesign -v -v /usr/libexec/sysmond && /usr/bin/plutil -lint /System/Library/CoreServices/SystemVersion.plist"),
    ("python3_sqlite3", "/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3 -c 'import sqlite3; assert sqlite3.connect(\":memory:\").execute(\"select 26*2\").fetchone()[0] == 52'"),
    ("memory_pressure", "/usr/bin/memory_pressure -Q"), ("lsof", "/usr/sbin/lsof -n -P -p 1"),
    ("iostat", "/usr/sbin/iostat -c 1"), ("ioreg", "/usr/sbin/ioreg -l -w 0 -d 2"),
    ("hostinfo_sysctl_lsvfs", "/usr/bin/hostinfo && /usr/sbin/sysctl kern.ostype kern.osrelease hw.ncpu && /usr/bin/lsvfs"),
    ("clang_macho_git_go", CLANG_MACHO_GIT_GO_CMD),
)
PROFILING_14_SPECS, PROFILING_8_SPECS = PROFILING_20_SPECS[:14], PROFILING_20_SPECS[:8]

CRITICAL_TAHOE_COMMS: tuple[str, ...] = (
    "WindowServer", "recoveryosd", "RecoveryOS Agent", "Language Chooser", "Recovery Springboard", "sysmond",
    "Disk Utility", "storagekitd", "Web Browser", "Time Machine System Restore", "InstallAssistant",
    "Startup Disk", "Startup Security Utility", "TextEdit", "Activity Monitor", "Device Recovery Assistant", "Share Disk", "Terminal",
)
TAHOE_CLEAN_CHILD_PREFIXES: tuple[str, ...] = (
    "com.apple.WebKit", "com.apple.Safari", "com.apple.RecoveryBrowser", "com.apple.WebBrowser",
    "com.apple.appkit.xpc", "com.apple.activitymonitor.helper", "com.apple.OSInstallerSetup",
    "osinstallersetupd", "osishelperd", "InstallAssistant_springboard", "hdik", "com.apple.TimeMachine",
    "recoverydiagnosed", "com.apple.recoverydiagnose",
)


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


DISK_UTILITY_STAGE_SPEC = TahoeStageSpec(
    "stage4_disk_utility", "Disk Utility.app", "disk_utility_pid", "org.rxnu.tahoe.diskutility",
    (DISK_UTILITY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Disk Utility"', 130000, False,
    "springboard_row", SPRINGBOARD_ROW4_DISKUTIL_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row4_continue",
    min_unique_colors=550,
)
WEB_BROWSER_STAGE_SPEC = TahoeStageSpec(
    "stage5_web_browser", "Web Browser.app", "web_browser_pid", "org.rxnu.tahoe.webbrowser",
    (WEB_BROWSER_MACHO, "-HomePage", GUEST_WB_HTML_PATH, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES", *WEBKIT_SW_PROGRAM_ARGS),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Web Browser"', 130000, False,
    "springboard_row", SPRINGBOARD_ROW3_WEBBROWSER_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row3_continue",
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


def make_startup_disk_spec(slug: str) -> TahoeStageSpec:
    return TahoeStageSpec(
        slug, "Startup Disk.app", "startup_disk_pid", "org.rxnu.tahoe.startupdisk",
        (STARTUP_DISK_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Startup Disk"', 60000, False,
        "apple_menu", TAHOE_APPLE_MENU_XY, (56, 86), "menubar_apple_startup_disk", focus_quit_xy=(500, 204),
    )


def make_startup_security_spec(slug: str) -> TahoeStageSpec:
    return TahoeStageSpec(
        slug, "Startup Security Utility.app", "startup_security_pid", "org.rxnu.tahoe.startupsecurity",
        (STARTUP_SECURITY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Startup Security Utility"', 60000, False,
        "utilities_menu", TAHOE_MENUBAR_UTILITIES_XY, TAHOE_MENUBAR_STARTUP_SECURITY_XY,
        "menubar_utilities_startup_security", modal_dismiss_keys=("ret", "spc"),
    )


def sh_quote_word(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def sh_quote_lines(lines: tuple[str, ...] | list[str]) -> str:
    return " ".join(sh_quote_word(ln) for ln in lines)


def seq_tokens(count: int) -> str:
    return " ".join(str(i) for i in range(1, max(1, count) + 1))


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


def measure_webview_viewport_metrics(png_path: Path) -> tuple[int, int, int]:
    """Returns `(active_canvas_pixels, unique_colors, software_bitmap_colorful_pixels)` in `[40..1240, 100..760]`."""
    if not png_path.is_file():
        return 0, 0, 0
    with Image.open(png_path) as im:
        rgb = im.convert("RGB")
        x1, y1 = min(1240, rgb.width), min(760, rgb.height)
        if x1 <= 40 or y1 <= 100:
            return 0, 0, 0
        crop = rgb.crop((40, 100, x1, y1))
        px, (w, h), active_px, colorful_px, colors = crop.load(), crop.size, 0, 0, set()
        for y in range(h):
            for x in range(w):
                r, g, b = px[x, y]
                colors.add((r, g, b))
                hi, spread = max(r, g, b), max(r, g, b) - min(r, g, b)
                if not (spread <= 6 and hi < 60):
                    active_px += 1
                if spread >= 20:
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
    for raw_ln in sched_text.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, code_v, comm = int(m.group(1)), int(m.group(2)), m.group(3)
            if code_v in (-15, -9) and (
                pid_v in allowed_sigterm_pids or comm.startswith(TAHOE_CLEAN_CHILD_PREFIXES)
                or any(h in comm for h in ("osinstallersetupd", "osishelperd", "OSInstallerSetup", "InstallAssistant_springboard", "recoverydiagnosed"))
            ):
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in CRITICAL_TAHOE_COMMS):
                raise GateAssertionError(f"Critical Tahoe GUI process fatal exit: {ln}")


def wait_pid_in_guest(ctx: PipelineContext, pgrep_cmd: str, label: str, polls: int, step_s: float = 0.65) -> int | None:
    cmd = f'(for _i in {seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; /bin/sleep {step_s:.2f}; done; exit 1)'
    rc, out = ctx.serial.run_cmd(cmd, label, ctx.proc, timeout_s=max(25.0, polls * step_s + 15.0))
    return parse_tag_int(out, "FOUND_PID") if rc == 0 else None


def bootstrap_aqua_and_wait_pid(
    ctx: PipelineContext, slug: str, app_name: str, label: str,
    program_args: tuple[str, ...], pgrep_cmd: str, pre_cmd: str = "",
) -> int:
    plist_path, log_path = posixpath.join(GUEST_VAR_TMP, f"{label}.plist"), posixpath.join(GUEST_VAR_TMP, f"rxnu_{slug}_26.log")
    plist_xml = plistlib.dumps(
        {"Label": label, "LimitLoadToSessionType": "Aqua", "RunAtLoad": True, "ProgramArguments": list(program_args), "StandardOutPath": log_path, "StandardErrorPath": log_path},
        fmt=plistlib.FMT_XML,
    ).decode("utf-8").replace("\t", "  ")
    polls = 40 if ctx.is_tcg else 18
    parts = [
        f"(/bin/launchctl bootout gui/0/{label} >/dev/null 2>&1 || true)", f"/bin/rm -f {plist_path} {log_path}",
        *([pre_cmd] if pre_cmd else []), f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {plist_path}",
        f"/bin/chmod 0644 {plist_path}", f"/bin/launchctl bootstrap gui/0 {plist_path}",
        f'(for _i in {seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; /bin/sleep 0.55; done; exit 1)',
    ]
    rc, out = ctx.serial.run_cmd(" && ".join(parts), f"{slug}_bootstrap", ctx.proc, timeout_s=60.0)
    pid = parse_tag_int(out, "FOUND_PID")
    if rc != 0 or pid is None:
        _fail_gate(ctx, f"{slug}_bootstrap", f"{slug} failed to bootstrap {label} for {app_name}:\n{out[-600:]}")
    return pid


def pick_window_focus_xy(before_png: Path, app_png: Path, fallback: tuple[int, int] = (220, 220)) -> tuple[int, int]:
    if not before_png.is_file() or not app_png.is_file():
        return fallback
    with Image.open(before_png) as im0, Image.open(app_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size == rgb1.size and rgb1.height > 100 and rgb1.width > 100:
            px0, px1 = rgb0.load(), rgb1.load()
            pts = [(x, y) for y in range(64, rgb1.height - 36, 4) for x in range(24, rgb1.width - 24, 4) if max(abs(a - b) for a, b in zip(px0[x, y], px1[x, y])) >= 16]
            if len(pts) >= 40:
                ys = sorted(p[1] for p in pts)
                body = [p for p in pts if p[1] >= ys[len(ys) // 20] + 40] or pts
                bxs, bys = sorted(p[0] for p in body), sorted(p[1] for p in body)
                mx, my = bxs[len(bxs) // 2], bys[len(bys) // 2]
                bx, by = min(body, key=lambda p: (p[0] - mx) ** 2 + (p[1] - my) ** 2)
                return int(bx), int(by)
    bbox = compute_window_diff_bbox(before_png, app_png)
    if not bbox or (bbox[2] - bbox[0]) < 80 or (bbox[3] - bbox[1]) < 60:
        return fallback
    return int((bbox[0] + bbox[2]) // 2), int(max(bbox[1] + 56, min(bbox[3] - 36, (bbox[1] + bbox[3]) // 2)))


def capture_gop_cursor_gate(
    ctx: PipelineContext, slug: str, tag: str, pre_xy: tuple[int, int], dest_xy: tuple[int, int], extra_args: tuple[str, ...] = (),
) -> tuple[Path, Path, dict[str, Any]]:
    out_png, after_png, out_json = ctx.stage_out / f"{slug}_gop.png", ctx.stage_out / f"{slug}_after_cursor.png", ctx.stage_out / f"{slug}_gop.json"
    qmp_move_and_click(ctx.qmp_sock, pre_xy[0], pre_xy[1], click=False)
    time.sleep(0.45 if ctx.is_tcg else 0.3)
    args = [
        "--pmemsave-gop", *extra_args, "--cursor-diff", "--cursor-abs-x", str(dest_xy[0]), "--cursor-abs-y", str(dest_xy[1]),
        "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
        "--out-png", str(out_png), "--out-after-png", str(after_png),
    ]
    rc, rep = run_fb_verifier(ctx.qmp_sock, args, out_json, ctx.env, ctx.logger, tag, ctx.repo_root)
    if rc != 0 or not rep.get("passed"):
        _fail_gate(ctx, f"{slug}_gop_gate", f"{slug} GOP/cursor gate failed: {rep.get('failures')}")
    return out_png, out_json, rep


def wait_window_settled(
    ctx: PipelineContext, slug: str, min_changed_px: int, ref_png: Path, base_sha: str, app_pid: int,
    max_polls: int = 84, nudge_hotkey: tuple[str, tuple[str, ...]] | None = None, min_unique_colors: int = 0,
) -> tuple[bool, int, Path]:
    poll_png, prev_png, poll_json = ctx.stage_out / f"{slug}_poll_gop.png", ctx.stage_out / f"{slug}_prev_gop.png", ctx.stage_out / f"{slug}_poll.json"
    lead_s, settle_s = (1.5, 1.0) if ctx.is_tcg else (0.55, 0.6)
    seen, settled, settle_polls, delta_px, prev_sha = False, False, 0, 0, ""
    for p_idx in range(1, max_polls + 1):
        ctx.check_alive(f"{slug}_window_poll")
        time.sleep(settle_s if seen else (lead_s if p_idx == 1 else ctx.poll_slice_s))
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"{slug}-poll-{p_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        cur_sha = an.get("rgb_sha256", "")
        if an.get("classification") == "gui_window" and cur_sha and cur_sha != base_sha and poll_png.is_file():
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
    else:
        qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.8 if ctx.is_tcg else 0.35)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
            if modal_dismiss_keys:
                time.sleep(0.65 if ctx.is_tcg else 0.25)
                qmp_send_key_chord(qmp, modal_dismiss_keys[0], hold_ms=85, inter_delay_ms=80)
                time.sleep(0.4 if ctx.is_tcg else 0.15)
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        if confirm_enter_on_retry:
            exited = wait_exit_batched(3, 0.65 if ctx.is_tcg else 0.35, f"{slug}_q1a")
            if not exited:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
                exited = wait_exit_batched(16 if ctx.is_tcg else 10, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q1b")
        else:
            exited = wait_exit_batched(18 if ctx.is_tcg else 10, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q1")
        if not exited:
            alt_xy = (max(60, focus_xy[0] - 40), max(80, focus_xy[1] - 24)) if focus_xy != (180, 200) else (320, 260)
            qmp_move_and_click(ctx.qmp_sock, alt_xy[0], alt_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.35)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                for mk in modal_dismiss_keys:
                    qmp_send_key_chord(qmp, mk, hold_ms=85, inter_delay_ms=80)
                qmp_key_event(qmp, "meta_l", False)
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=100, inter_delay_ms=80)
                if confirm_enter_on_retry:
                    time.sleep(0.6 if ctx.is_tcg else 0.25)
                    qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
            if wait_exit_batched(16 if ctx.is_tcg else 10, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q2"):
                exited, quit_method = True, "cmd_q_retry"

    if not exited and not require_clean_cmd_q:
        ctx.allowed_sigterm_pids.add(app_pid)
        ctx.serial.run_cmd(f"{plist_cleanup}kill -TERM {app_pid} 2>/dev/null || true", f"{slug}_sigterm", ctx.proc, timeout_s=25.0)
        if wait_exit_batched(14 if ctx.is_tcg else 8, 0.7 if ctx.is_tcg else 0.35, f"{slug}_q3"):
            exited, quit_method = True, "bootout_sigterm_fallback"
    if not exited:
        _fail_gate(ctx, f"{slug}_exit_timeout", f"{app_name} (pid={app_pid}) did not exit cleanly via Cmd+Q")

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
    pid = bootstrap_aqua_and_wait_pid(ctx, spec.slug, spec.app_name, spec.agent_label, spec.program_args, spec.pgrep_expr, pre_cmd=pre_cmd)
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
    ok_win, _, settled_png = wait_window_settled(ctx, spec.slug, spec.min_changed_px, ref_png, base_sha, app_pid, nudge_hotkey=spec.nudge_hotkey, min_unique_colors=spec.min_unique_colors)
    if not ok_win:
        _fail_gate(ctx, f"{spec.slug}_render", f"{spec.slug} failed: {spec.app_name} never settled with changed_pixels >= {spec.min_changed_px}")
    if mid_hook is not None:
        extra_fields = mid_hook(app_pid, settled_png)
    else:
        if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{spec.slug}_alive", ctx.proc, timeout_s=25.0)[0] != 0:
            _fail_gate(ctx, f"{spec.slug}_dead", f"{spec.slug} failed: {spec.app_name} (pid={app_pid}) exited before GOP gate")
        extra_fields = {}

    st_png, st_json, st_rep = capture_gop_cursor_gate(ctx, spec.slug, f"{spec.slug}-gate", (500, 320), (680, 420))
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
    focus_xy = spec.focus_quit_xy or pick_window_focus_xy(ref_png, st_png)
    quit_method, exit_code, post_png, post_sha = quit_app_and_verify_springboard(
        ctx, spec.slug, spec.app_name, app_pid, sb_pid, st_png, st_sha, focus_xy=focus_xy,
        modal_dismiss_keys=spec.modal_dismiss_keys, agent_label=spec.agent_label if used_agent else None,
        require_clean_cmd_q=True, quit_strategy=spec.quit_strategy,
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
