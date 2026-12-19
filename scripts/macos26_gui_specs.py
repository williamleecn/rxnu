#!/usr/bin/env python3
"""Declarative macOS 26.7.3 Tahoe (`25G342`) Stage Specs, Coordinates, Mach-O Paths & Viewport Metrics.

Extracted from `macos26_gui_apps.py` for `< 450`-line modularity (`Phase LXIV`), providing:
  - `Recovery Springboard` & Aqua menu bar coordinates + `detect_springboard_panel_dy` (`-93 px` recentering).
  - Canonical unmodified Apple Mach-O paths across RecoveryOS, CDIS, CoreServices, ATS, KernelEventAgent, and PrivateFrameworks.
  - `TahoeStageSpec` dataclass (including optional `mach_services`) and declarative specs for Stages 4..19.
  - `WebKit2` `ShareableBitmap` HTML5 viewport ink/color metrics (`measure_webview_viewport_metrics`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import re  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from pathlib import Path  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from macos26_harness_core import compute_window_diff_bbox  # noqa: E402
from macos26_gui_workloads import (  # noqa: E402
    GUEST_BOOTPICKER_SHIM_DYLIB, GUEST_INSTLOG_SHIM_DYLIB, GUEST_MUA_QUIT_DYLIB,
    GUEST_WB_SHIM_DYLIB, STAGE5_HTTP_URL, WEBKIT_SW_PROGRAM_ARGS,
)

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
WIFI_AGENT_MACHO = "/System/Library/CoreServices/WiFiAgent.app/Contents/MacOS/WiFiAgent"
ACCESSIBILITY_VISUALS_AGENT_MACHO = (
    "/System/Library/PrivateFrameworks/AccessibilitySupport.framework/Versions/A/Resources/"
    "AccessibilityVisualsAgent.app/Contents/MacOS/AccessibilityVisualsAgent"
)
DISKIMAGE_MOUNTER_MACHO = "/System/Library/CoreServices/DiskImageMounter.app/Contents/MacOS/DiskImageMounter"
TEXT_INPUT_SWITCHER_MACHO = "/System/Library/CoreServices/TextInputSwitcher.app/Contents/MacOS/TextInputSwitcher"
FONT_REGISTRY_UI_AGENT_MACHO = (
    "/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/"
    "ATS.framework/Versions/A/Support/FontRegistryUIAgent.app/Contents/MacOS/FontRegistryUIAgent"
)
NETAUTH_AGENT_MACHO = "/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthAgent"
INSTALLER_PROGRESS_MACHO = "/System/Library/CoreServices/Installer Progress.app/Contents/MacOS/Installer Progress"
APPSSO_AGENT_MACHO = (
    "/System/Library/PrivateFrameworks/AppSSO.framework/Support/AppSSOAgent.app/Contents/MacOS/AppSSOAgent"
)
FILESYSTEM_UI_AGENT_MACHO = (
    "/System/Library/CoreServices/KernelEventAgent.bundle/Contents/Resources/"
    "FileSystemUIAgent.app/Contents/MacOS/FileSystemUIAgent"
)
DWELL_CONTROL_MACHO = "/System/Library/CoreServices/Dwell Control.app/Contents/MacOS/Dwell Control"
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
    mach_services: tuple[str, ...] = ()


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
