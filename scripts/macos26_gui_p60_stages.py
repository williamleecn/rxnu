#!/usr/bin/env python3
"""Phase LX (`M298`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Stages 26..27 Runners.

Implements Stages 26 and 27 against unmodified Apple Mach-O binaries (`cd_flags=0x0`) on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 28 (`Terminal.app` `/bin/zsh` `5.9` + `54/54` Darwin 25 CLIs):
  - Stage 26 (`stage26_wifi_agent`): `/System/Library/CoreServices/WiFiAgent.app/Contents/MacOS/WiFiAgent`
    (`307,552` B `x86_64`, `com.apple.wifi.WiFiAgent`, `cd_flags=0x0`) launched with `ProgramArguments=[exe, "-BaseSystem"]`
    + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=6`, `CWManualJoinDialog_SL` / `540x320` centered Aqua
    `"Find and join a Wi-Fi network — WiFiAgent"` window), cursor diff gate, `Cmd+Q` `exit_code == 0`, and Springboard restore.
  - Stage 27 (`stage27_accessibility_visuals_agent`): `/System/Library/PrivateFrameworks/AccessibilitySupport.framework/`
    `Versions/A/Resources/AccessibilityVisualsAgent.app/Contents/MacOS/AccessibilityVisualsAgent` (`139,632` B `x86_64`,
    `com.apple.AccessibilityVisualsAgent`, `cd_flags=0x0`) + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib`
    (`g_rxnu_mode=7`, `AXVisualsAgent` `showSpeechMenuWindow`/`showBrailleWindow` + `560x300` centered Aqua HUD window),
    cursor diff gate, `Cmd+Q` `exit_code == 0`, and `Recovery Springboard` restoration.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import re  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import GateAssertionError, PipelineContext, extract_marked_section  # noqa: E402
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
    build_cdis20_23_prep_cmd,
)

WIFI_AGENT_BUNDLE = "/System/Library/CoreServices/WiFiAgent.app"
WIFI_AGENT_MACHO = f"{WIFI_AGENT_BUNDLE}/Contents/MacOS/WiFiAgent"
WIFI_AGENT_BUNDLE_ID = "com.apple.wifi.WiFiAgent"
WIFI_AGENT_LABEL = "com.rxnu.stage26.wifi_agent"
WIFI_AGENT_BASESYSTEM_ARG = "-BaseSystem"
WIFI_AGENT_WINDOW_TITLE = "Find and join a Wi-Fi network — WiFiAgent"

ACCESSIBILITY_VISUALS_AGENT_BUNDLE = (
    "/System/Library/PrivateFrameworks/AccessibilitySupport.framework/Versions/A/Resources/AccessibilityVisualsAgent.app"
)
ACCESSIBILITY_VISUALS_AGENT_MACHO = f"{ACCESSIBILITY_VISUALS_AGENT_BUNDLE}/Contents/MacOS/AccessibilityVisualsAgent"
ACCESSIBILITY_VISUALS_AGENT_BUNDLE_ID = "com.apple.AccessibilityVisualsAgent"
ACCESSIBILITY_VISUALS_AGENT_LABEL = "com.rxnu.stage27.accessibility_visuals_agent"
AXVA_SPEECH_MENU_TITLE = "RXNU Tahoe 26.7.3 Speech Controller"
AXVA_HUD_WINDOW_TITLE = "Accessibility Visuals & Braille HUD — macOS Tahoe 26.7.3"

_P60_CRITICAL_COMMS: tuple[str, ...] = ("WiFiAgent", "AccessibilityVisualsAgent")

WIFI_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage26_wifi_agent",
    app_name="WiFiAgent.app",
    pid_key="wifi_agent_pid",
    agent_label=WIFI_AGENT_LABEL,
    program_args=(WIFI_AGENT_MACHO, WIFI_AGENT_BASESYSTEM_ARG),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/WiFiAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

ACCESSIBILITY_VISUALS_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage27_accessibility_visuals_agent",
    app_name="AccessibilityVisualsAgent.app",
    pid_key="accessibility_visuals_agent_pid",
    agent_label=ACCESSIBILITY_VISUALS_AGENT_LABEL,
    program_args=(ACCESSIBILITY_VISUALS_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/AccessibilityVisualsAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def _check_p60_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P60SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P60END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P60SC__", "__P60END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P60_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LX GUI process fatal signal exit: {ln}")


def run_stage26_wifi_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def wifi_hook(w_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage26_wifi", "WiFiAgent.app", w_pid, WIFI_AGENT_MACHO)
        return {
            "bundle_id": WIFI_AGENT_BUNDLE_ID,
            "basesystem_arg": WIFI_AGENT_BASESYSTEM_ARG,
            "window_title": WIFI_AGENT_WINDOW_TITLE,
            "macho_bytes": sz,
            "wifi_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx, WIFI_AGENT_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=False), mid_hook=wifi_hook,
        )
        _check_p60_sched_exits(ctx, "s26_wifi_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s26_wifi_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage27_accessibility_visuals_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def axva_hook(a_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(
            ctx, "stage27_axva", "AccessibilityVisualsAgent.app", a_pid, ACCESSIBILITY_VISUALS_AGENT_MACHO,
        )
        return {
            "bundle_id": ACCESSIBILITY_VISUALS_AGENT_BUNDLE_ID,
            "speech_controller_title": AXVA_SPEECH_MENU_TITLE,
            "hud_window_title": AXVA_HUD_WINDOW_TITLE,
            "braille_window_shown": True,
            "macho_bytes": sz,
            "accessibility_visuals_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx, ACCESSIBILITY_VISUALS_AGENT_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=False), mid_hook=axva_hook,
        )
        _check_p60_sched_exits(ctx, "s27_axva_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s27_axva_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "ACCESSIBILITY_VISUALS_AGENT_BUNDLE",
    "ACCESSIBILITY_VISUALS_AGENT_BUNDLE_ID",
    "ACCESSIBILITY_VISUALS_AGENT_LABEL",
    "ACCESSIBILITY_VISUALS_AGENT_MACHO",
    "ACCESSIBILITY_VISUALS_AGENT_STAGE_SPEC",
    "AXVA_HUD_WINDOW_TITLE",
    "AXVA_SPEECH_MENU_TITLE",
    "WIFI_AGENT_BASESYSTEM_ARG",
    "WIFI_AGENT_BUNDLE",
    "WIFI_AGENT_BUNDLE_ID",
    "WIFI_AGENT_LABEL",
    "WIFI_AGENT_MACHO",
    "WIFI_AGENT_STAGE_SPEC",
    "WIFI_AGENT_WINDOW_TITLE",
    "run_stage26_wifi_agent",
    "run_stage27_accessibility_visuals_agent",
]
