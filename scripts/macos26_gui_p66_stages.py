#!/usr/bin/env python3
"""Phase LXVI (`v65.0.0` GA / `M328`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 38..39 Runners.

Implements Stages 38 and 39 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 40 (`Terminal.app` `/bin/zsh` `5.9` + `90/90` Darwin 25 CLIs):
  - Stage 38 (`stage38_keyboard_access_agent`):
    `/System/Library/CoreServices/KeyboardAccessAgent.app/Contents/MacOS/KeyboardAccessAgent`
    (`37,696` B `x86_64`, `com.apple.KeyboardAccessAgent`, `cd_flags=0x0`, unmasked on `RXNUOVL1`)
    launched via `com.rxnu.stage38.keyboard_access_agent` + `DYLD_INSERT_LIBRARIES`
    `libcdis20_23_shim.dylib` (`g_rxnu_mode=18`), centered `560x324` titled Aqua window
    (`"KeyboardAccessAgent — macOS Tahoe 26.7.3"`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and
    `Recovery Springboard` restoration.
  - Stage 39 (`stage39_btm_agent`):
    `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app/Contents/MacOS/BackgroundTaskManagementAgent`
    (`225,152` B `x86_64`, `com.apple.backgroundtaskmanagement.agent`, `cd_flags=0x0`, unmasked on
    `RXNUOVL1`) launched via `com.rxnu.stage39.btm_agent` + `DYLD_INSERT_LIBRARIES`
    `libcdis20_23_shim.dylib` (`g_rxnu_mode=19`), centered `560x324` titled Aqua window
    (`"BackgroundTaskManagementAgent — macOS Tahoe 26.7.3"`), GOP + Dual-Head VirtIO-GPU gate,
    `Cmd+Q` `0`, and `Recovery Springboard` restoration.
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

from macos26_harness_core import (  # noqa: E402
    GateAssertionError,
    PipelineContext,
    _fail_gate,
    extract_marked_section,
)
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_workloads import sh_quote_word  # noqa: E402
from macos26_gui_p62_stages import (  # noqa: E402
    AMFI_DYLD_ALLOW_SYSCTL_CMD,
    _verify_p62_dual_head_gate,
    build_p62_stage_prep_cmd,
)
from macos26_gui_p65_stages import (  # noqa: E402
    STAGE_META_KEYS as _P65_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P65_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p66_workloads import P66_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p66_shim_src import (  # noqa: E402
    BTM_AGENT_WINDOW_TITLE,
    KEYBOARD_ACCESS_AGENT_WINDOW_TITLE,
)

KEYBOARD_ACCESS_AGENT_BUNDLE = "/System/Library/CoreServices/KeyboardAccessAgent.app"
KEYBOARD_ACCESS_AGENT_MACHO = "/System/Library/CoreServices/KeyboardAccessAgent.app/Contents/MacOS/KeyboardAccessAgent"
KEYBOARD_ACCESS_AGENT_BUNDLE_ID = "com.apple.KeyboardAccessAgent"
KEYBOARD_ACCESS_AGENT_LABEL = "com.rxnu.stage38.keyboard_access_agent"

BTM_AGENT_BUNDLE = "/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app"
BTM_AGENT_MACHO = (
    "/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/"
    "BackgroundTaskManagementAgent.app/Contents/MacOS/BackgroundTaskManagementAgent"
)
BTM_AGENT_BUNDLE_ID = "com.apple.backgroundtaskmanagement.agent"
BTM_AGENT_LABEL = "com.rxnu.stage39.btm_agent"

_P66_CRITICAL_COMMS: tuple[str, ...] = ("KeyboardAccessAgent", "BackgroundTaskManagementAgent")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P65_TERMINAL_SUMMARY_KEYS,
    "profiling_90_verified",
    *P66_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P65_STAGE_META_KEYS,
    "keyboard_access_agent_shim_loaded",
    "btm_agent_shim_loaded",
)

KEYBOARD_ACCESS_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage38_keyboard_access_agent",
    app_name="KeyboardAccessAgent.app",
    pid_key="keyboard_access_agent_pid",
    agent_label=KEYBOARD_ACCESS_AGENT_LABEL,
    program_args=(KEYBOARD_ACCESS_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/KeyboardAccessAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

BTM_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage39_btm_agent",
    app_name="BackgroundTaskManagementAgent.app",
    pid_key="btm_agent_pid",
    agent_label=BTM_AGENT_LABEL,
    program_args=(BTM_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/BackgroundTaskManagementAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p66_keyboard_access_agent_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(KEYBOARD_ACCESS_AGENT_MACHO)
    return f"[ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}"


def build_p66_btm_agent_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(BTM_AGENT_MACHO)
    return f"[ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p66_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P66SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P66END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P66SC__", "__P66END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P66_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXVI GUI process fatal signal exit: {ln}")


def run_stage38_keyboard_access_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def kaa_hook(kaa_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage38_kaa", "KeyboardAccessAgent.app", kaa_pid, KEYBOARD_ACCESS_AGENT_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage38_kaa_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage38_kaa_sysmond_sb", "Stage 38 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": KEYBOARD_ACCESS_AGENT_BUNDLE_ID,
            "window_title": KEYBOARD_ACCESS_AGENT_WINDOW_TITLE,
            "macho_bytes": sz,
            "keyboard_access_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            KEYBOARD_ACCESS_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p66_keyboard_access_agent_prep_cmd(ctx),
            mid_hook=kaa_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage38_keyboard_access_agent"),
        )
        _check_p66_sched_exits(ctx, "s38_kaa_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s38_kaa_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage39_btm_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def btm_hook(btm_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage39_btm", "BackgroundTaskManagementAgent.app", btm_pid, BTM_AGENT_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage39_btm_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage39_btm_sysmond_sb", "Stage 39 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": BTM_AGENT_BUNDLE_ID,
            "window_title": BTM_AGENT_WINDOW_TITLE,
            "macho_bytes": sz,
            "btm_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            BTM_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p66_btm_agent_prep_cmd(ctx),
            mid_hook=btm_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage39_btm_agent"),
        )
        _check_p66_sched_exits(ctx, "s39_btm_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s39_btm_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "BTM_AGENT_BUNDLE",
    "BTM_AGENT_BUNDLE_ID",
    "BTM_AGENT_LABEL",
    "BTM_AGENT_MACHO",
    "BTM_AGENT_STAGE_SPEC",
    "BTM_AGENT_WINDOW_TITLE",
    "KEYBOARD_ACCESS_AGENT_BUNDLE",
    "KEYBOARD_ACCESS_AGENT_BUNDLE_ID",
    "KEYBOARD_ACCESS_AGENT_LABEL",
    "KEYBOARD_ACCESS_AGENT_MACHO",
    "KEYBOARD_ACCESS_AGENT_STAGE_SPEC",
    "KEYBOARD_ACCESS_AGENT_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p66_btm_agent_prep_cmd",
    "build_p66_keyboard_access_agent_prep_cmd",
    "run_stage38_keyboard_access_agent",
    "run_stage39_btm_agent",
]
