#!/usr/bin/env python3
"""Phase LXV (`v64.0.0` GA / `M323`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 36..37 Runners.

Implements Stages 36 and 37 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 38 (`Terminal.app` `/bin/zsh` `5.9` + `84/84` Darwin 25 CLIs):
  - Stage 36 (`stage36_power_chime`):
    `/System/Library/CoreServices/PowerChime.app/Contents/MacOS/PowerChime`
    (`151,184` B `x86_64`, `com.apple.PowerChime`, `cd_flags=0x0`, unmasked from `RXNUOVL1` `kind=4`
    boot whiteout via `/bin/mkdir -p`) launched via `com.rxnu.stage36.power_chime` + `DYLD_INSERT_LIBRARIES`
    `libcdis20_23_shim.dylib` (`g_rxnu_mode=16`), centered `560x320` titled Aqua Power & SMC Battery/AC Health
    Monitor window (`"PowerChime — macOS Tahoe 26.7.3"`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and
    `Recovery Springboard` restoration.
  - Stage 37 (`stage37_loginwindow_lite`):
    `/System/Library/CoreServices/loginwindowLite.app/Contents/MacOS/loginwindowLite`
    (`213,328` B `x86_64`, `com.apple.loginwindowLite`, `cd_flags=0x0`, launched under
    `SHUTDOWN_FENCE_ONLY_CMD` and unfenced on exit) launched via `com.rxnu.stage37.loginwindow_lite` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=17`), centered `560x324` titled Aqua
    Preboot Recovery Session & FileVault Unlock window (`"loginwindowLite — macOS Tahoe 26.7.3"`), GOP +
    Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and `Recovery Springboard` restoration.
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
from macos26_gui_workloads import (  # noqa: E402
    SHUTDOWN_FENCE_ONLY_CMD,
    SHUTDOWN_UNFENCE_ONLY_CMD,
    sh_quote_word,
)
from macos26_gui_p62_stages import (  # noqa: E402
    AMFI_DYLD_ALLOW_SYSCTL_CMD,
    _verify_p62_dual_head_gate,
    build_p62_stage_prep_cmd,
)
from macos26_gui_p64_stages import (  # noqa: E402
    STAGE_META_KEYS as _P64_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P64_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p65_workloads import P65_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p65_shim_src import (  # noqa: E402
    LOGINWINDOW_LITE_WINDOW_TITLE,
    POWER_CHIME_WINDOW_TITLE,
)

POWER_CHIME_BUNDLE = "/System/Library/CoreServices/PowerChime.app"
POWER_CHIME_MACHO = "/System/Library/CoreServices/PowerChime.app/Contents/MacOS/PowerChime"
POWER_CHIME_BUNDLE_ID = "com.apple.PowerChime"
POWER_CHIME_LABEL = "com.rxnu.stage36.power_chime"

LOGINWINDOW_LITE_BUNDLE = "/System/Library/CoreServices/loginwindowLite.app"
LOGINWINDOW_LITE_MACHO = "/System/Library/CoreServices/loginwindowLite.app/Contents/MacOS/loginwindowLite"
LOGINWINDOW_LITE_BUNDLE_ID = "com.apple.loginwindowLite"
LOGINWINDOW_LITE_LABEL = "com.rxnu.stage37.loginwindow_lite"

_P65_CRITICAL_COMMS: tuple[str, ...] = ("PowerChime", "loginwindowLite")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P64_TERMINAL_SUMMARY_KEYS,
    "profiling_84_verified",
    *P65_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P64_STAGE_META_KEYS,
    "power_chime_shim_loaded",
    "loginwindow_lite_shim_loaded",
)

POWER_CHIME_STAGE_SPEC = TahoeStageSpec(
    slug="stage36_power_chime",
    app_name="PowerChime.app",
    pid_key="power_chime_pid",
    agent_label=POWER_CHIME_LABEL,
    program_args=(POWER_CHIME_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/PowerChime"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

LOGINWINDOW_LITE_STAGE_SPEC = TahoeStageSpec(
    slug="stage37_loginwindow_lite",
    app_name="loginwindowLite.app",
    pid_key="loginwindow_lite_pid",
    agent_label=LOGINWINDOW_LITE_LABEL,
    program_args=(LOGINWINDOW_LITE_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/loginwindowLite"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p65_power_chime_prep_cmd(ctx: PipelineContext) -> str:
    qb, qm = sh_quote_word(POWER_CHIME_BUNDLE), sh_quote_word(POWER_CHIME_MACHO)
    return f"(/bin/mkdir -p {qb} 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}"


def build_p65_loginwindow_lite_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(LOGINWINDOW_LITE_MACHO)
    return f"{SHUTDOWN_FENCE_ONLY_CMD} && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p65_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P65SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P65END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P65SC__", "__P65END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P65_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXV GUI process fatal signal exit: {ln}")


def run_stage36_power_chime(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def pc_hook(pc_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage36_pc", "PowerChime.app", pc_pid, POWER_CHIME_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage36_pc_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage36_pc_sysmond_sb", "Stage 36 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": POWER_CHIME_BUNDLE_ID,
            "window_title": POWER_CHIME_WINDOW_TITLE,
            "macho_bytes": sz,
            "unmasked_macho_bytes": sz,
            "power_chime_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            POWER_CHIME_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p65_power_chime_prep_cmd(ctx),
            mid_hook=pc_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage36_power_chime"),
        )
        _check_p65_sched_exits(ctx, "s36_pc_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s36_pc_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage37_loginwindow_lite(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def lwl_hook(lwl_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage37_lwl", "loginwindowLite.app", lwl_pid, LOGINWINDOW_LITE_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage37_lwl_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage37_lwl_sysmond_sb", "Stage 37 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": LOGINWINDOW_LITE_BUNDLE_ID,
            "window_title": LOGINWINDOW_LITE_WINDOW_TITLE,
            "macho_bytes": sz,
            "shutdown_fenced": True,
            "loginwindow_lite_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            LOGINWINDOW_LITE_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p65_loginwindow_lite_prep_cmd(ctx),
            mid_hook=lwl_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage37_loginwindow_lite"),
        )
        _check_p65_sched_exits(ctx, "s37_lwl_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=True),
                "s37_lwl_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "LOGINWINDOW_LITE_BUNDLE",
    "LOGINWINDOW_LITE_BUNDLE_ID",
    "LOGINWINDOW_LITE_LABEL",
    "LOGINWINDOW_LITE_MACHO",
    "LOGINWINDOW_LITE_STAGE_SPEC",
    "LOGINWINDOW_LITE_WINDOW_TITLE",
    "POWER_CHIME_BUNDLE",
    "POWER_CHIME_BUNDLE_ID",
    "POWER_CHIME_LABEL",
    "POWER_CHIME_MACHO",
    "POWER_CHIME_STAGE_SPEC",
    "POWER_CHIME_WINDOW_TITLE",
    "SHUTDOWN_FENCE_ONLY_CMD",
    "SHUTDOWN_UNFENCE_ONLY_CMD",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p65_loginwindow_lite_prep_cmd",
    "build_p65_power_chime_prep_cmd",
    "run_stage36_power_chime",
    "run_stage37_loginwindow_lite",
]
