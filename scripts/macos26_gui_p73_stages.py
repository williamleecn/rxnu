#!/usr/bin/env python3
"""Phase LXXIII (`v72.0.0` GA / `M361`–`M365`) Tahoe (`25G342`) Stages 52..53 Runners.

Implements Stages 52 and 53 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 54 (`Terminal.app` `/bin/zsh` `5.9` + `132/132` Darwin 25 CLIs):
  - Stage 52 (`stage52_netauth_sys_agent`):
    `/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthSysAgent` (`225,920` B, non-whiteout),
    `com.rxnu.stage52.netauth_sys_agent` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=32`).
  - Stage 53 (`stage53_voiceover_main`):
    `/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOver` (`40,768` B, whiteout unmasked),
    `com.rxnu.stage53.voiceover_main` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=33`).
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
from macos26_gui_p72_stages import (  # noqa: E402
    STAGE_META_KEYS as _P72_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P72_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p73_workloads import P73_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p73_shim_src import (  # noqa: E402
    NETAUTH_SYS_AGENT_WINDOW_TITLE,
    VOICEOVER_MAIN_WINDOW_TITLE,
)

NETAUTH_AGENT_BUNDLE = "/System/Library/CoreServices/NetAuthAgent.app"
NETAUTH_SYS_AGENT_MACHO = "/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthSysAgent"
NETAUTH_SYS_AGENT_LABEL = "com.rxnu.stage52.netauth_sys_agent"

VOICEOVER_BUNDLE = "/System/Library/CoreServices/VoiceOver.app"
VOICEOVER_MAIN_MACOS_DIR = "/System/Library/CoreServices/VoiceOver.app/Contents/MacOS"
VOICEOVER_MAIN_MACHO = "/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOver"
VOICEOVER_MAIN_LABEL = "com.rxnu.stage53.voiceover_main"

_P73_CRITICAL_COMMS: tuple[str, ...] = ("NetAuthSysAgent", "VoiceOver")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P72_TERMINAL_SUMMARY_KEYS,
    "profiling_132_verified",
    *P73_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P72_STAGE_META_KEYS,
    "netauth_sys_agent_shim_loaded",
    "voiceover_main_shim_loaded",
)

NETAUTH_SYS_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage52_netauth_sys_agent",
    app_name="NetAuthSysAgent",
    pid_key="netauth_sys_agent_pid",
    agent_label=NETAUTH_SYS_AGENT_LABEL,
    program_args=(NETAUTH_SYS_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/NetAuthSysAgent$"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

VOICEOVER_MAIN_STAGE_SPEC = TahoeStageSpec(
    slug="stage53_voiceover_main",
    app_name="VoiceOver",
    pid_key="voiceover_main_pid",
    agent_label=VOICEOVER_MAIN_LABEL,
    program_args=(VOICEOVER_MAIN_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/VoiceOver$"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p73_netauth_sys_agent_prep_cmd(ctx: PipelineContext) -> str:
    return f"[ -x {sh_quote_word(NETAUTH_SYS_AGENT_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def build_p73_voiceover_main_prep_cmd(ctx: PipelineContext) -> str:
    unmask = f'(/bin/mkdir -p "{VOICEOVER_MAIN_MACOS_DIR}" 2>/dev/null || true)'
    return f"{unmask} && [ -x {sh_quote_word(VOICEOVER_MAIN_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p73_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P73SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P73END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P73SC__", "__P73END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P73_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXXIII GUI process fatal signal exit: {ln}")


def run_stage52_netauth_sys_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def nasa_hook(nasa_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage52_nasa", "NetAuthSysAgent", nasa_pid, NETAUTH_SYS_AGENT_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage52_nasa_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage52_nasa_sysmond_sb", "Stage 52 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": NETAUTH_SYS_AGENT_WINDOW_TITLE,
            "macho_bytes": sz,
            "netauth_sys_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            NETAUTH_SYS_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p73_netauth_sys_agent_prep_cmd(ctx),
            mid_hook=nasa_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage52_netauth_sys_agent"),
        )
        _check_p73_sched_exits(ctx, "s52_nasa_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s52_nasa_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage53_voiceover_main(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def vom_hook(vom_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage53_vom", "VoiceOver", vom_pid, VOICEOVER_MAIN_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage53_vom_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage53_vom_sysmond_sb", "Stage 53 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": VOICEOVER_MAIN_WINDOW_TITLE,
            "macho_bytes": sz,
            "voiceover_main_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            VOICEOVER_MAIN_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p73_voiceover_main_prep_cmd(ctx),
            mid_hook=vom_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage53_voiceover_main"),
        )
        _check_p73_sched_exits(ctx, "s53_vom_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s53_vom_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "NETAUTH_AGENT_BUNDLE",
    "NETAUTH_SYS_AGENT_LABEL",
    "NETAUTH_SYS_AGENT_MACHO",
    "NETAUTH_SYS_AGENT_STAGE_SPEC",
    "NETAUTH_SYS_AGENT_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "VOICEOVER_BUNDLE",
    "VOICEOVER_MAIN_LABEL",
    "VOICEOVER_MAIN_MACHO",
    "VOICEOVER_MAIN_MACOS_DIR",
    "VOICEOVER_MAIN_STAGE_SPEC",
    "VOICEOVER_MAIN_WINDOW_TITLE",
    "build_p73_netauth_sys_agent_prep_cmd",
    "build_p73_voiceover_main_prep_cmd",
    "run_stage52_netauth_sys_agent",
    "run_stage53_voiceover_main",
]
