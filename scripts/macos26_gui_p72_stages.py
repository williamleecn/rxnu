#!/usr/bin/env python3
"""Phase LXXII (`v71.0.0` GA / `M356`–`M360`) Tahoe (`25G342`) Stages 50..51 Runners.

Implements Stages 50 and 51 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 52 (`Terminal.app` `/bin/zsh` `5.9` + `126/126` Darwin 25 CLIs):
  - Stage 50 (`stage50_install_assistant`):
    `/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant` (`50,096` B, non-whiteout),
    `com.rxnu.stage50.install_assistant` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=30`).
  - Stage 51 (`stage51_install_assistant_springboard`):
    `/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant_springboard` (`37,616` B, non-whiteout),
    `com.rxnu.stage51.install_assistant_springboard` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=31`).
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
from macos26_gui_p71_stages import (  # noqa: E402
    STAGE_META_KEYS as _P71_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P71_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p72_workloads import P72_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p72_shim_src import (  # noqa: E402
    INSTALL_ASSISTANT_SB_WINDOW_TITLE,
    INSTALL_ASSISTANT_WINDOW_TITLE,
)

INSTALL_TAHOE_BUNDLE = "/Install macOS Tahoe.app"
INSTALL_ASSISTANT_MACHO = "/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant"
INSTALL_ASSISTANT_LABEL = "com.rxnu.stage50.install_assistant"

INSTALL_ASSISTANT_SB_MACHO = "/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant_springboard"
INSTALL_ASSISTANT_SB_LABEL = "com.rxnu.stage51.install_assistant_springboard"

_P72_CRITICAL_COMMS: tuple[str, ...] = ("InstallAssistant", "InstallAssistant_springboard")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P71_TERMINAL_SUMMARY_KEYS,
    "profiling_126_verified",
    *P72_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P71_STAGE_META_KEYS,
    "install_assistant_shim_loaded",
    "install_assistant_sb_shim_loaded",
)

INSTALL_ASSISTANT_STAGE_SPEC = TahoeStageSpec(
    slug="stage50_install_assistant",
    app_name="InstallAssistant",
    pid_key="install_assistant_pid",
    agent_label=INSTALL_ASSISTANT_LABEL,
    program_args=(INSTALL_ASSISTANT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/InstallAssistant$"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

INSTALL_ASSISTANT_SB_STAGE_SPEC = TahoeStageSpec(
    slug="stage51_install_assistant_springboard",
    app_name="InstallAssistant_springboard",
    pid_key="install_assistant_sb_pid",
    agent_label=INSTALL_ASSISTANT_SB_LABEL,
    program_args=(INSTALL_ASSISTANT_SB_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/InstallAssistant_springboard"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p72_install_assistant_prep_cmd(ctx: PipelineContext) -> str:
    return f"[ -x {sh_quote_word(INSTALL_ASSISTANT_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def build_p72_install_assistant_sb_prep_cmd(ctx: PipelineContext) -> str:
    return f"[ -x {sh_quote_word(INSTALL_ASSISTANT_SB_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p72_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P72SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P72END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P72SC__", "__P72END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P72_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXXII GUI process fatal signal exit: {ln}")


def run_stage50_install_assistant(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def ia_hook(ia_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage50_ia", "InstallAssistant", ia_pid, INSTALL_ASSISTANT_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage50_ia_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage50_ia_sysmond_sb", "Stage 50 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": INSTALL_ASSISTANT_WINDOW_TITLE,
            "macho_bytes": sz,
            "install_assistant_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            INSTALL_ASSISTANT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p72_install_assistant_prep_cmd(ctx),
            mid_hook=ia_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage50_install_assistant"),
        )
        _check_p72_sched_exits(ctx, "s50_ia_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s50_ia_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage51_install_assistant_sb(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def iasb_hook(iasb_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage51_iasb", "InstallAssistant_springboard", iasb_pid, INSTALL_ASSISTANT_SB_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage51_iasb_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage51_iasb_sysmond_sb", "Stage 51 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": INSTALL_ASSISTANT_SB_WINDOW_TITLE,
            "macho_bytes": sz,
            "install_assistant_sb_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            INSTALL_ASSISTANT_SB_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p72_install_assistant_sb_prep_cmd(ctx),
            mid_hook=iasb_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage51_install_assistant_sb"),
        )
        _check_p72_sched_exits(ctx, "s51_iasb_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s51_iasb_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "INSTALL_ASSISTANT_LABEL",
    "INSTALL_ASSISTANT_MACHO",
    "INSTALL_ASSISTANT_SB_LABEL",
    "INSTALL_ASSISTANT_SB_MACHO",
    "INSTALL_ASSISTANT_SB_STAGE_SPEC",
    "INSTALL_ASSISTANT_SB_WINDOW_TITLE",
    "INSTALL_ASSISTANT_STAGE_SPEC",
    "INSTALL_ASSISTANT_WINDOW_TITLE",
    "INSTALL_TAHOE_BUNDLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p72_install_assistant_prep_cmd",
    "build_p72_install_assistant_sb_prep_cmd",
    "run_stage50_install_assistant",
    "run_stage51_install_assistant_sb",
]
