#!/usr/bin/env python3
"""Phase LXIV (`v63.0.0` GA / `M318`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 34..35 Runners.

Implements Stages 34 and 35 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 36 (`Terminal.app` `/bin/zsh` `5.9` + `78/78` Darwin 25 CLIs):
  - Stage 34 (`stage34_filesystem_ui_agent`):
    `/System/Library/CoreServices/KernelEventAgent.bundle/Contents/Resources/FileSystemUIAgent.app/Contents/MacOS/FileSystemUIAgent`
    (`44,176` B `x86_64`, `com.apple.FileSystemUIAgent`, `cd_flags=0x0`) launched via
    `com.rxnu.stage34.filesystem_ui_agent` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=14`),
    centered `560x320` titled Aqua APFS/VFS volume & low-disk monitor window (`"FileSystemUIAgent — macOS Tahoe 26.7.3"`),
    GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and `Recovery Springboard` restoration.
  - Stage 35 (`stage35_dwell_control`):
    `/System/Library/CoreServices/Dwell Control.app/Contents/MacOS/Dwell Control`
    (`115,696` B `x86_64`, `com.apple.DwellControl`, `cd_flags=0x0`, unmasked from `RXNUOVL1` boot whiteout via
    `RamFs::mkdir`) launched via `com.rxnu.stage35.dwell_control` with `ACSHContinueWithoutCheckin=1` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=15`, omitting duplicate `MachServices` already
    registered by `com.apple.DwellControl`), solo centered `560x324` titled Aqua Accessibility Dwell Control HUD &
    Action Palette (`"Dwell Control — macOS Tahoe 26.7.3"`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and
    `Recovery Springboard` restoration.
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
from macos26_gui_specs import DWELL_CONTROL_MACHO, FILESYSTEM_UI_AGENT_MACHO  # noqa: E402
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_workloads import sh_quote_word  # noqa: E402
from macos26_gui_p62_stages import (  # noqa: E402
    AMFI_DYLD_ALLOW_SYSCTL_CMD,
    _verify_p62_dual_head_gate,
    build_p62_stage_prep_cmd,
)
from macos26_gui_p63_stages import (  # noqa: E402
    STAGE_META_KEYS as _P63_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P63_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p64_workloads import P64_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p64_shim_src import (  # noqa: E402
    DWELL_CONTROL_WINDOW_TITLE,
    FILESYSTEM_UI_WINDOW_TITLE,
)

FILESYSTEM_UI_AGENT_BUNDLE = (
    "/System/Library/CoreServices/KernelEventAgent.bundle/Contents/Resources/FileSystemUIAgent.app"
)
FILESYSTEM_UI_AGENT_BUNDLE_ID = "com.apple.FileSystemUIAgent"
FILESYSTEM_UI_AGENT_LABEL = "com.rxnu.stage34.filesystem_ui_agent"

DWELL_CONTROL_BUNDLE = "/System/Library/CoreServices/Dwell Control.app"
DWELL_CONTROL_BUNDLE_ID = "com.apple.DwellControl"
DWELL_CONTROL_LABEL = "com.rxnu.stage35.dwell_control"
DWELL_CONTROL_MACH_SERVICE = "com.apple.DwellControl.running"

_P64_CRITICAL_COMMS: tuple[str, ...] = ("FileSystemUIAgent", "Dwell Control")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P63_TERMINAL_SUMMARY_KEYS,
    "profiling_78_verified",
    *P64_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P63_STAGE_META_KEYS,
    "filesystem_ui_agent_shim_loaded",
    "dwell_control_shim_loaded",
)

FILESYSTEM_UI_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage34_filesystem_ui_agent",
    app_name="FileSystemUIAgent.app",
    pid_key="filesystem_ui_agent_pid",
    agent_label=FILESYSTEM_UI_AGENT_LABEL,
    program_args=(FILESYSTEM_UI_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/FileSystemUIAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

DWELL_CONTROL_STAGE_SPEC = TahoeStageSpec(
    slug="stage35_dwell_control",
    app_name="Dwell Control.app",
    pid_key="dwell_control_pid",
    agent_label=DWELL_CONTROL_LABEL,
    program_args=(DWELL_CONTROL_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Dwell Control"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(
        ("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),
        ("ACSHContinueWithoutCheckin", "1"),
    ),
    focus_top_header=True,
)


def build_p64_stage_prep_cmd(ctx: PipelineContext) -> str:
    return build_p62_stage_prep_cmd(ctx)


def build_p64_dwell_stage_prep_cmd(ctx: PipelineContext) -> str:
    qb, qm = sh_quote_word(DWELL_CONTROL_BUNDLE), sh_quote_word(DWELL_CONTROL_MACHO)
    return f"(/bin/mkdir -p {qb} 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p64_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P64SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P64END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P64SC__", "__P64END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P64_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXIV GUI process fatal signal exit: {ln}")


def run_stage34_filesystem_ui_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def fsu_hook(fsu_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage34_fsu", "FileSystemUIAgent.app", fsu_pid, FILESYSTEM_UI_AGENT_MACHO)
        return {
            "bundle_id": FILESYSTEM_UI_AGENT_BUNDLE_ID,
            "window_title": FILESYSTEM_UI_WINDOW_TITLE,
            "macho_bytes": sz,
            "filesystem_ui_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            FILESYSTEM_UI_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p64_stage_prep_cmd(ctx),
            mid_hook=fsu_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage34_filesystem_ui_agent"),
        )
        _check_p64_sched_exits(ctx, "s34_fsu_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s34_fsu_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage35_dwell_control(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def dc_hook(dc_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage35_dc", "Dwell Control.app", dc_pid, DWELL_CONTROL_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage35_dc_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage35_dc_sysmond_sb", "Stage 35 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": DWELL_CONTROL_BUNDLE_ID,
            "mach_service": DWELL_CONTROL_MACH_SERVICE,
            "window_title": DWELL_CONTROL_WINDOW_TITLE,
            "macho_bytes": sz,
            "unmasked_macho_bytes": sz,
            "dwell_control_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            DWELL_CONTROL_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p64_dwell_stage_prep_cmd(ctx),
            mid_hook=dc_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage35_dwell_control"),
        )
        _check_p64_sched_exits(ctx, "s35_dc_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s35_dc_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "DWELL_CONTROL_BUNDLE",
    "DWELL_CONTROL_BUNDLE_ID",
    "DWELL_CONTROL_LABEL",
    "DWELL_CONTROL_MACHO",
    "DWELL_CONTROL_MACH_SERVICE",
    "DWELL_CONTROL_STAGE_SPEC",
    "DWELL_CONTROL_WINDOW_TITLE",
    "FILESYSTEM_UI_AGENT_BUNDLE",
    "FILESYSTEM_UI_AGENT_BUNDLE_ID",
    "FILESYSTEM_UI_AGENT_LABEL",
    "FILESYSTEM_UI_AGENT_MACHO",
    "FILESYSTEM_UI_AGENT_STAGE_SPEC",
    "FILESYSTEM_UI_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p64_dwell_stage_prep_cmd",
    "build_p64_stage_prep_cmd",
    "run_stage34_filesystem_ui_agent",
    "run_stage35_dwell_control",
]
