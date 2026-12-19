#!/usr/bin/env python3
"""Phase LXIX (`v68.0.0` GA / `M343`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 44..45 Runners.

Implements Stages 44 and 45 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 46 (`Terminal.app` `/bin/zsh` `5.9` + `108/108` Darwin 25 CLIs):
  - Stage 44 (`stage44_scim`):
    `/System/Library/Input Methods/SCIM.app/Contents/MacOS/SCIM`
    (`36,160` B thin `x86_64`, `com.apple.SCIM-Container`, direct `AppKit`, parent directory
    `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) launched via
    `com.rxnu.stage44.scim` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=24`),
    centered `560x324` titled Aqua window, Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`.
  - Stage 45 (`stage45_tcim`):
    `/System/Library/Input Methods/TCIM.app/Contents/MacOS/TCIM`
    (`36,160` B thin `x86_64`, `com.apple.TCIM-Container`, direct `AppKit`, parent directory
    `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) launched via
    `com.rxnu.stage45.tcim` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=25`),
    centered `560x324` titled Aqua window, Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`.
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
from macos26_gui_p68_stages import (  # noqa: E402
    INPUT_METHODS_DIR,
    STAGE_META_KEYS as _P68_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P68_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p69_workloads import P69_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p69_shim_src import SCIM_WINDOW_TITLE, TCIM_WINDOW_TITLE  # noqa: E402

SCIM_BUNDLE = "/System/Library/Input Methods/SCIM.app"
SCIM_MACHO = "/System/Library/Input Methods/SCIM.app/Contents/MacOS/SCIM"
SCIM_BUNDLE_ID = "com.apple.SCIM-Container"
SCIM_LABEL = "com.rxnu.stage44.scim"

TCIM_BUNDLE = "/System/Library/Input Methods/TCIM.app"
TCIM_MACHO = "/System/Library/Input Methods/TCIM.app/Contents/MacOS/TCIM"
TCIM_BUNDLE_ID = "com.apple.TCIM-Container"
TCIM_LABEL = "com.rxnu.stage45.tcim"

_P69_CRITICAL_COMMS: tuple[str, ...] = ("SCIM", "TCIM")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P68_TERMINAL_SUMMARY_KEYS,
    "profiling_108_verified",
    *P69_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P68_STAGE_META_KEYS,
    "scim_shim_loaded",
    "tcim_shim_loaded",
)

SCIM_STAGE_SPEC = TahoeStageSpec(
    slug="stage44_scim",
    app_name="SCIM.app",
    pid_key="scim_pid",
    agent_label=SCIM_LABEL,
    program_args=(SCIM_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/SCIM"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

TCIM_STAGE_SPEC = TahoeStageSpec(
    slug="stage45_tcim",
    app_name="TCIM.app",
    pid_key="tcim_pid",
    agent_label=TCIM_LABEL,
    program_args=(TCIM_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/TCIM"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p69_scim_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(SCIM_MACHO)
    return f'(/bin/mkdir -p "{INPUT_METHODS_DIR}" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def build_p69_tcim_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(TCIM_MACHO)
    return f'(/bin/mkdir -p "{INPUT_METHODS_DIR}" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def _check_p69_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P69SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P69END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P69SC__", "__P69END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P69_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXIX GUI process fatal signal exit: {ln}")


def run_stage44_scim(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def scim_hook(scim_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage44_scim", "SCIM.app", scim_pid, SCIM_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage44_scim_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage44_scim_sysmond_sb", "Stage 44 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": SCIM_BUNDLE_ID,
            "window_title": SCIM_WINDOW_TITLE,
            "macho_bytes": sz,
            "scim_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            SCIM_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p69_scim_prep_cmd(ctx),
            mid_hook=scim_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage44_scim"),
        )
        _check_p69_sched_exits(ctx, "s44_scim_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s44_scim_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage45_tcim(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def tcim_hook(tcim_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage45_tcim", "TCIM.app", tcim_pid, TCIM_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage45_tcim_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage45_tcim_sysmond_sb", "Stage 45 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": TCIM_BUNDLE_ID,
            "window_title": TCIM_WINDOW_TITLE,
            "macho_bytes": sz,
            "tcim_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            TCIM_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p69_tcim_prep_cmd(ctx),
            mid_hook=tcim_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage45_tcim"),
        )
        _check_p69_sched_exits(ctx, "s45_tcim_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s45_tcim_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "INPUT_METHODS_DIR",
    "SCIM_BUNDLE",
    "SCIM_BUNDLE_ID",
    "SCIM_LABEL",
    "SCIM_MACHO",
    "SCIM_STAGE_SPEC",
    "SCIM_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TCIM_BUNDLE",
    "TCIM_BUNDLE_ID",
    "TCIM_LABEL",
    "TCIM_MACHO",
    "TCIM_STAGE_SPEC",
    "TCIM_WINDOW_TITLE",
    "TERMINAL_SUMMARY_KEYS",
    "build_p69_scim_prep_cmd",
    "build_p69_tcim_prep_cmd",
    "run_stage44_scim",
    "run_stage45_tcim",
]
