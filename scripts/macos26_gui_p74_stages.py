#!/usr/bin/env python3
"""Phase LXXIV (`v73.0.0` GA / `M368`–`M370`) Tahoe (`25G342`) Stages 54..55 Runners.

Implements Stages 54 and 55 against never-before-launched, non-whiteout Tahoe `.appex` binaries:
  - Stage 54 (`stage54_kim_extension`):
    `/System/Library/Input Methods/KoreanIM.app/Contents/PlugIns/KIM_Extension.appex/Contents/MacOS/KIM_Extension`
    (`117,632` B, non-whiteout), `com.rxnu.stage54.kim_extension` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=34`).
  - Stage 55 (`stage55_vim_extension`):
    `/System/Library/Input Methods/VietnameseIM.app/Contents/PlugIns/VIM_Extension.appex/Contents/MacOS/VIM_Extension`
    (`137,040` B, non-whiteout), `com.rxnu.stage55.vim_extension` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=35`).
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
from macos26_gui_p73_stages import (  # noqa: E402
    STAGE_META_KEYS as _P73_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P73_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p74_workloads import P74_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p74_shim_src import (  # noqa: E402
    KIM_EXTENSION_WINDOW_TITLE,
    VIM_EXTENSION_WINDOW_TITLE,
)

KIM_EXTENSION_BUNDLE = "/System/Library/Input Methods/KoreanIM.app/Contents/PlugIns/KIM_Extension.appex"
KIM_EXTENSION_MACHO = f"{KIM_EXTENSION_BUNDLE}/Contents/MacOS/KIM_Extension"
KIM_EXTENSION_LABEL = "com.rxnu.stage54.kim_extension"

VIM_EXTENSION_BUNDLE = "/System/Library/Input Methods/VietnameseIM.app/Contents/PlugIns/VIM_Extension.appex"
VIM_EXTENSION_MACHO = f"{VIM_EXTENSION_BUNDLE}/Contents/MacOS/VIM_Extension"
VIM_EXTENSION_LABEL = "com.rxnu.stage55.vim_extension"

_P74_CRITICAL_COMMS: tuple[str, ...] = ("KIM_Extension", "VIM_Extension")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P73_TERMINAL_SUMMARY_KEYS,
    "profiling_138_verified",
    *P74_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P73_STAGE_META_KEYS,
    "kim_extension_shim_loaded",
    "vim_extension_shim_loaded",
)

KIM_EXTENSION_STAGE_SPEC = TahoeStageSpec(
    slug="stage54_kim_extension",
    app_name="KIM_Extension",
    pid_key="kim_extension_pid",
    agent_label=KIM_EXTENSION_LABEL,
    program_args=(KIM_EXTENSION_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/KIM_Extension$"',
    min_changed_px=80000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

VIM_EXTENSION_STAGE_SPEC = TahoeStageSpec(
    slug="stage55_vim_extension",
    app_name="VIM_Extension",
    pid_key="vim_extension_pid",
    agent_label=VIM_EXTENSION_LABEL,
    program_args=(VIM_EXTENSION_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/VIM_Extension$"',
    min_changed_px=80000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p74_kim_extension_prep_cmd(ctx: PipelineContext) -> str:
    return f"/bin/mkdir -p {sh_quote_word(KIM_EXTENSION_BUNDLE + '/Contents/MacOS')} && [ -x {sh_quote_word(KIM_EXTENSION_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def build_p74_vim_extension_prep_cmd(ctx: PipelineContext) -> str:
    return f"/bin/mkdir -p {sh_quote_word(VIM_EXTENSION_BUNDLE + '/Contents/MacOS')} && [ -x {sh_quote_word(VIM_EXTENSION_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p74_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P74SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P74END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P74SC__", "__P74END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P74_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXXIV GUI process fatal signal exit: {ln}")


def run_stage54_kim_extension(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def kim_hook(kim_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage54_kim", "KIM_Extension", kim_pid, KIM_EXTENSION_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage54_kim_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage54_kim_sysmond_sb", "Stage 54 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": KIM_EXTENSION_WINDOW_TITLE,
            "macho_bytes": sz,
            "kim_extension_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            KIM_EXTENSION_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p74_kim_extension_prep_cmd(ctx),
            mid_hook=kim_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage54_kim_extension"),
        )
        _check_p74_sched_exits(ctx, "s54_kim_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s54_kim_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage55_vim_extension(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def vim_hook(vim_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage55_vim", "VIM_Extension", vim_pid, VIM_EXTENSION_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage55_vim_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage55_vim_sysmond_sb", "Stage 55 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": VIM_EXTENSION_WINDOW_TITLE,
            "macho_bytes": sz,
            "vim_extension_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            VIM_EXTENSION_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p74_vim_extension_prep_cmd(ctx),
            mid_hook=vim_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage55_vim_extension"),
        )
        _check_p74_sched_exits(ctx, "s55_vim_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s55_vim_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "KIM_EXTENSION_BUNDLE",
    "KIM_EXTENSION_LABEL",
    "KIM_EXTENSION_MACHO",
    "KIM_EXTENSION_STAGE_SPEC",
    "KIM_EXTENSION_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "VIM_EXTENSION_BUNDLE",
    "VIM_EXTENSION_LABEL",
    "VIM_EXTENSION_MACHO",
    "VIM_EXTENSION_STAGE_SPEC",
    "VIM_EXTENSION_WINDOW_TITLE",
    "build_p74_kim_extension_prep_cmd",
    "build_p74_vim_extension_prep_cmd",
    "run_stage54_kim_extension",
    "run_stage55_vim_extension",
]
