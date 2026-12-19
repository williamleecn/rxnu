#!/usr/bin/env python3
"""Phase LXXI (`v70.0.0` GA / `M351`–`M355` Historic 70th Major Septuagesimal Release) Stages 48..49 Runners.

Implements Stages 48 and 49 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 50 (`Terminal.app` `/bin/zsh` `5.9` + `120/120` Darwin 25 CLIs):
  - Stage 48 (`stage48_check_afp`):
    `/System/Library/Filesystems/AppleShare/check_afp.app/Contents/MacOS/check_afp`
    (`48,624` B, non-whiteout). CRITICAL: `Info.plist` `CFBundleExecutable='check-afp'` mismatches
    on-disk filename `check_afp`; launchd `ProgramArguments` explicitly passes the exact binary path.
    Launched via `com.rxnu.stage48.check_afp` + `libcdis20_23_shim.dylib` (`g_rxnu_mode=28`).
  - Stage 49 (`stage49_python3_app`):
    `/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python`
    (`31,488` B, non-whiteout). Launched via `com.rxnu.stage49.python3_app` + `libcdis20_23_shim.dylib`
    (`g_rxnu_mode=29`), with `AppKit` `dlopen` + `atexit` fallback guard.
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
from macos26_gui_p70_stages import (  # noqa: E402
    STAGE_META_KEYS as _P70_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P70_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p71_workloads import P71_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p71_shim_src import (  # noqa: E402
    CHECK_AFP_WINDOW_TITLE,
    PYTHON3_APP_WINDOW_TITLE,
)

CHECK_AFP_BUNDLE = "/System/Library/Filesystems/AppleShare/check_afp.app"
CHECK_AFP_MACHO = "/System/Library/Filesystems/AppleShare/check_afp.app/Contents/MacOS/check_afp"
CHECK_AFP_LABEL = "com.rxnu.stage48.check_afp"

PYTHON3_APP_BUNDLE = "/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app"
PYTHON3_APP_MACHO = "/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
PYTHON3_APP_LABEL = "com.rxnu.stage49.python3_app"

_P71_CRITICAL_COMMS: tuple[str, ...] = ("check_afp", "Python")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P70_TERMINAL_SUMMARY_KEYS,
    "profiling_120_verified",
    *P71_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P70_STAGE_META_KEYS,
    "check_afp_shim_loaded",
    "python3_app_shim_loaded",
)

CHECK_AFP_STAGE_SPEC = TahoeStageSpec(
    slug="stage48_check_afp",
    app_name="check_afp.app",
    pid_key="check_afp_pid",
    agent_label=CHECK_AFP_LABEL,
    program_args=(CHECK_AFP_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/check_afp"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

PYTHON3_APP_STAGE_SPEC = TahoeStageSpec(
    slug="stage49_python3_app",
    app_name="Python.app",
    pid_key="python3_app_pid",
    agent_label=PYTHON3_APP_LABEL,
    program_args=(PYTHON3_APP_MACHO, "-c", "pass"),
    stdin_path="/dev/null",
    pgrep_expr='/usr/bin/pgrep -f "[P]ython.app/Contents/MacOS/Python"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p71_check_afp_prep_cmd(ctx: PipelineContext) -> str:
    cafp_alias = "/System/Library/Filesystems/AppleShare/check_afp.app/Contents/MacOS/check-afp"
    return (
        f"[ -x {sh_quote_word(CHECK_AFP_MACHO)} ] && "
        f"(/bin/ln -sf check_afp {sh_quote_word(cafp_alias)} 2>/dev/null || true) && "
        f"{build_p62_stage_prep_cmd(ctx)}"
    )


def build_p71_python3_app_prep_cmd(ctx: PipelineContext) -> str:
    return f"[ -x {sh_quote_word(PYTHON3_APP_MACHO)} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p71_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P71SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P71END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P71SC__", "__P71END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P71_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXXI GUI process fatal signal exit: {ln}")


def run_stage48_check_afp(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def cafp_hook(cafp_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage48_cafp", "check_afp.app", cafp_pid, CHECK_AFP_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage48_cafp_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage48_cafp_sysmond_sb", "Stage 48 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": CHECK_AFP_WINDOW_TITLE,
            "macho_bytes": sz,
            "check_afp_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            CHECK_AFP_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p71_check_afp_prep_cmd(ctx),
            mid_hook=cafp_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage48_check_afp"),
        )
        _check_p71_sched_exits(ctx, "s48_cafp_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s48_cafp_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage49_python3_app(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def py3a_hook(py3a_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage49_py3a", "Python.app", py3a_pid, PYTHON3_APP_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage49_py3a_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage49_py3a_sysmond_sb", "Stage 49 disrupted sysmond or Recovery Springboard")
        return {
            "window_title": PYTHON3_APP_WINDOW_TITLE,
            "macho_bytes": sz,
            "python3_app_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            PYTHON3_APP_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p71_python3_app_prep_cmd(ctx),
            mid_hook=py3a_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage49_python3_app"),
        )
        _check_p71_sched_exits(ctx, "s49_py3a_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s49_py3a_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "CHECK_AFP_BUNDLE",
    "CHECK_AFP_LABEL",
    "CHECK_AFP_MACHO",
    "CHECK_AFP_STAGE_SPEC",
    "CHECK_AFP_WINDOW_TITLE",
    "PYTHON3_APP_BUNDLE",
    "PYTHON3_APP_LABEL",
    "PYTHON3_APP_MACHO",
    "PYTHON3_APP_STAGE_SPEC",
    "PYTHON3_APP_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p71_check_afp_prep_cmd",
    "build_p71_python3_app_prep_cmd",
    "run_stage48_check_afp",
    "run_stage49_python3_app",
]
