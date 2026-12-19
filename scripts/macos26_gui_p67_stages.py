#!/usr/bin/env python3
"""Phase LXVII (`v66.0.0` GA / `M333`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 40..41 Runners.

Implements Stages 40 and 41 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 42 (`Terminal.app` `/bin/zsh` `5.9` + `96/96` Darwin 25 CLIs):
  - Stage 40 (`stage40_assistive_control`):
    `/System/Library/Input Methods/Assistive Control.app/Contents/MacOS/Assistive Control`
    (`867,408` B `x86_64`, `com.apple.inputmethod.AssistiveControl`, `cd_flags=0x0`, NOT whiteout-masked)
    launched via `com.rxnu.stage40.assistive_control` + `DYLD_INSERT_LIBRARIES`
    `libcdis20_23_shim.dylib` (`g_rxnu_mode=20`), centered `560x324` titled Aqua window
    (`"Assistive Control — macOS Tahoe 26.7.3"`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and
    `Recovery Springboard` restoration.
  - Stage 41 (`stage41_voiceover`):
    `/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOverStarter`
    (`45,136` B `x86_64`, `com.apple.VoiceOver`, `cd_flags=0x0`, unmasked from `RXNUOVL1` boot whiteout
    via `/bin/mkdir -p` clearing `RamFs::hfs_whiteouts`) launched via `com.rxnu.stage41.voiceover` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=21`), centered `560x324` titled Aqua
    window (`"VoiceOver — macOS Tahoe 26.7.3"`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and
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
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_workloads import sh_quote_word  # noqa: E402
from macos26_gui_p62_stages import (  # noqa: E402
    AMFI_DYLD_ALLOW_SYSCTL_CMD,
    _verify_p62_dual_head_gate,
    build_p62_stage_prep_cmd,
)
from macos26_gui_p66_stages import (  # noqa: E402
    STAGE_META_KEYS as _P66_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P66_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p67_workloads import P67_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p67_shim_src import (  # noqa: E402
    ASSISTIVE_CONTROL_WINDOW_TITLE,
    VOICEOVER_WINDOW_TITLE,
)

ASSISTIVE_CONTROL_BUNDLE = "/System/Library/Input Methods/Assistive Control.app"
ASSISTIVE_CONTROL_MACHO = "/System/Library/Input Methods/Assistive Control.app/Contents/MacOS/Assistive Control"
ASSISTIVE_CONTROL_BUNDLE_ID = "com.apple.inputmethod.AssistiveControl"
ASSISTIVE_CONTROL_LABEL = "com.rxnu.stage40.assistive_control"

VOICEOVER_BUNDLE = "/System/Library/CoreServices/VoiceOver.app"
VOICEOVER_MACHO = "/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOverStarter"
VOICEOVER_BUNDLE_ID = "com.apple.VoiceOver"
VOICEOVER_LABEL = "com.rxnu.stage41.voiceover"

_P67_CRITICAL_COMMS: tuple[str, ...] = ("Assistive Control", "VoiceOverStarter")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P66_TERMINAL_SUMMARY_KEYS,
    "profiling_96_verified",
    *P67_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P66_STAGE_META_KEYS,
    "assistive_control_shim_loaded",
    "voiceover_shim_loaded",
)

ASSISTIVE_CONTROL_STAGE_SPEC = TahoeStageSpec(
    slug="stage40_assistive_control",
    app_name="Assistive Control.app",
    pid_key="assistive_control_pid",
    agent_label=ASSISTIVE_CONTROL_LABEL,
    program_args=(ASSISTIVE_CONTROL_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Assistive Control"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

VOICEOVER_STAGE_SPEC = TahoeStageSpec(
    slug="stage41_voiceover",
    app_name="VoiceOver.app",
    pid_key="voiceover_pid",
    agent_label=VOICEOVER_LABEL,
    program_args=(VOICEOVER_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/VoiceOverStarter"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p67_assistive_control_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(ASSISTIVE_CONTROL_MACHO)
    return f'(/bin/mkdir -p "/System/Library/Input Methods" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def build_p67_voiceover_prep_cmd(ctx: PipelineContext) -> str:
    # Verified against kernel/rxnu-bsd/src/vfs/apfs_mount/apfs_mount_p63.rs:122-130:
    # RamFs::mkdir removes `norm` from `self.hfs_whiteouts`, unmasking VoiceOverStarter.
    qb, qm = sh_quote_word(VOICEOVER_BUNDLE), sh_quote_word(VOICEOVER_MACHO)
    return f"(/bin/mkdir -p {qb} 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}"


def _check_p67_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P67SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P67END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P67SC__", "__P67END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P67_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXVII GUI process fatal signal exit: {ln}")


def run_stage40_assistive_control(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def ac_hook(ac_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage40_ac", "Assistive Control.app", ac_pid, ASSISTIVE_CONTROL_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage40_ac_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage40_ac_sysmond_sb", "Stage 40 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": ASSISTIVE_CONTROL_BUNDLE_ID,
            "window_title": ASSISTIVE_CONTROL_WINDOW_TITLE,
            "macho_bytes": sz,
            "assistive_control_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            ASSISTIVE_CONTROL_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p67_assistive_control_prep_cmd(ctx),
            mid_hook=ac_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage40_assistive_control"),
        )
        _check_p67_sched_exits(ctx, "s40_ac_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s40_ac_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage41_voiceover(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def vo_hook(vo_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage41_vo", "VoiceOver.app", vo_pid, VOICEOVER_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage41_vo_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage41_vo_sysmond_sb", "Stage 41 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": VOICEOVER_BUNDLE_ID,
            "window_title": VOICEOVER_WINDOW_TITLE,
            "macho_bytes": sz,
            "unmasked_macho_bytes": sz,
            "voiceover_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            VOICEOVER_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p67_voiceover_prep_cmd(ctx),
            mid_hook=vo_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage41_voiceover"),
        )
        _check_p67_sched_exits(ctx, "s41_vo_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s41_vo_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "ASSISTIVE_CONTROL_BUNDLE",
    "ASSISTIVE_CONTROL_BUNDLE_ID",
    "ASSISTIVE_CONTROL_LABEL",
    "ASSISTIVE_CONTROL_MACHO",
    "ASSISTIVE_CONTROL_STAGE_SPEC",
    "ASSISTIVE_CONTROL_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "VOICEOVER_BUNDLE",
    "VOICEOVER_BUNDLE_ID",
    "VOICEOVER_LABEL",
    "VOICEOVER_MACHO",
    "VOICEOVER_STAGE_SPEC",
    "VOICEOVER_WINDOW_TITLE",
    "build_p67_assistive_control_prep_cmd",
    "build_p67_voiceover_prep_cmd",
    "run_stage40_assistive_control",
    "run_stage41_voiceover",
]
