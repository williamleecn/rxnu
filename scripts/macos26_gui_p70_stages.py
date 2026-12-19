#!/usr/bin/env python3
"""Phase LXX (`v69.0.0` GA / `M348`–`M350` Platinum Release) Tahoe (`25G342`) Stages 46..47 Runners.

Implements Stages 46 and 47 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 48 (`Terminal.app` `/bin/zsh` `5.9` + `114/114` Darwin 25 CLIs):
  - Stage 46 (`stage46_japanese_im_kana`):
    `/System/Library/Input Methods/JapaneseIM-KanaTyping.app/Contents/MacOS/JapaneseIM-KanaTyping`
    (`35,664` B thin `x86_64`, `com.apple.JapaneseIM.KanaTyping`, `cd_flags=0x0`, parent directory
    `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) launched via
    `com.rxnu.stage46.japanese_im_kana` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib`
    (`g_rxnu_mode=26`), centered `560x324` titled Aqua window, Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`.
  - Stage 47 (`stage47_vietnamese_im`):
    `/System/Library/Input Methods/VietnameseIM.app/Contents/MacOS/VietnameseIM`
    (`35,648` B thin `x86_64`, `com.apple.VIM-Container`, `cd_flags=0x0`, parent directory
    `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) launched via
    `com.rxnu.stage47.vietnamese_im` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=27`),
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
from macos26_gui_p69_stages import (  # noqa: E402
    STAGE_META_KEYS as _P69_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P69_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p70_workloads import P70_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p70_shim_src import (  # noqa: E402
    JAPANESE_IM_KANA_WINDOW_TITLE,
    VIETNAMESE_IM_WINDOW_TITLE,
)

INPUT_METHODS_DIR = "/System/Library/Input Methods"
JAPANESE_IM_KANA_BUNDLE = "/System/Library/Input Methods/JapaneseIM-KanaTyping.app"
JAPANESE_IM_KANA_MACHO = "/System/Library/Input Methods/JapaneseIM-KanaTyping.app/Contents/MacOS/JapaneseIM-KanaTyping"
JAPANESE_IM_KANA_BUNDLE_ID = "com.apple.JapaneseIM.KanaTyping"
JAPANESE_IM_KANA_LABEL = "com.rxnu.stage46.japanese_im_kana"

VIETNAMESE_IM_BUNDLE = "/System/Library/Input Methods/VietnameseIM.app"
VIETNAMESE_IM_MACHO = "/System/Library/Input Methods/VietnameseIM.app/Contents/MacOS/VietnameseIM"
VIETNAMESE_IM_BUNDLE_ID = "com.apple.VIM-Container"
VIETNAMESE_IM_LABEL = "com.rxnu.stage47.vietnamese_im"

_P70_CRITICAL_COMMS: tuple[str, ...] = ("JapaneseIM-KanaTyping", "VietnameseIM")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P69_TERMINAL_SUMMARY_KEYS,
    "profiling_114_verified",
    *P70_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P69_STAGE_META_KEYS,
    "japanese_im_kana_shim_loaded",
    "vietnamese_im_shim_loaded",
)

JAPANESE_IM_KANA_STAGE_SPEC = TahoeStageSpec(
    slug="stage46_japanese_im_kana",
    app_name="JapaneseIM-KanaTyping.app",
    pid_key="japanese_im_kana_pid",
    agent_label=JAPANESE_IM_KANA_LABEL,
    program_args=(JAPANESE_IM_KANA_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/JapaneseIM-KanaTyping"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

VIETNAMESE_IM_STAGE_SPEC = TahoeStageSpec(
    slug="stage47_vietnamese_im",
    app_name="VietnameseIM.app",
    pid_key="vietnamese_im_pid",
    agent_label=VIETNAMESE_IM_LABEL,
    program_args=(VIETNAMESE_IM_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/VietnameseIM"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p70_japanese_im_kana_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(JAPANESE_IM_KANA_MACHO)
    return f'(/bin/mkdir -p "{INPUT_METHODS_DIR}" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def build_p70_vietnamese_im_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(VIETNAMESE_IM_MACHO)
    return f'(/bin/mkdir -p "{INPUT_METHODS_DIR}" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def _check_p70_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P70SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P70END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P70SC__", "__P70END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P70_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXX GUI process fatal signal exit: {ln}")


def run_stage46_japanese_im_kana(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def jpk_hook(jpk_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage46_jpk", "JapaneseIM-KanaTyping.app", jpk_pid, JAPANESE_IM_KANA_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage46_jpk_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage46_jpk_sysmond_sb", "Stage 46 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": JAPANESE_IM_KANA_BUNDLE_ID,
            "window_title": JAPANESE_IM_KANA_WINDOW_TITLE,
            "macho_bytes": sz,
            "japanese_im_kana_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            JAPANESE_IM_KANA_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p70_japanese_im_kana_prep_cmd(ctx),
            mid_hook=jpk_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage46_japanese_im_kana"),
        )
        _check_p70_sched_exits(ctx, "s46_jpk_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s46_jpk_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage47_vietnamese_im(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def vim_hook(vim_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage47_vim", "VietnameseIM.app", vim_pid, VIETNAMESE_IM_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage47_vim_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage47_vim_sysmond_sb", "Stage 47 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": VIETNAMESE_IM_BUNDLE_ID,
            "window_title": VIETNAMESE_IM_WINDOW_TITLE,
            "macho_bytes": sz,
            "vietnamese_im_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            VIETNAMESE_IM_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p70_vietnamese_im_prep_cmd(ctx),
            mid_hook=vim_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage47_vietnamese_im"),
        )
        _check_p70_sched_exits(ctx, "s47_vim_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s47_vim_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "INPUT_METHODS_DIR",
    "JAPANESE_IM_KANA_BUNDLE",
    "JAPANESE_IM_KANA_BUNDLE_ID",
    "JAPANESE_IM_KANA_LABEL",
    "JAPANESE_IM_KANA_MACHO",
    "JAPANESE_IM_KANA_STAGE_SPEC",
    "JAPANESE_IM_KANA_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "VIETNAMESE_IM_BUNDLE",
    "VIETNAMESE_IM_BUNDLE_ID",
    "VIETNAMESE_IM_LABEL",
    "VIETNAMESE_IM_MACHO",
    "VIETNAMESE_IM_STAGE_SPEC",
    "VIETNAMESE_IM_WINDOW_TITLE",
    "build_p70_japanese_im_kana_prep_cmd",
    "build_p70_vietnamese_im_prep_cmd",
    "run_stage46_japanese_im_kana",
    "run_stage47_vietnamese_im",
]
