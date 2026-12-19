#!/usr/bin/env python3
"""Phase LXVIII (`v67.0.0` GA / `M338`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 42..43 Runners.

Implements Stages 42 and 43 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 44 (`Terminal.app` `/bin/zsh` `5.9` + `102/102` Darwin 25 CLIs incl. Centennial `#100`):
  - Stage 42 (`stage42_japanese_im_romaji`):
    `/System/Library/Input Methods/JapaneseIM-RomajiTyping.app/Contents/MacOS/JapaneseIM-RomajiTyping`
    (`35,664` B `x86_64`, `com.apple.JapaneseIM.RomajiTyping`, `cd_flags=0x0`, parent directory
    `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) launched via
    `com.rxnu.stage42.japanese_im_romaji` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib`
    (`g_rxnu_mode=22`), centered `560x324` titled Aqua window, Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`.
  - Stage 43 (`stage43_korean_im`):
    `/System/Library/Input Methods/KoreanIM.app/Contents/MacOS/KoreanIM`
    (`35,648` B `x86_64`, `com.apple.KIM-Container`, `cd_flags=0x0`, parent directory
    `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) launched via
    `com.rxnu.stage43.korean_im` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=23`),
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
from macos26_gui_p67_stages import (  # noqa: E402
    STAGE_META_KEYS as _P67_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P67_TERMINAL_SUMMARY_KEYS,
)
from macos26_gui_p68_workloads import P68_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p68_shim_src import (  # noqa: E402
    JAPANESE_IM_WINDOW_TITLE,
    KOREAN_IM_WINDOW_TITLE,
)

INPUT_METHODS_DIR = "/System/Library/Input Methods"
JAPANESE_IM_BUNDLE = "/System/Library/Input Methods/JapaneseIM-RomajiTyping.app"
JAPANESE_IM_MACHO = "/System/Library/Input Methods/JapaneseIM-RomajiTyping.app/Contents/MacOS/JapaneseIM-RomajiTyping"
JAPANESE_IM_BUNDLE_ID = "com.apple.JapaneseIM.RomajiTyping"
JAPANESE_IM_LABEL = "com.rxnu.stage42.japanese_im_romaji"

KOREAN_IM_BUNDLE = "/System/Library/Input Methods/KoreanIM.app"
KOREAN_IM_MACHO = "/System/Library/Input Methods/KoreanIM.app/Contents/MacOS/KoreanIM"
KOREAN_IM_BUNDLE_ID = "com.apple.KIM-Container"
KOREAN_IM_LABEL = "com.rxnu.stage43.korean_im"

_P68_CRITICAL_COMMS: tuple[str, ...] = ("JapaneseIM-RomajiTyping", "KoreanIM")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P67_TERMINAL_SUMMARY_KEYS,
    "profiling_102_verified",
    *P68_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P67_STAGE_META_KEYS,
    "japanese_im_shim_loaded",
    "korean_im_shim_loaded",
)

JAPANESE_IM_STAGE_SPEC = TahoeStageSpec(
    slug="stage42_japanese_im_romaji",
    app_name="JapaneseIM-RomajiTyping.app",
    pid_key="japanese_im_pid",
    agent_label=JAPANESE_IM_LABEL,
    program_args=(JAPANESE_IM_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/JapaneseIM-RomajiTyping"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

KOREAN_IM_STAGE_SPEC = TahoeStageSpec(
    slug="stage43_korean_im",
    app_name="KoreanIM.app",
    pid_key="korean_im_pid",
    agent_label=KOREAN_IM_LABEL,
    program_args=(KOREAN_IM_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/KoreanIM"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_p68_japanese_im_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(JAPANESE_IM_MACHO)
    return f'(/bin/mkdir -p "{INPUT_METHODS_DIR}" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def build_p68_korean_im_prep_cmd(ctx: PipelineContext) -> str:
    qm = sh_quote_word(KOREAN_IM_MACHO)
    return f'(/bin/mkdir -p "{INPUT_METHODS_DIR}" 2>/dev/null || true) && [ -x {qm} ] && {build_p62_stage_prep_cmd(ctx)}'


def _check_p68_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P68SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P68END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P68SC__", "__P68END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P68_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXVIII GUI process fatal signal exit: {ln}")


def run_stage42_japanese_im_romaji(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def jp_hook(jp_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage42_jp", "JapaneseIM-RomajiTyping.app", jp_pid, JAPANESE_IM_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage42_jp_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage42_jp_sysmond_sb", "Stage 42 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": JAPANESE_IM_BUNDLE_ID,
            "window_title": JAPANESE_IM_WINDOW_TITLE,
            "macho_bytes": sz,
            "japanese_im_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            JAPANESE_IM_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p68_japanese_im_prep_cmd(ctx),
            mid_hook=jp_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage42_japanese_im_romaji"),
        )
        _check_p68_sched_exits(ctx, "s42_jp_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s42_jp_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage43_korean_im(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def kr_hook(kr_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage43_kr", "KoreanIM.app", kr_pid, KOREAN_IM_MACHO)
        rc_sb, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage43_kr_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sb != 0:
            _fail_gate(ctx, "stage43_kr_sysmond_sb", "Stage 43 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": KOREAN_IM_BUNDLE_ID,
            "window_title": KOREAN_IM_WINDOW_TITLE,
            "macho_bytes": sz,
            "korean_im_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            KOREAN_IM_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p68_korean_im_prep_cmd(ctx),
            mid_hook=kr_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage43_korean_im"),
        )
        _check_p68_sched_exits(ctx, "s43_kr_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s43_kr_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "INPUT_METHODS_DIR",
    "JAPANESE_IM_BUNDLE",
    "JAPANESE_IM_BUNDLE_ID",
    "JAPANESE_IM_LABEL",
    "JAPANESE_IM_MACHO",
    "JAPANESE_IM_STAGE_SPEC",
    "JAPANESE_IM_WINDOW_TITLE",
    "KOREAN_IM_BUNDLE",
    "KOREAN_IM_BUNDLE_ID",
    "KOREAN_IM_LABEL",
    "KOREAN_IM_MACHO",
    "KOREAN_IM_STAGE_SPEC",
    "KOREAN_IM_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p68_japanese_im_prep_cmd",
    "build_p68_korean_im_prep_cmd",
    "run_stage42_japanese_im_romaji",
    "run_stage43_korean_im",
]
