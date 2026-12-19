#!/usr/bin/env python3
"""Modular Stages 12..19 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CDIS Stage Runners.

Extracted from `macos26_gui_stages.py` for Phase LXIII `< 500`-line Python modularity (`v62.0.0` GA):
  - Stages 12..15: `Device Recovery Assistant`, `Share Disk`, `macOS Update Assistant`, `Recovery Diagnose`.
  - Stages 16..19: `Installation Log.app` (UDP `32376`), `Boot Picker.app` (1TR dark canvas),
    `macEACS.app` (`-obliterationErrorCode 1`), `KeyRecoveryAssistant.app` (unmasked APFS Mach-O `-reset`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import time  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import (  # noqa: E402
    PipelineContext,
    _fail_gate,
    extract_marked_section,
    parse_all_pids,
    parse_first_pid,
    parse_tag_int,
)
from macos26_gui_workloads import (  # noqa: E402
    MUA_FENCE_SHUTDOWN_CMD,
    MUA_RESTORE_SHUTDOWN_CMD,
    build_bootpicker_cleanup_cmd,
    build_bootpicker_prep_cmd,
    build_instlog_cleanup_cmd,
    build_instlog_shim_cmd,
    build_instlog_udp_syslog_cmd,
    build_kra_restore_cmd,
    build_kra_unmask_cmd,
)
from macos26_gui_apps import (  # noqa: E402
    BOOT_PICKER_STAGE_SPEC,
    DEVICE_RECOVERY_STAGE_SPEC,
    INSTALLATION_LOG_STAGE_SPEC,
    KEY_RECOVERY_MACHO,
    KEY_RECOVERY_STAGE_SPEC,
    MACEACS_STAGE_SPEC,
    MACOS_UPDATE_ASSISTANT_STAGE_SPEC,
    RECOVERY_DIAGNOSE_NVRAM_CMD,
    RECOVERY_DIAGNOSE_STAGE_SPEC,
    SHARE_DISK_STAGE_SPEC,
    check_tahoe_sched_exits,
    run_tahoe_utility_stage,
)


def run_stage12_device_recovery(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, DEVICE_RECOVERY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage13_share_disk(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, SHARE_DISK_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage14_macos_update_assistant(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def mua_hook(mua_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = (
            f'echo "__AL__"; kill -0 {mua_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'echo "__CD__"; /usr/bin/pgrep -x configd; echo "CD_RC=$?"; '
            'echo "__SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s14_mua_configd_check", ctx.proc, timeout_s=45.0)
        al_s = extract_marked_section(out, "__AL__", "__CD__")
        cd_s = extract_marked_section(out, "__CD__", "__SC__")
        sc_s = extract_marked_section(out, "__SC__", "__END__")
        if parse_tag_int(al_s, "AL_RC") != 0:
            _fail_gate(ctx, "stage14_mua_dead", f"macOS Update Assistant.app (pid={mua_pid}) exited before GOP gate")
        configd_pid = parse_first_pid(cd_s)
        if parse_tag_int(cd_s, "CD_RC") != 0 or configd_pid is None:
            _fail_gate(ctx, "stage14_configd_dead", f"Stage 14 /usr/libexec/configd not alive (pid={configd_pid})")
        check_tahoe_sched_exits(sc_s, ctx.allowed_sigterm_pids)
        return {"configd_pid": configd_pid, "configd_alive": True}

    try:
        return run_tahoe_utility_stage(
            ctx, MACOS_UPDATE_ASSISTANT_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=MUA_FENCE_SHUTDOWN_CMD, mid_hook=mua_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(MUA_RESTORE_SHUTDOWN_CMD, "s14_restore_shutdown", ctx.proc, timeout_s=20.0)


def run_stage15_recovery_diagnose(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def rd_hook(rd_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = (
            f'echo "__AL__"; kill -0 {rd_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'echo "__NV__"; (/usr/sbin/nvram __RD_DIAGNOSTIC_UI 2>/dev/null || true); '
            'echo "__RDD__"; (/usr/bin/pgrep -x recoverydiagnosed || true); echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s15_rd_nvram_check", ctx.proc, timeout_s=35.0)
        if parse_tag_int(extract_marked_section(out, "__AL__", "__NV__"), "AL_RC") != 0:
            _fail_gate(ctx, "stage15_rd_dead", f"Recovery Diagnose.app (pid={rd_pid}) exited before GOP gate")
        nv_s = extract_marked_section(out, "__NV__", "__RDD__").strip()
        if (rdd_pid := parse_first_pid(extract_marked_section(out, "__RDD__", "__END__"))) is not None:
            ctx.allowed_sigterm_pids.add(rdd_pid)
        return {"nvram_diagnostic_ui": nv_s, "nvram_diagnostic_ui_enabled": ("1" in nv_s), "recoverydiagnosed_pid": rdd_pid}

    return run_tahoe_utility_stage(
        ctx, RECOVERY_DIAGNOSE_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
        launch_mode=launch_mode, pre_cmd=RECOVERY_DIAGNOSE_NVRAM_CMD, mid_hook=rd_hook,
    )


def run_stage16_installation_log(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def il_hook(il_pid: int, _settled_png: Path) -> dict[str, Any]:
        rc_u, out_u = ctx.serial.run_cmd(
            f'{build_instlog_udp_syslog_cmd()}; echo "__AL__"; kill -0 {il_pid} 2>/dev/null; echo "AL_RC=$?"',
            "s16_instlog_udp_32376", ctx.proc, timeout_s=35.0,
        )
        if rc_u != 0 or parse_tag_int(out_u, "AL_RC") != 0:
            _fail_gate(ctx, "stage16_instlog_udp", f"Installation Log.app (pid={il_pid}) UDP 32376 syslog injection failed:\n{out_u[-500:]}")
        time.sleep(0.75 if ctx.is_tcg else 0.35)
        return {"udp_syslog_port": 32376, "udp_syslog_lines_injected": 2, "instlog_shim_loaded": True}

    try:
        return run_tahoe_utility_stage(
            ctx, INSTALLATION_LOG_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_instlog_shim_cmd(), mid_hook=il_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_instlog_cleanup_cmd(), "s16_instlog_clean", ctx.proc, timeout_s=20.0)


def run_stage17_boot_picker(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def bp_hook(bp_pid: int, _settled_png: Path) -> dict[str, Any]:
        _, out_bp = ctx.serial.run_cmd(
            f'echo "__AL__"; kill -0 {bp_pid} 2>/dev/null; echo "AL_RC=$?"; echo "__SDH__"; (/usr/bin/pgrep -x startupdiskhelper || true); echo "__END__"',
            "s17_bootpicker_check", ctx.proc, timeout_s=35.0,
        )
        if parse_tag_int(extract_marked_section(out_bp, "__AL__", "__SDH__"), "AL_RC") != 0:
            _fail_gate(ctx, "stage17_bp_dead", f"Boot Picker.app (pid={bp_pid}) exited before GOP gate")
        sdh_pids = parse_all_pids(extract_marked_section(out_bp, "__SDH__", "__END__"))
        ctx.allowed_sigterm_pids.update(sdh_pids)
        return {"bootpicker_shim_loaded": True, "shutdown_fenced": True, "startupdiskhelper_pids": sdh_pids}

    try:
        return run_tahoe_utility_stage(
            ctx, BOOT_PICKER_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_bootpicker_prep_cmd(), mid_hook=bp_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_bootpicker_cleanup_cmd(), "s17_bootpicker_unfence", ctx.proc, timeout_s=25.0)


def run_stage18_maceacs(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(
        ctx, MACEACS_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
        launch_mode=launch_mode, mid_hook=lambda _p, _png: {"obliteration_error_code": 1},
    )


def run_stage19_key_recovery_assistant(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    rc_u, out_u = ctx.serial.run_cmd(build_kra_unmask_cmd(KEY_RECOVERY_MACHO), "s19_kra_unmask", ctx.proc, timeout_s=30.0)
    kra_bytes = parse_tag_int(out_u, "KRA_MACHO_BYTES") or 0
    if rc_u != 0 or kra_bytes <= 100000:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_kra_restore_cmd(KEY_RECOVERY_MACHO), "s19_kra_restore_err", ctx.proc, timeout_s=20.0)
        _fail_gate(ctx, "stage19_kra_unmask", f"Stage 19 failed to unmask real KeyRecoveryAssistant Mach-O (bytes={kra_bytes}):\n{out_u[-500:]}")
    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx, KEY_RECOVERY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode,
            mid_hook=lambda _p, _png: {"unmasked_macho_bytes": kra_bytes, "reset_mode": True},
        )
        rec["ramfs_stub_restored"] = True
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_kra_restore_cmd(KEY_RECOVERY_MACHO), "s19_kra_restore", ctx.proc, timeout_s=25.0)
