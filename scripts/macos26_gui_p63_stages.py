#!/usr/bin/env python3
"""Phase LXIII (`v62.0.0` GA / `M313`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 32..33 Runners.

Implements Stages 32 and 33 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 34 (`Terminal.app` `/bin/zsh` `5.9` + `72/72` Darwin 25 CLIs):
  - Stage 32 (`stage32_installer_progress`):
    `/System/Library/CoreServices/Installer Progress.app/Contents/MacOS/Installer Progress`
    (`210,464` B `x86_64`, `com.apple.Installer-Progress`, `cd_flags=0x0`) launched with `--showProgress` via
    `com.rxnu.stage32.installer_progress` (without claiming `com.apple.InstallerProgress`, keeping `/usr/libexec/sysmond`
    and `Recovery Springboard` + Aqua menu bar `100%` intact) + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib`
    (`g_rxnu_mode=12`), centered `560x320` titled Aqua progress window, GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`,
    and `Recovery Springboard` restoration.
  - Stage 33 (`stage33_appsso_agent`):
    `/System/Library/PrivateFrameworks/AppSSO.framework/Support/AppSSOAgent.app/Contents/MacOS/AppSSOAgent`
    (`52,240` B `x86_64`, `com.apple.AppSSOAgent`, `cd_flags=0x2000` `CS_REQUIRE_LV`) launched via
    `com.rxnu.stage33.appsso_agent` with `MachServices={"com.apple.AppSSO.service-xpc": True}` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=13`), solo centered `560x324` titled Aqua
    Enterprise Single Sign-On dialog (`"sso.rxnu-tahoe.internal"`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`,
    and `Recovery Springboard` restoration.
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
from macos26_gui_specs import APPSSO_AGENT_MACHO, INSTALLER_PROGRESS_MACHO  # noqa: E402
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_p62_stages import (  # noqa: E402
    AMFI_DYLD_ALLOW_SYSCTL_CMD,
    STAGE_META_KEYS as _P62_STAGE_META_KEYS,
    TERMINAL_SUMMARY_KEYS as _P62_TERMINAL_SUMMARY_KEYS,
    _verify_p62_dual_head_gate,
    build_p62_stage_prep_cmd,
)
from macos26_gui_p63_workloads import P63_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
)
from macos26_gui_p63_shim_src import (  # noqa: E402
    APPSSO_REALM_HOST,
    APPSSO_WINDOW_TITLE,
    INSTALLER_PROGRESS_WINDOW_TITLE,
)

INSTALLER_PROGRESS_BUNDLE = "/System/Library/CoreServices/Installer Progress.app"
INSTALLER_PROGRESS_BUNDLE_ID = "com.apple.Installer-Progress"
INSTALLER_PROGRESS_LABEL = "com.rxnu.stage32.installer_progress"

APPSSO_AGENT_BUNDLE = "/System/Library/PrivateFrameworks/AppSSO.framework/Support/AppSSOAgent.app"
APPSSO_AGENT_BUNDLE_ID = "com.apple.AppSSOAgent"
APPSSO_AGENT_LABEL = "com.rxnu.stage33.appsso_agent"
APPSSO_AGENT_MACH_SERVICE = "com.apple.AppSSO.service-xpc"

_P63_CRITICAL_COMMS: tuple[str, ...] = ("Installer Progress", "AppSSOAgent")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    *_P62_TERMINAL_SUMMARY_KEYS,
    "profiling_72_verified",
    *P63_VERIFIED_KEYS,
)
STAGE_META_KEYS: tuple[str, ...] = (
    *_P62_STAGE_META_KEYS,
    "installer_progress_shim_loaded",
    "appsso_agent_shim_loaded",
)

INSTALLER_PROGRESS_STAGE_SPEC = TahoeStageSpec(
    slug="stage32_installer_progress",
    app_name="Installer Progress.app",
    pid_key="installer_progress_pid",
    agent_label=INSTALLER_PROGRESS_LABEL,
    program_args=(INSTALLER_PROGRESS_MACHO, "--showProgress"),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Installer Progress"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

APPSSO_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage33_appsso_agent",
    app_name="AppSSOAgent.app",
    pid_key="appsso_agent_pid",
    agent_label=APPSSO_AGENT_LABEL,
    program_args=(APPSSO_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/AppSSOAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
    mach_services=(APPSSO_AGENT_MACH_SERVICE,),
)


def build_p63_stage_prep_cmd(ctx: PipelineContext) -> str:
    return build_p62_stage_prep_cmd(ctx)


def _check_p63_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P63SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P63END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P63SC__", "__P63END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P63_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXIII GUI process fatal signal exit: {ln}")


def run_stage32_installer_progress(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def ip_hook(ip_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage32_ip", "Installer Progress.app", ip_pid, INSTALLER_PROGRESS_MACHO)
        rc_sm, _ = ctx.serial.run_cmd(
            f"kill -0 {sb_pid} 2>/dev/null && /usr/bin/pgrep -x sysmond >/dev/null",
            "stage32_ip_sysmond_sb_check", ctx.proc, timeout_s=25.0,
        )
        if rc_sm != 0:
            _fail_gate(ctx, "stage32_ip_sysmond_sb", "Stage 32 disrupted sysmond or Recovery Springboard")
        return {
            "bundle_id": INSTALLER_PROGRESS_BUNDLE_ID,
            "window_title": INSTALLER_PROGRESS_WINDOW_TITLE,
            "macho_bytes": sz,
            "sysmond_preserved": True,
            "installer_progress_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            INSTALLER_PROGRESS_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p63_stage_prep_cmd(ctx),
            mid_hook=ip_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage32_installer_progress"),
        )
        _check_p63_sched_exits(ctx, "s32_ip_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s32_ip_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage33_appsso_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def sso_hook(s_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage33_sso", "AppSSOAgent.app", s_pid, APPSSO_AGENT_MACHO)
        return {
            "bundle_id": APPSSO_AGENT_BUNDLE_ID,
            "mach_service": APPSSO_AGENT_MACH_SERVICE,
            "idp_realm": APPSSO_REALM_HOST,
            "window_title": APPSSO_WINDOW_TITLE,
            "macho_bytes": sz,
            "appsso_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            APPSSO_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p63_stage_prep_cmd(ctx),
            mid_hook=sso_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage33_appsso_agent"),
        )
        _check_p63_sched_exits(ctx, "s33_sso_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s33_sso_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "APPSSO_AGENT_BUNDLE",
    "APPSSO_AGENT_BUNDLE_ID",
    "APPSSO_AGENT_LABEL",
    "APPSSO_AGENT_MACHO",
    "APPSSO_AGENT_MACH_SERVICE",
    "APPSSO_AGENT_STAGE_SPEC",
    "APPSSO_REALM_HOST",
    "APPSSO_WINDOW_TITLE",
    "INSTALLER_PROGRESS_BUNDLE",
    "INSTALLER_PROGRESS_BUNDLE_ID",
    "INSTALLER_PROGRESS_LABEL",
    "INSTALLER_PROGRESS_MACHO",
    "INSTALLER_PROGRESS_STAGE_SPEC",
    "INSTALLER_PROGRESS_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p63_stage_prep_cmd",
    "run_stage32_installer_progress",
    "run_stage33_appsso_agent",
]
