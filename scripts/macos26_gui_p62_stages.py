#!/usr/bin/env python3
"""Phase LXII (`v61.0.0` GA / `M308`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 30..31 Runners.

Implements Stages 30 and 31 against unmodified Apple Mach-O binaries on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 32 (`Terminal.app` `/bin/zsh` `5.9` + `66/66` Darwin 25 CLIs):
  - Stage 30 (`stage30_font_registry_ui_agent`):
    `/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/ATS.framework/Versions/A/Support/FontRegistryUIAgent.app/Contents/MacOS/FontRegistryUIAgent`
    (`98,400` B `x86_64`, `com.apple.FontRegistryUIAgent` `v81.0`, `cd_flags=0x2000` `CS_REQUIRE_LV`) launched via
    `com.rxnu.stage30.font_registry_ui_agent` with `MachServices={"com.apple.FontRegistry.FontRegistryUIAgent": True}` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=10`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`,
    and `Recovery Springboard` restoration.
  - Stage 31 (`stage31_netauth_agent`):
    `/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthAgent`
    (`181,984` B `x86_64`, `com.apple.NetAuthAgent` `v6.2`, `cd_flags=0x10000` `CS_RUNTIME`) launched via
    `com.rxnu.stage31.netauth_agent` with `MachServices={"com.apple.netauth.user.gui": True}` + `M306` AMFI
    `sysctlbyname("security.mac.amfi.allow_any_signature", ...)` / `dyld_policy_allow_all` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=11`), populated `"smb://rxnu-tahoe-nas.local/RecoveryVault"`
    credentials window, GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`, and `Recovery Springboard` restoration.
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
    run_fb_verifier,
)
from macos26_gui_specs import FONT_REGISTRY_UI_AGENT_MACHO, NETAUTH_AGENT_MACHO  # noqa: E402
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_workloads import P59_VERIFIED_KEYS, P60_VERIFIED_KEYS, P61_VERIFIED_KEYS, P62_VERIFIED_KEYS  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
    build_cdis20_23_prep_cmd,
)
from macos26_gui_p62_shim_src import (  # noqa: E402
    FONT_REGISTRY_UI_WINDOW_TITLE,
    NETAUTH_SERVER_TITLE,
    NETAUTH_WINDOW_TITLE,
)

AMFI_DYLD_ALLOW_SYSCTL_CMD = (
    "(/usr/sbin/sysctl -w security.mac.amfi.allow_any_signature=1 "
    "security.mac.amfi.dyld_policy_allow_all=1 >/dev/null 2>&1 || true); "
    "(/usr/local/bin/python3 -B -c 'import ctypes; L=ctypes.CDLL(\"/usr/lib/libSystem.B.dylib\"); "
    "v=ctypes.c_int(1); "
    "[L.sysctlbyname(k,None,None,ctypes.byref(v),4) for k in "
    "(b\"security.mac.amfi.allow_any_signature\",b\"security.mac.amfi.dyld_policy_allow_all\")]' "
    ">/dev/null 2>&1 || true)"
)

FONT_REGISTRY_UI_AGENT_BUNDLE = (
    "/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/"
    "ATS.framework/Versions/A/Support/FontRegistryUIAgent.app"
)
FONT_REGISTRY_UI_AGENT_BUNDLE_ID = "com.apple.FontRegistryUIAgent"
FONT_REGISTRY_UI_AGENT_LABEL = "com.rxnu.stage30.font_registry_ui_agent"
FONT_REGISTRY_UI_MACH_SERVICE = "com.apple.FontRegistry.FontRegistryUIAgent"

NETAUTH_AGENT_BUNDLE = "/System/Library/CoreServices/NetAuthAgent.app"
NETAUTH_AGENT_BUNDLE_ID = "com.apple.NetAuthAgent"
NETAUTH_AGENT_LABEL = "com.rxnu.stage31.netauth_agent"
NETAUTH_AGENT_MACH_SERVICE = "com.apple.netauth.user.gui"

_P62_CRITICAL_COMMS: tuple[str, ...] = ("FontRegistryUIAgent", "NetAuthAgent")

TERMINAL_SUMMARY_KEYS: tuple[str, ...] = (
    "loopback_http_verified", "ipv6_loopback_http_verified", "profiling_cli_results", "cli_tools_verified",
    "profiling_8_verified", "profiling_14_verified", "profiling_20_verified", "profiling_25_verified",
    "profiling_35_verified", "profiling_42_verified", "profiling_48_verified", "profiling_54_verified",
    "profiling_60_verified", "profiling_66_verified", "devtools_clang_macho_verified",
    "devtools_clangxx_cpp20_verified", "devtools_python312_go123_verified", "gobuild_verified",
    "gomaxprocs2_preempt_verified", "cpp20_threads_verified", "sqlite_wal_asyncio_verified",
    "writable_apfs_verified", "apfs_mount_df_verified", "aa_archive_verified", "ditto_bom_verified",
    "malloc_history_verified", "df_mount_ps_verified", "xar_bsdtar_verified", "security_hdiutil_plist_verified",
    "sandbox_exec_uptime_verified", *P59_VERIFIED_KEYS, *P60_VERIFIED_KEYS, *P61_VERIFIED_KEYS,
    *P62_VERIFIED_KEYS, "cssymbolicator_clean", "vmmap_pid1_load_address", "top_idle_pct",
    "dual_head_parity", "virtio_gpu_unique_colors", "virtio_gpu_dirty_flushes",
    "virtio_gpu_saved_bytes", "virtio_gpu_summary", "snippets_sha256",
)
STAGE_META_KEYS: tuple[str, ...] = (
    "webkit_pids", "osinstallersetup_pids", "apfs_volume_verified", "software_bitmap_colorful_pixels",
    "web_content_colorful_pixels", "rendered_url", "cpu_idle_pct", "configd_alive", "nvram_diagnostic_ui_enabled",
    "instlog_shim_loaded", "bootpicker_shim_loaded", "unmasked_macho_bytes", "ramfs_stub_restored",
    "boot_recovery_shim_loaded", "lock_app_shim_loaded", "findmymac_shim_loaded", "eaptlstrust_shim_loaded",
    "webdav_cert_shim_loaded", "diskimages_ui_shim_loaded", "wifi_agent_shim_loaded",
    "accessibility_visuals_shim_loaded", "diskimage_mounter_shim_loaded", "text_input_switcher_shim_loaded",
    "font_registry_ui_shim_loaded", "netauth_agent_shim_loaded",
)

FONT_REGISTRY_UI_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage30_font_registry_ui_agent",
    app_name="FontRegistryUIAgent.app",
    pid_key="font_registry_ui_agent_pid",
    agent_label=FONT_REGISTRY_UI_AGENT_LABEL,
    program_args=(FONT_REGISTRY_UI_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/FontRegistryUIAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
    mach_services=(FONT_REGISTRY_UI_MACH_SERVICE,),
)

NETAUTH_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage31_netauth_agent",
    app_name="NetAuthAgent.app",
    pid_key="netauth_agent_pid",
    agent_label=NETAUTH_AGENT_LABEL,
    program_args=(NETAUTH_AGENT_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/NetAuthAgent"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
    mach_services=(NETAUTH_AGENT_MACH_SERVICE,),
)


def build_p62_stage_prep_cmd(ctx: PipelineContext) -> str:
    return f"{AMFI_DYLD_ALLOW_SYSCTL_CMD}; {build_cdis20_23_prep_cmd(ctx, fence_shutdown=False)}"


def _check_p62_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P62SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P62END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P62SC__", "__P62END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P62_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXII GUI process fatal signal exit: {ln}")


def _verify_p62_dual_head_gate(ctx: PipelineContext, slug: str) -> dict[str, Any]:
    ctx.serial.run_cmd("/usr/sbin/sysctl kern.virtio_gpu_summary", f"{slug}_vgpu_flush", ctx.proc, timeout_s=25.0)
    both_png = ctx.stage_out / f"{slug}_both.png"
    both_json = ctx.stage_out / f"{slug}_both.json"
    b_rc, b_rep = run_fb_verifier(
        ctx.qmp_sock,
        ["--device", "both", "--assert-gui-window", "--out-png", str(both_png)],
        both_json,
        ctx.env,
        ctx.logger,
        f"{slug}-both-gate",
        ctx.repo_root,
    )
    parity = b_rep.get("dual_head_parity") or {}
    vgpu_uc = int(b_rep.get("heads", {}).get("vgpu0", {}).get("analysis", {}).get("unique_colors", 0))
    if b_rc != 0 or not b_rep.get("passed") or parity.get("comparable") is not True or vgpu_uc < 48:
        _fail_gate(
            ctx,
            f"{slug}_both_gate",
            f"{slug} dual-head VirtIO-GPU gate failed (passed={b_rep.get('passed')}, comparable={parity.get('comparable')}, vgpu0_colors={vgpu_uc})",
        )
    return {
        "dual_head_matching_pixels_pct": parity.get("matching_pixels_pct"),
        "virtio_gpu_unique_colors": vgpu_uc,
        "dual_head_report": both_json.name,
    }


def run_stage30_font_registry_ui_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def fru_hook(f_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage30_fru", "FontRegistryUIAgent.app", f_pid, FONT_REGISTRY_UI_AGENT_MACHO)
        return {
            "bundle_id": FONT_REGISTRY_UI_AGENT_BUNDLE_ID,
            "mach_service": FONT_REGISTRY_UI_MACH_SERVICE,
            "window_title": FONT_REGISTRY_UI_WINDOW_TITLE,
            "macho_bytes": sz,
            "font_registry_ui_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            FONT_REGISTRY_UI_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p62_stage_prep_cmd(ctx),
            mid_hook=fru_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage30_font_registry_ui_agent"),
        )
        _check_p62_sched_exits(ctx, "s30_fru_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s30_fru_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage31_netauth_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def na_hook(n_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage31_na", "NetAuthAgent.app", n_pid, NETAUTH_AGENT_MACHO)
        return {
            "bundle_id": NETAUTH_AGENT_BUNDLE_ID,
            "mach_service": NETAUTH_AGENT_MACH_SERVICE,
            "server_url": NETAUTH_SERVER_TITLE,
            "window_title": NETAUTH_WINDOW_TITLE,
            "macho_bytes": sz,
            "netauth_agent_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            NETAUTH_AGENT_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_p62_stage_prep_cmd(ctx),
            mid_hook=na_hook,
            gate_validator=lambda _png, _rep: _verify_p62_dual_head_gate(ctx, "stage31_netauth_agent"),
        )
        _check_p62_sched_exits(ctx, "s31_na_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s31_na_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "AMFI_DYLD_ALLOW_SYSCTL_CMD",
    "FONT_REGISTRY_UI_AGENT_BUNDLE",
    "FONT_REGISTRY_UI_AGENT_BUNDLE_ID",
    "FONT_REGISTRY_UI_AGENT_LABEL",
    "FONT_REGISTRY_UI_AGENT_MACHO",
    "FONT_REGISTRY_UI_AGENT_STAGE_SPEC",
    "FONT_REGISTRY_UI_MACH_SERVICE",
    "FONT_REGISTRY_UI_WINDOW_TITLE",
    "NETAUTH_AGENT_BUNDLE",
    "NETAUTH_AGENT_BUNDLE_ID",
    "NETAUTH_AGENT_LABEL",
    "NETAUTH_AGENT_MACHO",
    "NETAUTH_AGENT_MACH_SERVICE",
    "NETAUTH_AGENT_STAGE_SPEC",
    "NETAUTH_SERVER_TITLE",
    "NETAUTH_WINDOW_TITLE",
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "build_p62_stage_prep_cmd",
    "run_stage30_font_registry_ui_agent",
    "run_stage31_netauth_agent",
]
