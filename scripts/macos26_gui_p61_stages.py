#!/usr/bin/env python3
"""Phase LXI (`v60.0.0` GA / `M303`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342`) Stages 28..29 Runners.

Implements Stages 28 and 29 against unmodified Apple Mach-O binaries (`cd_flags=0x0`) on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 30 (`Terminal.app` `/bin/zsh` `5.9` + `60/60` Darwin 25 CLIs):
  - Stage 28 (`stage28_diskimage_mounter`): `/System/Library/CoreServices/DiskImageMounter.app/Contents/MacOS/DiskImageMounter`
    (`64,672` B `x86_64`, `com.apple.DiskImageMounter`, `cd_flags=0x0`) launched via `com.rxnu.stage28.diskimage_mounter`
    + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=8`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`,
    and `Recovery Springboard` restoration.
  - Stage 29 (`stage29_text_input_switcher`): `/System/Library/CoreServices/TextInputSwitcher.app/Contents/MacOS/TextInputSwitcher`
    (`55,904` B `x86_64`, `com.apple.TextInputSwitcher`, `IMSwitcherApplication`, `cd_flags=0x0`) launched via
    `com.rxnu.stage29.text_input_switcher` with `MachServices={"com.apple.inputswitcher.startup": True}` +
    `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=9`), GOP + Dual-Head VirtIO-GPU gate, `Cmd+Q` `0`,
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
    run_fb_verifier,
)
from macos26_gui_specs import DISKIMAGE_MOUNTER_MACHO, TEXT_INPUT_SWITCHER_MACHO  # noqa: E402
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
    build_cdis20_23_prep_cmd,
)
from macos26_gui_p61_shim_src import (  # noqa: E402
    DISKIMAGE_MOUNTER_WINDOW_TITLE,
    TEXT_INPUT_SWITCHER_WINDOW_TITLE,
)

DISKIMAGE_MOUNTER_BUNDLE = "/System/Library/CoreServices/DiskImageMounter.app"
DISKIMAGE_MOUNTER_BUNDLE_ID = "com.apple.DiskImageMounter"
DISKIMAGE_MOUNTER_LABEL = "com.rxnu.stage28.diskimage_mounter"

TEXT_INPUT_SWITCHER_BUNDLE = "/System/Library/CoreServices/TextInputSwitcher.app"
TEXT_INPUT_SWITCHER_BUNDLE_ID = "com.apple.TextInputSwitcher"
TEXT_INPUT_SWITCHER_PRINCIPAL_CLASS = "IMSwitcherApplication"
TEXT_INPUT_SWITCHER_LABEL = "com.rxnu.stage29.text_input_switcher"
TEXT_INPUT_SWITCHER_MACH_SERVICE = "com.apple.inputswitcher.startup"
TEXT_INPUT_SWITCHER_SOURCES: tuple[str, ...] = (
    "U.S.",
    "Unicode Hex Input",
    "Japanese - Romaji",
    "Simplified Chinese - Pinyin",
)

_P61_CRITICAL_COMMS: tuple[str, ...] = ("DiskImageMounter", "TextInputSwitcher")

DISKIMAGE_MOUNTER_STAGE_SPEC = TahoeStageSpec(
    slug="stage28_diskimage_mounter",
    app_name="DiskImageMounter.app",
    pid_key="diskimage_mounter_pid",
    agent_label=DISKIMAGE_MOUNTER_LABEL,
    program_args=(DISKIMAGE_MOUNTER_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/DiskImageMounter"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)

TEXT_INPUT_SWITCHER_STAGE_SPEC = TahoeStageSpec(
    slug="stage29_text_input_switcher",
    app_name="TextInputSwitcher.app",
    pid_key="text_input_switcher_pid",
    agent_label=TEXT_INPUT_SWITCHER_LABEL,
    program_args=(TEXT_INPUT_SWITCHER_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/TextInputSwitcher"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
    mach_services=(TEXT_INPUT_SWITCHER_MACH_SERVICE,),
)


def _check_p61_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P61SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P61END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P61SC__", "__P61END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P61_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LXI GUI process fatal signal exit: {ln}")


def _verify_p61_dual_head_gate(ctx: PipelineContext, slug: str) -> dict[str, Any]:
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


def run_stage28_diskimage_mounter(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def dim_hook(d_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage28_dim", "DiskImageMounter.app", d_pid, DISKIMAGE_MOUNTER_MACHO)
        return {
            "bundle_id": DISKIMAGE_MOUNTER_BUNDLE_ID,
            "window_title": DISKIMAGE_MOUNTER_WINDOW_TITLE,
            "macho_bytes": sz,
            "diskimage_mounter_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            DISKIMAGE_MOUNTER_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=False),
            mid_hook=dim_hook,
            gate_validator=lambda _png, _rep: _verify_p61_dual_head_gate(ctx, "stage28_diskimage_mounter"),
        )
        _check_p61_sched_exits(ctx, "s28_dim_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s28_dim_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage29_text_input_switcher(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def tis_hook(t_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage29_tis", "TextInputSwitcher.app", t_pid, TEXT_INPUT_SWITCHER_MACHO)
        return {
            "bundle_id": TEXT_INPUT_SWITCHER_BUNDLE_ID,
            "principal_class": TEXT_INPUT_SWITCHER_PRINCIPAL_CLASS,
            "mach_service": TEXT_INPUT_SWITCHER_MACH_SERVICE,
            "window_title": TEXT_INPUT_SWITCHER_WINDOW_TITLE,
            "input_sources": list(TEXT_INPUT_SWITCHER_SOURCES),
            "macho_bytes": sz,
            "text_input_switcher_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx,
            TEXT_INPUT_SWITCHER_STAGE_SPEC,
            sb_pid,
            s2_png,
            base_png,
            base_sha,
            launch_mode=launch_mode,
            pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=False),
            mid_hook=tis_hook,
            gate_validator=lambda _png, _rep: _verify_p61_dual_head_gate(ctx, "stage29_text_input_switcher"),
        )
        _check_p61_sched_exits(ctx, "s29_tis_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s29_tis_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "DISKIMAGE_MOUNTER_BUNDLE",
    "DISKIMAGE_MOUNTER_BUNDLE_ID",
    "DISKIMAGE_MOUNTER_LABEL",
    "DISKIMAGE_MOUNTER_MACHO",
    "DISKIMAGE_MOUNTER_STAGE_SPEC",
    "DISKIMAGE_MOUNTER_WINDOW_TITLE",
    "TEXT_INPUT_SWITCHER_BUNDLE",
    "TEXT_INPUT_SWITCHER_BUNDLE_ID",
    "TEXT_INPUT_SWITCHER_LABEL",
    "TEXT_INPUT_SWITCHER_MACHO",
    "TEXT_INPUT_SWITCHER_MACH_SERVICE",
    "TEXT_INPUT_SWITCHER_PRINCIPAL_CLASS",
    "TEXT_INPUT_SWITCHER_SOURCES",
    "TEXT_INPUT_SWITCHER_STAGE_SPEC",
    "TEXT_INPUT_SWITCHER_WINDOW_TITLE",
    "run_stage28_diskimage_mounter",
    "run_stage29_text_input_switcher",
]
