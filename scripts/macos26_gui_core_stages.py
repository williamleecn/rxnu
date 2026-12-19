#!/usr/bin/env python3
"""Core Aqua Utility Stage Runners (Startup Disk/Security, TextEdit, Activity Monitor) (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import re  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

from macos26_harness_core import (  # noqa: E402
    PipelineContext,
    _fail_gate,
    extract_marked_section,
)
from macos26_gui_workloads import GUEST_TEXTEDIT_DOC  # noqa: E402
from macos26_gui_apps import (  # noqa: E402
    ACTIVITY_MONITOR_MACHO,
    TEXTEDIT_MACHO,
    TahoeStageSpec,
    make_startup_disk_spec,
    make_startup_security_spec,
    parse_top_idle_pct,
    run_tahoe_utility_stage,
)


def run_stage_startup_disk(
    ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    rec, post_png, post_sha = run_tahoe_utility_stage(
        ctx, make_startup_disk_spec(slug), sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode,
        mid_hook=lambda _p, _png: {"darwin_startup_disk_ok": True},
    )
    return rec, post_png, post_sha


def run_stage_startup_security(
    ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, make_startup_security_spec(slug), sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage_textedit(
    ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str,
) -> tuple[dict[str, Any], Path, str]:
    spec = TahoeStageSpec(
        slug=slug, app_name="TextEdit.app", pid_key="textedit_pid", agent_label="org.rxnu.tahoe.textedit",
        program_args=(TEXTEDIT_MACHO, "-ApplePersistenceIgnoreState", "YES", GUEST_TEXTEDIT_DOC),
        pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/TextEdit"', min_changed_px=15000, quit_strategy="cmd_q",
    )
    return run_tahoe_utility_stage(ctx, spec, sb_pid, s2_png, base_png, base_sha, launch_mode="aqua-bootstrap")


def run_stage_activity_monitor(
    ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str,
) -> tuple[dict[str, Any], Path, str]:
    spec = TahoeStageSpec(
        slug=slug, app_name="Activity Monitor.app", pid_key="activity_monitor_pid", agent_label="org.rxnu.tahoe.actmon",
        program_args=(ACTIVITY_MONITOR_MACHO, "-ApplePersistenceIgnoreState", "YES"),
        pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Activity Monitor"', min_changed_px=25000, quit_strategy="cmd_q",
    )

    def am_mid_hook(_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = 'echo "__SM__"; /usr/bin/pgrep -x sysmond; echo "__VM__"; /usr/bin/vm_stat | /usr/bin/head -n 8; echo "__TP__"; /usr/bin/top -l 1 -n 3 -s 0 | /usr/bin/head -n 12; echo "__END__"'
        rc, out = ctx.serial.run_cmd(cmd, f"{slug}_sysmond_check", ctx.proc, timeout_s=45.0)
        sm_sec = extract_marked_section(out, "__SM__", "__VM__")
        vm_sec = extract_marked_section(out, "__VM__", "__TP__")
        tp_sec = extract_marked_section(out, "__TP__", "__END__")
        if rc != 0 or not re.search(r"^\d+$", sm_sec.strip(), re.MULTILINE):
            _fail_gate(ctx, f"{slug}_sysmond_alive", f"{slug} sysmond missing or dead: {sm_sec!r}")
        if "Mach Virtual Memory Statistics" not in vm_sec:
            _fail_gate(ctx, f"{slug}_vm_stat", f"{slug} vm_stat output malformed:\n{vm_sec}")
        idle_pct = parse_top_idle_pct(tp_sec)
        if idle_pct is not None and idle_pct < 75.0:
            _fail_gate(ctx, f"{slug}_top_idle", f"{slug} CPU idle {idle_pct:.1f}% < 75.0% threshold:\n{tp_sec}")
        return {"sysmond_pid": int(re.search(r"\d+", sm_sec).group(0)), "top_idle_pct": idle_pct}

    return run_tahoe_utility_stage(ctx, spec, sb_pid, s2_png, base_png, base_sha, launch_mode="aqua-bootstrap", mid_hook=am_mid_hook)


__all__ = [
    "run_stage_activity_monitor",
    "run_stage_startup_disk",
    "run_stage_startup_security",
    "run_stage_textedit",
]
