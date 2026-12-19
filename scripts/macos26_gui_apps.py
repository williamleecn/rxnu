#!/usr/bin/env python3
"""macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Aqua Launch, Bootstrap & Utility Stage Runner.

Re-exports declarative specs, coordinates, viewport metrics, and window teardown gates from
`macos26_gui_specs.py` and `macos26_gui_teardown.py` while keeping `< 250` lines for Phase LXIV
`< 450`-line universal Python modularity across all 36 Tahoe stages.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import plistlib, posixpath, time  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import (  # noqa: E402,F401
    CRITICAL_GUI_COMMS, CRITICAL_TAHOE_COMMS, TAHOE_CLEAN_CHILD_PREFIXES,
    CrashWatchdog, GateAssertionError, HarnessRuntimeError, PipelineContext, _fail_gate,
    compare_png_frames, compute_window_diff_bbox, has_rendered_alert_sheet, locate_alert_quit_button,
    locate_window_close_traffic_light, measure_alert_sheet_interior_diff, parse_sched_exit_code,
    parse_tag_int, qmp_key_event, qmp_move_and_click, qmp_send_key_chord, run_fb_verifier,
)
from macos26_gui_workloads import (  # noqa: E402,F401
    CPP20_THREADS_LINES, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE, EXPECTED_PRODUCT_VERSION,
    EXPECTED_PROOF_PREFIX, EXPECTED_ZSH_MAJOR_MINOR, GO_BUILD_HELLO_LINES, GUEST_BOOTPICKER_SHIM_DYLIB,
    GUEST_HELLO_BIN, GUEST_HELLO_C, GUEST_HELLO_CPP20, GUEST_HELLO_CPP20_BIN, GUEST_HELLO_GO,
    GUEST_HTTP_RESP, GUEST_INSTLOG_SHIM_DYLIB, GUEST_KRA_STUB, GUEST_MUA_QUIT_DYLIB,
    GUEST_MUA_QUIT_FLAG, GUEST_PROFILE_OUT, GUEST_PROFILE_SNIPPETS, GUEST_PROOF_PATH,
    GUEST_PROOF_SCRIPT, GUEST_TEXTEDIT_DOC, GUEST_VAR_TMP, GUEST_WB_HTML_PATH, GUEST_WB_PREFS_PLIST,
    GUEST_WB_SHIM_DYLIB, GUEST_XATTR_TMP, HELLO_CPP20_LINES, HELLO_TAHOE_C_LINES, HELLO_TAHOE_GO_LINES,
    LOOPBACK_HTTP_TOKEN, MUA_FENCE_SHUTDOWN_CMD, MUA_RESTORE_SHUTDOWN_CMD, PROFILING_8_SPECS,
    PROFILING_14_SPECS, PROFILING_20_SPECS, PROFILING_25_SPECS, PROFILING_35_SPECS, PROFILING_42_SPECS,
    PROFILING_48_SPECS, PROFILING_54_SPECS, PROFILING_60_SPECS, PROFILING_66_SPECS, PROFILING_72_SPECS,
    PROFILING_78_SPECS, PY312_WAL_ASYNCIO_LINES, STAGE5_DATA_HTML_URI, STAGE5_HTML_BODY, STAGE5_HTTP_HOST,
    STAGE5_HTTP_PORT, STAGE5_HTTP_URL, STAGE5_OFFLINE_RES_HTML, TAHOE_PROOF_TOKEN, WEBKIT_SW_DEFAULTS_KEYS,
    WEBKIT_SW_PROGRAM_ARGS, seq_tokens, sh_quote_lines, sh_quote_word,
)
from macos26_gui_specs import (  # noqa: E402,F401
    ACCESSIBILITY_VISUALS_AGENT_MACHO, ACTIVITY_MONITOR_MACHO, APPSSO_AGENT_MACHO, BOOT_PICKER_MACHO,
    BOOT_PICKER_STAGE_SPEC, BOOT_RECOVERY_ASSISTANT_MACHO, DEVICE_RECOVERY_MACHO, DEVICE_RECOVERY_STAGE_SPEC,
    DISKIMAGE_MOUNTER_MACHO, DISK_UTILITY_MACHO, DISK_UTILITY_STAGE_SPEC, DWELL_CONTROL_MACHO,
    EAPTLSTRUST_MACHO, FILESYSTEM_UI_AGENT_MACHO, FINDMYMAC_MESSENGER_MACHO, FONT_REGISTRY_UI_AGENT_MACHO,
    INSTALL_TAHOE_MACHO, INSTALL_TAHOE_STAGE_SPEC, INSTALLATION_LOG_MACHO, INSTALLATION_LOG_STAGE_SPEC,
    INSTALLER_PROGRESS_MACHO, KEY_RECOVERY_MACHO, KEY_RECOVERY_STAGE_SPEC, LOCK_APP_MACHO, MACEACS_MACHO,
    MACEACS_STAGE_SPEC, MACOS_UPDATE_ASSISTANT_MACHO, MACOS_UPDATE_ASSISTANT_STAGE_SPEC, NETAUTH_AGENT_MACHO,
    RECOVERY_DIAGNOSE_MACHO, RECOVERY_DIAGNOSE_NVRAM_CMD, RECOVERY_DIAGNOSE_STAGE_SPEC,
    RECOVERY_LOG_CLOSE_FALLBACK_XY, RECOVERY_LOG_VIEW_XY, SHARE_DISK_MACHO, SHARE_DISK_STAGE_SPEC,
    SPRINGBOARD_BASE_TOP_Y, SPRINGBOARD_CONTINUE_XY, SPRINGBOARD_FOCUS_XY, SPRINGBOARD_MACHO,
    SPRINGBOARD_ROW1_TIMEMACHINE_XY, SPRINGBOARD_ROW2_INSTALL_TAHOE_XY, SPRINGBOARD_ROW3_WEBBROWSER_XY,
    SPRINGBOARD_ROW4_DISKUTIL_XY, SPRINGBOARD_TITLEBAR_XY, STARTUP_DISK_MACHO, STARTUP_SECURITY_MACHO,
    TAHOE_APPLE_MENU_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY, TAHOE_MENUBAR_STARTUP_SECURITY_XY,
    TAHOE_MENUBAR_TERMINAL_XY, TAHOE_MENUBAR_UTILITIES_XY, TAHOE_MENUBAR_WINDOW_XY, TERMINAL_MACHO,
    TEXT_INPUT_SWITCHER_MACHO, TEXTEDIT_MACHO, TIME_MACHINE_MACHO, TIME_MACHINE_STAGE_SPEC,
    WEB_BROWSER_LOOPBACK_URL, WEB_BROWSER_MACHO, WEB_BROWSER_STAGE_SPEC, WEB_BROWSER_UNIFIED_FIELD_XY,
    WIFI_AGENT_MACHO, TahoeStageSpec, detect_springboard_panel_dy, is_web_browser_key_window,
    make_startup_disk_spec, make_startup_security_spec, measure_webview_viewport_ink,
    measure_webview_viewport_metrics, parse_top_idle_pct,
)
from macos26_gui_teardown import (  # noqa: E402,F401
    capture_gop_cursor_gate,
    check_tahoe_sched_exits,
    pick_window_focus_xy,
    quit_app_and_verify_springboard,
    wait_window_settled,
)
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402


def wait_pid_in_guest(ctx: PipelineContext, pgrep_cmd: str, label: str, polls: int, step_s: float = 0.65) -> int | None:
    cmd = f'(for _i in {seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; /bin/sleep {step_s:.2f}; done; exit 1)'
    rc, out = ctx.serial.run_cmd(cmd, label, ctx.proc, timeout_s=max(25.0, polls * step_s + 15.0))
    return parse_tag_int(out, "FOUND_PID") if rc == 0 else None


def bootstrap_aqua_and_wait_pid(
    ctx: PipelineContext, slug: str, app_name: str, label: str,
    program_args: tuple[str, ...], pgrep_cmd: str, pre_cmd: str = "", env_vars: tuple[tuple[str, str], ...] = (),
    stdin_path: str | None = None, mach_services: tuple[str, ...] = (),
) -> int:
    plist_path, log_path = posixpath.join(GUEST_VAR_TMP, f"{label}.plist"), posixpath.join(GUEST_VAR_TMP, f"rxnu_{slug}_26.log")
    early_log = posixpath.join(GUEST_VAR_TMP, f"rxnu_{slug}_early.log")
    pdict: dict[str, Any] = {
        "Label": label, "LimitLoadToSessionType": "Aqua", "RunAtLoad": True,
        "ProgramArguments": list(program_args), "StandardOutPath": log_path, "StandardErrorPath": log_path,
    }
    if env_vars:
        pdict["EnvironmentVariables"] = dict(env_vars)
    if stdin_path:
        pdict["StandardInPath"] = stdin_path
    if mach_services:
        pdict["MachServices"] = {s: True for s in mach_services}
    plist_xml = plistlib.dumps(pdict, fmt=plistlib.FMT_XML).decode("utf-8").replace("\t", "  ")
    polls = 40 if ctx.is_tcg else 18
    parts = [
        f"(/bin/launchctl bootout gui/0/{label} >/dev/null 2>&1 || true)", f"/bin/rm -f {plist_path} {log_path} {early_log}",
        *([pre_cmd] if pre_cmd else []), f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {plist_path}",
        f"/bin/chmod 0644 {plist_path}", f"/bin/launchctl bootstrap gui/0 {plist_path}",
        f'(for _i in {seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; '
        f'[ "$_i" -eq 2 ] && (/usr/sbin/sysctl kern.rxnu_sched_dump; /bin/launchctl print gui/0/{label}) > {early_log} 2>&1; '
        f'/bin/sleep 0.55; done; exit 1)',
    ]
    rc, out = ctx.serial.run_cmd(" && ".join(parts), f"{slug}_bootstrap", ctx.proc, timeout_s=175.0 if (ctx.is_tcg and pre_cmd) else 65.0)
    pid = parse_tag_int(out, "FOUND_PID")
    if rc != 0 or pid is None:
        _fail_gate(ctx, f"{slug}_bootstrap", f"{slug} failed to bootstrap {label} for {app_name}:\n{out[-600:]}")
    return pid


def _launch_tahoe_stage_app(
    ctx: PipelineContext, spec: TahoeStageSpec, launch_mode: str, base_png: Path, pre_cmd: str = "",
) -> tuple[int, str, bool, int]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    dy = detect_springboard_panel_dy(base_png)
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_XY[0], SPRINGBOARD_TITLEBAR_XY[1] + dy
    (px1, py1), (px2, py2) = spec.primary_xy, spec.secondary_xy
    if spec.ui_kind != "bootstrap_only" and launch_mode in ("auto", "springboard-ui"):
        ctx.logger.info(f"[{spec.slug}] Springboard dy={dy:+d}px; focusing ({tf_x}, {tf_y})...")
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.55 if ctx.is_tcg else 0.25)
        if spec.ui_kind == "springboard_row":
            qmp_move_and_click(ctx.qmp_sock, px1, py1 + dy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.35)
            qmp_move_and_click(ctx.qmp_sock, px2, py2 + dy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        elif spec.ui_kind == "apple_menu":
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.35)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                for ch in ("s", "t", "a"):
                    qmp_send_key_chord(qmp, ch, hold_ms=45, inter_delay_ms=70)
                time.sleep(0.2 if ctx.is_tcg else 0.1)
                qmp_send_key_chord(qmp, "ret", hold_ms=80, inter_delay_ms=80)
        elif spec.ui_kind == "utilities_menu":
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.2 if ctx.is_tcg else 0.5)
            qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (ui_pid := wait_pid_in_guest(ctx, spec.pgrep_expr, f"{spec.slug}_ui_pid", 14 if ctx.is_tcg else 6, step_s=0.55)) is not None:
            return ui_pid, spec.ui_label, False, dy
        if launch_mode == "springboard-ui":
            _fail_gate(ctx, f"{spec.slug}_ui_timeout", f"{spec.slug} failed to start {spec.app_name} via Springboard UI (dy={dy})")
    pid = bootstrap_aqua_and_wait_pid(
        ctx, spec.slug, spec.app_name, spec.agent_label, spec.program_args, spec.pgrep_expr,
        pre_cmd=pre_cmd, env_vars=spec.env_vars, stdin_path=spec.stdin_path, mach_services=spec.mach_services,
    )
    return pid, f"launchctl_bootstrap_gui0:{spec.agent_label}", True, dy


def run_tahoe_utility_stage(
    ctx: PipelineContext, spec: TahoeStageSpec, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str,
    launch_mode: str = "auto", pre_cmd: str = "",
    mid_hook: Callable[[int, Path], dict[str, Any]] | None = None,
    gate_validator: Callable[[Path, dict[str, Any]], dict[str, Any]] | None = None,
    pre_quit_hook: Callable[[], None] | None = None,
) -> tuple[dict[str, Any], Path, str]:
    ctx.logger.info(f"[{spec.slug}] Launching {spec.app_name} (mode={launch_mode})...")
    app_pid, launch_method, used_agent, dy = _launch_tahoe_stage_app(ctx, spec, launch_mode, base_png, pre_cmd=pre_cmd)
    ref_png = s2_png if spec.compare_against_s2 else base_png
    ok_win, _, settled_png = wait_window_settled(
        ctx, spec.slug, spec.min_changed_px, ref_png, base_sha, app_pid,
        nudge_hotkey=spec.nudge_hotkey, min_unique_colors=spec.min_unique_colors, extra_fb_args=spec.extra_fb_args,
    )
    if not ok_win:
        _fail_gate(ctx, f"{spec.slug}_render", f"{spec.slug} failed: {spec.app_name} never settled with changed_pixels >= {spec.min_changed_px}")
    if mid_hook is not None:
        extra_fields = mid_hook(app_pid, settled_png)
        if "override_app_pid" in extra_fields:
            app_pid = int(extra_fields.pop("override_app_pid"))
    else:
        if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{spec.slug}_alive", ctx.proc, timeout_s=25.0)[0] != 0:
            _fail_gate(ctx, f"{spec.slug}_dead", f"{spec.slug} failed: {spec.app_name} (pid={app_pid}) exited before GOP gate")
        extra_fields = {}

    st_png, st_json, st_rep = capture_gop_cursor_gate(ctx, spec.slug, f"{spec.slug}-gate", (500, 320), (680, 420), spec.extra_fb_args)
    if spec.min_unique_colors > 0 and int(st_rep["analysis"]["unique_colors"]) < spec.min_unique_colors:
        _fail_gate(
            ctx, f"{spec.slug}_unique_colors",
            f"{spec.slug} {spec.app_name} unique_colors={st_rep['analysis']['unique_colors']} < {spec.min_unique_colors}",
        )
    if gate_validator is not None:
        extra_fields.update(gate_validator(st_png, st_rep))
    if pre_quit_hook is not None:
        pre_quit_hook()

    s2_delta = int(compare_png_frames(s2_png, st_png).get("changed_pixels", 0))
    prev_delta = int(compare_png_frames(base_png, st_png).get("changed_pixels", 0))
    eff_delta = s2_delta if spec.compare_against_s2 else max(prev_delta, s2_delta)
    if eff_delta < spec.min_changed_px:
        _fail_gate(ctx, f"{spec.slug}_diff", f"{spec.slug} {spec.app_name} changed_pixels={eff_delta} < {spec.min_changed_px}")
    st_sha = st_rep["analysis"]["rgb_sha256"]
    focus_xy = spec.focus_quit_xy or pick_window_focus_xy(ref_png, st_png, top_header=spec.focus_top_header)
    quit_method, exit_code, post_png, post_sha = quit_app_and_verify_springboard(
        ctx, spec.slug, spec.app_name, app_pid, sb_pid, st_png, st_sha, focus_xy=focus_xy,
        modal_dismiss_keys=spec.modal_dismiss_keys, agent_label=spec.agent_label if used_agent else None,
        require_clean_cmd_q=True, quit_strategy=spec.quit_strategy, ref_png=ref_png,
    )
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        spec.pid_key: app_pid, "springboard_pid": sb_pid, "springboard_panel_dy": dy,
        "launch_agent_label": spec.agent_label if used_agent else None,
        "launch_method": launch_method, **extra_fields,
        "changed_pixels_vs_stage2": s2_delta, "changed_pixels_vs_prev_stage": prev_delta,
        "non_black_pct": round(float(st_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": st_rep["analysis"]["unique_colors"],
        "quit_method": quit_method, "exit_code": exit_code, "rgb_sha256": st_sha,
        "cursor_changed_pixels": st_rep["cursor_diff"]["changed_pixels"], "png": st_png.name, "report": st_json.name,
    }, post_png, post_sha
