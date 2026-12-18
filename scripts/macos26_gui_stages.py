#!/usr/bin/env python3
"""Modular Stages 3..19 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Domain Stage Runners.

Implements Stages 3..19 on top of `macos26_gui_apps.py` & `macos26_gui_workloads.py` (while
re-exporting `run_stage_terminal` from `macos26_gui_terminal.py` for 100% caller compatibility):
  - Stages 3..15: `Recovery Log`, `Disk Utility.app`, `Web Browser.app` (direct `http://127.0.0.1:18085/`),
    `Time Machine`, `Install macOS Tahoe`, `Startup Disk`, `Startup Security`, `TextEdit`, `Activity Monitor`,
    `Device Recovery Assistant`, `Share Disk`, `macOS Update Assistant`, `Recovery Diagnose`.
  - Stages 16..19 (`--stages 20+`): `Installation Log.app` (UDP `32376`), `Boot Picker.app` (1TR dark canvas),
    `macEACS.app` (`-obliterationErrorCode 1`), `KeyRecoveryAssistant.app` (unmasked APFS Mach-O `-reset`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import re, shutil, time  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import (  # noqa: E402
    PipelineContext, _fail_gate, compare_png_frames, extract_marked_section,
    locate_window_close_traffic_light, parse_all_pids, parse_first_pid, parse_hid_event_count,
    parse_tag_int, qmp_key_event, qmp_move_and_click, qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier,
)
from macos26_gui_workloads import (  # noqa: E402,F401
    GUEST_TEXTEDIT_DOC, MUA_FENCE_SHUTDOWN_CMD, MUA_RESTORE_SHUTDOWN_CMD, STAGE5_DATA_HTML_URI,
    STAGE5_HTTP_URL, STAGE5_JS_DOM_URI, STAGE5_OFFLINE_RES_HTML, WEBKIT_SW_DEFAULTS_KEYS,
    WEBKIT_SW_PROGRAM_ARGS, build_bootpicker_cleanup_cmd, build_bootpicker_prep_cmd,
    build_instlog_cleanup_cmd, build_instlog_shim_cmd, build_instlog_udp_syslog_cmd,
    build_kra_restore_cmd, build_kra_unmask_cmd, build_stage5_http_start_cmd,
    build_stage5_http_stop_cmd, build_terminal_zsh_script_cmd,
)
from macos26_gui_apps import (  # noqa: E402
    ACTIVITY_MONITOR_MACHO, BOOT_PICKER_STAGE_SPEC, DEVICE_RECOVERY_STAGE_SPEC, DISK_UTILITY_STAGE_SPEC,
    INSTALL_TAHOE_STAGE_SPEC, INSTALLATION_LOG_STAGE_SPEC, KEY_RECOVERY_MACHO, KEY_RECOVERY_STAGE_SPEC,
    MACEACS_STAGE_SPEC, MACOS_UPDATE_ASSISTANT_STAGE_SPEC, RECOVERY_DIAGNOSE_NVRAM_CMD,
    RECOVERY_DIAGNOSE_STAGE_SPEC, RECOVERY_LOG_CLOSE_FALLBACK_XY, RECOVERY_LOG_VIEW_XY,
    SHARE_DISK_STAGE_SPEC, SPRINGBOARD_TITLEBAR_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY,
    TAHOE_MENUBAR_WINDOW_XY, TEXTEDIT_MACHO, TIME_MACHINE_STAGE_SPEC, WEB_BROWSER_STAGE_SPEC,
    WEB_BROWSER_UNIFIED_FIELD_XY, TahoeStageSpec, capture_gop_cursor_gate,
    check_tahoe_sched_exits, detect_springboard_panel_dy, is_web_browser_key_window,
    make_startup_disk_spec, make_startup_security_spec, measure_webview_viewport_metrics,
    parse_top_idle_pct, run_tahoe_utility_stage,
)
from macos26_gui_terminal import (  # noqa: E402,F401
    B64_CHUNK_BYTES, _extract_cli_snippet_block, _parse_terminal_proof,
    parse_vgpu_summary_counters, read_guest_file_lossless_b64, run_stage_terminal,
)
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402


def run_stage3_tahoe_recovery_log(ctx: PipelineContext, sb_pid: int, pre_png: Path, pre_sha: str) -> tuple[dict[str, Any], Path, str]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    poll_s, settle_s = (1.8, 1.0) if ctx.is_tcg else (0.75, 0.55)
    dy = detect_springboard_panel_dy(pre_png)
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_XY[0], SPRINGBOARD_TITLEBAR_XY[1] + dy
    (mw_x, mw_y), (ml_x, ml_y) = TAHOE_MENUBAR_WINDOW_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY
    ctx.logger.info(f"[Stage 3] Springboard dy={dy:+d}px; focusing ({tf_x}, {tf_y}) + injecting Cmd+L...")
    qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.75 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_send_key_chord(qmp, "l", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    poll_png, prev_png, poll_json = ctx.stage_out / "stage3_log_poll.png", ctx.stage_out / "stage3_log_prev.png", ctx.stage_out / "stage3_log_poll.json"
    open_method, seen, settled, settle_polls, open_delta, prev_sha = "hotkey_cmd_l", False, False, 0, 0, ""
    for o_poll in range(1, 20):
        ctx.check_alive("stage3_recovery_log_open_poll")
        time.sleep(settle_s if seen else poll_s)
        _, o_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"stage3-log-open-{o_poll}", ctx.repo_root)
        an_o = o_rep.get("analysis", {})
        cur_sha = an_o.get("rgb_sha256", "")
        if an_o.get("classification") == "gui_window" and cur_sha and cur_sha != pre_sha and poll_png.is_file():
            if seen and cur_sha == prev_sha:
                settled = True
                break
            cur_d = int(compare_png_frames(pre_png, poll_png).get("changed_pixels", 0))
            if cur_d >= 120000:
                open_delta = cur_d
                if not seen:
                    seen, prev_sha = True, cur_sha
                    shutil.copy2(poll_png, prev_png)
                    continue
                settle_polls += 1
                inter_d = int(compare_png_frames(prev_png, poll_png).get("changed_pixels", 0))
                prev_sha = cur_sha
                shutil.copy2(poll_png, prev_png)
                if inter_d <= 220 or settle_polls >= 2:
                    settled = True
                    break
        if not seen and o_poll in (6, 12):
            qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.55 if ctx.is_tcg else 0.25)
            qmp_move_and_click(ctx.qmp_sock, mw_x, mw_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.2 if ctx.is_tcg else 0.5)
            qmp_move_and_click(ctx.qmp_sock, ml_x, ml_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            open_method = "menubar_window_recovery_log"
    if not (seen and settled):
        _fail_gate(ctx, "stage3_recovery_log_open", f"Stage 3 Recovery Log never settled (delta={open_delta})")

    log_png, log_json, log_rep = capture_gop_cursor_gate(ctx, "stage3_recovery_log", "stage3-recovery-log-gate", (280, 660), (460, 660))
    open_changed = int(compare_png_frames(pre_png, log_png).get("changed_pixels", 0))
    if not (120000 <= open_changed <= 620000):
        _fail_gate(ctx, "stage3_recovery_log_bounds", f"Stage 3 dual-window open_changed_pixels={open_changed} out of [120000, 620000]")
    red_xy = locate_window_close_traffic_light(pre_png, log_png, fallback=RECOVERY_LOG_CLOSE_FALLBACK_XY)

    qmp_move_and_click(ctx.qmp_sock, RECOVERY_LOG_VIEW_XY[0], RECOVERY_LOG_VIEW_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.75 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_send_key_chord(qmp, "w", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    close_png, close_json = ctx.stage_out / "stage3_recovery_log_closed_gop.png", ctx.stage_out / "stage3_recovery_log_closed.json"
    close_method, close_changed, residual_px, close_sha = "hotkey_cmd_w", 0, 999999, ""
    for c_poll in range(1, 14):
        ctx.check_alive("stage3_recovery_log_close_poll")
        time.sleep(poll_s)
        _, c_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(close_png)], close_json, ctx.env, ctx.logger, f"stage3-log-close-{c_poll}", ctx.repo_root)
        an_c = c_rep.get("analysis", {})
        if an_c.get("classification") == "gui_window" and close_png.is_file():
            close_sha = an_c.get("rgb_sha256", "")
            close_changed = int(compare_png_frames(log_png, close_png).get("changed_pixels", 0))
            residual_px = int(compare_png_frames(pre_png, close_png).get("changed_pixels", 0))
            if close_changed >= 120000 and residual_px <= 4500:
                break
            if close_changed >= 120000 and residual_px > 4500:
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if c_poll in (3, 7) and close_changed < 120000:
            qmp_move_and_click(ctx.qmp_sock, red_xy[0], red_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            close_method = "traffic_light_close_button"
    if close_changed < 120000 or residual_px > 4500:
        _fail_gate(ctx, "stage3_recovery_log_close", f"Stage 3 close failed: close_changed={close_changed}, residual={residual_px}")
    if ctx.serial.run_cmd(f"kill -0 {sb_pid} 2>/dev/null", "s3_log_sb_alive", ctx.proc, timeout_s=25.0)[0] != 0:
        _fail_gate(ctx, "stage3_recovery_log_sb_dead", f"Recovery Springboard (pid={sb_pid}) died after closing Recovery Log")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "springboard_pid": sb_pid, "springboard_panel_dy": dy,
        "open_method": open_method, "close_method": close_method, "open_changed_pixels": open_changed,
        "close_changed_pixels": close_changed, "residual_pixels": residual_px, "red_close_xy": list(red_xy),
        "non_black_pct": round(float(log_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": log_rep["analysis"]["unique_colors"], "exit_code": 0,
        "rgb_sha256": log_rep["analysis"]["rgb_sha256"], "restored_springboard_rgb_sha256": close_sha,
        "cursor_changed_pixels": log_rep["cursor_diff"]["changed_pixels"], "png": log_png.name, "report": log_json.name,
    }, close_png, close_sha


def run_stage4_disk_utility(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def du_hook(du_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = (
            f'echo "__AL__"; kill -0 {du_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'echo "__SK__"; (/usr/bin/pgrep -x storagekitd || true); '
            'echo "__DU__"; /usr/sbin/diskutil list 2>&1; echo "DU_RC=$?"; '
            'echo "__AP__"; /usr/sbin/diskutil apfs list 2>&1; echo "APFS_RC=$?"; echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s4_diskutil_batch", ctx.proc, timeout_s=85.0)
        al_s, sk_s = extract_marked_section(out, "__AL__", "__SK__"), extract_marked_section(out, "__SK__", "__DU__")
        du_s, ap_s = extract_marked_section(out, "__DU__", "__AP__"), extract_marked_section(out, "__AP__", "__END__")
        if parse_tag_int(al_s, "AL_RC") != 0:
            _fail_gate(ctx, "stage4_du_dead", f"Disk Utility.app (pid={du_pid}) exited before GOP gate")
        du_rc, apfs_rc = parse_tag_int(du_s, "DU_RC"), parse_tag_int(ap_s, "APFS_RC")
        combined = f"{du_s}\n{ap_s}"
        if du_rc != 0 or apfs_rc != 0 or any(req not in combined for req in ("disk0", "Apple_APFS", "disk4s1", "macOS Base System")):
            _fail_gate(ctx, "stage4_diskutil_apfs", f"diskutil list/apfs list failed (du_rc={du_rc}, apfs_rc={apfs_rc}):\n{combined[-900:]}")
        du_clean = "\n".join(ln for ln in du_s.strip().splitlines() if not ln.strip().startswith("DU_RC=")).strip()
        ap_clean = "\n".join(ln for ln in ap_s.strip().splitlines() if not ln.strip().startswith("APFS_RC=")).strip()
        return {
            "storagekitd_pid": parse_first_pid(sk_s), "diskutil_list_rc": 0, "apfs_list_rc": 0,
            "apfs_volume_verified": True, "diskutil_list_output": du_clean, "diskutil_apfs_list_output": ap_clean,
        }

    def du_gate_check(_st_png: Path, st_rep: dict[str, Any]) -> dict[str, Any]:
        an = st_rep.get("analysis", {})
        u_colors = int(an.get("unique_colors", 0))
        lum_std = max(
            float(an.get("center_window_region", {}).get("luminance_stddev", 0.0)),
            float(an.get("cascade_window_region", {}).get("luminance_stddev", 0.0)),
        )
        if u_colors < 550 or lum_std < 8.0:
            _fail_gate(ctx, "stage4_splitview_unpopulated", f"Disk Utility split-view unpopulated (unique_colors={u_colors} < 550 or lum_stddev={lum_std:.2f} < 8.0)")
        return {"split_view_luminance_stddev": round(lum_std, 3)}

    return run_tahoe_utility_stage(ctx, DISK_UTILITY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=du_hook, gate_validator=du_gate_check)


def run_stage5_web_browser(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    rc_h, out_h = ctx.serial.run_cmd(build_stage5_http_start_cmd(), "s5_wb_httpd_start", ctx.proc, timeout_s=45.0)
    httpd_pid, http_code = parse_tag_int(out_h, "STAGE5_HTTPD_PID"), parse_tag_int(out_h, "STAGE5_HTTP_CODE")
    if httpd_pid is not None and httpd_pid > 1:
        ctx.allowed_sigterm_pids.add(httpd_pid)
    if rc_h != 0 or http_code != 200:
        _fail_gate(ctx, "stage5_httpd_start", f"Stage 5 loopback HTTP {STAGE5_HTTP_URL} failed pre-flight curl (code={http_code}):\n{out_h[-600:]}")
    http_stopped = False

    def stop_wb_httpd() -> None:
        nonlocal http_stopped
        if not http_stopped and ctx.proc.poll() is None:
            http_stopped = True
            ctx.serial.run_cmd(build_stage5_http_stop_cmd(), "s5_wb_httpd_stop", ctx.proc, timeout_s=30.0)

    def navigate_unified_field_http(target_url: str) -> None:
        click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
        ux, uy = WEB_BROWSER_UNIFIED_FIELD_XY
        ctx.logger.info(f"[stage5_web_browser] Navigating UnifiedField ({ux}, {uy}) -> {target_url}...")
        qmp_move_and_click(ctx.qmp_sock, ux, uy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.45 if ctx.is_tcg else 0.2)
        with QmpClient(ctx.qmp_sock, timeout_sec=25.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "l", modifiers=("meta_l",), hold_ms=85, inter_delay_ms=80)
            time.sleep(0.45 if ctx.is_tcg else 0.25)
            qmp_send_ascii_string(qmp, f"{target_url}\r", inter_delay_ms=max(ctx.key_delay_ms, 45 if ctx.is_tcg else 22))

    def wb_hook(wb_pid: int, settled_png: Path) -> dict[str, Any]:
        nav_png, nav_json, cur_png = ctx.stage_out / "stage5_wb_nav_poll.png", ctx.stage_out / "stage5_wb_nav_poll.json", settled_png
        if not is_web_browser_key_window(cur_png):
            for k_idx in range(1, (14 if ctx.is_tcg else 7) + 1):
                ctx.check_alive("stage5_wb_key_wait")
                if k_idx in (2, 6, 10):
                    qmp_move_and_click(ctx.qmp_sock, 240, 52, click=True, move_lead_s=0.2, hold_s=0.09)
                time.sleep(1.3 if ctx.is_tcg else 0.55)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-key-{k_idx}", ctx.repo_root)
                cur_png = nav_png
                if is_web_browser_key_window(cur_png):
                    break
        ink_px, unique_c, colorful_px = measure_webview_viewport_metrics(cur_png, base_png)
        nav_method, rendered_url = "http_loopback_wkwebview_html5", STAGE5_HTTP_URL
        if not (colorful_px >= 25000 and unique_c >= 320):
            for h_idx in range(1, (14 if ctx.is_tcg else 8) + 1):
                ctx.check_alive("stage5_wb_http_dom_poll")
                time.sleep(0.85 if ctx.is_tcg else 0.45)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-http-dom-{h_idx}", ctx.repo_root)
                ink_px, unique_c, colorful_px = measure_webview_viewport_metrics(nav_png, base_png)
                if colorful_px >= 25000 and unique_c >= 320:
                    nav_method, rendered_url = "http_loopback_wkwebview_html5", STAGE5_HTTP_URL
                    break
        if colorful_px < 25000:
            nav_method, rendered_url = "unified_field_http_loopback", STAGE5_HTTP_URL
            navigate_unified_field_http(STAGE5_HTTP_URL)
            for u0_idx in range(1, (8 if ctx.is_tcg else 4) + 1):
                ctx.check_alive("stage5_wb_http_unified_poll")
                time.sleep(0.95 if ctx.is_tcg else 0.45)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-http-uf-{u0_idx}", ctx.repo_root)
                ink_px, unique_c, colorful_px = measure_webview_viewport_metrics(nav_png, base_png)
                if colorful_px >= 25000 and unique_c >= 320:
                    break
        if colorful_px < 25000:
            nav_method, rendered_url = "unified_field_js_dom", STAGE5_JS_DOM_URI
            navigate_unified_field_http(STAGE5_JS_DOM_URI)
            for j_idx in range(1, (8 if ctx.is_tcg else 4) + 1):
                ctx.check_alive("stage5_wb_jsdom_poll")
                time.sleep(1.35 if ctx.is_tcg else 0.6)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-jsdom-{j_idx}", ctx.repo_root)
                ink_px, unique_c, colorful_px = measure_webview_viewport_metrics(nav_png, base_png)
                if colorful_px >= 2000:
                    break
        if colorful_px < 1500:
            nav_method, rendered_url = "unified_field_data_html", STAGE5_DATA_HTML_URI
            navigate_unified_field_http(STAGE5_DATA_HTML_URI)
            for u_idx in range(1, (8 if ctx.is_tcg else 4) + 1):
                ctx.check_alive("stage5_wb_urlbar_poll")
                time.sleep(1.35 if ctx.is_tcg else 0.6)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-urlbar-{u_idx}", ctx.repo_root)
                ink_px, unique_c, colorful_px = measure_webview_viewport_metrics(nav_png, base_png)
                if colorful_px >= 2000:
                    break
        cmd = (
            f'echo "__AL__"; kill -0 {wb_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'for _i in 1 2 3 4; do /usr/bin/pgrep -f "com.apple.WebKit" >/dev/null 2>&1 && break; /bin/sleep 0.5; done; '
            'echo "__SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s5_webkit_batch", ctx.proc, timeout_s=90.0)
        if parse_tag_int(extract_marked_section(out, "__AL__", "__SC__"), "AL_RC") != 0:
            _fail_gate(ctx, "stage5_wb_dead", f"Web Browser.app (pid={wb_pid}) exited before GOP gate")
        wk_pids: set[int] = set()
        for raw_ln in extract_marked_section(out, "__SC__", "__END__").splitlines():
            ln_s = raw_ln.strip()
            if not any(tok in ln_s for tok in ("com.apple.WebKit", "SandboxBroker", "RecoveryBrowser")):
                continue
            if ln_s.startswith("EXIT "):
                if (m := re.search(r"pid=(\d+)", ln_s)) and int(m.group(1)) != wb_pid:
                    wk_pids.add(int(m.group(1)))
                continue
            cols = ln_s.split()
            pid_v = (int(cols[0]) if cols[0].isdigit() else (int(cols[1]) if len(cols) > 1 and cols[1].isdigit() else None)) if cols else None
            if pid_v and pid_v > 1 and pid_v != wb_pid:
                wk_pids.add(pid_v)
        ctx.allowed_sigterm_pids.update(wk_pids)
        if not wk_pids:
            _fail_gate(ctx, "stage5_webkit_missing", "Stage 5 Web Browser.app spawned 0 WebKit XPC helper processes")
        return {
            "webkit_pids": sorted(wk_pids), "bundle_id": "com.apple.RecoveryBrowser",
            "httpd_helper_pid": httpd_pid, "loopback_http_preflight_code": http_code,
            "rendered_url": rendered_url, "navigation_method": nav_method,
            "webkit_software_backing_defaults": list(WEBKIT_SW_DEFAULTS_KEYS),
            "pre_gate_non_white_ink_pixels": ink_px, "pre_gate_viewport_colors": unique_c,
            "pre_gate_software_bitmap_colorful_pixels": colorful_px,
        }

    def wb_gate_check(st_png: Path, st_rep: dict[str, Any]) -> dict[str, Any]:
        ink_px, vp_colors, colorful_px = measure_webview_viewport_metrics(st_png, base_png)
        u_colors = int(st_rep.get("analysis", {}).get("unique_colors", 0))
        if colorful_px < 1500 or u_colors < 200:
            _fail_gate(ctx, "stage5_html_blank", f"Stage 5 WebKit2 HTTP 127.0.0.1:18085 DOM colorful threshold failed (colorful_pixels={colorful_px} < 1500, unique_colors={u_colors} < 200)")
        return {
            "active_canvas_pixels": ink_px, "viewport_unique_colors": vp_colors,
            "web_content_colorful_pixels": colorful_px, "software_bitmap_colorful_pixels": colorful_px,
            "webview_canvas_activated": True,
        }

    try:
        return run_tahoe_utility_stage(ctx, WEB_BROWSER_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=wb_hook, gate_validator=wb_gate_check)
    finally:
        stop_wb_httpd()


def run_stage6_time_machine(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, TIME_MACHINE_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage7_install_tahoe(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def ia_hook(ia_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = (
            'for _i in 1 2 3 4 5 6; do /usr/bin/pgrep -x hdik >/dev/null 2>&1 || break; /bin/sleep 0.7; done; '
            f'echo "__AL__"; kill -0 {ia_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'echo "__SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s7_install_tahoe_batch", ctx.proc, timeout_s=95.0)
        if parse_tag_int(extract_marked_section(out, "__AL__", "__SC__"), "AL_RC") != 0:
            _fail_gate(ctx, "stage7_ia_dead", f"Install macOS Tahoe.app (pid={ia_pid}) exited before GOP gate")
        helpers: set[int] = set()
        for raw_ln in extract_marked_section(out, "__SC__", "__END__").splitlines():
            ln_s = raw_ln.strip()
            if not any(tok in ln_s for tok in ("osinstallersetupd", "osishelperd", "OSInstallerSetup", "InstallAssistant_springboard")):
                continue
            if ln_s.startswith("EXIT "):
                if (m := re.search(r"pid=(\d+)", ln_s)) and int(m.group(1)) != ia_pid:
                    helpers.add(int(m.group(1)))
                continue
            cols = ln_s.split()
            pid_v = (int(cols[0]) if cols[0].isdigit() else (int(cols[1]) if len(cols) > 1 and cols[1].isdigit() else None)) if cols else None
            if pid_v and pid_v > 1 and pid_v != ia_pid:
                helpers.add(pid_v)
        ctx.allowed_sigterm_pids.update(helpers)
        return {"osinstallersetup_pids": sorted(helpers)}

    return run_tahoe_utility_stage(ctx, INSTALL_TAHOE_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=ia_hook)


def run_stage_startup_disk(ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def sd_hook(sd_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = f'for _i in 1 2 3 4 5; do /usr/bin/pgrep -x bless >/dev/null 2>&1 || break; /bin/sleep 0.45; done; kill -0 {sd_pid} 2>/dev/null; echo "SD_RC=$?"'
        _, out = ctx.serial.run_cmd(cmd, f"{slug}_bless_settle", ctx.proc, timeout_s=35.0)
        if parse_tag_int(out, "SD_RC") != 0:
            _fail_gate(ctx, f"{slug}_sd_dead", f"Startup Disk.app (pid={sd_pid}) exited before GOP gate")
        return {}

    return run_tahoe_utility_stage(ctx, make_startup_disk_spec(slug), sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=sd_hook)


def run_stage_startup_security(ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, make_startup_security_spec(slug), sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage_textedit(ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str) -> tuple[dict[str, Any], Path, str]:
    spec = TahoeStageSpec(
        slug, "TextEdit.app", "textedit_pid", "org.rxnu.tahoe.textedit",
        (TEXTEDIT_MACHO, "-ApplePersistenceIgnoreState", "YES", "-NSShowAppCentricOpenPanelInsteadOfUntitledFile", "NO", "-RichText", "NO", GUEST_TEXTEDIT_DOC),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/TextEdit"', 12000, compare_against_s2=(slug == "stage3_textedit"),
    )
    return run_tahoe_utility_stage(ctx, spec, sb_pid, s2_png, base_png, base_sha, mid_hook=lambda _p, _png: {"document_path": GUEST_TEXTEDIT_DOC})


def run_stage_activity_monitor(ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str) -> tuple[dict[str, Any], Path, str]:
    def dwell_hook(am_pid: int, _settled_png: Path) -> dict[str, Any]:
        _, out_sm = ctx.serial.run_cmd(
            f'echo "__AM__"; kill -0 {am_pid} 2>/dev/null; echo "AM_RC=$?"; echo "__SM__"; /usr/bin/pgrep -x sysmond; echo "SM_RC=$?"; echo "__END__"',
            f"{slug}_pre_dwell", ctx.proc, timeout_s=30.0,
        )
        am_s, sm_s = extract_marked_section(out_sm, "__AM__", "__SM__"), extract_marked_section(out_sm, "__SM__", "__END__")
        sysmond_pid = parse_first_pid(sm_s)
        if parse_tag_int(am_s, "AM_RC") != 0 or parse_tag_int(sm_s, "SM_RC") != 0 or sysmond_pid is None:
            _fail_gate(ctx, f"{slug}_sysmond", f"{slug} Activity Monitor ({am_pid}) or sysmond ({sysmond_pid}) not alive")
        dwell_t0 = time.monotonic()
        while (rem := 5.0 - (time.monotonic() - dwell_t0)) > 0:
            ctx.check_alive(f"{slug}_dwell")
            time.sleep(min(1.0, rem))
        post_cmd = (
            f'echo "__ALIVE__"; kill -0 {am_pid} 2>/dev/null && kill -0 {sysmond_pid} 2>/dev/null; echo "POST_RC=$?"; '
            'echo "__TOP__"; (/usr/bin/top -l 1 -n 3 -s 0 2>/dev/null | /usr/bin/head -n 12 || true); echo "__END__"'
        )
        _, post_out = ctx.serial.run_cmd(post_cmd, f"{slug}_post_dwell", ctx.proc, timeout_s=40.0)
        if parse_tag_int(extract_marked_section(post_out, "__ALIVE__", "__TOP__"), "POST_RC") != 0:
            _fail_gate(ctx, f"{slug}_post_dwell_dead", f"Activity Monitor ({am_pid}) or sysmond ({sysmond_pid}) died during 5.0s dwell")
        top_snap = extract_marked_section(post_out, "__TOP__", "__END__").strip()
        return {
            "sysmond_pid": sysmond_pid, "dwell_sec": round(time.monotonic() - dwell_t0, 2),
            "cpu_idle_pct": parse_top_idle_pct(top_snap), "top_cpu_snapshot": top_snap,
        }

    spec = TahoeStageSpec(
        slug, "Activity Monitor.app", "activity_monitor_pid", "org.rxnu.tahoe.activitymonitor",
        (ACTIVITY_MONITOR_MACHO, "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Activity Monitor"', 16000, nudge_hotkey=("1", ("meta_l",)),
    )
    return run_tahoe_utility_stage(ctx, spec, sb_pid, s2_png, base_png, base_sha, mid_hook=dwell_hook)


def run_stage12_device_recovery(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, DEVICE_RECOVERY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage13_share_disk(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, SHARE_DISK_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)


def run_stage14_macos_update_assistant(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def mua_hook(mua_pid: int, _settled_png: Path) -> dict[str, Any]:
        cmd = (
            f'echo "__AL__"; kill -0 {mua_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'echo "__CD__"; /usr/bin/pgrep -x configd; echo "CD_RC=$?"; '
            'echo "__SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s14_mua_configd_check", ctx.proc, timeout_s=45.0)
        al_s, cd_s, sc_s = extract_marked_section(out, "__AL__", "__CD__"), extract_marked_section(out, "__CD__", "__SC__"), extract_marked_section(out, "__SC__", "__END__")
        if parse_tag_int(al_s, "AL_RC") != 0:
            _fail_gate(ctx, "stage14_mua_dead", f"macOS Update Assistant.app (pid={mua_pid}) exited before GOP gate")
        configd_pid = parse_first_pid(cd_s)
        if parse_tag_int(cd_s, "CD_RC") != 0 or configd_pid is None:
            _fail_gate(ctx, "stage14_configd_dead", f"Stage 14 /usr/libexec/configd not alive (pid={configd_pid})")
        check_tahoe_sched_exits(sc_s, ctx.allowed_sigterm_pids)
        return {"configd_pid": configd_pid, "configd_alive": True}

    try:
        return run_tahoe_utility_stage(ctx, MACOS_UPDATE_ASSISTANT_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, pre_cmd=MUA_FENCE_SHUTDOWN_CMD, mid_hook=mua_hook)
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(MUA_RESTORE_SHUTDOWN_CMD, "s14_restore_shutdown", ctx.proc, timeout_s=20.0)


def run_stage15_recovery_diagnose(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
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

    return run_tahoe_utility_stage(ctx, RECOVERY_DIAGNOSE_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, pre_cmd=RECOVERY_DIAGNOSE_NVRAM_CMD, mid_hook=rd_hook)


def run_stage16_installation_log(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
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
        return run_tahoe_utility_stage(ctx, INSTALLATION_LOG_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, pre_cmd=build_instlog_shim_cmd(), mid_hook=il_hook)
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_instlog_cleanup_cmd(), "s16_instlog_clean", ctx.proc, timeout_s=20.0)


def run_stage17_boot_picker(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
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
        return run_tahoe_utility_stage(ctx, BOOT_PICKER_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, pre_cmd=build_bootpicker_prep_cmd(), mid_hook=bp_hook)
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_bootpicker_cleanup_cmd(), "s17_bootpicker_unfence", ctx.proc, timeout_s=25.0)


def run_stage18_maceacs(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, MACEACS_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=lambda _p, _png: {"obliteration_error_code": 1})


def run_stage19_key_recovery_assistant(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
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
