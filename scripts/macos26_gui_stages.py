#!/usr/bin/env python3
"""Modular Stages 3..16 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Domain Stage Runners.

Implements Stages 3..16 on top of `macos26_gui_apps.py`:
  - Stage 3: `Recovery Log` (`Cmd+L` / `(311, 12)` `Window` menu + `Cmd+W` / red traffic-light close)
  - Stage 4: `Disk Utility.app` (`v22.7` populated APFS tree + `diskutil list` & `diskutil apfs list`)
  - Stage 5: `Web Browser.app` (`v1.0` VFS `loadFileRequest` `WebKit2` `ShareableBitmap` HTML5 DOM + `Cmd+Q` `0`)
  - Stage 6: `Time Machine System Restore.app` (`v1.1` Row 1 `(640, 270+dy)` + `Cmd+Q` `0`)
  - Stage 7: `Install macOS Tahoe.app` (`v21.7.12` Row 2 `(640, 362+dy)` + `has_rendered_alert_sheet` `Cmd+Q` `0`)
  - Stage 8/6: `Startup Disk.app` (`v1.0` Apple Menu `(26, 12)` `"sta"` + `Cmd+Q` `0`)
  - Stage 9/7: `Startup Security Utility.app` (`v3.1` `Utilities` `(243, 12)->(243, 40)` + `Cmd+Q` `0`)
  - Stage 10/8/3: `TextEdit.app` (`v1.20` `rxnu_tahoe_26.txt` + `Cmd+Q` `0`)
  - Stage 11/9/4: `Activity Monitor.app` (`v10.14` + `5.0s` `sysmond` dwell + live `% idle` telemetry + `Cmd+Q` `0`)
  - Stage 12 (`--stages 16/14`): `Device Recovery Assistant.app` (`v1.0` `OnBoardingKit` + `Cmd+Q` `0`)
  - Stage 13 (`--stages 16/14`): `Share Disk.app` (`v1.0` `MSMViewController` + `Cmd+Q` `0`)
  - Stage 14 (`--stages 16`): `macOS Update Assistant.app` (`v1.0` `"Updating:"` + `configd` check + exit `0`)
  - Stage 15 (`--stages 16`): `Recovery Diagnose.app` (`v1.0` `__RD_DIAGNOSTIC_UI=1` `635x410` + `Cmd+Q` `0`)
  - Stage 16/14/12/10/5: `Terminal.app` (`v2.15` + `/bin/zsh` `5.9` + HTTP `200 OK` + 25/20/14/8 CLIs + `--device both`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

from pathlib import Path  # noqa: E402
import plistlib, re, shutil, time  # noqa: E401,E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_gui_apps import (  # noqa: E402,F401
    ACTIVITY_MONITOR_MACHO, DEVICE_RECOVERY_STAGE_SPEC, DISK_UTILITY_STAGE_SPEC, EXPECTED_BUILD_VERSION,
    EXPECTED_DARWIN_RELEASE, EXPECTED_PRODUCT_VERSION, EXPECTED_PROOF_PREFIX, EXPECTED_ZSH_MAJOR_MINOR,
    GUEST_HTTP_RESP, GUEST_PROFILE_OUT, GUEST_PROFILE_SNIPPETS, GUEST_PROOF_PATH, GUEST_PROOF_SCRIPT,
    GUEST_TEXTEDIT_DOC, GUEST_WB_HTML_PATH, GUEST_WB_HTTP_FLAG, GUEST_WB_HTTP_RAW, GUEST_WB_PLATFORM_HTML, GUEST_WB_PREFS_PLIST,
    INSTALL_TAHOE_STAGE_SPEC, LOOPBACK_HTTP_TOKEN, MACOS_UPDATE_ASSISTANT_STAGE_SPEC, PROFILING_8_SPECS,
    PROFILING_14_SPECS, PROFILING_20_SPECS, PROFILING_25_SPECS, MUA_FENCE_SHUTDOWN_CMD, MUA_RESTORE_SHUTDOWN_CMD, RECOVERY_DIAGNOSE_NVRAM_CMD,
    RECOVERY_DIAGNOSE_STAGE_SPEC, RECOVERY_LOG_CLOSE_FALLBACK_XY, RECOVERY_LOG_VIEW_XY, SHARE_DISK_STAGE_SPEC,
    SPRINGBOARD_FOCUS_XY, SPRINGBOARD_MACHO, SPRINGBOARD_TITLEBAR_XY, STAGE5_HTML_BODY,
    TAHOE_MENUBAR_RECOVERY_LOG_XY, TAHOE_MENUBAR_TERMINAL_XY, TAHOE_MENUBAR_UTILITIES_XY,
    TAHOE_MENUBAR_WINDOW_XY, TAHOE_PROOF_TOKEN, TERMINAL_MACHO, TEXTEDIT_MACHO, TIME_MACHINE_STAGE_SPEC,
    WEB_BROWSER_DATA_URI, WEB_BROWSER_JS_URI, WEB_BROWSER_LOOPBACK_URL, WEB_BROWSER_STAGE_SPEC, WEB_BROWSER_UNIFIED_FIELD_XY,
    WEBKIT_SW_DEFAULTS_KEYS,
    GateAssertionError, HarnessRuntimeError, PipelineContext, TahoeStageSpec, _fail_gate,
    bootstrap_aqua_and_wait_pid, capture_gop_cursor_gate, check_tahoe_sched_exits,
    detect_springboard_panel_dy, is_web_browser_key_window, make_startup_disk_spec, make_startup_security_spec,
    measure_webview_viewport_ink, measure_webview_viewport_metrics, parse_top_idle_pct, pick_window_focus_xy,
    quit_app_and_verify_springboard, run_tahoe_utility_stage, seq_tokens, sh_quote_lines,
    sh_quote_word, wait_pid_in_guest,
)
from recoveryos_gui_actions import (  # noqa: E402
    TERMINAL_TTVIEW_CENTER, compare_png_frames, extract_marked_section,
    locate_window_close_traffic_light, parse_first_pid, parse_hid_event_count,
    parse_tag_int, qmp_key_event, qmp_move_and_click, qmp_send_ascii_string,
    qmp_send_key_chord, run_fb_verifier,
)
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402


def _resolve_cli_specs(cli_count: int) -> tuple[tuple[str, str], ...]:
    if cli_count <= 0:
        return ()
    if cli_count == 8:
        return PROFILING_8_SPECS
    if cli_count == 14:
        return PROFILING_14_SPECS
    if cli_count == 20:
        return PROFILING_20_SPECS
    return PROFILING_25_SPECS


def _extract_cli_snippet_block(snippets: str, key: str) -> str:
    prefix = f"=== {key} ("
    collecting, out_lines = False, []
    for raw_ln in snippets.splitlines():
        if raw_ln.startswith("=== "):
            if collecting:
                break
            collecting = raw_ln.startswith(prefix)
            continue
        if collecting:
            out_lines.append(raw_ln)
    return "\n".join(out_lines)


def build_terminal_zsh_script_cmd(cli_count: int) -> str:
    if cli_count <= 0:
        legacy_lines = (
            "#!/bin/zsh",
            'export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"',
            'PV="$(/usr/bin/sw_vers -productVersion)"; BV="$(/usr/bin/sw_vers -buildVersion)"',
            'DR="$(/usr/bin/uname -r)"; ZV="${ZSH_VERSION:-unknown}"',
            f'LINE="${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:{TAHOE_PROOF_TOKEN}"',
            "/usr/bin/sw_vers",
            'printf "Darwin=%s ZSH_VERSION=%s\\n%s\\n" "$DR" "$ZV" "$LINE"',
            f'printf "%s\\n" "$LINE" > {GUEST_PROOF_PATH}.tmp && /bin/mv {GUEST_PROOF_PATH}.tmp {GUEST_PROOF_PATH}',
        )
        return f"printf '%s\\n' {sh_quote_lines(legacy_lines)} > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    specs = _resolve_cli_specs(cli_count)
    total_n = len(specs)
    cur_tmp = f"{GUEST_PROFILE_SNIPPETS}.one"
    full_lines: list[str] = [
        "#!/bin/zsh",
        "trap - CHLD 2>/dev/null || true",
        'export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"',
        'PV="$(/usr/bin/sw_vers -productVersion)"; BV="$(/usr/bin/sw_vers -buildVersion)"; DR="$(/usr/bin/uname -r)"; ZV="${ZSH_VERSION:-unknown}"',
        '/usr/bin/pkill -f "127.0.0.1 18080" 2>/dev/null || true',
        f'/usr/bin/nc -l 127.0.0.1 18080 < {GUEST_HTTP_RESP} >/dev/null 2>&1 &',
        'NP=$!; HB=""',
        'for _i in 1 2 3 4 5; do /bin/sleep 0.25; HB=$(/usr/bin/curl -fsS --max-time 8 http://127.0.0.1:18080/ 2>/dev/null) && [ -n "$HB" ] && break; done',
        'wait "$NP" 2>/dev/null || true',
        f": > {GUEST_PROFILE_OUT}; : > {GUEST_PROFILE_SNIPPETS}; OK=0",
        f'run_p() {{ local k="$1"; local c="$2"; ( eval "$c" ) > {cur_tmp} 2>&1; local rc=$?; echo "=== ${{k}} (rc=${{rc}}) ===" >> {GUEST_PROFILE_SNIPPETS}; /usr/bin/head -n 18 {cur_tmp} >> {GUEST_PROFILE_SNIPPETS}; echo "${{k}}=${{rc}}" >> {GUEST_PROFILE_OUT}; [ "$rc" -eq 0 ] && OK=$((OK+1)); }}',
        *(f"run_p {k} {sh_quote_word(cmd_s)}" for k, cmd_s in specs),
        f"/bin/rm -f {cur_tmp}",
        f'PT="PROFILING_${{OK}}_OF_{total_n}_OK"; LINE="${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:${{HB:-HTTP_ERR}}:${{PT}}:{TAHOE_PROOF_TOKEN}"',
        'printf "Darwin=%s ZSH=%s HTTP=%s %s\\n%s\\n" "$DR" "$ZV" "$HB" "$PT" "$LINE"',
        f'printf "%s\\n" "$LINE" > {GUEST_PROOF_PATH}.tmp && /bin/mv {GUEST_PROOF_PATH}.tmp {GUEST_PROOF_PATH}',
    ]
    return (
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_HTTP_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_HTTP_TOKEN}' > {GUEST_HTTP_RESP} && "
        f"printf '%s\\n' {sh_quote_lines(full_lines)} > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    )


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
        al_s = extract_marked_section(out, "__AL__", "__SK__")
        sk_s = extract_marked_section(out, "__SK__", "__DU__")
        du_s = extract_marked_section(out, "__DU__", "__AP__")
        ap_s = extract_marked_section(out, "__AP__", "__END__")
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
        lum_std = max(float(an.get("center_window_region", {}).get("luminance_stddev", 0.0)), float(an.get("cascade_window_region", {}).get("luminance_stddev", 0.0)))
        if u_colors < 550 or lum_std < 8.0:
            _fail_gate(ctx, "stage4_splitview_unpopulated", f"Disk Utility split-view unpopulated (unique_colors={u_colors} < 550 or lum_stddev={lum_std:.2f} < 8.0)")
        return {"split_view_luminance_stddev": round(lum_std, 3)}

    return run_tahoe_utility_stage(ctx, DISK_UTILITY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=du_hook, gate_validator=du_gate_check)


def run_stage5_web_browser(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    # HomePage starts with '/' so Web Browser.app invokes [WKWebView loadFileRequest:allowingReadAccessToURL:]
    # directly via VFS SandboxExtensionHandle, bypassing pruned nw_connection / WebKit.Networking daemons.
    wb_prefs_xml = plistlib.dumps(
        {
            "HomePage": WEB_BROWSER_DATA_URI,
            "WebKitAcceleratedCompositingEnabled": True,
            **{k: False for k in WEBKIT_SW_DEFAULTS_KEYS},
        },
        fmt=plistlib.FMT_XML,
    ).decode("utf-8").replace("\t", "  ")
    wk_keys_sh = " ".join(("HomePage", "WebKitAcceleratedCompositingEnabled", *WEBKIT_SW_DEFAULTS_KEYS))
    wb_cnt_lib = "/private/var/root/Library/Containers/com.apple.RecoveryBrowser/Data/Library"
    wb_cnt_prefs = f"{wb_cnt_lib}/Preferences"
    prep_html_cmd = (
        f"printf '%s\\n' {sh_quote_word(STAGE5_HTML_BODY)} > {GUEST_WB_HTML_PATH} && "
        f"/bin/cp -f {GUEST_WB_HTML_PATH} {GUEST_WB_PLATFORM_HTML} && "
        f"printf '%s\\n' {sh_quote_lines(wb_prefs_xml.splitlines())} > {GUEST_WB_PREFS_PLIST} && "
        f"/bin/chmod 0644 {GUEST_WB_HTML_PATH} {GUEST_WB_PLATFORM_HTML} {GUEST_WB_PREFS_PLIST} && "
        f"/bin/mkdir -p {wb_cnt_prefs} {wb_cnt_lib}/Caches /private/var/root/Library/Preferences /private/var/root/Library/Caches && "
        f"/bin/cp -f {GUEST_WB_PREFS_PLIST} {wb_cnt_prefs}/com.apple.RecoveryBrowser.plist && "
        f"/bin/cp -f {GUEST_WB_PREFS_PLIST} {wb_cnt_prefs}/.GlobalPreferences.plist && "
        f"/bin/cp -f {GUEST_WB_PREFS_PLIST} /private/var/root/Library/Preferences/com.apple.RecoveryBrowser.plist && "
        f"(/usr/bin/defaults import -g {GUEST_WB_PREFS_PLIST} 2>/dev/null || true) && "
        f"(/usr/bin/defaults import com.apple.RecoveryBrowser {GUEST_WB_PREFS_PLIST} 2>/dev/null || true) && "
        f"(/usr/bin/killall -HUP cfprefsd 2>/dev/null || true)"
    )
    if ctx.serial.run_cmd(prep_html_cmd, "s5_wb_html_prep", ctx.proc, timeout_s=35.0)[0] != 0:
        raise HarnessRuntimeError("Stage 5 failed to stage local VFS HTML5 fixture and WebKit ShareableBitmap defaults")
    prefs_cleaned = False

    def clean_wb_prefs() -> None:
        nonlocal prefs_cleaned
        if prefs_cleaned:
            return
        prefs_cleaned = True
        ctx.serial.run_cmd(
            f"/bin/rm -f {GUEST_WB_HTTP_FLAG} {GUEST_WB_PLATFORM_HTML} {GUEST_WB_PREFS_PLIST} "
            f"{wb_cnt_prefs}/com.apple.RecoveryBrowser.plist {wb_cnt_prefs}/.GlobalPreferences.plist; "
            f"(/usr/bin/defaults delete com.apple.RecoveryBrowser 2>/dev/null || true); "
            f'(for _k in {wk_keys_sh}; do /usr/bin/defaults delete -g "$_k" 2>/dev/null || true; done)',
            "s5_wb_html_clean", ctx.proc, timeout_s=30.0,
        )

    def navigate_unified_field_uri(target_uri: str) -> None:
        click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
        ux, uy = WEB_BROWSER_UNIFIED_FIELD_XY
        ctx.logger.info(f"[stage5_web_browser] Navigating UnifiedField ({ux}, {uy}) -> {target_uri[:68]}...")
        qmp_move_and_click(ctx.qmp_sock, ux, uy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.45 if ctx.is_tcg else 0.2)
        with QmpClient(ctx.qmp_sock, timeout_sec=25.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "l", modifiers=("meta_l",), hold_ms=85, inter_delay_ms=80)
            time.sleep(0.45 if ctx.is_tcg else 0.25)
            qmp_send_ascii_string(qmp, target_uri, inter_delay_ms=max(ctx.key_delay_ms, 45 if ctx.is_tcg else 22))
            qmp_send_key_chord(qmp, "ret", hold_ms=90, inter_delay_ms=80)

    def wb_hook(wb_pid: int, settled_png: Path) -> dict[str, Any]:
        nav_png, nav_json = ctx.stage_out / "stage5_wb_nav_poll.png", ctx.stage_out / "stage5_wb_nav_poll.json"
        cur_png = settled_png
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
        ink_px, vp_colors, colorful_px = measure_webview_viewport_metrics(cur_png, base_png)
        nav_used, rendered_target = "local_file_homepage", GUEST_WB_HTML_PATH
        if colorful_px < 2000:
            for f_idx in range(1, (2 if ctx.is_tcg else 1) + 1):
                ctx.check_alive("stage5_wb_file_dom_poll")
                time.sleep(1.2 if ctx.is_tcg else 0.55)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-dom-{f_idx}", ctx.repo_root)
                ink_px, vp_colors, colorful_px = measure_webview_viewport_metrics(nav_png, base_png)
                if colorful_px >= 2000:
                    break
        if colorful_px < 1500:
            nav_used, rendered_target = "unified_field_js_dom", WEB_BROWSER_JS_URI
            navigate_unified_field_uri(WEB_BROWSER_JS_URI)
            for j_idx in range(1, (10 if ctx.is_tcg else 5) + 1):
                ctx.check_alive("stage5_wb_js_uri_poll")
                time.sleep(1.3 if ctx.is_tcg else 0.6)
                run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(nav_png)], nav_json, ctx.env, ctx.logger, f"stage5-js-{j_idx}", ctx.repo_root)
                ink_px, vp_colors, colorful_px = measure_webview_viewport_metrics(nav_png, base_png)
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
            "rendered_url": rendered_target, "navigation_method": nav_used,
            "webkit_software_backing_defaults": list(WEBKIT_SW_DEFAULTS_KEYS),
            "pre_gate_non_white_ink_pixels": ink_px, "pre_gate_viewport_colors": vp_colors,
            "pre_gate_software_bitmap_colorful_pixels": colorful_px,
        }

    def wb_gate_check(st_png: Path, st_rep: dict[str, Any]) -> dict[str, Any]:
        ink_px, vp_colors, colorful_px = measure_webview_viewport_metrics(st_png, base_png)
        u_colors = int(st_rep.get("analysis", {}).get("unique_colors", 0))
        if colorful_px < 1500 or u_colors < 200:
            _fail_gate(
                ctx, "stage5_html_blank",
                f"Stage 5 WebKit2 HTML5 DOM colorful threshold failed (software_bitmap_colorful_pixels={colorful_px} < 1500, unique_colors={u_colors} < 200)",
            )
        return {
            "active_canvas_pixels": ink_px, "viewport_unique_colors": vp_colors,
            "web_content_colorful_pixels": colorful_px, "software_bitmap_colorful_pixels": colorful_px,
            "webview_canvas_activated": True,
        }

    try:
        return run_tahoe_utility_stage(
            ctx, WEB_BROWSER_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, mid_hook=wb_hook, gate_validator=wb_gate_check, pre_quit_hook=clean_wb_prefs,
        )
    finally:
        clean_wb_prefs()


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
        rdd_pid = parse_first_pid(extract_marked_section(out, "__RDD__", "__END__"))
        if rdd_pid is not None:
            ctx.allowed_sigterm_pids.add(rdd_pid)
        return {
            "nvram_diagnostic_ui": nv_s, "nvram_diagnostic_ui_enabled": ("1" in nv_s),
            "recoverydiagnosed_pid": rdd_pid,
        }

    return run_tahoe_utility_stage(
        ctx, RECOVERY_DIAGNOSE_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
        launch_mode=launch_mode, pre_cmd=RECOVERY_DIAGNOSE_NVRAM_CMD, mid_hook=rd_hook,
    )


def _parse_terminal_proof(output: str, cli_count: int) -> tuple[str, str] | None:
    req_suffix = f":{LOOPBACK_HTTP_TOKEN}:PROFILING_{cli_count}_OF_{cli_count}_OK:{TAHOE_PROOF_TOKEN}" if cli_count > 0 else f":{TAHOE_PROOF_TOKEN}"
    for raw_ln in output.splitlines():
        ln = raw_ln.strip()
        if ln.startswith(EXPECTED_PROOF_PREFIX) and ln.endswith(req_suffix):
            zsh_ver = ln[len(EXPECTED_PROOF_PREFIX) : -len(req_suffix)]
            if zsh_ver.startswith(EXPECTED_ZSH_MAJOR_MINOR):
                return ln, zsh_ver
    return None


def run_stage_terminal(
    ctx: PipelineContext, slug: str, ws_pid: int, sb_pid: int, base_png: Path, base_sha: str, cli_count: int,
) -> dict[str, Any]:
    term_label = "org.rxnu.tahoe.terminal"
    active_specs = _resolve_cli_specs(cli_count)
    expected_keys = tuple(k for k, _ in active_specs)
    _, hid_pre = ctx.serial.run_cmd(
        f'(/usr/bin/pkill -f "127.0.0.1 18080" 2>/dev/null || true); /bin/rm -f {GUEST_PROOF_PATH} {GUEST_PROOF_PATH}.tmp && /usr/sbin/sysctl kern.hid_input_summary',
        f"{slug}_prep", ctx.proc, timeout_s=25.0,
    )
    hid_before = parse_hid_event_count(hid_pre)
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    dy = detect_springboard_panel_dy(base_png)
    pg_term = '/usr/bin/pgrep -f "[C]ontents/MacOS/Terminal"'
    term_pid, launch_method, used_agent = None, "", False

    qmp_move_and_click(ctx.qmp_sock, SPRINGBOARD_FOCUS_XY[0], SPRINGBOARD_FOCUS_XY[1] + dy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.8 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_key_event(qmp, "shift", False)
        qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
    if (term_pid := wait_pid_in_guest(ctx, pg_term, f"{slug}_hk_pid", 11 if ctx.is_tcg else 5, step_s=0.55)) is not None:
        launch_method = "springboard_hotkey_cmd_shift_t"
    else:
        qmp_move_and_click(ctx.qmp_sock, TAHOE_MENUBAR_UTILITIES_XY[0], TAHOE_MENUBAR_UTILITIES_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.2 if ctx.is_tcg else 0.5)
        qmp_move_and_click(ctx.qmp_sock, TAHOE_MENUBAR_TERMINAL_XY[0], TAHOE_MENUBAR_TERMINAL_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (term_pid := wait_pid_in_guest(ctx, pg_term, f"{slug}_mb_pid", 11 if ctx.is_tcg else 5, step_s=0.55)) is not None:
            launch_method = "menubar_utilities_terminal"
        else:
            term_pid = bootstrap_aqua_and_wait_pid(ctx, slug, "Terminal.app", term_label, (TERMINAL_MACHO, "-StartupAction", "1", "-ApplePersistenceIgnoreState", "YES"), pg_term)
            used_agent, launch_method = True, f"launchctl_bootstrap_gui0_cmd_n:{term_label}"

    pre_png, pre_json = ctx.stage_out / f"{slug}_pre_input_gop.png", ctx.stage_out / f"{slug}_pre_input.json"
    win_ok, pty_ok, delta_px = False, False, 0
    pty_cmd = f"([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ] || [ -e /dev/ttys002 ]) && /usr/bin/pgrep -P {term_pid}"
    for t_poll in range(1, 72):
        ctx.check_alive(f"{slug}_term_poll")
        time.sleep((1.0 if win_ok else ctx.poll_slice_s) if ctx.is_tcg else 0.7)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(pre_png)], pre_json, ctx.env, ctx.logger, f"{slug}-poll-{t_poll}", ctx.repo_root)
        an = rep.get("analysis", {})
        if an.get("classification") == "gui_window" and an.get("rgb_sha256", "") not in ("", base_sha) and pre_png.is_file():
            cur_d = int(compare_png_frames(base_png, pre_png).get("changed_pixels", 0))
            if cur_d >= 12000:
                win_ok, delta_px = True, cur_d
        if not pty_ok and (win_ok or t_poll >= 5) and ctx.serial.run_cmd(pty_cmd, f"{slug}_pty_{t_poll}", ctx.proc, timeout_s=25.0)[0] == 0:
            pty_ok = True
        if win_ok and pty_ok:
            break
        if not pty_ok and t_poll in (10, 18):
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_key_event(qmp, "meta_l", False)
                qmp_send_key_chord(qmp, "n", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
    if not (win_ok and pty_ok):
        _fail_gate(ctx, f"{slug}_term_ready", f"Terminal.app ready gate failed (win_ok={win_ok}, pty_ok={pty_ok}, delta={delta_px})")

    time.sleep(1.1 if ctx.is_tcg else 0.55)
    tcx, tcy = pick_window_focus_xy(base_png, pre_png, fallback=TERMINAL_TTVIEW_CENTER)
    typed_cmd = f"/bin/zsh {GUEST_PROOF_SCRIPT}\r"
    qmp_move_and_click(ctx.qmp_sock, tcx, tcy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.0 if ctx.is_tcg else 0.45)
    with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
        sent_ev = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=ctx.key_delay_ms)
        time.sleep(0.5 if ctx.is_tcg else 0.25)
        sent_ev += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 55 if ctx.is_tcg else 25))

    verified_line, zsh_version, cli_results, cli_snippets = "", "", {}, ""
    poll_cmd = (
        f'(for _i in 1 2 3 4 5; do if [ -s {GUEST_PROOF_PATH} ]; then echo "__PF__"; /bin/cat {GUEST_PROOF_PATH}; '
        f'echo "__CLI__"; (/bin/cat {GUEST_PROFILE_OUT} 2>/dev/null || true); '
        f'echo "__SNIP__"; (/bin/cat {GUEST_PROFILE_SNIPPETS} 2>/dev/null || true); echo "__END__"; exit 0; fi; /bin/sleep 0.9; done; exit 1)'
    )
    for p_idx in range(1, 56):
        ctx.check_alive(f"{slug}_proof_poll")
        rc_pf, out_pf = ctx.serial.run_cmd(poll_cmd, f"{slug}_proof_{p_idx}", ctx.proc, timeout_s=40.0)
        if rc_pf == 0:
            pf_sec = extract_marked_section(out_pf, "__PF__", "__CLI__")
            for kv_ln in extract_marked_section(out_pf, "__CLI__", "__SNIP__").splitlines():
                if "=" in kv_ln:
                    k, v = kv_ln.strip().split("=", 1)
                    if k in expected_keys and v.lstrip("-").isdigit():
                        cli_results[k] = int(v)
            cli_snippets = extract_marked_section(out_pf, "__SNIP__", "__END__").strip()
            if (parsed := _parse_terminal_proof(pf_sec, len(expected_keys))) is not None:
                verified_line, zsh_version = parsed
                break
            _fail_gate(ctx, f"{slug}_proof_content", f"{slug} proof file written with unexpected content: {pf_sec.strip()!r} cli={cli_results}\n{cli_snippets[-1400:]}")
        if p_idx == 8 and ctx.serial.run_cmd('/usr/bin/pgrep -f "[r]x26_p.zsh"', f"{slug}_script_alive", ctx.proc, timeout_s=20.0)[0] != 0:
            qmp_move_and_click(ctx.qmp_sock, max(60, tcx - 48), max(84, tcy - 24), click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.1 if ctx.is_tcg else 0.45)
            with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
                sent_ev += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 70 if ctx.is_tcg else 25))
    if not verified_line:
        _fail_gate(ctx, f"{slug}_proof_timeout", f"{slug} failed: {GUEST_PROOF_PATH} missing valid Darwin 25 zsh/HTTP/profiling sentinel")
    if expected_keys and any(cli_results.get(k) != 0 for k in expected_keys):
        _fail_gate(ctx, f"{slug}_profiling_cli", f"{slug} Darwin 25 profiling CLI non-zero results: {cli_results}")

    gate_slug = f"{slug}_zsh"
    st_png, st_json, st_rep = capture_gop_cursor_gate(ctx, gate_slug, f"{slug}-gop-gate", (220, 240), (360, 320))
    both_png, both_json = ctx.stage_out / f"{gate_slug}_both.png", ctx.stage_out / f"{gate_slug}_both.json"
    b_rc, b_rep = run_fb_verifier(ctx.qmp_sock, ["--device", "both", "--assert-gui-window", "--out-png", str(both_png)], both_json, ctx.env, ctx.logger, f"{slug}-both-gate", ctx.repo_root)
    if b_rc != 0 or not b_rep.get("passed"):
        _fail_gate(ctx, f"{slug}_both_gate", f"{slug} dual-head (--device both) gate failed: {b_rep.get('failures')}")
    vgpu_cand, vgpu_dest = ctx.stage_out / f"{gate_slug}_both_vgpu0.png", ctx.stage_out / "virtio_gpu.png"
    if vgpu_cand.is_file():
        shutil.copy2(vgpu_cand, vgpu_dest)
    elif both_png.is_file():
        shutil.copy2(both_png, vgpu_dest)

    st_sha = st_rep["analysis"]["rgb_sha256"]
    quit_method, exit_code, _, _ = quit_app_and_verify_springboard(
        ctx, gate_slug, "Terminal.app", term_pid, sb_pid, st_png, st_sha, focus_xy=(tcx, tcy),
        confirm_enter_on_retry=True, agent_label=term_label if used_agent else None, require_clean_cmd_q=True,
    )
    _, hid_out = ctx.serial.run_cmd(f"kill -0 {ws_pid} 2>/dev/null && kill -0 {sb_pid} 2>/dev/null && /usr/sbin/sysctl kern.hid_input_summary", f"{slug}_hid_post", ctx.proc, timeout_s=30.0)
    rec: dict[str, Any] = {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "terminal_pid": term_pid, "springboard_pid": sb_pid, "windowserver_pid": ws_pid,
        "springboard_panel_dy": dy, "launch_method": launch_method, "zsh_version": zsh_version,
        "changed_pixels_vs_prev_stage": delta_px,
        "non_black_pct": round(float(st_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": st_rep["analysis"]["unique_colors"],
        "sent_ev_key_transitions": sent_ev, "hid_events_delta": parse_hid_event_count(hid_out) - hid_before,
        "proof_verified": verified_line, "quit_method": quit_method, "exit_code": exit_code,
        "rgb_sha256": st_sha, "png": st_png.name, "virtio_gpu_png": "virtio_gpu.png",
        "report": st_json.name, "dual_head_report": both_json.name,
    }
    if expected_keys:
        rec["loopback_http_verified"], rec["loopback_http_token"] = True, LOOPBACK_HTTP_TOKEN
        rec["profiling_cli_results"], rec["profiling_cli_snippets"] = cli_results, cli_snippets
        rec["cli_tools_verified"], rec["profiling_8_verified"] = len(expected_keys), True
        if "vmmap" in expected_keys:
            vmmap_blk = _extract_cli_snippet_block(cli_snippets, "vmmap")
            m_la = re.search(r"Load Address:\s*(0x[0-9a-fA-F]+)", vmmap_blk)
            load_addr = m_la.group(1) if m_la else ""
            rec["vmmap_pid1_load_address"] = load_addr
            rec["cssymbolicator_clean"] = ("Failed to create CSSymbolicatorRef" not in vmmap_blk) and bool(load_addr) and (load_addr.lower() != "0x1000")
            if len(expected_keys) >= 25 and not rec["cssymbolicator_clean"]:
                _fail_gate(ctx, f"{slug}_cssym", f"{slug} CSSymbolicatorRef failed or fallback Load Address ({load_addr!r})")
        if "top" in expected_keys:
            top_idle = parse_top_idle_pct(_extract_cli_snippet_block(cli_snippets, "top"))
            rec["top_idle_pct"] = top_idle
            if len(expected_keys) >= 25 and (top_idle is None or top_idle < 75.0):
                _fail_gate(ctx, f"{slug}_top_idle", f"{slug} top CPU idle {top_idle}% < 75.0% threshold")
        if len(expected_keys) >= 14:
            rec["profiling_14_verified"] = True
        if len(expected_keys) >= 20:
            rec["profiling_20_verified"] = True
            rec["devtools_clang_macho_verified"] = "RXNU_TAHOE_CLANG_MACHO_OK" in cli_snippets
        if len(expected_keys) >= 25:
            rec["profiling_25_verified"] = True
            rec["devtools_clangxx_cpp20_verified"] = "RXNU_TAHOE_CXX20_STL_OK" in cli_snippets
            rec["devtools_python312_go123_verified"] = "RXNU_TAHOE_PY312_OK" in cli_snippets
            if not (rec["devtools_clangxx_cpp20_verified"] and rec["devtools_python312_go123_verified"]):
                _fail_gate(ctx, f"{slug}_devtools_p56", f"{slug} missing C++20 STL or Python 3.12 sentinel in snippets")
    return rec
