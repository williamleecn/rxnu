#!/usr/bin/env python3
"""Phase LXXIV (`v73.0.0` GA) 56-Stage macOS 26.7.3 Tahoe (`25G342`) Pipeline Dispatcher.

Encapsulates Stage 1 (`Language Chooser.app`), Stage 2 (`Recovery Springboard.app`), tier mode resolution,
and the 24-tier `{56,54,52,50,48,46,44,42,40,38,36,34,32,30,28,26,24,22,20,16,14,12,10,5}` Aqua stage orchestrator under `< 400` lines.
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
    PipelineContext, _fail_gate, compare_png_frames, extract_marked_section,
    parse_first_pid, parse_tag_int, qmp_move_and_click, qmp_send_key_chord, run_fb_verifier,
)
from macos26_gui_workloads import (  # noqa: E402
    EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE, EXPECTED_PRODUCT_VERSION,
    build_stage2_fixtures_cmd, build_terminal_zsh_script_cmd,
)
from macos26_gui_apps import SPRINGBOARD_MACHO, capture_gop_cursor_gate, check_tahoe_sched_exits, wait_pid_in_guest  # noqa: E402
from macos26_gui_p63_stages import run_stage32_installer_progress, run_stage33_appsso_agent  # noqa: E402
from macos26_gui_p64_stages import run_stage34_filesystem_ui_agent, run_stage35_dwell_control  # noqa: E402
from macos26_gui_p65_stages import run_stage36_power_chime, run_stage37_loginwindow_lite  # noqa: E402
from macos26_gui_p66_stages import run_stage38_keyboard_access_agent, run_stage39_btm_agent  # noqa: E402
from macos26_gui_p67_stages import run_stage40_assistive_control, run_stage41_voiceover  # noqa: E402
from macos26_gui_p68_stages import run_stage42_japanese_im_romaji, run_stage43_korean_im  # noqa: E402
from macos26_gui_p69_stages import run_stage44_scim, run_stage45_tcim  # noqa: E402
from macos26_gui_p70_stages import run_stage46_japanese_im_kana, run_stage47_vietnamese_im  # noqa: E402
from macos26_gui_p71_stages import run_stage48_check_afp, run_stage49_python3_app  # noqa: E402
from macos26_gui_p72_stages import run_stage50_install_assistant, run_stage51_install_assistant_sb  # noqa: E402
from macos26_gui_p73_stages import run_stage52_netauth_sys_agent, run_stage53_voiceover_main  # noqa: E402
from macos26_gui_p74_stages import (  # noqa: E402
    STAGE_META_KEYS, TERMINAL_SUMMARY_KEYS, run_stage54_kim_extension, run_stage55_vim_extension,
)
from macos26_gui_stages import (  # noqa: E402
    run_stage3_tahoe_recovery_log, run_stage4_disk_utility, run_stage5_web_browser, run_stage6_time_machine,
    run_stage7_install_tahoe, run_stage12_device_recovery, run_stage13_share_disk, run_stage14_macos_update_assistant,
    run_stage15_recovery_diagnose, run_stage16_installation_log, run_stage17_boot_picker, run_stage18_maceacs,
    run_stage19_key_recovery_assistant, run_stage_activity_monitor, run_stage_startup_disk, run_stage_startup_security, run_stage_textedit,
)
from macos26_gui_terminal import run_stage_terminal  # noqa: E402
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402


def run_stage1_language_chooser(ctx: PipelineContext) -> tuple[dict[str, Any], Path, str]:
    spawn_budget = min(ctx.check_alive("stage1_spawn"), 320.0 if ctx.is_tcg else 90.0)
    ctx.logger.info(f"[Stage 1] Waiting uncontended (up to {spawn_budget:.1f}s) for Language Chooser.app spawn...")
    hit = ctx.serial.wait_for_any(["Language Chooser.app/Contents/MacOS/Language Chooser", "launchprogresswindow"], timeout_s=spawn_budget, proc=ctx.proc)
    if hit is None and wait_pid_in_guest(ctx, '/usr/bin/pgrep -f "[L]anguage Chooser"', "s1_lc_probe", 15) is None:
        _fail_gate(ctx, "stage1_spawn_timeout", "Stage 1 failed: RecoveryOS Agent never spawned Language Chooser.app")
    s1_poll_png, s1_poll_json, s1_ready = ctx.stage_out / "stage1_poll_gop.png", ctx.stage_out / "stage1_poll_gop.json", False
    for poll_idx in range(1, 110):
        ctx.check_alive("stage1_render_poll")
        time.sleep(1.5 if poll_idx == 1 else ctx.poll_slice_s)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s1_poll_png)], s1_poll_json, ctx.env, ctx.logger, f"stage1-poll-{poll_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        if an.get("classification") == "gui_window" and float(an.get("non_black_pct", 0.0)) / 100.0 >= 0.35:
            s1_ready = True
            break
    if not s1_ready:
        _fail_gate(ctx, "stage1_render_timeout", "Stage 1 failed: Language Chooser.app never rendered non_black_ratio >= 0.35")
    s1_png, s1_json, s1_rep = capture_gop_cursor_gate(ctx, "stage1_language_chooser", "stage1-gate", (520, 340), (720, 440), ("--min-gui-nonblack-pct", "35.0"))
    nb_pct = round(float(s1_rep["analysis"]["non_black_pct"]), 4)
    ver_cmd = 'echo "__PV__"; /usr/bin/sw_vers -productVersion; echo "__BV__"; /usr/bin/sw_vers -buildVersion; echo "__UN__"; /usr/bin/uname -r; echo "__VER_END__"'
    rc_v, out_v = ctx.serial.run_cmd(ver_cmd, "s1_sw_vers", ctx.proc, timeout_s=35.0)
    pv = extract_marked_section(out_v, "__PV__", "__BV__").strip().splitlines()
    bv = extract_marked_section(out_v, "__BV__", "__UN__").strip().splitlines()
    un = extract_marked_section(out_v, "__UN__", "__VER_END__").strip().splitlines()
    prod_ver, build_ver, darwin_rel = (pv[0].strip() if pv else ""), (bv[0].strip() if bv else ""), (un[0].strip() if un else "")
    if rc_v != 0 or (prod_ver, build_ver, darwin_rel) != (EXPECTED_PRODUCT_VERSION, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE):
        _fail_gate(ctx, "stage1_version_mismatch", f"Stage 1 OS version mismatch: got {prod_ver!r}/{build_ver!r}/{darwin_rel!r}")
    s1_sha = s1_rep["analysis"]["rgb_sha256"]
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "product_version": prod_ver, "build_version": build_ver, "darwin_release": darwin_rel,
        "non_black_pct": nb_pct, "non_black_ratio": round(nb_pct / 100.0, 4), "rgb_sha256": s1_sha,
        "unique_colors": s1_rep["analysis"]["unique_colors"], "exit_code": 0,
        "cursor_changed_pixels": s1_rep["cursor_diff"]["changed_pixels"], "png": s1_png.name, "report": s1_json.name,
    }, s1_png, s1_sha


def run_stage2_recovery_springboard(ctx: PipelineContext, s1_png: Path, s1_sha: str, cli_count: int) -> tuple[dict[str, Any], Path, str, int, int]:
    ctx.logger.info("[Stage 2] Clicking Language Chooser default row (640, 344) + sending Return...")
    qmp_move_and_click(ctx.qmp_sock, 640, 344, click=True)
    time.sleep(1.5 if ctx.is_tcg else 0.5)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "ret", hold_ms=150, inter_delay_ms=60)
    s2_poll_png, s2_poll_json, s2_ready = ctx.stage_out / "stage2_poll_gop.png", ctx.stage_out / "stage2_poll_gop.json", False
    for sb_poll in range(1, 90):
        ctx.check_alive("stage2_transition_poll")
        time.sleep(1.5 if sb_poll == 1 else ctx.poll_slice_s)
        _, poll_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s2_poll_png)], s2_poll_json, ctx.env, ctx.logger, f"stage2-poll-{sb_poll}", ctx.repo_root)
        an2 = poll_rep.get("analysis", {})
        sha2 = an2.get("rgb_sha256", "")
        if sha2 and sha2 != s1_sha and s2_poll_png.is_file() and an2.get("classification") == "gui_window" and int(an2.get("unique_colors", 0)) >= 1800:
            s2_ready = True
            break
        if sb_poll in (24, 46) and sha2 == s1_sha and an2.get("classification") == "gui_window":
            qmp_move_and_click(ctx.qmp_sock, 640, 344 if sb_poll == 24 else 380, click=True)
            time.sleep(1.4 if ctx.is_tcg else 0.5)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "ret", hold_ms=160, inter_delay_ms=60)
    if not s2_ready:
        _fail_gate(ctx, "stage2_springboard_timeout", f"Stage 2 failed: {SPRINGBOARD_MACHO} did not render in gui/0 Aqua")
    time.sleep(2.4 if ctx.is_tcg else 0.7)
    s2_png, s2_json, s2_rep = capture_gop_cursor_gate(ctx, "stage2_recovery_springboard", "stage2-gate", (480, 320), (600, 380))
    s2_sha = s2_rep["analysis"]["rgb_sha256"]
    fixture_cmd = build_stage2_fixtures_cmd(cli_count, build_terminal_zsh_script_cmd(cli_count))
    batch_cmd = (
        f"{fixture_cmd}; echo '__S2_WS__'; /usr/bin/pgrep -x WindowServer; echo \"S2_WS_RC=$?\"; "
        "echo '__S2_SB__'; /usr/bin/pgrep -f '[R]ecovery Springboard'; echo \"S2_SB_RC=$?\"; "
        "echo '__S2_SCHED__'; /usr/sbin/sysctl kern.rxnu_sched_dump; echo '__S2_END__'"
    )
    _, s2_out = ctx.serial.run_cmd(batch_cmd, "s2_batch_audit", ctx.proc, timeout_s=85.0)
    ws_sec, sb_sec = extract_marked_section(s2_out, "__S2_WS__", "__S2_SB__"), extract_marked_section(s2_out, "__S2_SB__", "__S2_SCHED__")
    check_tahoe_sched_exits(extract_marked_section(s2_out, "__S2_SCHED__", "__S2_END__"), ctx.allowed_sigterm_pids)
    ws_pid, sb_pid = parse_first_pid(ws_sec), parse_first_pid(sb_sec)
    if parse_tag_int(ws_sec, "S2_WS_RC") != 0 or ws_pid is None or parse_tag_int(sb_sec, "S2_SB_RC") != 0 or sb_pid is None:
        _fail_gate(ctx, "stage2_pids", f"Stage 2 missing WindowServer ({ws_pid}) or Recovery Springboard ({sb_pid}) PID")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "windowserver_pid": ws_pid, "springboard_pid": sb_pid,
        "changed_pixels_vs_stage1": int(compare_png_frames(s1_png, s2_png).get("changed_pixels", 0)),
        "non_black_pct": round(float(s2_rep["analysis"]["non_black_pct"]), 4),
        "rgb_sha256": s2_sha, "unique_colors": s2_rep["analysis"]["unique_colors"], "exit_code": 0,
        "cursor_changed_pixels": s2_rep["cursor_diff"]["changed_pixels"], "png": s2_png.name, "report": s2_json.name,
    }, s2_png, s2_sha, ws_pid, sb_pid


def _resolve_pipeline_mode(stages_n: int) -> tuple[str, int]:
    return {
        5: ("phase52_legacy5", 0), 10: ("phase53_tahoe10", 8), 12: ("phase54_tahoe12", 14),
        14: ("phase55_tahoe14", 20), 16: ("phase56_tahoe16", 25), 20: ("phase57_tahoe20", 35),
        22: ("phase58_tahoe22", 42), 24: ("phase58_tahoe24", 42), 26: ("phase59_tahoe26", 48),
        28: ("phase60_tahoe28", 54), 30: ("phase61_tahoe30", 60), 32: ("phase62_tahoe32", 66),
        34: ("phase63_tahoe34", 72), 36: ("phase64_tahoe36", 78), 38: ("phase65_tahoe38", 84),
        40: ("phase66_tahoe40", 90), 42: ("phase67_tahoe42", 96), 44: ("phase68_tahoe44", 102),
        46: ("phase69_tahoe46", 108), 48: ("phase70_tahoe48", 114), 50: ("phase71_tahoe50", 120), 52: ("phase72_tahoe52", 126), 54: ("phase73_tahoe54", 132), 56: ("phase74_tahoe56", 138),
    }.get(stages_n, ("phase74_tahoe56", 138))


def _record_terminal_summary(summary: dict[str, Any], key: str, t_rec: dict[str, Any]) -> None:
    summary["stages"][key] = t_rec
    summary["stage_count"] = len(summary["stages"])
    for k in TERMINAL_SUMMARY_KEYS:
        if k in t_rec:
            summary[k] = t_rec[k]


def _record_stage(summary: dict[str, Any], key: str, rec: dict[str, Any]) -> None:
    summary["stages"][key] = rec
    summary["stage_count"] = len(summary["stages"])
    for meta_k in STAGE_META_KEYS:
        if meta_k in rec:
            summary[meta_k] = rec[meta_k]


def _execute_tahoe_stages(ctx: PipelineContext, stages_n: int, launch_mode: str, summary: dict[str, Any]) -> None:
    _, cli_count = _resolve_pipeline_mode(stages_n)
    s1_rec, cur_png, cur_sha = run_stage1_language_chooser(ctx)
    _record_stage(summary, "stage1_language_chooser", s1_rec)
    if stages_n < 2:
        return
    s2_rec, s2_png, s2_sha, ws_pid, sb_pid = run_stage2_recovery_springboard(ctx, cur_png, cur_sha, cli_count=cli_count)
    _record_stage(summary, "stage2_recovery_springboard", s2_rec)
    cur_png, cur_sha = s2_png, s2_sha

    def finish_terminal(term_key: str, count: int) -> None:
        _record_terminal_summary(summary, term_key, run_stage_terminal(ctx, term_key, ws_pid, sb_pid, cur_png, cur_sha, cli_count=count))

    if stages_n == 5:
        for key, fn in (("stage3_textedit", run_stage_textedit), ("stage4_activity_monitor", run_stage_activity_monitor)):
            rec, cur_png, cur_sha = fn(ctx, key, sb_pid, s2_png, cur_png, cur_sha)
            _record_stage(summary, key, rec)
        return finish_terminal("stage5_terminal", 0)

    if stages_n == 10:
        for key, fn in (
            ("stage3_recovery_log", lambda p, h: run_stage3_tahoe_recovery_log(ctx, sb_pid, p, h)),
            ("stage4_disk_utility", lambda p, h: run_stage4_disk_utility(ctx, sb_pid, s2_png, p, h, launch_mode)),
            ("stage5_web_browser", lambda p, h: run_stage5_web_browser(ctx, sb_pid, s2_png, p, h, launch_mode)),
            ("stage6_startup_disk", lambda p, h: run_stage_startup_disk(ctx, "stage6_startup_disk", sb_pid, s2_png, p, h, launch_mode)),
            ("stage7_startup_security", lambda p, h: run_stage_startup_security(ctx, "stage7_startup_security", sb_pid, s2_png, p, h, launch_mode)),
            ("stage8_textedit", lambda p, h: run_stage_textedit(ctx, "stage8_textedit", sb_pid, s2_png, p, h)),
            ("stage9_activity_monitor", lambda p, h: run_stage_activity_monitor(ctx, "stage9_activity_monitor", sb_pid, s2_png, p, h)),
        ):
            rec, cur_png, cur_sha = fn(cur_png, cur_sha)
            _record_stage(summary, key, rec)
        return finish_terminal("stage10_terminal", 8)

    for idx, key, fn in (
        (3, "stage3_recovery_log", lambda p, h: run_stage3_tahoe_recovery_log(ctx, sb_pid, p, h)),
        (4, "stage4_disk_utility", lambda p, h: run_stage4_disk_utility(ctx, sb_pid, s2_png, p, h, launch_mode)),
        (5, "stage5_web_browser", lambda p, h: run_stage5_web_browser(ctx, sb_pid, s2_png, p, h, launch_mode)),
        (6, "stage6_time_machine", lambda p, h: run_stage6_time_machine(ctx, sb_pid, s2_png, p, h, launch_mode)),
        (7, "stage7_install_tahoe", lambda p, h: run_stage7_install_tahoe(ctx, sb_pid, s2_png, p, h, launch_mode)),
        (8, "stage8_startup_disk", lambda p, h: run_stage_startup_disk(ctx, "stage8_startup_disk", sb_pid, s2_png, p, h, launch_mode)),
        (9, "stage9_startup_security", lambda p, h: run_stage_startup_security(ctx, "stage9_startup_security", sb_pid, s2_png, p, h, launch_mode)),
        (10, "stage10_textedit", lambda p, h: run_stage_textedit(ctx, "stage10_textedit", sb_pid, s2_png, p, h)),
        (11, "stage11_activity_monitor", lambda p, h: run_stage_activity_monitor(ctx, "stage11_activity_monitor", sb_pid, s2_png, p, h)),
    ):
        if stages_n >= idx:
            rec, cur_png, cur_sha = fn(cur_png, cur_sha)
            _record_stage(summary, key, rec)
    if stages_n == 12:
        return finish_terminal("stage12_terminal", 14)

    from macos26_gui_cdis_stages import (
        run_stage20_boot_recovery_assistant, run_stage21_lock_app, run_stage22_findmymac_messenger, run_stage23_eaptlstrust,
    )
    from macos26_gui_p59_stages import run_stage24_webdav_cert_ui, run_stage25_diskimages_ui_agent
    from macos26_gui_p60_stages import run_stage26_wifi_agent, run_stage27_accessibility_visuals_agent
    from macos26_gui_p61_stages import run_stage28_diskimage_mounter, run_stage29_text_input_switcher
    from macos26_gui_p62_stages import run_stage30_font_registry_ui_agent, run_stage31_netauth_agent

    tier_groups = (
        (14, 20, (("stage12_device_recovery", run_stage12_device_recovery), ("stage13_share_disk", run_stage13_share_disk))),
        (16, 25, (("stage14_macos_update_assistant", run_stage14_macos_update_assistant), ("stage15_recovery_diagnose", run_stage15_recovery_diagnose))),
        (20, 35, (
            ("stage16_installation_log", run_stage16_installation_log), ("stage17_boot_picker", run_stage17_boot_picker),
            ("stage18_maceacs", run_stage18_maceacs), ("stage19_key_recovery_assistant", run_stage19_key_recovery_assistant),
        )),
        (22, 42, (("stage20_boot_recovery_assistant", run_stage20_boot_recovery_assistant), ("stage21_lock_app", run_stage21_lock_app))),
        (24, 42, (("stage22_findmymac_messenger", run_stage22_findmymac_messenger), ("stage23_eaptlstrust", run_stage23_eaptlstrust))),
        (26, 48, (("stage24_webdav_cert_ui", run_stage24_webdav_cert_ui), ("stage25_diskimages_ui_agent", run_stage25_diskimages_ui_agent))),
        (28, 54, (("stage26_wifi_agent", run_stage26_wifi_agent), ("stage27_accessibility_visuals_agent", run_stage27_accessibility_visuals_agent))),
        (30, 60, (("stage28_diskimage_mounter", run_stage28_diskimage_mounter), ("stage29_text_input_switcher", run_stage29_text_input_switcher))),
        (32, 66, (("stage30_font_registry_ui_agent", run_stage30_font_registry_ui_agent), ("stage31_netauth_agent", run_stage31_netauth_agent))),
        (34, 72, (("stage32_installer_progress", run_stage32_installer_progress), ("stage33_appsso_agent", run_stage33_appsso_agent))),
        (36, 78, (("stage34_filesystem_ui_agent", run_stage34_filesystem_ui_agent), ("stage35_dwell_control", run_stage35_dwell_control))),
        (38, 84, (("stage36_power_chime", run_stage36_power_chime), ("stage37_loginwindow_lite", run_stage37_loginwindow_lite))),
        (40, 90, (("stage38_keyboard_access_agent", run_stage38_keyboard_access_agent), ("stage39_btm_agent", run_stage39_btm_agent))),
        (42, 96, (("stage40_assistive_control", run_stage40_assistive_control), ("stage41_voiceover", run_stage41_voiceover))),
        (44, 102, (("stage42_japanese_im_romaji", run_stage42_japanese_im_romaji), ("stage43_korean_im", run_stage43_korean_im))),
        (46, 108, (("stage44_scim", run_stage44_scim), ("stage45_tcim", run_stage45_tcim))),
        (48, 114, (("stage46_japanese_im_kana", run_stage46_japanese_im_kana), ("stage47_vietnamese_im", run_stage47_vietnamese_im))),
        (50, 120, (("stage48_check_afp", run_stage48_check_afp), ("stage49_python3_app", run_stage49_python3_app))),
        (52, 126, (("stage50_install_assistant", run_stage50_install_assistant), ("stage51_install_assistant_sb", run_stage51_install_assistant_sb))),
        (54, 132, (("stage52_netauth_sys_agent", run_stage52_netauth_sys_agent), ("stage53_voiceover_main", run_stage53_voiceover_main))),
        (56, 138, (("stage54_kim_extension", run_stage54_kim_extension), ("stage55_vim_extension", run_stage55_vim_extension))),
    )
    for tier_n, tier_clis, group in tier_groups:
        for key, stage_fn in group:
            rec, cur_png, cur_sha = stage_fn(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
            _record_stage(summary, key, rec)
        if stages_n == tier_n:
            return finish_terminal(f"stage{tier_n}_terminal", tier_clis)
    finish_terminal("stage56_terminal", 138)


__all__ = [
    "STAGE_META_KEYS",
    "TERMINAL_SUMMARY_KEYS",
    "_execute_tahoe_stages",
    "_record_stage",
    "_record_terminal_summary",
    "_resolve_pipeline_mode",
    "run_stage1_language_chooser",
    "run_stage2_recovery_springboard",
]
