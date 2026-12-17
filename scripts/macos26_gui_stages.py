#!/usr/bin/env python3
"""Modular Stages 4..10 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Aqua & Profiling Runners.

Provides Tahoe GUI helpers, `check_tahoe_sched_exits`, and Stages 4..10 for `verify_macos26_gui.py`:
  - Stage 4: `Disk Utility.app` + `/usr/sbin/diskutil list` `RC=0` + native `Cmd+Q` (`exit_code=0`)
  - Stage 5: `Web Browser.app` (`com.apple.RecoveryBrowser` + `WebKit` XPC HTML + `Cmd+Q` `0`)
  - Stage 6: `Startup Disk.app` (Apple Menu `(26, 12)` `"sta"` / `gui/0`) + `Cmd+Q` (`exit_code=0`)
  - Stage 7: `Startup Security Utility.app` (`Utilities` `(243, 12)->(243, 40)`) + `Cmd+Q` (`0`)
  - Stage 8: `TextEdit.app` `v1.20` (`rxnu_tahoe_26.txt`) + native `Cmd+Q` (`exit_code=0`)
  - Stage 9: `Activity Monitor.app` `v10.14` + `sysmond` v2 (`5.0s` dwell) + `Cmd+Q` (`exit_code=0`)
  - Stage 10: `Terminal.app` `v2.15` + `/bin/zsh` `5.9` + Loopback HTTP `200 OK` (`nc -l` + `curl`)
    + 8 Darwin 25 Native Profiling CLIs (`vm_stat`, `lsmp`, `vmmap`, `top -l 1`, `otool`, `nm`,
    `dyld_info`, `hyperfine`) + `--device both` dual-head verification.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass  # noqa: E402
from pathlib import Path  # noqa: E402
import plistlib, posixpath, re, shutil, time  # noqa: E401,E402
from typing import Any, Callable  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from recoveryos_gui_actions import (  # noqa: E402
    TERMINAL_TTVIEW_CENTER, compare_png_frames, compute_window_diff_bbox, extract_marked_section,
    parse_first_pid, parse_hid_event_count, parse_sched_exit_code, parse_tag_int,
    qmp_key_event, qmp_move_and_click, qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier,
)
from recoveryos_gui_stages import GateAssertionError, HarnessRuntimeError, PipelineContext, _fail_gate  # noqa: E402,F401
from verify_graphical_recoveryos import CrashWatchdog  # noqa: E402
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402

GUEST_VAR_TMP = posixpath.join("/private/var", "tmp")
GUEST_TEXTEDIT_DOC = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_26.txt")
GUEST_HTTP_RESP = posixpath.join(GUEST_VAR_TMP, "rx26_http.raw")
GUEST_PROFILE_OUT = posixpath.join(GUEST_VAR_TMP, "rx26_cli_profile.txt")
GUEST_PROFILE_SNIPPETS = posixpath.join(GUEST_VAR_TMP, "rx26_cli_snippets.txt")
GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_zsh_proof.txt")
GUEST_PROOF_SCRIPT = posixpath.join(GUEST_VAR_TMP, "rx26_p.zsh")

EXPECTED_PRODUCT_VERSION, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE = "26.7.3", "25G342", "25.6.0"
EXPECTED_ZSH_MAJOR_MINOR = "5.9"
LOOPBACK_HTTP_TOKEN, PROFILING_OK_TOKEN, TAHOE_PROOF_TOKEN = "RXNU_LOOPBACK_HTTP_200_OK", "PROFILING_8_OF_8_OK", "RXNU_TAHOE_AQUA_OK"
EXPECTED_PROOF_PREFIX = f"{EXPECTED_PRODUCT_VERSION}:{EXPECTED_BUILD_VERSION}:{EXPECTED_DARWIN_RELEASE}:zsh-"

# Pixel-verified 1280x800 Tahoe Recovery Springboard (panel bbox 400..879 x 205..650) & 24px Menu Bar
SPRINGBOARD_TITLEBAR_XY, SPRINGBOARD_FOCUS_XY = (520, 214), (640, 214)
SPRINGBOARD_ROW3_WEBBROWSER_XY, SPRINGBOARD_ROW4_DISKUTIL_XY, SPRINGBOARD_CONTINUE_XY = (640, 454), (640, 546), (820, 618)
TAHOE_APPLE_MENU_XY, TAHOE_MENUBAR_UTILITIES_XY = (26, 12), (243, 12)
TAHOE_MENUBAR_STARTUP_SECURITY_XY, TAHOE_MENUBAR_TERMINAL_XY = (243, 40), (243, 60)
TAHOE_MENUBAR_WINDOW_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY = (311, 12), (311, 40)
RECOVERY_LOG_VIEW_XY, RECOVERY_LOG_CLOSE_FALLBACK_XY = (320, 660), (44, 594)

SPRINGBOARD_MACHO = "/System/Installation/CDIS/Recovery Springboard.app/Contents/MacOS/Recovery Springboard"
DISK_UTILITY_MACHO = "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"
WEB_BROWSER_MACHO = "/System/Applications/Web Browser.app/Contents/MacOS/Web Browser"
STARTUP_DISK_MACHO = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk"
STARTUP_SECURITY_MACHO = "/System/Applications/Utilities/Startup Security Utility.app/Contents/MacOS/Startup Security Utility"
TEXTEDIT_MACHO = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"
ACTIVITY_MONITOR_MACHO = "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor"
TERMINAL_MACHO = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
RECOVERY_HTML_URL = "file:///System/Installation/CDIS/Recovery%20Springboard.app/Contents/Resources/en.lproj/RecoveryInformationIntel.html"

PROFILING_CLI_KEYS: tuple[str, ...] = ("vm_stat", "lsmp", "vmmap", "top", "otool", "nm", "dyld_info", "hyperfine")
CRITICAL_TAHOE_COMMS: tuple[str, ...] = (
    "WindowServer", "recoveryosd", "RecoveryOS Agent", "Language Chooser", "Recovery Springboard", "sysmond",
    "Disk Utility", "storagekitd", "Web Browser", "Startup Disk", "Startup Security Utility", "TextEdit", "Activity Monitor", "Terminal",
)
TAHOE_CLEAN_CHILD_PREFIXES: tuple[str, ...] = (
    "com.apple.WebKit", "com.apple.Safari", "com.apple.RecoveryBrowser",
    "com.apple.WebBrowser", "com.apple.appkit.xpc", "com.apple.activitymonitor.helper",
)

@dataclass(frozen=True)
class TahoeStageSpec:
    slug: str
    app_name: str
    pid_key: str
    agent_label: str
    program_args: tuple[str, ...]
    pgrep_expr: str
    min_changed_px: int
    compare_against_s2: bool = False
    ui_kind: str = "bootstrap_only"
    primary_xy: tuple[int, int] = (0, 0)
    secondary_xy: tuple[int, int] = (0, 0)
    ui_label: str = ""
    focus_quit_xy: tuple[int, int] | None = None
    modal_dismiss_keys: tuple[str, ...] = ()
    nudge_hotkey: tuple[str, tuple[str, ...]] | None = None

# Thresholds > 78k px row-selection delta on Recovery Springboard so window settle waits for actual Aqua windows
DISK_UTILITY_STAGE_SPEC = TahoeStageSpec(
    "stage4_disk_utility", "Disk Utility.app", "disk_utility_pid", "org.rxnu.tahoe.diskutility",
    (DISK_UTILITY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Disk Utility"', 130000, False,
    "springboard_row", SPRINGBOARD_ROW4_DISKUTIL_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row4_continue",
)
# Do NOT pass positional URL on argv to Tahoe Web Browser.app (NSDocument initWithContentsOfFile:ofType: traps ud2; HomePage is configured via com.apple.RecoveryBrowser.plist)
WEB_BROWSER_STAGE_SPEC = TahoeStageSpec(
    "stage5_web_browser", "Web Browser.app", "web_browser_pid", "org.rxnu.tahoe.webbrowser",
    (WEB_BROWSER_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Web Browser"', 130000, False,
    "springboard_row", SPRINGBOARD_ROW3_WEBBROWSER_XY, SPRINGBOARD_CONTINUE_XY, "springboard_row3_continue",
)
STARTUP_DISK_STAGE_SPEC = TahoeStageSpec(
    "stage6_startup_disk", "Startup Disk.app", "startup_disk_pid", "org.rxnu.tahoe.startupdisk",
    (STARTUP_DISK_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Startup Disk"', 60000, False,
    "apple_menu", TAHOE_APPLE_MENU_XY, (56, 86), "menubar_apple_startup_disk", focus_quit_xy=(500, 204),
)
STARTUP_SECURITY_STAGE_SPEC = TahoeStageSpec(
    "stage7_startup_security", "Startup Security Utility.app", "startup_security_pid", "org.rxnu.tahoe.startupsecurity",
    (STARTUP_SECURITY_MACHO, "-NSDisabledCharacterPaletteMenuItem", "YES", "-ApplePersistenceIgnoreState", "YES"),
    '/usr/bin/pgrep -f "[C]ontents/MacOS/Startup Security Utility"', 60000, False,
    "utilities_menu", TAHOE_MENUBAR_UTILITIES_XY, TAHOE_MENUBAR_STARTUP_SECURITY_XY,
    "menubar_utilities_startup_security", modal_dismiss_keys=("ret", "spc"),
)

def sh_quote_lines(lines: tuple[str, ...] | list[str]) -> str:
    return " ".join("'" + ln.replace("'", "'\"'\"'") + "'" for ln in lines)

def _seq_tokens(count: int) -> str:
    return " ".join(str(i) for i in range(1, max(1, count) + 1))

def check_tahoe_sched_exits(sched_text: str, allowed_sigterm_pids: set[int]) -> None:
    CrashWatchdog.check_sched_exits(sched_text, allowed_sigterm_pids=allowed_sigterm_pids)
    for raw_ln in sched_text.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, code_v, comm = int(m.group(1)), int(m.group(2)), m.group(3)
            if code_v in (-15, -9) and (pid_v in allowed_sigterm_pids or comm.startswith(TAHOE_CLEAN_CHILD_PREFIXES)):
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in CRITICAL_TAHOE_COMMS):
                raise GateAssertionError(f"Critical Tahoe GUI process fatal exit: {ln}")

def wait_pid_in_guest(ctx: PipelineContext, pgrep_cmd: str, label: str, polls: int, step_s: float = 0.65) -> int | None:
    cmd = (
        f'(for _i in {_seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); '
        f'if [ -n "$P" ]; then echo "FOUND_PID=$P"; exit 0; fi; /bin/sleep {step_s:.2f}; done; exit 1)'
    )
    rc, out = ctx.serial.run_cmd(cmd, label, ctx.proc, timeout_s=max(25.0, polls * step_s + 15.0))
    return parse_tag_int(out, "FOUND_PID") if rc == 0 else None

def _bootstrap_aqua_and_wait_pid(
    ctx: PipelineContext, slug: str, app_name: str, label: str,
    program_args: tuple[str, ...], pgrep_cmd: str, pre_cmd: str = "",
) -> int:
    plist_path, log_path = posixpath.join(GUEST_VAR_TMP, f"{label}.plist"), posixpath.join(GUEST_VAR_TMP, f"rxnu_{slug}_26.log")
    plist_xml = plistlib.dumps(
        {"Label": label, "LimitLoadToSessionType": "Aqua", "RunAtLoad": True, "ProgramArguments": list(program_args), "StandardOutPath": log_path, "StandardErrorPath": log_path},
        fmt=plistlib.FMT_XML,
    ).decode("utf-8").replace("\t", "  ")
    polls = 40 if ctx.is_tcg else 18
    parts = [
        f"(/bin/launchctl bootout gui/0/{label} >/dev/null 2>&1 || true)", f"/bin/rm -f {plist_path} {log_path}",
        *([pre_cmd] if pre_cmd else []), f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {plist_path}",
        f"/bin/chmod 0644 {plist_path}", f"/bin/launchctl bootstrap gui/0 {plist_path}",
        f'(for _i in {_seq_tokens(polls)}; do P=$({pgrep_cmd} 2>/dev/null | /usr/bin/head -n 1); [ -n "$P" ] && echo "FOUND_PID=$P" && exit 0; /bin/sleep 0.65; done; exit 1)',
    ]
    rc, out = ctx.serial.run_cmd(" && ".join(parts), f"{slug}_bootstrap", ctx.proc, timeout_s=60.0)
    pid = parse_tag_int(out, "FOUND_PID")
    if rc != 0 or pid is None:
        _fail_gate(ctx, f"{slug}_bootstrap", f"{slug} failed to bootstrap {label} for {app_name}:\n{out[-600:]}")
    return pid

def _pick_window_focus_xy(before_png: Path, app_png: Path, fallback: tuple[int, int] = (220, 220)) -> tuple[int, int]:
    if not before_png.is_file() or not app_png.is_file():
        return fallback
    with Image.open(before_png) as im0, Image.open(app_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size == rgb1.size and rgb1.height > 100 and rgb1.width > 100:
            px0, px1 = rgb0.load(), rgb1.load()
            pts = [
                (x, y) for y in range(64, rgb1.height - 36, 4) for x in range(24, rgb1.width - 24, 4)
                if max(abs(a - b) for a, b in zip(px0[x, y], px1[x, y])) >= 16
            ]
            if len(pts) >= 40:
                ys = sorted(p[1] for p in pts)
                body = [p for p in pts if p[1] >= ys[len(ys) // 20] + 40] or pts
                bxs, bys = sorted(p[0] for p in body), sorted(p[1] for p in body)
                mx, my = bxs[len(bxs) // 2], bys[len(bys) // 2]
                bx, by = min(body, key=lambda p: (p[0] - mx) ** 2 + (p[1] - my) ** 2)
                return int(bx), int(by)
    bbox = compute_window_diff_bbox(before_png, app_png)
    if not bbox or (bbox[2] - bbox[0]) < 80 or (bbox[3] - bbox[1]) < 60:
        return fallback
    return int((bbox[0] + bbox[2]) // 2), int(max(bbox[1] + 56, min(bbox[3] - 36, (bbox[1] + bbox[3]) // 2)))

def capture_gop_cursor_gate(
    ctx: PipelineContext, slug: str, tag: str, pre_xy: tuple[int, int], dest_xy: tuple[int, int], extra_args: tuple[str, ...] = (),
) -> tuple[Path, Path, dict[str, Any]]:
    out_png, after_png, out_json = ctx.stage_out / f"{slug}_gop.png", ctx.stage_out / f"{slug}_after_cursor.png", ctx.stage_out / f"{slug}_gop.json"
    qmp_move_and_click(ctx.qmp_sock, pre_xy[0], pre_xy[1], click=False)
    time.sleep(0.65 if ctx.is_tcg else 0.35)
    rc, rep = run_fb_verifier(
        ctx.qmp_sock,
        [
            "--pmemsave-gop", *extra_args, "--cursor-diff", "--cursor-abs-x", str(dest_xy[0]), "--cursor-abs-y", str(dest_xy[1]),
            "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(out_png), "--out-after-png", str(after_png),
        ],
        out_json, ctx.env, ctx.logger, tag, ctx.repo_root,
    )
    if rc != 0 or not rep.get("passed"):
        _fail_gate(ctx, f"{slug}_gop_gate", f"{slug} GOP/cursor gate failed: {rep.get('failures')}")
    return out_png, out_json, rep

def _wait_window_settled(
    ctx: PipelineContext, slug: str, min_changed_px: int, ref_png: Path, base_sha: str, app_pid: int,
    max_polls: int = 84, nudge_hotkey: tuple[str, tuple[str, ...]] | None = None,
) -> tuple[bool, int]:
    poll_png, prev_png, poll_json = ctx.stage_out / f"{slug}_poll_gop.png", ctx.stage_out / f"{slug}_prev_gop.png", ctx.stage_out / f"{slug}_poll.json"
    lead_s, settle_s = (1.8, 1.6) if ctx.is_tcg else (0.6, 0.7)
    seen, settled, settle_polls, delta_px, prev_sha = False, False, 0, 0, ""
    for p_idx in range(1, max_polls + 1):
        ctx.check_alive(f"{slug}_window_poll")
        time.sleep(settle_s if seen else (lead_s if p_idx == 1 else ctx.poll_slice_s))
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"{slug}-poll-{p_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        cur_sha = an.get("rgb_sha256", "")
        if an.get("classification") == "gui_window" and cur_sha and cur_sha != base_sha and poll_png.is_file():
            if seen and cur_sha == prev_sha:
                return True, delta_px
            cur_d = int(compare_png_frames(ref_png, poll_png).get("changed_pixels", 0))
            if cur_d >= min_changed_px:
                delta_px = cur_d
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
        if not seen and p_idx in (14, 30, 48):
            if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{slug}_alive_{p_idx}", ctx.proc, timeout_s=25.0)[0] != 0:
                _fail_gate(ctx, f"{slug}_early_exit", f"{slug} process (pid={app_pid}) exited before rendering window")
            if p_idx == 14 and nudge_hotkey is not None:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, nudge_hotkey[0], modifiers=nudge_hotkey[1], hold_ms=90, inter_delay_ms=80)
    return (seen and settled), delta_px

def _quit_app_and_verify_springboard(
    ctx: PipelineContext, slug: str, app_name: str, app_pid: int, sb_pid: int,
    app_png: Path, app_sha: str, focus_xy: tuple[int, int] = (220, 220),
    modal_dismiss_keys: tuple[str, ...] = (), confirm_enter_on_retry: bool = False,
    agent_label: str | None = None, require_clean_cmd_q: bool = True,
) -> tuple[str, int, Path, str]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    plist_cleanup = (
        f"(/bin/launchctl bootout gui/0/{agent_label} >/dev/null 2>&1 || true); /bin/rm -f {posixpath.join(GUEST_VAR_TMP, agent_label + '.plist')}; "
        if agent_label else ""
    )
    sched_holder: list[str] = []

    def wait_exit_batched(polls: int, step_s: float, tag: str) -> bool:
        cmd = (
            f'(for _i in {_seq_tokens(polls)}; do '
            f'if ! kill -0 {app_pid} 2>/dev/null; then {plist_cleanup}'
            f'kill -0 {sb_pid} 2>/dev/null; echo "SB_RC=$?"; echo "APP_EXIT=1"; '
            f'/usr/sbin/sysctl kern.rxnu_sched_dump; exit 0; fi; '
            f'/bin/sleep {step_s:.2f}; done; echo "APP_EXIT=0")'
        )
        _, out = ctx.serial.run_cmd(cmd, tag, ctx.proc, timeout_s=max(30.0, polls * step_s + 18.0))
        if parse_tag_int(out, "APP_EXIT") == 1:
            sched_holder[:] = [out]
            return True
        return False

    qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.95 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        if modal_dismiss_keys:
            time.sleep(0.75 if ctx.is_tcg else 0.25)
            qmp_send_key_chord(qmp, modal_dismiss_keys[0], hold_ms=85, inter_delay_ms=80)
            time.sleep(0.45 if ctx.is_tcg else 0.15)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    if confirm_enter_on_retry:
        exited = wait_exit_batched(3, 0.75 if ctx.is_tcg else 0.35, f"{slug}_q1a")
        if not exited:
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
            exited = wait_exit_batched(16 if ctx.is_tcg else 10, 0.8 if ctx.is_tcg else 0.4, f"{slug}_q1b")
    else:
        exited = wait_exit_batched(18 if ctx.is_tcg else 10, 0.8 if ctx.is_tcg else 0.4, f"{slug}_q1")
    quit_method = "cmd_q"

    if not exited:
        alt_xy = (max(60, focus_xy[0] - 40), max(80, focus_xy[1] - 24)) if focus_xy != (180, 200) else (320, 260)
        qmp_move_and_click(ctx.qmp_sock, alt_xy[0], alt_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.95 if ctx.is_tcg else 0.35)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            for mk in modal_dismiss_keys:
                qmp_send_key_chord(qmp, mk, hold_ms=85, inter_delay_ms=80)
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=100, inter_delay_ms=80)
            if confirm_enter_on_retry:
                time.sleep(0.7 if ctx.is_tcg else 0.25)
                qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
        if wait_exit_batched(16 if ctx.is_tcg else 10, 0.8 if ctx.is_tcg else 0.4, f"{slug}_q2"):
            exited, quit_method = True, "cmd_q_retry"

    if not exited and not require_clean_cmd_q:
        ctx.allowed_sigterm_pids.add(app_pid)
        ctx.serial.run_cmd(f"{plist_cleanup}kill -TERM {app_pid} 2>/dev/null || true", f"{slug}_sigterm", ctx.proc, timeout_s=25.0)
        if wait_exit_batched(14 if ctx.is_tcg else 8, 0.8 if ctx.is_tcg else 0.4, f"{slug}_q3"):
            exited, quit_method = True, "bootout_sigterm_fallback"
    if not exited:
        _fail_gate(ctx, f"{slug}_exit_timeout", f"{app_name} (pid={app_pid}) did not exit cleanly via Cmd+Q")

    sched_out = sched_holder[0]
    check_tahoe_sched_exits(sched_out, ctx.allowed_sigterm_pids)
    exit_code = parse_sched_exit_code(sched_out, app_pid)
    if quit_method != "bootout_sigterm_fallback" and exit_code is not None and exit_code != 0:
        _fail_gate(ctx, f"{slug}_exit_code", f"{app_name} exited with non-zero code={exit_code} after {quit_method}")
    if parse_tag_int(sched_out, "SB_RC") != 0:
        _fail_gate(ctx, f"{slug}_sb_dead", f"Recovery Springboard (pid={sb_pid}) died after quitting {app_name}")

    post_png, post_json, post_sha = ctx.stage_out / f"{slug}_restored_gop.png", ctx.stage_out / f"{slug}_restored.json", app_sha
    for r_idx in range(1, 36):
        ctx.check_alive(f"{slug}_restore_poll")
        time.sleep((1.4 if r_idx == 1 else ctx.poll_slice_s) if ctx.is_tcg else (0.5 if r_idx == 1 else 1.1))
        _, r_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(post_png)], post_json, ctx.env, ctx.logger, f"{slug}-restore-{r_idx}", ctx.repo_root)
        an_r = r_rep.get("analysis", {})
        cur_sha = an_r.get("rgb_sha256", "")
        if an_r.get("classification") == "gui_window" and cur_sha and cur_sha != app_sha and post_png.is_file():
            if int(an_r.get("unique_colors", 0)) >= 1400 and int(compare_png_frames(app_png, post_png).get("changed_pixels", 0)) >= 8000:
                post_sha = cur_sha
                break
    return quit_method, (exit_code if exit_code is not None else 0), (post_png if post_png.is_file() else app_png), post_sha

def _launch_tahoe_stage_app(
    ctx: PipelineContext, spec: TahoeStageSpec, launch_mode: str, pre_cmd: str = "",
) -> tuple[int, str, bool]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_XY
    (px1, py1), (px2, py2) = spec.primary_xy, spec.secondary_xy
    if spec.ui_kind != "bootstrap_only" and launch_mode in ("auto", "springboard-ui"):
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.65 if ctx.is_tcg else 0.25)
        if spec.ui_kind == "springboard_row":
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.95 if ctx.is_tcg else 0.35)
            qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        elif spec.ui_kind == "apple_menu":
            # Safety invariant: never click y < 78 inside Apple Menu; type-select "sta" + Return.
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.9 if ctx.is_tcg else 0.35)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                for ch in ("s", "t", "a"):
                    qmp_send_key_chord(qmp, ch, hold_ms=45, inter_delay_ms=75)
                time.sleep(0.2 if ctx.is_tcg else 0.1)
                qmp_send_key_chord(qmp, "ret", hold_ms=80, inter_delay_ms=80)
        elif spec.ui_kind == "utilities_menu":
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.5 if ctx.is_tcg else 0.5)
            qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (ui_pid := wait_pid_in_guest(ctx, spec.pgrep_expr, f"{spec.slug}_ui_pid", 16 if ctx.is_tcg else 6)) is not None:
            return ui_pid, spec.ui_label, False
        if launch_mode == "springboard-ui":
            _fail_gate(ctx, f"{spec.slug}_ui_timeout", f"{spec.slug} failed to start {spec.app_name} via Springboard UI")
    pid = _bootstrap_aqua_and_wait_pid(ctx, spec.slug, spec.app_name, spec.agent_label, spec.program_args, spec.pgrep_expr, pre_cmd=pre_cmd)
    return pid, f"launchctl_bootstrap_gui0:{spec.agent_label}", True

def run_tahoe_utility_stage(
    ctx: PipelineContext, spec: TahoeStageSpec, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str,
    launch_mode: str = "auto", pre_cmd: str = "", mid_hook: Callable[[int], dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], Path, str]:
    ctx.logger.info(f"[{spec.slug}] Launching {spec.app_name} (mode={launch_mode})...")
    app_pid, launch_method, used_agent = _launch_tahoe_stage_app(ctx, spec, launch_mode, pre_cmd=pre_cmd)
    ref_png = s2_png if spec.compare_against_s2 else base_png
    if not _wait_window_settled(ctx, spec.slug, spec.min_changed_px, ref_png, base_sha, app_pid, nudge_hotkey=spec.nudge_hotkey)[0]:
        _fail_gate(ctx, f"{spec.slug}_render", f"{spec.slug} failed: {spec.app_name} never settled with changed_pixels >= {spec.min_changed_px}")

    if mid_hook is not None:
        extra_fields = mid_hook(app_pid)
    else:
        if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{spec.slug}_alive", ctx.proc, timeout_s=25.0)[0] != 0:
            _fail_gate(ctx, f"{spec.slug}_dead", f"{spec.slug} failed: {spec.app_name} (pid={app_pid}) exited before GOP gate")
        extra_fields = {}

    st_png, st_json, st_rep = capture_gop_cursor_gate(ctx, spec.slug, f"{spec.slug}-gate", (500, 320), (680, 420))
    s2_delta = int(compare_png_frames(s2_png, st_png).get("changed_pixels", 0))
    prev_delta = int(compare_png_frames(base_png, st_png).get("changed_pixels", 0))
    eff_delta = s2_delta if spec.compare_against_s2 else max(prev_delta, s2_delta)
    if eff_delta < spec.min_changed_px:
        _fail_gate(ctx, f"{spec.slug}_diff", f"{spec.slug} {spec.app_name} changed_pixels={eff_delta} < {spec.min_changed_px}")
    st_sha = st_rep["analysis"]["rgb_sha256"]
    focus_xy = spec.focus_quit_xy or _pick_window_focus_xy(ref_png, st_png)
    quit_method, exit_code, post_png, post_sha = _quit_app_and_verify_springboard(
        ctx, spec.slug, spec.app_name, app_pid, sb_pid, st_png, st_sha, focus_xy=focus_xy,
        modal_dismiss_keys=spec.modal_dismiss_keys, agent_label=spec.agent_label if used_agent else None,
        require_clean_cmd_q=True,
    )
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        spec.pid_key: app_pid, "springboard_pid": sb_pid,
        "launch_agent_label": spec.agent_label if used_agent else None,
        "launch_method": launch_method, **extra_fields,
        "changed_pixels_vs_stage2": s2_delta, "changed_pixels_vs_prev_stage": prev_delta,
        "non_black_pct": round(float(st_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": st_rep["analysis"]["unique_colors"],
        "quit_method": quit_method, "exit_code": exit_code, "rgb_sha256": st_sha,
        "cursor_changed_pixels": st_rep["cursor_diff"]["changed_pixels"], "png": st_png.name, "report": st_json.name,
    }, post_png, post_sha

def run_stage4_disk_utility(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def du_hook(du_pid: int) -> dict[str, Any]:
        cmd = f'echo "__AL__"; kill -0 {du_pid} 2>/dev/null; echo "AL_RC=$?"; echo "__SK__"; (/usr/bin/pgrep -x storagekitd || true); echo "__DU__"; /usr/sbin/diskutil list 2>&1; echo "DU_RC=$?"; echo "__END__"'
        _, out = ctx.serial.run_cmd(cmd, "s4_diskutil_batch", ctx.proc, timeout_s=75.0)
        al_s, sk_s, du_s = extract_marked_section(out, "__AL__", "__SK__"), extract_marked_section(out, "__SK__", "__DU__"), extract_marked_section(out, "__DU__", "__END__")
        if parse_tag_int(al_s, "AL_RC") != 0:
            _fail_gate(ctx, "stage4_du_dead", f"Disk Utility.app (pid={du_pid}) exited before GOP gate")
        du_rc = parse_tag_int(du_s, "DU_RC")
        if du_rc != 0 or "disk0" not in du_s or not any(tok in du_s for tok in ("Apple_APFS", "Apple_HFS", "GUID_partition_scheme")):
            _fail_gate(ctx, "stage4_diskutil_list", f"/usr/sbin/diskutil list failed (rc={du_rc}):\n{du_s[-700:]}")
        du_clean = "\n".join(ln for ln in du_s.strip().splitlines() if not ln.strip().startswith("DU_RC=")).strip()
        return {"storagekitd_pid": parse_first_pid(sk_s), "diskutil_list_rc": 0, "diskutil_list_output": du_clean}

    return run_tahoe_utility_stage(ctx, DISK_UTILITY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=du_hook)

def run_stage5_web_browser(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def wb_hook(wb_pid: int) -> dict[str, Any]:
        cmd = (
            f'echo "__AL__"; kill -0 {wb_pid} 2>/dev/null; echo "AL_RC=$?"; '
            'for _i in 1 2 3 4; do /usr/bin/pgrep -f "com.apple.WebKit" >/dev/null 2>&1 && break; /bin/sleep 0.6; done; '
            'echo "__SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "s5_webkit_batch", ctx.proc, timeout_s=90.0)
        if parse_tag_int(extract_marked_section(out, "__AL__", "__SC__"), "AL_RC") != 0:
            _fail_gate(ctx, "stage5_wb_dead", f"Web Browser.app (pid={wb_pid}) exited before GOP gate")
        sched_s = extract_marked_section(out, "__SC__", "__END__")
        wk_pids: set[int] = set()
        for raw_ln in sched_s.splitlines():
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
        return {"webkit_pids": sorted(wk_pids), "bundle_id": "com.apple.RecoveryBrowser", "local_html_url": RECOVERY_HTML_URL}

    return run_tahoe_utility_stage(ctx, WEB_BROWSER_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=wb_hook)

def run_stage6_startup_disk(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    def sd_hook(sd_pid: int) -> dict[str, Any]:
        cmd = f'for _i in 1 2 3 4 5; do /usr/bin/pgrep -x bless >/dev/null 2>&1 || break; /bin/sleep 0.5; done; kill -0 {sd_pid} 2>/dev/null; echo "SD_RC=$?"'
        _, out = ctx.serial.run_cmd(cmd, "s6_bless_settle", ctx.proc, timeout_s=35.0)
        if parse_tag_int(out, "SD_RC") != 0:
            _fail_gate(ctx, "stage6_sd_dead", f"Startup Disk.app (pid={sd_pid}) exited before GOP gate")
        return {}

    return run_tahoe_utility_stage(ctx, STARTUP_DISK_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode, mid_hook=sd_hook)

def run_stage7_startup_security(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto") -> tuple[dict[str, Any], Path, str]:
    return run_tahoe_utility_stage(ctx, STARTUP_SECURITY_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha, launch_mode=launch_mode)

def run_stage_textedit(ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str) -> tuple[dict[str, Any], Path, str]:
    spec = TahoeStageSpec(
        slug, "TextEdit.app", "textedit_pid", "org.rxnu.tahoe.textedit",
        (TEXTEDIT_MACHO, "-ApplePersistenceIgnoreState", "YES", "-NSShowAppCentricOpenPanelInsteadOfUntitledFile", "NO", "-RichText", "NO", GUEST_TEXTEDIT_DOC),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/TextEdit"', 12000, compare_against_s2=(slug == "stage3_textedit"),
    )
    return run_tahoe_utility_stage(ctx, spec, sb_pid, s2_png, base_png, base_sha, mid_hook=lambda _p: {"document_path": GUEST_TEXTEDIT_DOC})

def run_stage_activity_monitor(ctx: PipelineContext, slug: str, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str) -> tuple[dict[str, Any], Path, str]:
    def dwell_hook(am_pid: int) -> dict[str, Any]:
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
        if ctx.serial.run_cmd(f"kill -0 {am_pid} 2>/dev/null && kill -0 {sysmond_pid} 2>/dev/null", f"{slug}_post_dwell", ctx.proc, timeout_s=25.0)[0] != 0:
            _fail_gate(ctx, f"{slug}_post_dwell_dead", f"Activity Monitor ({am_pid}) or sysmond ({sysmond_pid}) died during 5.0s dwell")
        return {"sysmond_pid": sysmond_pid, "dwell_sec": round(time.monotonic() - dwell_t0, 2)}

    spec = TahoeStageSpec(
        slug, "Activity Monitor.app", "activity_monitor_pid", "org.rxnu.tahoe.activitymonitor",
        (ACTIVITY_MONITOR_MACHO, "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Activity Monitor"', 16000, nudge_hotkey=("1", ("meta_l",)),
    )
    return run_tahoe_utility_stage(ctx, spec, sb_pid, s2_png, base_png, base_sha, mid_hook=dwell_hook)

def _parse_terminal_proof(output: str, full_profiling: bool) -> tuple[str, str] | None:
    req_suffix = f":{LOOPBACK_HTTP_TOKEN}:{PROFILING_OK_TOKEN}:{TAHOE_PROOF_TOKEN}" if full_profiling else f":{TAHOE_PROOF_TOKEN}"
    for raw_ln in output.splitlines():
        ln = raw_ln.strip()
        if ln.startswith(EXPECTED_PROOF_PREFIX) and ln.endswith(req_suffix):
            zsh_ver = ln[len(EXPECTED_PROOF_PREFIX) : -len(req_suffix)]
            if zsh_ver.startswith(EXPECTED_ZSH_MAJOR_MINOR):
                return ln, zsh_ver
    return None

def run_stage_terminal(
    ctx: PipelineContext, slug: str, ws_pid: int, sb_pid: int, base_png: Path, base_sha: str, full_profiling: bool,
) -> dict[str, Any]:
    term_label = "org.rxnu.tahoe.terminal"
    _, hid_pre = ctx.serial.run_cmd(f"/bin/rm -f {GUEST_PROOF_PATH} {GUEST_PROOF_PATH}.tmp && /usr/sbin/sysctl kern.hid_input_summary", f"{slug}_prep", ctx.proc, timeout_s=25.0)
    hid_before = parse_hid_event_count(hid_pre)
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    pg_term = '/usr/bin/pgrep -f "[C]ontents/MacOS/Terminal"'
    term_pid, launch_method, used_agent = None, "", False

    qmp_move_and_click(ctx.qmp_sock, SPRINGBOARD_FOCUS_XY[0], SPRINGBOARD_FOCUS_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.95 if ctx.is_tcg else 0.4)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_key_event(qmp, "shift", False)
        qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
    if (term_pid := wait_pid_in_guest(ctx, pg_term, f"{slug}_hk_pid", 12 if ctx.is_tcg else 5)) is not None:
        launch_method = "springboard_hotkey_cmd_shift_t"
    else:
        qmp_move_and_click(ctx.qmp_sock, TAHOE_MENUBAR_UTILITIES_XY[0], TAHOE_MENUBAR_UTILITIES_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.5 if ctx.is_tcg else 0.5)
        qmp_move_and_click(ctx.qmp_sock, TAHOE_MENUBAR_TERMINAL_XY[0], TAHOE_MENUBAR_TERMINAL_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (term_pid := wait_pid_in_guest(ctx, pg_term, f"{slug}_mb_pid", 12 if ctx.is_tcg else 5)) is not None:
            launch_method = "menubar_utilities_terminal"
        else:
            term_pid = _bootstrap_aqua_and_wait_pid(ctx, slug, "Terminal.app", term_label, (TERMINAL_MACHO, "-StartupAction", "1", "-ApplePersistenceIgnoreState", "YES"), pg_term)
            used_agent, launch_method = True, f"launchctl_bootstrap_gui0_cmd_n:{term_label}"

    pre_png, pre_json = ctx.stage_out / f"{slug}_pre_input_gop.png", ctx.stage_out / f"{slug}_pre_input.json"
    win_ok, pty_ok, delta_px = False, False, 0
    pty_cmd = f"([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ] || [ -e /dev/ttys002 ]) && /usr/bin/pgrep -P {term_pid}"
    for t_poll in range(1, 72):
        ctx.check_alive(f"{slug}_term_poll")
        time.sleep((1.6 if win_ok else ctx.poll_slice_s) if ctx.is_tcg else 0.8)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(pre_png)], pre_json, ctx.env, ctx.logger, f"{slug}-poll-{t_poll}", ctx.repo_root)
        an = rep.get("analysis", {})
        if an.get("classification") == "gui_window" and an.get("rgb_sha256", "") not in ("", base_sha) and pre_png.is_file():
            cur_d = int(compare_png_frames(base_png, pre_png).get("changed_pixels", 0))
            if cur_d >= 12000:
                win_ok, delta_px = True, cur_d
        if not pty_ok and (win_ok or t_poll >= 3) and ctx.serial.run_cmd(pty_cmd, f"{slug}_pty_{t_poll}", ctx.proc, timeout_s=25.0)[0] == 0:
            pty_ok = True
        if win_ok and pty_ok:
            break
        if not pty_ok and t_poll in (10, 18):
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_key_event(qmp, "meta_l", False)
                qmp_send_key_chord(qmp, "n", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
    if not (win_ok and pty_ok):
        _fail_gate(ctx, f"{slug}_term_ready", f"Terminal.app ready gate failed (win_ok={win_ok}, pty_ok={pty_ok}, delta={delta_px})")

    time.sleep(1.5 if ctx.is_tcg else 0.7)
    tcx, tcy = _pick_window_focus_xy(base_png, pre_png, fallback=TERMINAL_TTVIEW_CENTER)
    typed_cmd = f"/bin/zsh {GUEST_PROOF_SCRIPT}\r"
    qmp_move_and_click(ctx.qmp_sock, tcx, tcy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.4 if ctx.is_tcg else 0.5)
    with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
        sent_ev = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=ctx.key_delay_ms)
        time.sleep(0.6 if ctx.is_tcg else 0.25)
        sent_ev += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 55 if ctx.is_tcg else 25))

    verified_line, zsh_version, cli_results, cli_snippets = "", "", {}, ""
    poll_cmd = (
        f'(for _i in 1 2 3 4 5; do if [ -s {GUEST_PROOF_PATH} ]; then echo "__PF__"; /bin/cat {GUEST_PROOF_PATH}; '
        f'echo "__CLI__"; (/bin/cat {GUEST_PROFILE_OUT} 2>/dev/null || true); '
        f'echo "__SNIP__"; (/bin/cat {GUEST_PROFILE_SNIPPETS} 2>/dev/null || true); echo "__END__"; exit 0; fi; /bin/sleep 0.9; done; exit 1)'
    )
    for p_idx in range(1, 24):
        ctx.check_alive(f"{slug}_proof_poll")
        rc_pf, out_pf = ctx.serial.run_cmd(poll_cmd, f"{slug}_proof_{p_idx}", ctx.proc, timeout_s=35.0)
        if rc_pf == 0:
            pf_sec = extract_marked_section(out_pf, "__PF__", "__CLI__")
            for kv_ln in extract_marked_section(out_pf, "__CLI__", "__SNIP__").splitlines():
                if "=" in kv_ln:
                    k, v = kv_ln.strip().split("=", 1)
                    if k in PROFILING_CLI_KEYS and v.lstrip("-").isdigit():
                        cli_results[k] = int(v)
            cli_snippets = extract_marked_section(out_pf, "__SNIP__", "__END__").strip()
            if (parsed := _parse_terminal_proof(pf_sec, full_profiling)) is not None:
                verified_line, zsh_version = parsed
                break
            _fail_gate(ctx, f"{slug}_proof_content", f"{slug} proof file written with unexpected content: {pf_sec.strip()!r} cli={cli_results}\n{cli_snippets[-1200:]}")
        if p_idx == 8:
            if ctx.serial.run_cmd('/usr/bin/pgrep -f "[r]x26_p.zsh"', f"{slug}_script_alive", ctx.proc, timeout_s=20.0)[0] != 0:
                qmp_move_and_click(ctx.qmp_sock, max(60, tcx - 48), max(84, tcy - 24), click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(1.4 if ctx.is_tcg else 0.5)
                with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
                    sent_ev += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 70 if ctx.is_tcg else 25))
    if not verified_line:
        _fail_gate(ctx, f"{slug}_proof_timeout", f"{slug} failed: {GUEST_PROOF_PATH} missing valid Darwin 25 zsh/HTTP/profiling sentinel")
    if full_profiling and any(cli_results.get(k) != 0 for k in PROFILING_CLI_KEYS):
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
    quit_method, exit_code, _, _ = _quit_app_and_verify_springboard(
        ctx, gate_slug, "Terminal.app", term_pid, sb_pid, st_png, st_sha, focus_xy=(tcx, tcy),
        confirm_enter_on_retry=True, agent_label=term_label if used_agent else None, require_clean_cmd_q=False,
    )
    _, hid_out = ctx.serial.run_cmd(f"kill -0 {ws_pid} 2>/dev/null && kill -0 {sb_pid} 2>/dev/null && /usr/sbin/sysctl kern.hid_input_summary", f"{slug}_hid_post", ctx.proc, timeout_s=30.0)
    rec: dict[str, Any] = {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "terminal_pid": term_pid, "springboard_pid": sb_pid, "windowserver_pid": ws_pid,
        "launch_method": launch_method, "zsh_version": zsh_version,
        "changed_pixels_vs_prev_stage": delta_px,
        "non_black_pct": round(float(st_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": st_rep["analysis"]["unique_colors"],
        "sent_ev_key_transitions": sent_ev, "hid_events_delta": parse_hid_event_count(hid_out) - hid_before,
        "proof_verified": verified_line, "quit_method": quit_method, "exit_code": exit_code,
        "rgb_sha256": st_sha, "png": st_png.name, "virtio_gpu_png": "virtio_gpu.png",
        "report": st_json.name, "dual_head_report": both_json.name,
    }
    if full_profiling:
        rec["loopback_http_verified"], rec["loopback_http_token"] = True, LOOPBACK_HTTP_TOKEN
        rec["profiling_cli_results"], rec["profiling_cli_snippets"] = cli_results, cli_snippets
    return rec
