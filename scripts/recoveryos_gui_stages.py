#!/usr/bin/env python3
"""Modular macOS 15.2 Sequoia Graphical RecoveryOS Stage Runners & Springboard UI Specs.

Provides QMP input/framebuffer helpers, in-process `verify_qemu_framebuffer` execution,
batched serial mid-stage audits, best-effort timeout failure diagnostics
(`dump_guest_diagnostics_on_failure`), and disassembly-verified 1280x800 Recovery Springboard
& Menu Bar coordinates for all 6 official RecoveryOS utilities (`Disk Utility.app` v22.7,
`Safari.app` v18.2, `Time Machine System Restore.app`, `Install macOS Sequoia.app`,
`Startup Disk.app`, `Startup Security Utility.app`) plus `Terminal.app` v2.14.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import io
import json
from pathlib import Path
import posixpath
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Callable

from PIL import Image
from verify_qemu_framebuffer import QmpSession, compute_cursor_frame_diff, main as _fb_verifier_main

SCREEN_W, SCREEN_H, TABLET_ABS_MAX = 1280, 800, 32767
GUEST_VAR_TMP_ROOT = posixpath.join("/private", "tmp")
GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "aqua_term_proof.txt")
GUEST_TERM_LOG_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_term.log")

# Disassembly & NIB pixel-verified 1:1 GOP (1280x800) coordinates for Recovery Springboard.app
SPRINGBOARD_TITLEBAR_FOCUS_CENTER = (520, 118)
SPRINGBOARD_ROW1_TIME_MACHINE_CENTER = (640, 175)
SPRINGBOARD_ROW2_INSTALL_MACOS_CENTER = (640, 267)
SPRINGBOARD_ROW3_SAFARI_CENTER = (640, 359)
SPRINGBOARD_ROW4_DISK_UTILITY_CENTER = (640, 451)
SPRINGBOARD_CONTINUE_BUTTON_CENTER = (825, 522)
MENUBAR_APPLE_CENTER = (18, 12)
MENUBAR_APPLE_STARTUP_DISK_CENTER = (56, 86)
MENUBAR_UTILITIES_CENTER = (244, 12)
MENUBAR_UTILITIES_STARTUP_SECURITY_CENTER = (244, 40)
MENUBAR_UTILITIES_TERMINAL_CENTER = (244, 56)
TERMINAL_TTVIEW_CENTER = (638, 330)

DISK_UTILITY_MACHO_PATH = "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"
SAFARI_MACHO_PATH = "/Applications/Safari.app/Contents/MacOS/Safari"
TIME_MACHINE_MACHO_PATH = "/System/Installation/CDIS/Time Machine System Restore.app/Contents/MacOS/Time Machine System Restore"
INSTALL_MACOS_MACHO_PATH = "/Install macOS Sequoia.app/Contents/MacOS/InstallAssistant"
STARTUP_DISK_MACHO_PATH = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk"
STARTUP_SECURITY_MACHO_PATH = "/System/Applications/Utilities/Startup Security Utility.app/Contents/MacOS/Startup Security Utility"
TERMINAL_MACHO_PATH = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
SAFARI_RECOVERY_HTML_URL = "file:///System/Installation/CDIS/Recovery%20Springboard.app/Contents/Resources/en.lproj/RecoveryInformationIntel.html"

ASCII_TO_QCODE: dict[str, tuple[bool, str]] = {
    " ": (False, "spc"), "\r": (False, "ret"), "\n": (False, "ret"),
    "\t": (False, "tab"), "\b": (False, "backspace"), "\x1b": (False, "esc"),
}
for _pair, _qname in (
    ("1!", "1"), ("2@", "2"), ("3#", "3"), ("4$", "4"), ("5%", "5"), ("6^", "6"), ("7&", "7"),
    ("8*", "8"), ("9(", "9"), ("0)", "0"), ("-_", "minus"), ("=+", "equal"),
    ("[{", "bracket_left"), ("]}", "bracket_right"), ("\\|", "backslash"), (";:", "semicolon"),
    ("'\"", "apostrophe"), ("`~", "grave_accent"), (",<", "comma"), (".>", "dot"), ("/?", "slash"),
):
    ASCII_TO_QCODE[_pair[0]], ASCII_TO_QCODE[_pair[1]] = (False, _qname), (True, _qname)
for _c in "abcdefghijklmnopqrstuvwxyz":
    ASCII_TO_QCODE[_c], ASCII_TO_QCODE[_c.upper()] = (False, _c), (True, _c)


class HarnessRuntimeError(RuntimeError):
    """Raised on missing prerequisites, build errors, socket failures, or QEMU timeouts."""


class GateAssertionError(RuntimeError):
    """Raised when a graphical, crash-watchdog, sysmond, utility app, or Terminal gate fails."""


@dataclass
class PipelineContext:
    qmp_sock: Path
    serial: Any
    proc: subprocess.Popen[str]
    watchdog: Any
    logger: Any
    stage_out: Path
    env: dict[str, str]
    repo_root: Path
    is_tcg: bool
    poll_slice_s: float
    cursor_settle_ms: int
    key_delay_ms: int
    boot_t0: float
    check_alive: Callable[[str], float]
    allowed_sigterm_pids: set[int]
    artifact_dir: Path | None = None

    @property
    def serial_sock(self) -> Any:
        return getattr(self.serial, "sock", None)


def dump_guest_diagnostics_on_failure(ctx: Any, label: str, timeout_s: float = 8.0) -> None:
    """Best-effort `<= 8.0s` `kern.rxnu_sched_dump` + `/bin/ps auxww` snapshot before `GateAssertionError`."""
    try:
        deadline = time.monotonic() + min(max(0.25, float(timeout_s)), 8.0)
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(label)).strip("_") or "stage"
        serial_obj = getattr(ctx, "serial", None)
        sock = getattr(ctx, "serial_sock", None) or getattr(serial_obj, "sock", None)
        proc, out_text = getattr(ctx, "proc", None), ""
        diag_cmd = f'/usr/sbin/sysctl kern.rxnu_sched_dump; /bin/ps auxww; /bin/cat {GUEST_VAR_TMP_ROOT}/rxnu_*.log 2>/dev/null || true; echo "__DIAG""_DONE__"\n'.encode("utf-8")
        if sock is not None and (proc is None or proc.poll() is None):
            prev_to = sock.gettimeout()
            try:
                sock.settimeout(min(1.0, max(0.15, deadline - time.monotonic())))
                if callable(getattr(serial_obj, "size", None)) and callable(getattr(serial_obj, "text", None)):
                    start_off = int(serial_obj.size())
                    sock.sendall(diag_cmd)
                    while (rem := deadline - time.monotonic()) > 0:
                        out_text = str(serial_obj.text(start_off))
                        if "__DIAG_DONE__" in out_text or (proc is not None and proc.poll() is not None):
                            break
                        time.sleep(min(0.15, rem))
                    out_text = str(serial_obj.text(start_off))
                else:
                    sock.sendall(diag_cmd)
                    chunks: list[bytes] = []
                    while (rem := deadline - time.monotonic()) > 0:
                        sock.settimeout(min(0.4, rem))
                        try:
                            chunk = sock.recv(4096)
                        except (socket.timeout, TimeoutError):
                            if chunks and b"__DIAG_DONE__" in b"".join(chunks):
                                break
                            continue
                        if not chunk:
                            break
                        chunks.append(chunk)
                        if b"__DIAG_DONE__" in b"".join(chunks):
                            break
                    out_text = b"".join(chunks).decode("utf-8", errors="replace")
            finally:
                with contextlib.suppress(Exception):
                    sock.settimeout(prev_to)
        body = out_text if out_text.strip() else "<no sched_dump/ps output captured within 8.0s diagnostic timeout>\n"
        seen_dirs: set[Path] = set()
        for raw_dir in (getattr(ctx, "stage_out", None), getattr(ctx, "artifact_dir", None)):
            if raw_dir is not None and (resolved_dir := Path(raw_dir).resolve()) not in seen_dirs:
                seen_dirs.add(resolved_dir)
                resolved_dir.mkdir(parents=True, exist_ok=True)
                (resolved_dir / f"failure_ps_{safe_label}.txt").write_text(body, encoding="utf-8")
        if (logger := getattr(ctx, "logger", None)) is not None:
            logger.info(f"[DIAG-ON-FAILURE:{safe_label}] sched_dump+ps ({len(out_text)} chars):\n{body.rstrip()}")
    except Exception as diag_exc:
        with contextlib.suppress(Exception):
            if (logger := getattr(ctx, "logger", None)) is not None:
                logger.info(f"[DIAG-ON-FAILURE:{label}] best-effort ps dump skipped: {diag_exc}")


@dataclass(frozen=True)
class SpringboardUtilitySpec:
    slug: str
    summary_key: str
    display_name: str
    proc_exact: str
    macho_path: str
    bsexec_args: str
    pid_field_name: str
    ui_kind: str
    primary_click_xy: tuple[int, int]
    secondary_click_xy: tuple[int, int]
    ui_launch_label: str
    tab_steps_from_row1: int
    min_changed_pixels: int
    cursor_start_xy: tuple[int, int]
    cursor_target_xy: tuple[int, int]
    focus_quit_xy: tuple[int, int] = (640, 360)
    modal_dismiss_keys: tuple[str, ...] = ()


DISK_UTILITY_SPEC = SpringboardUtilitySpec(
    slug="disk_utility", summary_key="stage_disk_utility", display_name="Disk Utility.app",
    proc_exact="Disk Utility", macho_path=DISK_UTILITY_MACHO_PATH,
    bsexec_args="-NSDisabledCharacterPaletteMenuItem YES -AppleKeyboardUIMode 2 -ApplePersistenceIgnoreState YES",
    pid_field_name="disk_utility_pid", ui_kind="springboard_row",
    primary_click_xy=SPRINGBOARD_ROW4_DISK_UTILITY_CENTER, secondary_click_xy=SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    ui_launch_label="springboard_row4_continue", tab_steps_from_row1=3, min_changed_pixels=25000,
    cursor_start_xy=(500, 330), cursor_target_xy=(680, 420),
)

SAFARI_SPEC = SpringboardUtilitySpec(
    slug="safari", summary_key="stage_safari", display_name="Safari.app",
    proc_exact="Safari", macho_path=SAFARI_MACHO_PATH,
    bsexec_args=f"-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES '{SAFARI_RECOVERY_HTML_URL}'",
    pid_field_name="safari_pid", ui_kind="springboard_row",
    primary_click_xy=SPRINGBOARD_ROW3_SAFARI_CENTER, secondary_click_xy=SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    ui_launch_label="springboard_row3_continue", tab_steps_from_row1=2, min_changed_pixels=22000,
    cursor_start_xy=(510, 320), cursor_target_xy=(690, 420),
)

TIME_MACHINE_SPEC = SpringboardUtilitySpec(
    slug="time_machine", summary_key="stage_time_machine", display_name="Time Machine System Restore.app",
    proc_exact="Time Machine System Restore", macho_path=TIME_MACHINE_MACHO_PATH,
    bsexec_args="-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    pid_field_name="time_machine_pid", ui_kind="springboard_row",
    primary_click_xy=SPRINGBOARD_ROW1_TIME_MACHINE_CENTER, secondary_click_xy=SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    ui_launch_label="springboard_row1_continue", tab_steps_from_row1=0, min_changed_pixels=18000,
    cursor_start_xy=(510, 330), cursor_target_xy=(690, 420),
)

INSTALL_MACOS_SPEC = SpringboardUtilitySpec(
    slug="install_macos", summary_key="stage_install_macos", display_name="Install macOS Sequoia.app",
    proc_exact="InstallAssistant", macho_path=INSTALL_MACOS_MACHO_PATH,
    bsexec_args="-RunInOSIEnv -NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    pid_field_name="install_macos_pid", ui_kind="springboard_row",
    primary_click_xy=SPRINGBOARD_ROW2_INSTALL_MACOS_CENTER, secondary_click_xy=SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    ui_launch_label="springboard_row2_continue", tab_steps_from_row1=1, min_changed_pixels=30000,
    cursor_start_xy=(510, 330), cursor_target_xy=(690, 420), modal_dismiss_keys=("ret", "spc"),
)

STARTUP_DISK_SPEC = SpringboardUtilitySpec(
    slug="startup_disk", summary_key="stage_startup_disk", display_name="Startup Disk.app",
    proc_exact="Startup Disk", macho_path=STARTUP_DISK_MACHO_PATH,
    bsexec_args="-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    pid_field_name="startup_disk_pid", ui_kind="apple_menu",
    primary_click_xy=MENUBAR_APPLE_CENTER, secondary_click_xy=MENUBAR_APPLE_STARTUP_DISK_CENTER,
    ui_launch_label="menubar_apple_startup_disk", tab_steps_from_row1=-1, min_changed_pixels=16000,
    cursor_start_xy=(510, 330), cursor_target_xy=(690, 420),
)

STARTUP_SECURITY_SPEC = SpringboardUtilitySpec(
    slug="startup_security", summary_key="stage_startup_security", display_name="Startup Security Utility.app",
    proc_exact="Startup Security Utility", macho_path=STARTUP_SECURITY_MACHO_PATH,
    bsexec_args="-NSDisabledCharacterPaletteMenuItem YES -ApplePersistenceIgnoreState YES",
    pid_field_name="startup_security_pid", ui_kind="utilities_menu",
    primary_click_xy=MENUBAR_UTILITIES_CENTER, secondary_click_xy=MENUBAR_UTILITIES_STARTUP_SECURITY_CENTER,
    ui_launch_label="menubar_utilities_startup_security", tab_steps_from_row1=-1, min_changed_pixels=12000,
    cursor_start_xy=(510, 330), cursor_target_xy=(690, 420), modal_dismiss_keys=("ret", "spc"),
)

ALL_RECOVERY_UTILITY_SPECS: tuple[SpringboardUtilitySpec, ...] = (
    DISK_UTILITY_SPEC, SAFARI_SPEC, TIME_MACHINE_SPEC,
    INSTALL_MACOS_SPEC, STARTUP_DISK_SPEC, STARTUP_SECURITY_SPEC,
)

STAGE4_APP_SPECS: dict[str, SpringboardUtilitySpec] = {
    "safari": SAFARI_SPEC, "time-machine": TIME_MACHINE_SPEC, "time_machine": TIME_MACHINE_SPEC,
    "install-macos": INSTALL_MACOS_SPEC, "install_macos": INSTALL_MACOS_SPEC,
    "startup-disk": STARTUP_DISK_SPEC, "startup_disk": STARTUP_DISK_SPEC,
    "startup-security": STARTUP_SECURITY_SPEC, "startup_security": STARTUP_SECURITY_SPEC,
}

UTILITY_SPECS_BY_KEY: dict[str, SpringboardUtilitySpec] = {
    "disk-utility": DISK_UTILITY_SPEC, "disk_utility": DISK_UTILITY_SPEC, **STAGE4_APP_SPECS,
}


def _bracketed_pgrep_cmd(spec: SpringboardUtilitySpec) -> str:
    """Single-spawn MAXCOMLEN-safe `pgrep -f` pattern avoiding self-match on `sh -c`."""
    app_tail = "/".join(spec.macho_path.rsplit("/", 3)[-3:])
    return f'/usr/bin/pgrep -f "[{app_tail[0]}]{app_tail[1:]}"'


def qmp_key_event(qmp: QmpSession, qcode: str, down: bool) -> None:
    qmp.execute("input-send-event", {"events": [{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}]})


def qmp_send_key_chord(
    qmp: QmpSession, base_qcode: str, modifiers: tuple[str, ...] = (),
    mod_lead_ms: int = 20, hold_ms: int = 35, inter_delay_ms: int = 40,
) -> None:
    pressed: list[str] = []
    try:
        for mod in modifiers:
            qmp_key_event(qmp, mod, True)
            pressed.append(mod)
            time.sleep(mod_lead_ms / 1000.0)
        qmp_key_event(qmp, base_qcode, True)
        time.sleep(hold_ms / 1000.0)
        qmp_key_event(qmp, base_qcode, False)
        if pressed:
            time.sleep(mod_lead_ms / 1000.0)
    finally:
        for mod in reversed(pressed):
            with contextlib.suppress(Exception):
                qmp_key_event(qmp, mod, False)
    time.sleep(max(0, inter_delay_ms) / 1000.0)


def qmp_send_ascii_string(qmp: QmpSession, text: str, inter_delay_ms: int = 45, hold_ms: int = 30) -> int:
    normalized = text.replace("\r\n", "\r")
    for ch in normalized:
        if ch not in ASCII_TO_QCODE:
            raise ValueError(f"Unsupported non-US-ASCII character {ch!r} (ord={ord(ch)})")
    ev_transitions = 0
    for ch in normalized:
        needs_shift, qcode = ASCII_TO_QCODE[ch]
        qmp_send_key_chord(qmp, qcode, ("shift",) if needs_shift else (), hold_ms=hold_ms, inter_delay_ms=inter_delay_ms)
        ev_transitions += 4 if needs_shift else 2
    return ev_transitions


def qmp_move_and_click(
    qmp_sock: Path, px_x: int, px_y: int, click: bool = False, clicks: int = 1,
    move_lead_s: float = 0.15, hold_s: float = 0.09,
) -> None:
    sx = int(round(max(0, min(SCREEN_W - 1, px_x)) * TABLET_ABS_MAX / (SCREEN_W - 1)))
    sy = int(round(max(0, min(SCREEN_H - 1, px_y)) * TABLET_ABS_MAX / (SCREEN_H - 1)))
    with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
        qmp.execute("input-send-event", {"events": [{"type": "abs", "data": {"axis": "x", "value": sx}}, {"type": "abs", "data": {"axis": "y", "value": sy}}]})
        if click:
            time.sleep(max(0.05, move_lead_s))
            for idx in range(max(1, clicks)):
                if idx > 0:
                    time.sleep(0.08)
                qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
                time.sleep(max(0.04, hold_s))
                qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})


def run_fb_verifier(
    qmp_sock: Path, extra_args: list[str], json_out: Path, env: dict[str, str], logger: Any, label: str, repo_root: Path,
) -> tuple[int, dict[str, Any]]:
    fb_argv = [*(() if "--input-image" in extra_args else ("--qmp", str(qmp_sock))), *extra_args, "--json-out", str(json_out)]
    buf_out, buf_err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc = int(_fb_verifier_main(fb_argv))
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    except Exception:
        cmd = [sys.executable, "-B", str(repo_root / "scripts/verify_qemu_framebuffer.py"), *fb_argv]
        rc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=60).returncode
    data: dict[str, Any] = {}
    if json_out.is_file():
        with contextlib.suppress(json.JSONDecodeError):
            data = json.loads(json_out.read_text(encoding="utf-8"))
    an, cd = data.get("analysis", {}), data.get("cursor_diff", {})
    logger.info(
        f"FB [{label}] rc={rc} passed={data.get('passed')} class={an.get('classification')} "
        f"colors={an.get('unique_colors')} menubar_edges={an.get('menubar_region', {}).get('edge_pixels')} cursor_moved={cd.get('cursor_moved_ok')}"
    )
    return rc, data


def compare_png_frames(before_png: Path, after_png: Path) -> dict[str, Any]:
    with Image.open(before_png) as im_a, Image.open(after_png) as im_b:
        rgb_a, rgb_b = im_a.convert("RGB"), im_b.convert("RGB")
        rgb_a.load()
        rgb_b.load()
    return compute_cursor_frame_diff(rgb_a, rgb_b)


def find_window_click_target(png_path: Path, default: tuple[int, int] = TERMINAL_TTVIEW_CENTER) -> tuple[int, int]:
    with Image.open(png_path) as im:
        rgb = im.convert("RGB")
        max_bg = max(sum(rgb.getpixel(pt)) for pt in ((12, SCREEN_H - 12), (640, SCREEN_H - 40), (960, 400), (SCREEN_W - 40, 200)))
        pts = [(x, y) for y in range(48, SCREEN_H - 20, 6) for x in range(20, SCREEN_W - 20, 6) if sum(rgb.getpixel((x, y))) >= max_bg + 12]
    if len(pts) >= 120:
        xs, ys = sorted(p[0] for p in pts), sorted(p[1] for p in pts)
        return xs[len(xs) // 2], ys[len(ys) // 2]
    return default


def parse_first_pid(output: str) -> int | None:
    return next((int(s) for ln in output.splitlines() if (s := ln.strip()).isdigit() and int(s) > 1), None)


def parse_all_pids(output: str) -> list[int]:
    return sorted({int(s) for ln in output.splitlines() if (s := ln.strip()).isdigit() and int(s) > 1})


def parse_hid_event_count(output: str) -> int:
    m = re.search(r"kern\.hid_input_summary:.*\bevents=(\d+)", output)
    return int(m.group(1)) if m else 0


def parse_sched_exit_code(sched_text: str, pid: int) -> int | None:
    pat = re.compile(rf"^EXIT\s+pid={pid}\b.*\bcode=(-?\d+)\b")
    code: int | None = None
    for raw_ln in sched_text.splitlines():
        if m := pat.match(raw_ln.strip()):
            code = int(m.group(1))
    return code


def extract_marked_section(text: str, start_tag: str, end_tag: str | None = None) -> str:
    m_start = re.search(rf"(?m)^\s*{re.escape(start_tag)}\r?$", text)
    if not m_start:
        return ""
    tail = text[m_start.end() :]
    if end_tag and (m_end := re.search(rf"(?m)^\s*{re.escape(end_tag)}\r?$", tail)):
        return tail[: m_end.start()]
    return tail


def parse_tag_int(text: str, key: str) -> int | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}=(-?\d+)\r?$", text) or re.search(rf"{re.escape(key)}=(-?\d+)", text)
    return int(m.group(1)) if m else None


def _run_mid_stage_utility_check(
    ctx: PipelineContext, spec: SpringboardUtilitySpec, diag_prefix: str, app_pid: int | None = None,
) -> dict[str, Any]:
    pg_expr = _bracketed_pgrep_cmd(spec)
    if spec.slug == "disk_utility":
        cmd = (
            f'echo "__U_ALIVE__"; {pg_expr}; echo "U_ALIVE_RC=$?"; '
            'echo "__U_SK__"; (/usr/bin/pgrep -x storagekitd || true); '
            'echo "__U_DU__"; /usr/sbin/diskutil list 2>&1; echo "U_DU_RC=$?"; echo "__U_END__"'
        )
        _, out = ctx.serial.run_cmd(cmd, "du_mid_batch", ctx.proc, timeout_s=80.0)
        alive_sec, sk_sec = extract_marked_section(out, "__U_ALIVE__", "__U_SK__"), extract_marked_section(out, "__U_SK__", "__U_DU__")
        du_sec = extract_marked_section(out, "__U_DU__", "__U_END__")
        if parse_tag_int(alive_sec, "U_ALIVE_RC") != 0 or parse_first_pid(alive_sec) is None:
            dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_mid_alive")
            raise GateAssertionError("Stage Disk Utility failed: Disk Utility.app exited before GOP gate")
        du_rc = parse_tag_int(du_sec, "U_DU_RC")
        if du_rc != 0 or "disk0" not in du_sec or "Apple_HFS" not in du_sec:
            dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_diskutil")
            raise GateAssertionError(f"Stage Disk Utility /usr/sbin/diskutil list failed (rc={du_rc}):\n{du_sec[-800:]}")
        return {"storagekitd_pid": parse_first_pid(sk_sec), "diskutil_list_rc": 0}

    if spec.slug in ("safari", "install_macos"):
        alive_probe = f"kill -0 {app_pid} 2>/dev/null" if app_pid is not None else pg_expr
        cmd = f'echo "__U_ALIVE__"; {alive_probe}; echo "U_ALIVE_RC=$?"; echo "__U_SCHED__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__U_END__"'
        _, out = ctx.serial.run_cmd(cmd, f"{spec.slug}_mid_batch", ctx.proc, timeout_s=180.0 if spec.slug == "safari" else 120.0)
        alive_sec = extract_marked_section(out, "__U_ALIVE__", "__U_SCHED__")
        sched_sec = extract_marked_section(out, "__U_SCHED__", "__U_END__")
        wk_roles: dict[str, list[int]] = {"WebContent": [], "Networking": [], "SandboxBroker": []}
        helper_set: set[int] = set()
        main_in_sched, in_exited = False, False
        main_tok = "/Safari.app/Contents/MacOS/Safari" if spec.slug == "safari" else "InstallAssistant"
        for raw_ln in sched_sec.splitlines():
            ln_s = raw_ln.strip()
            if ln_s.startswith("=== LAST_EXITED"):
                in_exited = True
                continue
            if in_exited:
                if spec.slug == "install_macos" and ("osinstallersetupd" in ln_s or "OSInstallerSetup" in ln_s) and (m_ex := re.match(r"^EXIT\s+pid=(\d+)\b", ln_s)):
                    helper_set.add(int(m_ex.group(1)))
                continue
            cols = ln_s.split()
            pid_v = (int(cols[0]) if cols[0].isdigit() else (int(cols[1]) if cols[1].isdigit() else None)) if len(cols) >= 5 else None
            if pid_v is None or pid_v <= 1:
                continue
            if (app_pid is not None and pid_v == app_pid) or main_tok in ln_s:
                main_in_sched = True
            if spec.slug == "safari":
                for role, marker in (("WebContent", "com.apple.WebKit.WebContent"), ("Networking", "com.apple.WebKit.Networking"), ("SandboxBroker", "com.apple.Safari.SandboxBroker")):
                    if marker in ln_s:
                        wk_roles[role].append(pid_v)
                        helper_set.add(pid_v)
                if "com.apple.WebKit." in ln_s:
                    helper_set.add(pid_v)
            elif "osinstallersetupd" in ln_s or "OSInstallerSetup" in ln_s:
                helper_set.add(pid_v)
        if parse_tag_int(alive_sec, "U_ALIVE_RC") != 0 and not main_in_sched:
            dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_mid_alive")
            raise GateAssertionError(f"Stage {spec.display_name} failed: process exited unexpectedly before GOP gate")
        helper_pids = sorted(helper_set)
        ctx.allowed_sigterm_pids.update(helper_pids)
        if spec.slug == "safari":
            ctx.logger.info(f"[Stage Safari] Alive check OK; spawned WebKit/SandboxBroker XPC PIDs={helper_pids}")
            return {"webkit_pids": helper_pids, "webkit_processes": {k: sorted(set(v)) for k, v in wk_roles.items() if v}, "start_page_url": SAFARI_RECOVERY_HTML_URL}
        ctx.logger.info(f"[Stage Install macOS] Alive check OK; OSInstallerSetup helper PIDs={helper_pids}")
        return {"osinstallersetup_pids": helper_pids}

    alive_probe = f"kill -0 {app_pid} 2>/dev/null" if app_pid is not None else pg_expr
    _, out = ctx.serial.run_cmd(f'echo "__U_ALIVE__"; {alive_probe}; echo "U_ALIVE_RC=$?"; echo "__U_END__"', f"{spec.slug}_mid_batch", ctx.proc, timeout_s=35.0)
    if parse_tag_int(extract_marked_section(out, "__U_ALIVE__", "__U_END__"), "U_ALIVE_RC") != 0:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_mid_alive")
        raise GateAssertionError(f"Stage {spec.display_name} failed: process exited unexpectedly before GOP gate")
    return {}


def _check_springboard_row_highlight(png_path: Path, row_y: int) -> tuple[bool, tuple[int, int, int]]:
    if not png_path.is_file():
        return False, (0, 0, 0)
    with Image.open(png_path) as im:
        px = im.convert("RGB").getpixel((425, max(0, min(SCREEN_H - 1, row_y))))[:3]
    return max(px) >= 52, (int(px[0]), int(px[1]), int(px[2]))


def run_springboard_utility_cycle(
    ctx: PipelineContext, spec: SpringboardUtilitySpec, stage_label: str, launch_mode: str,
    sb_pid: int, baseline_png: Path, baseline_sha: str, stage2_png: Path,
) -> tuple[dict[str, Any], Path, str]:
    stage_num_m = re.search(r"Stage\s+(\d+)", stage_label)
    diag_prefix = f"stage{stage_num_m.group(1)}_{spec.slug}" if stage_num_m else f"stage_{spec.slug}"
    ui1_budget_s, retry_budget_s, bsexec_budget_s = (16.0, 22.0, 36.0) if ctx.is_tcg else (5.0, 7.0, 10.0)
    click_lead_s, click_hold_s = (0.30, 0.12) if ctx.is_tcg else (0.15, 0.09)
    settle_slice_s = 3.0 if ctx.is_tcg else 1.0
    guest_log = posixpath.join(GUEST_VAR_TMP_ROOT, f"rxnu_{spec.slug}.log")
    pg_cmd = _bracketed_pgrep_cmd(spec)

    def poll_pid(wait_budget_s: float, prefix: str) -> int | None:
        t_end, attempt = time.monotonic() + wait_budget_s, 0
        while time.monotonic() < t_end:
            ctx.check_alive(f"{spec.slug}_poll_pid")
            time.sleep((2.0 if attempt == 0 else 3.5) if ctx.is_tcg else (0.6 if attempt == 0 else 1.0))
            attempt += 1
            rc_q, out_q = ctx.serial.run_cmd(pg_cmd, f"{prefix}_{attempt}", ctx.proc, timeout_s=25.0)
            if rc_q == 0 and (found := parse_first_pid(out_q)) is not None:
                return found
        return None

    app_pid, launch_used = None, ""
    win_base_png, win_base_sha = baseline_png, baseline_sha
    (px1, py1), (px2, py2) = spec.primary_click_xy, spec.secondary_click_xy
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_FOCUS_CENTER
    if launch_mode in ("auto", "springboard-ui") and app_pid is None:
        if spec.ui_kind == "springboard_row":
            row_sel_png = ctx.stage_out / f"stage_{spec.slug}_rowsel_gop.png"
            row_sel_json = ctx.stage_out / f"stage_{spec.slug}_rowsel.json"
            ctx.logger.info(f"[{stage_label}] Single-click UI row select {spec.display_name} at ({px1}, {py1})...")
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.8 if ctx.is_tcg else 0.55)
            _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(row_sel_png)], row_sel_json, ctx.env, ctx.logger, f"stage-{spec.slug}-rowsel-1", ctx.repo_root)
            row_ok, row_rgb = _check_springboard_row_highlight(row_sel_png, py1)
            if not row_ok:
                ctx.logger.info(f"[{stage_label}] Row (425, {py1}) rgb={row_rgb} (< 52); retrying 2nd click ({px1}, {py1})...")
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(2.0 if ctx.is_tcg else 0.60)
                _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(row_sel_png)], row_sel_json, ctx.env, ctx.logger, f"stage-{spec.slug}-rowsel-2", ctx.repo_root)
                row_ok, row_rgb = _check_springboard_row_highlight(row_sel_png, py1)
            if row_sel_png.is_file():
                win_base_png, win_base_sha = row_sel_png, rs_rep.get("analysis", {}).get("rgb_sha256", "") or win_base_sha
            ctx.logger.info(f"[{stage_label}] Row highlight check at (425, {py1}): highlighted={row_ok} rgb={row_rgb}")
            if row_ok:
                ctx.logger.info(f"[{stage_label}] Row highlighted; clicking paced Continue ({px2}, {py2})...")
                qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                if (app_pid := poll_pid(ui1_budget_s, f"{spec.slug}_ui1")) is not None:
                    launch_used = spec.ui_launch_label
            if row_ok and app_pid is None:
                ctx.logger.info(f"[{stage_label}] Fast Continue retry ({px2}, {py2}) + Space / double-click ({px1}, {py1})...")
                qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.4 if ctx.is_tcg else 0.15)
                with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, clicks=2, move_lead_s=click_lead_s, hold_s=click_hold_s)
                if (app_pid := poll_pid(retry_budget_s, f"{spec.slug}_dbl")) is not None:
                    launch_used = f"springboard_{spec.slug}_double_click"
                elif spec.tab_steps_from_row1 >= 0:
                    r1_x, r1_y = SPRINGBOARD_ROW1_TIME_MACHINE_CENTER
                    ctx.logger.info(f"[{stage_label}] Retrying UI launch via Row 1 ({r1_x}, {r1_y}) + Tabx{spec.tab_steps_from_row1}...")
                    qmp_move_and_click(ctx.qmp_sock, r1_x, r1_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                    time.sleep(1.4 if ctx.is_tcg else 0.4)
                    with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                        for _ in range(spec.tab_steps_from_row1):
                            qmp_send_key_chord(qmp, "tab", hold_ms=70, inter_delay_ms=130 if ctx.is_tcg else 45)
                    time.sleep(1.2 if ctx.is_tcg else 0.4)
                    _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(row_sel_png)], row_sel_json, ctx.env, ctx.logger, f"stage-{spec.slug}-rowsel-tab", ctx.repo_root)
                    if row_sel_png.is_file():
                        win_base_png, win_base_sha = row_sel_png, rs_rep.get("analysis", {}).get("rgb_sha256", "") or win_base_sha
                    if _check_springboard_row_highlight(row_sel_png, py1)[0]:
                        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                            qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
                        if (app_pid := poll_pid(retry_budget_s, f"{spec.slug}_tab")) is not None:
                            launch_used = f"springboard_tab{spec.tab_steps_from_row1}_space"
            elif not row_ok:
                ctx.logger.info(f"[{stage_label}] Row (425, {py1}) not highlighted; falling back to bsexec {sb_pid}")
        elif spec.ui_kind == "apple_menu":
            # Safety invariant: NEVER click y < 78 inside Apple Menu (Restart y~40, Shut Down y~58);
            # select "Startup Disk..." strictly via NSMenu type-select ("s","t","a" + Return) or Up-arrow wrap.
            ctx.logger.info(f"[{stage_label}] Focusing Springboard ({tf_x}, {tf_y}) -> Apple Menu ({px1}, {py1}) + type-select 'sta' + Return...")
            qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.8 if ctx.is_tcg else 0.3)
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.0 if ctx.is_tcg else 0.35)
            with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                for k_ch in ("s", "t", "a"):
                    qmp_send_key_chord(qmp, k_ch, hold_ms=45, inter_delay_ms=80)
                time.sleep(0.25 if ctx.is_tcg else 0.10)
                qmp_send_key_chord(qmp, "ret", hold_ms=80, inter_delay_ms=80)
            if (app_pid := poll_pid(ui1_budget_s, f"{spec.slug}_ui1")) is not None:
                launch_used = spec.ui_launch_label
            else:
                ctx.logger.info(f"[{stage_label}] Retrying Apple Menu ({px1}, {py1}) via Up-arrow wrap + Return...")
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(0.8 if ctx.is_tcg else 0.3)
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(1.0 if ctx.is_tcg else 0.35)
                with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "up", hold_ms=60, inter_delay_ms=120 if ctx.is_tcg else 60)
                    qmp_send_key_chord(qmp, "ret", hold_ms=80, inter_delay_ms=80)
                if (app_pid := poll_pid(retry_budget_s, f"{spec.slug}_apple2")) is not None:
                    launch_used = f"{spec.ui_launch_label}_up_arrow"
        else:
            ctx.logger.info(f"[{stage_label}] Focusing Springboard ({tf_x}, {tf_y}) -> Menu ({px1}, {py1}) -> ({px2}, {py2})...")
            qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.0 if ctx.is_tcg else 0.3)
            qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(2.0 if ctx.is_tcg else 0.55)
            qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            if (app_pid := poll_pid(ui1_budget_s, f"{spec.slug}_ui1")) is not None:
                launch_used = spec.ui_launch_label
            else:
                ctx.logger.info(f"[{stage_label}] Retrying Menu Bar Utilities click ({px1}, {py1}) -> ({px2}, {py2})...")
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(1.0 if ctx.is_tcg else 0.3)
                qmp_move_and_click(ctx.qmp_sock, px1, py1, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                time.sleep(2.2 if ctx.is_tcg else 0.6)
                qmp_move_and_click(ctx.qmp_sock, px2, py2, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
                if (app_pid := poll_pid(retry_budget_s, f"{spec.slug}_menu2")) is not None:
                    launch_used = f"{spec.ui_launch_label}_retry"
    if launch_mode in ("auto", "aqua-exec") and app_pid is None:
        ctx.logger.info(f"[{stage_label}] Launching {spec.display_name} inside Aqua bootstrap (bsexec {sb_pid})...")
        ctx.serial.run_cmd(f"/bin/launchctl bsexec {sb_pid} '{spec.macho_path}' {spec.bsexec_args} </dev/null >{guest_log} 2>&1 &", f"{spec.slug}_bsexec", ctx.proc, timeout_s=25.0)
        if (app_pid := poll_pid(bsexec_budget_s, f"{spec.slug}_bs")) is not None:
            launch_used = f"launchctl_bsexec_{sb_pid}"
    if app_pid is None:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_start_timeout")
        raise GateAssertionError(f"{stage_label} failed: {spec.display_name} did not start (mode={launch_mode})")

    poll_png, prev_png = ctx.stage_out / f"stage_{spec.slug}_poll_gop.png", ctx.stage_out / f"stage_{spec.slug}_prev_gop.png"
    poll_json = ctx.stage_out / f"stage_{spec.slug}_poll.json"
    win_seen, win_settled, settle_polls, base_delta, prev_sha = False, False, 0, 0, ""
    for u_poll in range(1, 56):
        ctx.check_alive(f"{spec.slug}_window_poll")
        time.sleep(settle_slice_s if win_seen else ctx.poll_slice_s)
        _, u_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"stage-{spec.slug}-poll-{u_poll}", ctx.repo_root)
        an_u = u_rep.get("analysis", {})
        cur_sha = an_u.get("rgb_sha256", "")
        if an_u.get("classification") == "gui_window" and cur_sha and cur_sha != win_base_sha and poll_png.is_file():
            cur_delta = base_delta if (win_seen and cur_sha == prev_sha) else int(compare_png_frames(win_base_png, poll_png).get("changed_pixels", 0))
            if cur_delta >= spec.min_changed_pixels:
                base_delta = cur_delta
                if not win_seen:
                    win_seen, prev_sha = True, cur_sha
                    shutil.copy2(poll_png, prev_png)
                    ctx.logger.info(f"[{stage_label}] {spec.display_name} rendered (delta={cur_delta} px); waiting frame settle...")
                    continue
                settle_polls += 1
                if cur_sha == prev_sha:
                    inter_delta = 0
                else:
                    inter_delta = int(compare_png_frames(prev_png, poll_png).get("changed_pixels", 0)) if prev_png.is_file() else 0
                    prev_sha = cur_sha
                    shutil.copy2(poll_png, prev_png)
                ctx.logger.info(f"[{stage_label}] Settle poll {settle_polls}: inter_frame_changed={inter_delta} px")
                if inter_delta <= 180 or settle_polls >= 3:
                    win_settled = True
                    break
        if not win_seen and u_poll in (6, 14, 24) and (ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{spec.slug}_alive_{u_poll}", ctx.proc, timeout_s=25.0)[0] != 0):
            if launch_mode == "auto" and not launch_used.startswith("launchctl_bsexec_"):
                ctx.logger.info(f"[{stage_label}] {spec.display_name} exited before rendering via UI; falling back to bsexec {sb_pid}...")
                ctx.serial.run_cmd(f"/bin/launchctl bsexec {sb_pid} '{spec.macho_path}' {spec.bsexec_args} </dev/null >{guest_log} 2>&1 &", f"{spec.slug}_bsexec_fb", ctx.proc, timeout_s=25.0)
                if (fb_pid := poll_pid(bsexec_budget_s, f"{spec.slug}_bsfb")) is not None:
                    app_pid, launch_used = fb_pid, f"launchctl_bsexec_{sb_pid}"
                    continue
            dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_early_exit")
            raise GateAssertionError(f"{stage_label} failed: {spec.display_name} exited before rendering window")
    if not win_seen or not win_settled:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_settle_timeout")
        raise GateAssertionError(f"{stage_label} failed: {spec.display_name} window never settled (seen={win_seen}, delta={base_delta})")

    hook_meta = _run_mid_stage_utility_check(ctx, spec, diag_prefix, app_pid=app_pid)
    gate_png, after_png = ctx.stage_out / f"stage_{spec.slug}_gop.png", ctx.stage_out / f"stage_{spec.slug}_after_cursor.png"
    gate_json = ctx.stage_out / f"stage_{spec.slug}.json"
    (cs_x, cs_y), (ct_x, ct_y) = spec.cursor_start_xy, spec.cursor_target_xy
    qmp_move_and_click(ctx.qmp_sock, cs_x, cs_y, click=False)
    time.sleep(1.5 if ctx.is_tcg else 0.6)
    u_gate_args = ["--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", str(ct_x), "--cursor-abs-y", str(ct_y), "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move", "--out-png", str(gate_png), "--out-after-png", str(after_png)]
    u_rc, u_gate_rep = run_fb_verifier(ctx.qmp_sock, u_gate_args, gate_json, ctx.env, ctx.logger, f"stage-{spec.slug}-gate", ctx.repo_root)
    if u_rc != 0 or not u_gate_rep.get("passed"):
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_gop_gate")
        raise GateAssertionError(f"{stage_label} GOP framebuffer/cursor gate failed: {u_gate_rep.get('failures')}")
    app_sha = u_gate_rep["analysis"]["rgb_sha256"]
    base_delta = int(compare_png_frames(win_base_png, gate_png).get("changed_pixels", 0))
    s2_delta = int(compare_png_frames(stage2_png, gate_png).get("changed_pixels", 0))
    if app_sha == win_base_sha or base_delta < spec.min_changed_pixels:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_visual_diff")
        raise GateAssertionError(f"{stage_label} frame failed visual diff vs baseline (changed={base_delta} < {spec.min_changed_pixels})")

    fq_x, fq_y = spec.focus_quit_xy
    ctx.logger.info(f"[{stage_label}] Focusing {spec.display_name} ({fq_x}, {fq_y}) + injecting Cmd+Q...")
    qmp_move_and_click(ctx.qmp_sock, fq_x, fq_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.5 if ctx.is_tcg else 0.4)
    with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
        if spec.modal_dismiss_keys:
            time.sleep(1.0 if ctx.is_tcg else 0.35)
            qmp_send_key_chord(qmp, spec.modal_dismiss_keys[0], hold_ms=90, inter_delay_ms=80)
            time.sleep(0.6 if ctx.is_tcg else 0.2)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    def wait_app_exit(wait_budget_s: float, prefix: str) -> bool:
        t_end, idx = time.monotonic() + wait_budget_s, 0
        while time.monotonic() < t_end:
            ctx.check_alive(f"{spec.slug}_wait_exit")
            time.sleep((2.0 if idx == 0 else 3.5) if ctx.is_tcg else (0.5 if idx == 0 else 1.0))
            idx += 1
            if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{prefix}_{idx}", ctx.proc, timeout_s=25.0)[0] != 0:
                return True
        return False

    exited, quit_method = wait_app_exit(24.0 if ctx.is_tcg else 6.0, f"{spec.slug}_q1"), "cmd_q"
    if not exited:
        ctx.logger.info(f"[{stage_label}] {spec.display_name} still running; re-focusing and retrying Cmd+Q...")
        qmp_move_and_click(ctx.qmp_sock, 480, 220, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.5 if ctx.is_tcg else 0.4)
        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            for m_key in spec.modal_dismiss_keys:
                qmp_send_key_chord(qmp, m_key, hold_ms=90, inter_delay_ms=90)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=110, inter_delay_ms=80)
        if wait_app_exit(24.0 if ctx.is_tcg else 6.0, f"{spec.slug}_q2"):
            exited, quit_method = True, "cmd_q_retry"
    if not exited:
        ctx.logger.info(f"[{stage_label}] Sending SIGTERM to pid={app_pid} ('{spec.proc_exact}') fallback...")
        ctx.allowed_sigterm_pids.add(app_pid)
        ctx.serial.run_cmd(f'kill -TERM {app_pid} 2>/dev/null || /usr/bin/pkill -TERM -f "[{spec.proc_exact[0]}]{spec.proc_exact[1:]}" || true', f"{spec.slug}_pkill", ctx.proc, timeout_s=25.0)
        if wait_app_exit(20.0 if ctx.is_tcg else 5.0, f"{spec.slug}_q3"):
            exited, quit_method = True, "pkill_term_fallback"
    if not exited:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_exit_timeout")
        raise GateAssertionError(f"{stage_label} failed: {spec.display_name} (pid={app_pid}) did not exit after Cmd+Q")

    _, out_sched = ctx.serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", f"{spec.slug}_sched_audit", ctx.proc, timeout_s=30.0)
    ctx.watchdog.check_sched_exits(out_sched, allowed_sigterm_pids=ctx.allowed_sigterm_pids)
    exit_code = parse_sched_exit_code(out_sched, app_pid)
    if quit_method != "pkill_term_fallback" and exit_code is not None and exit_code != 0:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_exit_code")
        raise GateAssertionError(f"{stage_label} {spec.display_name} exited with non-zero code={exit_code} after {quit_method}")

    post_png, post_json = ctx.stage_out / f"stage_post_{spec.slug}_springboard_gop.png", ctx.stage_out / f"stage_post_{spec.slug}_springboard.json"
    sb_restored, restore_delta, post_sha = False, 0, ""
    for rs_poll in range(1, 34):
        ctx.check_alive(f"{spec.slug}_restore_springboard_poll")
        time.sleep((2.5 if rs_poll == 1 else ctx.poll_slice_s) if ctx.is_tcg else (0.8 if rs_poll == 1 else ctx.poll_slice_s))
        _, rs_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(post_png)], post_json, ctx.env, ctx.logger, f"stage-{spec.slug}-restore-{rs_poll}", ctx.repo_root)
        an_rs = rs_rep.get("analysis", {})
        rs_sha, rs_colors, rs_mb_edges = an_rs.get("rgb_sha256", ""), int(an_rs.get("unique_colors", 0)), int(an_rs.get("menubar_region", {}).get("edge_pixels", 0))
        if an_rs.get("classification") == "gui_window" and rs_sha and rs_sha != app_sha and post_png.is_file():
            restore_delta = int(compare_png_frames(gate_png, post_png).get("changed_pixels", 0))
            if restore_delta >= min(20000, spec.min_changed_pixels) and (rs_colors >= 1500 or rs_mb_edges >= 80):
                sb_restored, post_sha = True, rs_sha
                break
    if not sb_restored:
        dump_guest_diagnostics_on_failure(ctx, f"{diag_prefix}_restore_timeout")
        raise GateAssertionError(f"{stage_label} handoff failed: Recovery Springboard did not restore after Cmd+Q (delta={restore_delta})")
    return {"passed": True, "app": spec.display_name, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), spec.pid_field_name: app_pid, **hook_meta, "launch_method": launch_used, "quit_method": quit_method, "exit_code": exit_code if exit_code is not None else 0, "changed_pixels_vs_stage2": s2_delta, "changed_pixels_vs_prev_stage": base_delta, "restored_springboard_changed_pixels": restore_delta, "restored_springboard_rgb_sha256": post_sha, "rgb_sha256": app_sha, "unique_colors": u_gate_rep["analysis"]["unique_colors"], "cursor_changed_pixels": u_gate_rep["cursor_diff"]["changed_pixels"], "png": gate_png.name, "report": gate_json.name}, post_png, post_sha


def run_final_stage_terminal_aqua(
    ctx: PipelineContext, stage_label: str, launch_mode: str, proof_token: str,
    ws_pid: int, sb_pid: int, pre_terminal_png: Path, pre_terminal_sha: str,
) -> dict[str, Any]:
    rc_prep, out_prep = ctx.serial.run_cmd(f"/bin/rm -f {GUEST_PROOF_PATH} && /usr/sbin/sysctl kern.hid_input_summary", "s_term_prep", ctx.proc, timeout_s=25.0)
    if rc_prep != 0:
        raise HarnessRuntimeError(f"Failed to clear {stage_label} proof path before Terminal launch")
    hid_events_before = parse_hid_event_count(out_prep)
    click_lead_s, click_hold_s = (0.30, 0.12) if ctx.is_tcg else (0.15, 0.09)
    settle_slice_s = 3.0 if ctx.is_tcg else 1.0
    tf_x, tf_y = SPRINGBOARD_TITLEBAR_FOCUS_CENTER

    def poll_terminal_pid(wait_budget_s: float) -> int | None:
        t_end, attempt = time.monotonic() + wait_budget_s, 0
        while time.monotonic() < t_end:
            ctx.check_alive("stage_term_poll_pid")
            time.sleep((2.0 if attempt == 0 else 3.5) if ctx.is_tcg else (0.6 if attempt == 0 else 1.0))
            attempt += 1
            rc_t, out_t = ctx.serial.run_cmd('/usr/bin/pgrep -f "[C]ontents/MacOS/Terminal"', "s_term_pgrep", ctx.proc, timeout_s=25.0)
            if rc_t == 0 and (t_pid := parse_first_pid(out_t)) is not None:
                return t_pid
        return None

    term_pid, launch_used = None, ""
    if launch_mode in ("auto", "hotkey") and term_pid is None:
        ctx.logger.info(f"[{stage_label}] Focusing Recovery Springboard ({tf_x}, {tf_y}) + injecting Cmd+Shift+T...")
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.6 if ctx.is_tcg else 0.6)
        with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
        if (term_pid := poll_terminal_pid(24.0 if ctx.is_tcg else 8.0)) is not None:
            launch_used = "hotkey_cmd_shift_t"
    if launch_mode in ("auto", "utilities-menu") and term_pid is None:
        mb_ux, mb_uy = MENUBAR_UTILITIES_CENTER
        _, term_my = MENUBAR_UTILITIES_TERMINAL_CENTER
        ctx.logger.info(f"[{stage_label}] Clicking Menu Bar Utilities ({mb_ux}, {mb_uy}) -> Terminal ({mb_ux}, {term_my})...")
        qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.0 if ctx.is_tcg else 0.3)
        qmp_move_and_click(ctx.qmp_sock, mb_ux, mb_uy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(2.2 if ctx.is_tcg else 0.7)
        qmp_move_and_click(ctx.qmp_sock, mb_ux, term_my, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (term_pid := poll_terminal_pid(24.0 if ctx.is_tcg else 8.0)) is not None:
            launch_used = "menubar_utilities_click"
    if launch_mode in ("auto", "aqua-exec") and term_pid is None:
        ctx.logger.info(f"[{stage_label}] Launching Terminal.app inside Aqua bootstrap (bsexec {sb_pid})...")
        ctx.serial.run_cmd(f"/bin/launchctl bsexec {sb_pid} '{TERMINAL_MACHO_PATH}' -StartupAction 1 -ApplePersistenceIgnoreState YES </dev/null >{GUEST_TERM_LOG_PATH} 2>&1 &", "s_term_bsexec", ctx.proc, timeout_s=25.0)
        if (term_pid := poll_terminal_pid(28.0 if ctx.is_tcg else 10.0)) is not None:
            launch_used = f"launchctl_bsexec_{sb_pid}"
    if term_pid is None:
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_start_timeout")
        raise GateAssertionError(f"{stage_label} failed: Terminal.app did not start (mode={launch_mode})")

    s3_pre_png, s3_prev_png = ctx.stage_out / "stage3_terminal_pre_input_gop.png", ctx.stage_out / "stage3_terminal_prev_gop.png"
    s3_pre_json = ctx.stage_out / "stage3_terminal_pre_input.json"
    pty_ready, win_seen, win_settled, settle_polls, pre_to_s3_pixels, prev_sha = False, False, False, 0, 0, ""
    for t_poll in range(1, 56):
        ctx.check_alive("stage_term_pty_and_window_poll")
        time.sleep(settle_slice_s if win_seen else ctx.poll_slice_s)
        _, rep3 = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s3_pre_png)], s3_pre_json, ctx.env, ctx.logger, f"stage3-window-poll-{t_poll}", ctx.repo_root)
        an3 = rep3.get("analysis", {})
        cur_sha = an3.get("rgb_sha256", "")
        if an3.get("classification") == "gui_window" and cur_sha and cur_sha != pre_terminal_sha and int(an3.get("unique_colors", 0)) >= 200 and s3_pre_png.is_file():
            cur_delta = pre_to_s3_pixels if (win_seen and cur_sha == prev_sha) else int(compare_png_frames(pre_terminal_png, s3_pre_png).get("changed_pixels", 0))
            if cur_delta >= 20000:
                pre_to_s3_pixels = cur_delta
                if not win_seen:
                    win_seen, prev_sha = True, cur_sha
                    shutil.copy2(s3_pre_png, s3_prev_png)
                else:
                    settle_polls += 1
                    if cur_sha == prev_sha:
                        inter_d = 0
                    else:
                        inter_d = int(compare_png_frames(s3_prev_png, s3_pre_png).get("changed_pixels", 0)) if s3_prev_png.is_file() else 0
                        prev_sha = cur_sha
                        shutil.copy2(s3_pre_png, s3_prev_png)
                    if inter_d <= 220 or settle_polls >= 2:
                        win_settled = True
        if win_seen and not pty_ready:
            if ctx.serial.run_cmd(f"([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ]) && /usr/bin/pgrep -P {term_pid}", f"s3_pty_{t_poll}", ctx.proc, timeout_s=30.0)[0] == 0:
                pty_ready = True
        if win_seen and (win_settled or pty_ready) and pty_ready:
            break
    if not win_seen:
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_window_timeout")
        raise GateAssertionError(f"{stage_label} failed: Terminal.app Aqua gui_window never composited (delta={pre_to_s3_pixels})")
    if not pty_ready:
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_pty_timeout")
        raise GateAssertionError(f"{stage_label} failed: Terminal.app child PTY (/dev/ttys000 / -bash) never materialized")

    term_cx, term_cy = TERMINAL_TTVIEW_CENTER
    typed_cmd = f"echo {proof_token} > {GUEST_PROOF_PATH}\r"
    ctx.logger.info(f"[{stage_label}] Clicking Terminal TTView ({term_cx}, {term_cy}) + streaming QMP keystrokes ({len(typed_cmd)} chars)...")
    qmp_move_and_click(ctx.qmp_sock, term_cx, term_cy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(2.2 if ctx.is_tcg else 0.7)
    with QmpSession(ctx.qmp_sock, timeout_sec=20.0) as qmp:
        sent_ev_count = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=ctx.key_delay_ms)
        time.sleep(1.0 if ctx.is_tcg else 0.3)
        sent_ev_count += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 75 if ctx.is_tcg else 25))
    proof_verified, retried_typing = False, False
    for p_idx in range(1, 20):
        ctx.check_alive("stage_term_proof_poll")
        time.sleep(6.0 if ctx.is_tcg else 1.5)
        rc_pf, out_pf = ctx.serial.run_cmd(f"[ -s {GUEST_PROOF_PATH} ] && /bin/cat {GUEST_PROOF_PATH}", f"s3_proof_{p_idx}", ctx.proc, timeout_s=25.0)
        if rc_pf == 0 and proof_token in [ln.strip() for ln in out_pf.splitlines()]:
            proof_verified = True
            break
        if not retried_typing and p_idx == 9:
            retried_typing = True
            rt_x, rt_y = find_window_click_target(s3_pre_png, default=TERMINAL_TTVIEW_CENTER)
            ctx.logger.info(f"[{stage_label}] Re-focusing Terminal TTView ({rt_x}, {rt_y}) + re-streaming command once...")
            qmp_move_and_click(ctx.qmp_sock, rt_x, rt_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(2.2 if ctx.is_tcg else 0.7)
            with QmpSession(ctx.qmp_sock, timeout_sec=20.0) as qmp:
                sent_ev_count += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 85 if ctx.is_tcg else 25))
    if not proof_verified:
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_proof_timeout")
        raise GateAssertionError(f"{stage_label} failed: Terminal.app PTY shell did not write {proof_token!r} to {GUEST_PROOF_PATH}")

    s3_png, s3_after_png, s3_json = ctx.stage_out / "stage3_terminal_aqua_gop.png", ctx.stage_out / "stage3_terminal_aqua_after_cursor.png", ctx.stage_out / "stage3_terminal_aqua.json"
    qmp_move_and_click(ctx.qmp_sock, 540, 350, click=False)
    time.sleep(1.5 if ctx.is_tcg else 0.6)
    s3_gate_args = ["--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "700", "--cursor-abs-y", "430", "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move", "--out-png", str(s3_png), "--out-after-png", str(s3_after_png)]
    s3_rc, s3_rep = run_fb_verifier(ctx.qmp_sock, s3_gate_args, s3_json, ctx.env, ctx.logger, "stage3-gop-gate", ctx.repo_root)
    if s3_rc != 0 or not s3_rep.get("passed"):
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_gop_gate")
        raise GateAssertionError(f"{stage_label} GOP framebuffer/cursor gate failed: {s3_rep.get('failures')}")
    s3_both_png, s3_both_json = ctx.stage_out / "stage3_screendump_both.png", ctx.stage_out / "stage3_screendump_both.json"
    s3_b_rc, s3_b_rep = run_fb_verifier(ctx.qmp_sock, ["--device", "both", "--assert-gui-window", "--out-png", str(s3_both_png)], s3_both_json, ctx.env, ctx.logger, "stage3-both-gate", ctx.repo_root)
    if s3_b_rc != 0 or not s3_b_rep.get("passed"):
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_multihead_gate")
        raise GateAssertionError(f"{stage_label} multi-head (--device both) gate failed: {s3_b_rep.get('failures')}")
    rc_end, out_end = ctx.serial.run_cmd("/usr/sbin/sysctl kern.hid_input_summary kern.rxnu_sched_dump", "s3_final_audit", ctx.proc, timeout_s=75.0)
    ctx.watchdog.check_sched_exits(out_end, allowed_sigterm_pids=ctx.allowed_sigterm_pids)
    sched_section = out_end.split("kern.rxnu_sched_dump:", 1)[1] if "kern.rxnu_sched_dump:" in out_end else ""
    alive_checks = (
        any(ln.startswith(f"{ws_pid}\t") and "WindowServer" in ln for ln in sched_section.splitlines())
        and any(ln.startswith(f"{sb_pid}\t") and "Recovery Springboard" in ln for ln in sched_section.splitlines())
        and any(ln.startswith(f"{term_pid}\t") and "Terminal" in ln for ln in sched_section.splitlines())
    )
    if rc_end != 0 or not alive_checks:
        dump_guest_diagnostics_on_failure(ctx, "stage_terminal_liveness")
        raise GateAssertionError(f"{stage_label} final process liveness audit failed (Terminal/Springboard/WindowServer)")
    return {"passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), "terminal_pid": term_pid, "launch_method": launch_used, "changed_pixels_vs_stage2": pre_to_s3_pixels, "changed_pixels_vs_pre_terminal": pre_to_s3_pixels, "sent_ev_key_transitions": sent_ev_count, "hid_events_delta": parse_hid_event_count(out_end) - hid_events_before, "proof_token": proof_token, "rgb_sha256": s3_rep["analysis"]["rgb_sha256"], "gop_png": s3_png.name, "gop_report": s3_json.name, "multihead_report": s3_both_json.name}
