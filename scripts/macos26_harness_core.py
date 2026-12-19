#!/usr/bin/env python3
"""Standalone macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) QMP, Framebuffer, UART & Toolchain Core."""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import contextlib, os, platform, posixpath, re, shutil, socket, subprocess, threading, time  # noqa: E401,E402
from dataclasses import dataclass  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable, NoReturn  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_qmp import (  # noqa: E402,F401
    ALERT_QUIT_BUTTON_DEFAULT, ASCII_TO_QCODE, SCREEN_H, SCREEN_W, TABLET_ABS_MAX, TAHOE_SHEET_QUIT_DEFAULT,
    TERMINAL_TTVIEW_CENTER, _pill_quit_xy, compare_png_frames, compute_window_diff_bbox, has_rendered_alert_sheet,
    locate_alert_quit_button, locate_window_close_traffic_light, measure_alert_sheet_interior_diff,
    qmp_key_event, qmp_move_and_click, qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier,
)
from verify_qemu_framebuffer import QmpSession, compute_cursor_frame_diff  # noqa: E402,F401

GUEST_VAR_TMP_ROOT = posixpath.join("/private", "var", "tmp")

CRITICAL_TAHOE_COMMS: tuple[str, ...] = (
    "WindowServer", "recoveryosd", "RecoveryOS Agent", "Language Chooser", "Recovery Springboard", "sysmond", "configd",
    "Disk Utility", "storagekitd", "Web Browser", "Time Machine System Restore", "InstallAssistant", "Startup Disk",
    "Startup Security Utility", "TextEdit", "Activity Monitor", "Device Recovery Assistant", "Share Disk",
    "macOS Update Assistant", "Recovery Diagnose", "Installation Log", "Boot Picker", "macEACS", "KeyRecoveryAssistant", "Terminal",
)
CRITICAL_GUI_COMMS: tuple[str, ...] = CRITICAL_TAHOE_COMMS
TAHOE_CLEAN_CHILD_PREFIXES: tuple[str, ...] = (
    "com.apple.WebKit", "com.apple.Safari", "com.apple.RecoveryBrowser", "com.apple.WebBrowser", "com.apple.appkit.xpc",
    "com.apple.activitymonitor.helper", "com.apple.OSInstallerSetup", "osinstallersetupd", "osishelperd",
    "InstallAssistant_springboard", "hdik", "com.apple.TimeMachine", "recoverydiagnosed", "com.apple.recoverydiagnose",
    "softwareupdated", "startupdiskhelper",
)
CLEAN_CHILD_TEARDOWN_PREFIXES: tuple[str, ...] = TAHOE_CLEAN_CHILD_PREFIXES
CRASH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ud_trace", re.compile(r"#UD trace\b")), ("user_exception", re.compile(r"User exception vec=")),
    ("fatal_signal", re.compile(r"-> fatal signal\b")), ("kernel_panic", re.compile(r"(?:Kernel panic|PANIC:)")),
    ("vtd_fault", re.compile(r"VT-d FSTS=0x[1-9a-fA-F]")),
)


from macos26_harness_env import HarnessRuntimeError  # noqa: E402
class GateAssertionError(RuntimeError): pass  # noqa: E701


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
    no_devtools_disk: bool = False

    @property
    def serial_sock(self) -> Any:
        return getattr(self.serial, "sock", None)


def dump_guest_diagnostics_on_failure(ctx: Any, label: str, timeout_s: float = 8.0) -> None:
    try:
        deadline = time.monotonic() + min(max(0.25, float(timeout_s)), 8.0)
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(label)).strip("_") or "stage"
        serial_obj, proc, out_text = getattr(ctx, "serial", None), getattr(ctx, "proc", None), ""
        sock = getattr(ctx, "serial_sock", None) or getattr(serial_obj, "sock", None)
        diag_cmd = f'/usr/sbin/sysctl kern.rxnu_sched_dump; /bin/ps auxww; /bin/cat {posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_*.log")} 2>/dev/null || true; echo "__DIAG""_DONE__"\n'.encode("utf-8")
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


def _fail_gate(ctx: Any, diag_label: str, message: str) -> NoReturn:
    dump_guest_diagnostics_on_failure(ctx, diag_label)
    raise GateAssertionError(message)


class Logger:
    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text("", encoding="utf-8")

    def info(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        with self.log_path.open("a", encoding="utf-8") as fp:
            fp.write(line + "\n")


class CrashWatchdog:
    def __init__(self) -> None:
        self._checked_len = 0

    def check_serial(self, full_text: str) -> None:
        chunk = full_text[max(0, self._checked_len - 256) :]
        for label, pattern in CRASH_PATTERNS:
            if m := pattern.search(chunk):
                ls, le = chunk.rfind("\n", 0, m.start()) + 1, chunk.find("\n", m.end())
                raise GateAssertionError(f"Guest crash detected ({label}): {chunk[ls : None if le == -1 else le].strip()}")
        self._checked_len = len(full_text)

    @staticmethod
    def check_sched_exits(sched_text: str, allowed_sigterm_pids: set[int] | None = None) -> None:
        clean_sub = ("osinstallersetupd", "osishelperd", "OSInstallerSetup", "InstallAssistant_springboard", "recoverydiagnosed", "startupdiskhelper")
        for raw_ln in sched_text.splitlines():
            if not (ln := raw_ln.strip()).startswith("EXIT "):
                continue
            m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
            if m and int(m.group(2)) < 0:
                pid_val, code_val, comm = int(m.group(1)), int(m.group(2)), m.group(3)
                if code_val in (-15, -9) and ((allowed_sigterm_pids and pid_val in allowed_sigterm_pids) or comm.startswith(TAHOE_CLEAN_CHILD_PREFIXES) or any(h in comm for h in clean_sub)):
                    continue
                if any(tok in comm or comm.endswith(tok[:12]) for tok in CRITICAL_GUI_COMMS):
                    raise GateAssertionError(f"Critical Tahoe GUI process fatal exit: {ln}")


class SerialConsoleClient:
    def __init__(self, sock_path: Path, log_path: Path, logger: Logger, watchdog: CrashWatchdog) -> None:
        self.sock_path, self.log_path, self.logger, self.watchdog = sock_path, log_path, logger, watchdog
        self.sock: socket.socket | None = None
        self.lock, self.buf, self.stop_evt = threading.Lock(), bytearray(), threading.Event()
        self.thread: threading.Thread | None = None
        self._cmd_seq, self.min_cmd_timeout_s = 0, 20.0

    def connect(self, timeout_s: float, proc: subprocess.Popen[str]) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise HarnessRuntimeError(f"QEMU exited early (rc={proc.poll()}) before serial connect")
            if self.sock_path.exists():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(0.5)
                try:
                    s.connect(str(self.sock_path))
                    self.sock = s
                    break
                except OSError:
                    s.close()
            time.sleep(0.1)
        if self.sock is None:
            raise HarnessRuntimeError(f"Timed out waiting for QEMU serial socket {self.sock_path.name}")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_bytes(b"")
        self.thread = threading.Thread(target=self._reader_loop, daemon=True)
        self.thread.start()

    def _reader_loop(self) -> None:
        assert self.sock is not None
        with self.log_path.open("ab", buffering=0) as lf:
            while not self.stop_evt.is_set():
                try:
                    if not (chunk := self.sock.recv(4096)):
                        break
                    lf.write(chunk)
                    with self.lock:
                        self.buf.extend(chunk)
                except socket.timeout:
                    continue
                except OSError:
                    break

    def size(self) -> int:
        with self.lock:
            return len(self.buf)

    def text(self, start_offset: int = 0) -> str:
        with self.lock:
            return bytes(self.buf[start_offset:]).decode("utf-8", errors="replace")

    def audit_crashes(self) -> None:
        self.watchdog.check_serial(self.text(0))

    def wait_for_any(self, substrings: list[str], timeout_s: float, proc: subprocess.Popen[str], start_offset: int = 0, poll_s: float = 0.35) -> str | None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.audit_crashes()
            cur = self.text(start_offset)
            if (hit := next((sub for sub in substrings if sub in cur), None)) is not None or proc.poll() is not None:
                return hit
            time.sleep(poll_s)
        self.audit_crashes()
        return next((sub for sub in substrings if sub in self.text(start_offset)), None)

    def send_paced(self, line: str, chunk_size: int = 32, delay_s: float = 0.012) -> None:
        if self.sock is None:
            raise HarnessRuntimeError("Serial socket is not connected")
        for sub in line.split("\n"):
            raw = (sub + "\n").encode("utf-8")
            for idx in range(0, len(raw), chunk_size):
                self.sock.sendall(raw[idx : idx + chunk_size])
                time.sleep(delay_s)
            time.sleep(delay_s)

    def run_cmd(self, cmd: str, label: str, proc: subprocess.Popen[str], timeout_s: float = 35.0) -> tuple[int, str]:
        if proc.poll() is not None:
            raise HarnessRuntimeError(f"QEMU exited (rc={proc.poll()}) before guest command {label!r}")
        self.audit_crashes()
        self._cmd_seq += 1
        marker = f"RXNUGUI_{self._cmd_seq}_{re.sub(r'[^A-Za-z0-9]', '', label).upper()[:16]}"
        half, off = max(4, len(marker) // 2), self.size()
        self.logger.info(f"Guest cmd [{label}]: {cmd}")
        stripped = cmd.rstrip()
        self.send_paced(f'{stripped}{" " if stripped.endswith("&") else "; "}echo "{marker[:half]}""{marker[half:]}_RC=$?"')
        tok, eff_to = f"{marker}_RC=", max(timeout_s, self.min_cmd_timeout_s)
        hit = self.wait_for_any([tok], timeout_s=eff_to, proc=proc, start_offset=off, poll_s=0.2)
        out = self.text(off)
        self.audit_crashes()
        if hit is None:
            raise HarnessRuntimeError(f"Timed out ({eff_to:.1f}s) waiting for guest command [{label}]")
        if not (rc_match := re.search(rf"{re.escape(tok)}(-?\d+)", out)):
            time.sleep(0.2)
            out = self.text(off)
            rc_match = re.search(rf"{re.escape(tok)}(-?\d+)", out)
        if not rc_match:
            raise HarnessRuntimeError(f"Missing return code marker for [{label}] in output:\n{out[-600:]}")
        rc = int(rc_match.group(1))
        self.logger.info(f"Guest cmd [{label}] -> rc={rc} ({len(out)} chars)")
        return rc, out

    def close(self) -> None:
        self.stop_evt.set()
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()
            self.sock = None
        if self.thread is not None:
            self.thread.join(timeout=2.0)


def parse_first_pid(output: str) -> int | None:
    return next((int(s) for ln in output.splitlines() if (s := ln.strip()).isdigit() and int(s) > 1), None)


def parse_all_pids(output: str) -> list[int]:
    return sorted({int(s) for ln in output.splitlines() if (s := ln.strip()).isdigit() and int(s) > 1})


def parse_hid_event_count(output: str) -> int:
    return int(m.group(1)) if (m := re.search(r"kern\.hid_input_summary:.*\bevents=(\d+)", output)) else 0


def parse_sched_exit_code(sched_text: str, pid: int) -> int | None:
    pat, code = re.compile(rf"^EXIT\s+pid={pid}\b.*\bcode=(-?\d+)\b"), None
    for raw_ln in sched_text.splitlines():
        if m := pat.match(raw_ln.strip()):
            code = int(m.group(1))
    return code


def extract_marked_section(text: str, start_tag: str, end_tag: str | None = None) -> str:
    if not (m_start := re.search(rf"(?m)^\s*{re.escape(start_tag)}\r?$", text)):
        return ""
    tail = text[m_start.end() :]
    return tail[: m_end.start()] if (end_tag and (m_end := re.search(rf"(?m)^\s*{re.escape(end_tag)}\r?$", tail))) else tail


def parse_tag_int(text: str, key: str) -> int | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}=(-?\d+)\r?$", text) or re.search(rf"{re.escape(key)}=(-?\d+)", text)
    return int(m.group(1)) if m else None



from macos26_harness_env import (  # noqa: E402,F401
    build_toolchain_env, ensure_kernel_and_esp, parse_memory_mib, resolve_accel, resolve_ovmf,
)
