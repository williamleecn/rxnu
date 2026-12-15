#!/usr/bin/env python3
"""Portable 4-Stage macOS 15.2 Sequoia Graphical RecoveryOS Aqua, Disk Utility & Terminal Verifier.

Drives and asserts the complete unmodified Apple Graphical RecoveryOS pipeline on RXNU:
  - Stage 1 (`Language Chooser.app`): GOP `--pmemsave-gop --cursor-diff --assert-gui-window
    --assert-cursor-move` (`(520, 340)` -> `(720, 440)`), click `(640, 344)` + `Return`.
  - Stage 2 (`Recovery Springboard.app` + `sysmond` `pgrep`/`pkill`): Clean `status:0` exit of
    `Language Chooser`, visual/menubar change vs Stage 1, survival past `T + 60.0s`
    `_fireReleaseTimer:` (`--springboard-dwell-sec`, default 65s) with 0 `#UD` crashes, GOP
    cursor gate, and `RC=0` on `/usr/bin/pgrep` & `/usr/bin/pkill -0` via `/usr/libexec/sysmond`.
  - Stage 3/4 (`Disk Utility.app` + `/usr/sbin/diskutil list` + `Cmd+Q`, when `--stages 4`):
    Launches unmodified Apple `Disk Utility.app` from `Recovery Springboard.app` Row 4 `(640, 451)`
    + `Continue` `(822, 521)`, verifies settled two-pane Aqua split-view window (`storagekitd`
    populate) + GOP cursor gate, asserts `/usr/sbin/diskutil list` `RC=0` (`disk0` + `Apple_HFS`),
    and quits via `Cmd+Q` restoring `Recovery Springboard.app`.
  - Final Stage (`Terminal.app` Aqua Window & VirtIO-Keyboard PTY Input): Launches unmodified Apple
    `Terminal.app` (`Cmd+Shift+T`), verifies child `-bash` (`/dev/ttys000`) & new Aqua window
    pixels, streams QMP VirtIO-Keyboard keystrokes into `TTView`, verifies PTY proof file output,
    and runs final GOP + multi-head (`--device both`) framebuffer and cursor diff gates.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import posixpath
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

from PIL import Image

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from verify_qemu_framebuffer import (  # noqa: E402
    EXIT_ASSERTION_FAILED,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    QmpError,
    QmpSession,
    compute_cursor_frame_diff,
)

SCREEN_W, SCREEN_H, TABLET_ABS_MAX = 1280, 800, 32767
GUEST_VAR_TMP_ROOT = posixpath.join("/private", "tmp")
GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "aqua_term_proof.txt")
GUEST_TERM_LOG_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_term.log")
GUEST_DISK_UTILITY_LOG_PATH = posixpath.join(GUEST_VAR_TMP_ROOT, "rxnu_disk_utility.log")
DISK_UTILITY_MACHO_PATH = "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"
TERMINAL_MACHO_PATH = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"

# Exact disassembly & 1:1 GOP (1280x800) coordinates for Recovery Springboard.app
SPRINGBOARD_ROW1_CENTER = (640, 175)
SPRINGBOARD_ROW4_DISK_UTILITY_CENTER = (640, 451)
SPRINGBOARD_CONTINUE_BUTTON_CENTER = (822, 521)
MENUBAR_UTILITIES_CENTER = (244, 12)

CRASH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ud_trace", re.compile(r"#UD trace\b")),
    ("user_exception", re.compile(r"User exception vec=")),
    ("fatal_signal", re.compile(r"-> fatal signal\b")),
    ("kernel_panic", re.compile(r"(?:Kernel panic|PANIC:)")),
    ("vtd_fault", re.compile(r"VT-d FSTS=0x[1-9a-fA-F]")),
)
CRITICAL_GUI_COMMS = (
    "WindowServer", "recoveryosd", "RecoveryOS Agent",
    "Language Chooser", "Recovery Springboard", "sysmond",
    "Disk Utility", "storagekitd", "Terminal",
)

# 1-to-1 US-ANSI ASCII -> (needs_shift, QEMU QKeyCode) aligned with `hid_keymap.rs`
ASCII_TO_QCODE: dict[str, tuple[bool, str]] = {
    " ": (False, "spc"), "\r": (False, "ret"), "\n": (False, "ret"),
    "\t": (False, "tab"), "\b": (False, "backspace"), "\x1b": (False, "esc"),
}
for _pair, _qname in (
    ("1!", "1"), ("2@", "2"), ("3#", "3"), ("4$", "4"), ("5%", "5"),
    ("6^", "6"), ("7&", "7"), ("8*", "8"), ("9(", "9"), ("0)", "0"),
    ("-_", "minus"), ("=+", "equal"), ("[{", "bracket_left"), ("]}", "bracket_right"),
    ("\\|", "backslash"), (";:", "semicolon"), ("'\"", "apostrophe"),
    ("`~", "grave_accent"), (",<", "comma"), (".>", "dot"), ("/?", "slash"),
):
    ASCII_TO_QCODE[_pair[0]] = (False, _qname)
    ASCII_TO_QCODE[_pair[1]] = (True, _qname)
for _c in "abcdefghijklmnopqrstuvwxyz":
    ASCII_TO_QCODE[_c] = (False, _c)
    ASCII_TO_QCODE[_c.upper()] = (True, _c)


class HarnessRuntimeError(RuntimeError):
    """Raised on missing prerequisites, build errors, socket failures, or QEMU timeouts."""


class GateAssertionError(RuntimeError):
    """Raised when a graphical, crash-watchdog, sysmond, Disk Utility, or Terminal assertion fails."""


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
    """Continuously audits the guest serial stream and scheduler exit table for faults."""

    def __init__(self) -> None:
        self._checked_len = 0

    def check_serial(self, full_text: str) -> None:
        chunk = full_text[max(0, self._checked_len - 256) :]
        for label, pattern in CRASH_PATTERNS:
            m = pattern.search(chunk)
            if m:
                ls = chunk.rfind("\n", 0, m.start()) + 1
                le = chunk.find("\n", m.end())
                offending = chunk[ls : None if le == -1 else le].strip()
                raise GateAssertionError(f"Guest crash detected ({label}): {offending}")
        self._checked_len = len(full_text)

    @staticmethod
    def check_sched_exits(sched_text: str, allowed_sigterm_pids: set[int] | None = None) -> None:
        for raw_ln in sched_text.splitlines():
            ln = raw_ln.strip()
            if not ln.startswith("EXIT "):
                continue
            m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
            if m and int(m.group(2)) < 0:
                pid_val, code_val, comm = int(m.group(1)), int(m.group(2)), m.group(3)
                if allowed_sigterm_pids and pid_val in allowed_sigterm_pids and code_val == -15:
                    continue
                if any(tok in comm or comm.endswith(tok[:12]) for tok in CRITICAL_GUI_COMMS):
                    raise GateAssertionError(f"Critical GUI process fatal exit: {ln}")


class SerialConsoleClient:
    """Thread-safe Unix domain socket driver for the guest launchd bash console."""

    def __init__(self, sock_path: Path, log_path: Path, logger: Logger, watchdog: CrashWatchdog) -> None:
        self.sock_path, self.log_path = sock_path, log_path
        self.logger, self.watchdog = logger, watchdog
        self.sock: socket.socket | None = None
        self.lock = threading.Lock()
        self.buf = bytearray()
        self.stop_evt = threading.Event()
        self.thread: threading.Thread | None = None
        self._cmd_seq = 0
        self.min_cmd_timeout_s = 20.0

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
                    chunk = self.sock.recv(4096)
                    if not chunk:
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

    def wait_for_any(
        self, substrings: list[str], timeout_s: float, proc: subprocess.Popen[str],
        start_offset: int = 0, poll_s: float = 0.4,
    ) -> str | None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.audit_crashes()
            cur = self.text(start_offset)
            hit = next((sub for sub in substrings if sub in cur), None)
            if hit is not None or proc.poll() is not None:
                return hit
            time.sleep(poll_s)
        self.audit_crashes()
        cur = self.text(start_offset)
        return next((sub for sub in substrings if sub in cur), None)

    def send_paced(self, line: str, chunk_size: int = 16, delay_s: float = 0.02) -> None:
        if self.sock is None:
            raise HarnessRuntimeError("Serial socket is not connected")
        payload = (line + "\n").encode("utf-8")
        for idx in range(0, len(payload), chunk_size):
            self.sock.sendall(payload[idx : idx + chunk_size])
            time.sleep(delay_s)

    def run_cmd(self, cmd: str, label: str, proc: subprocess.Popen[str], timeout_s: float = 35.0) -> tuple[int, str]:
        if proc.poll() is not None:
            raise HarnessRuntimeError(f"QEMU exited (rc={proc.poll()}) before guest command {label!r}")
        self.audit_crashes()
        self._cmd_seq += 1
        marker = f"RXNUGUI_{self._cmd_seq}_{re.sub(r'[^A-Za-z0-9]', '', label).upper()[:16]}"
        half, off = max(4, len(marker) // 2), self.size()
        self.logger.info(f"Guest cmd [{label}]: {cmd}")
        self.send_paced(f'{cmd}; echo "{marker[:half]}""{marker[half:]}_RC=$?"')
        tok = f"{marker}_RC="
        eff_to = max(timeout_s, self.min_cmd_timeout_s)
        hit = self.wait_for_any([tok], timeout_s=eff_to, proc=proc, start_offset=off, poll_s=0.25)
        out = self.text(off)
        self.audit_crashes()
        if hit is None:
            raise HarnessRuntimeError(f"Timed out ({eff_to:.1f}s) waiting for guest command [{label}]")
        rc_match = re.search(rf"{re.escape(tok)}(-?\d+)", out)
        if not rc_match:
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
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.thread is not None:
            self.thread.join(timeout=2.0)


def qmp_key_event(qmp: QmpSession, qcode: str, down: bool) -> None:
    qmp.execute("input-send-event", {"events": [{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}]})


def qmp_send_key_chord(
    qmp: QmpSession, base_qcode: str, modifiers: tuple[str, ...] = (),
    mod_lead_ms: int = 20, hold_ms: int = 35, inter_delay_ms: int = 40,
) -> None:
    """Sequences modifier-down -> key-down -> key-up -> modifier-up over VirtIO-Keyboard."""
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
            try:
                qmp_key_event(qmp, mod, False)
            except Exception:
                pass
    time.sleep(max(0, inter_delay_ms) / 1000.0)


def qmp_send_ascii_string(qmp: QmpSession, text: str, inter_delay_ms: int = 45, hold_ms: int = 30) -> int:
    """Streams an arbitrary printable US-ASCII string (+ \\r/\\n/\\t/\\b/\\x1b) via VirtIO-Keyboard."""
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


def qmp_move_and_click(qmp_sock: Path, px_x: int, px_y: int, click: bool = False, clicks: int = 1) -> None:
    sx = int(round(max(0, min(SCREEN_W - 1, px_x)) * TABLET_ABS_MAX / (SCREEN_W - 1)))
    sy = int(round(max(0, min(SCREEN_H - 1, px_y)) * TABLET_ABS_MAX / (SCREEN_H - 1)))
    with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
        qmp.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": sx}},
            {"type": "abs", "data": {"axis": "y", "value": sy}},
        ]})
        if click:
            time.sleep(0.15)
            for idx in range(max(1, clicks)):
                if idx > 0:
                    time.sleep(0.08)
                qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
                time.sleep(0.09)
                qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})


def build_toolchain_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    extra_bins = (
        str(Path.home() / ".cargo" / "bin"), "/usr/local/cargo/bin",
        "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin",
        "/opt/homebrew/opt/lld/bin", "/opt/homebrew/opt/lld@20/bin", "/opt/homebrew/opt/llvm/bin",
        "/opt/homebrew/bin", "/usr/local/opt/lld/bin", "/usr/local/opt/lld@20/bin",
        "/usr/local/opt/llvm/bin", "/usr/local/bin",
    )
    if "RUSTUP_HOME" not in env and Path("/usr/local/rustup").is_dir():
        env["RUSTUP_HOME"] = "/usr/local/rustup"
    cur_parts = env.get("PATH", "").split(os.pathsep)
    for b in reversed(extra_bins):
        if os.path.isdir(b) and b not in cur_parts:
            cur_parts.insert(0, b)
    env["PATH"] = os.pathsep.join(p for p in cur_parts if p)
    return env


def resolve_accel(requested: str, qemu_bin: str) -> tuple[str, list[str], str]:
    mode = requested.lower()
    if mode == "auto":
        sys_name, accels = platform.system(), set()
        try:
            res = subprocess.run([qemu_bin, "-accel", "help"], capture_output=True, text=True, timeout=10)
            accels = {ln.strip() for ln in (res.stdout or "").splitlines()}
        except OSError:
            pass
        if sys_name == "Darwin" and "hvf" in accels:
            hv = subprocess.run(["sysctl", "-n", "kern.hv_support"], capture_output=True, text=True, timeout=5)
            if hv.stdout.strip() == "1":
                mode = "hvf"
        if mode == "auto" and sys_name == "Linux" and "kvm" in accels and os.access("/dev/kvm", os.R_OK | os.W_OK):
            mode = "kvm"
        if mode == "auto":
            mode = "tcg"
    if mode == "hvf":
        return "hvf", ["-accel", "hvf", "-cpu", "host"], "off"
    if mode == "kvm":
        return "kvm", ["-accel", "kvm,kernel-irqchip=split", "-device", "intel-iommu,intremap=off", "-cpu", "host"], "on"
    return "tcg", [
        "-accel", "tcg,thread=multi,tb-size=512", "-device", "intel-iommu,intremap=off",
        "-cpu", "Haswell-noTSX,+rdtscp,+rdrand,+aes,+pclmulqdq",
    ], "on"


def resolve_ovmf(explicit_path: Path | None) -> Path:
    if explicit_path is not None:
        if not explicit_path.is_file():
            raise HarnessRuntimeError(f"OVMF firmware not found at {explicit_path}")
        return explicit_path.resolve()
    for cand in (
        Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        Path("/opt/homebrew/share/qemu/edk2-x86_64-code.fd"), Path("/usr/local/share/qemu/edk2-x86_64-code.fd"),
    ):
        if cand.is_file():
            return cand
    raise HarnessRuntimeError("Unable to locate OVMF_CODE.fd / edk2-x86_64-code.fd; pass --ovmf-code")


def ensure_kernel_and_esp(
    env: dict[str, str], skip_build: bool, basesystem_img: Path, workdir: Path, logger: Logger,
) -> tuple[Path, Path]:
    if not basesystem_img.is_file():
        raise HarnessRuntimeError(f"BaseSystem image not found at {basesystem_img}; pass --basesystem-img or BASESYSTEM_HFS_IMG")
    verify_res = subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"), "--verify-only", str(basesystem_img)],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30,
    )
    if verify_res.returncode != 0:
        raise HarnessRuntimeError(f"RootFS {basesystem_img.name} failed RXNUOVL1 check:\n{verify_res.stderr.strip()}")
    efi_bin = REPO_ROOT / "target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
    kernel_elf = REPO_ROOT / "target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
    rkext_dir = REPO_ROOT / "target/rkext_build"
    rkext_elf = rkext_dir / "q35_ahci.rkext"
    if not skip_build:
        logger.info("Building UEFI bootloader, q35_ahci.rkext, 4 core Darwin tools & 0-ctl rxnu-kernel...")
        rkext_dir.mkdir(parents=True, exist_ok=True)
        ahci_t = REPO_ROOT / "target/rkext_ahci_build"
        steps: tuple[tuple[list[str], dict[str, str]], ...] = (
            (["cargo", "build", "--release", "-p", "rxnu-boot-uefi", "--target", "x86_64-unknown-uefi"], {"RUSTFLAGS": "-D warnings"}),
            (["cargo", "build", "--release", "-p", "elf2macho"], {"RUSTFLAGS": "-D warnings"}),
            (["cargo", "build", "--release", "-p", "drv-q35-ahci-rkext", "--target", "x86_64-unknown-none"], {"CARGO_TARGET_DIR": str(ahci_t), "RUSTFLAGS": "-D warnings -C relocation-model=pic"}),
            (["ld.lld", "-m", "elf_x86_64", "-r", "-S", "-T", str(REPO_ROOT / "drivers/rkext.ld"), "-u", "__rkext_module_init", "-u", "__rkext_meta_header", str(ahci_t / "x86_64-unknown-none/release/libdrv_q35_ahci_rkext.a"), "-o", str(rkext_elf)], {}),
            ([sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--ensure-core", "--profile", "none"], {}),
            (["cargo", "build", "--release", "-p", "rxnu-kernel", "--target", "x86_64-unknown-none"], {
                "RXNU_CODESIGN_ALLOCATE_MACHO": str(rkext_dir / "codesign_allocate.macho"),
                "RXNU_VM_STAT_MACHO": str(rkext_dir / "vm_stat.macho"),
                "RXNU_XATTR_MACHO": str(rkext_dir / "xattr.macho"),
                "RXNU_SANDBOX_EXEC_MACHO": str(rkext_dir / "sandbox_exec.macho"),
                "CARGO_TARGET_DIR": str(REPO_ROOT / "target/prod_build"),
                "RUSTFLAGS": f"-D warnings -C relocation-model=static -C code-model=large -C link-arg=-T{REPO_ROOT / 'kernel/rxnu-kernel/linker.ld'} -C link-arg=--no-rosegment",
            }),
        )
        for cmd, extra in steps:
            subprocess.run(cmd, cwd=str(REPO_ROOT), env={**env, **extra}, check=True)
    for artifact in (efi_bin, kernel_elf, rkext_elf):
        if not artifact.is_file():
            raise HarnessRuntimeError(f"Missing required boot artifact: {artifact} (omit --skip-build to compile)")
    tools_img = workdir / "rxnu_gui_tools.img"
    logger.info("Packing external RXNUTD01 GUI sentinel disk (--profile fast --enable-gui)...")
    subprocess.run([sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui", "--out", str(tools_img)], cwd=str(REPO_ROOT), env=env, check=True, timeout=90)
    esp_dir = workdir / "esp_root"
    (esp_dir / "EFI/BOOT").mkdir(parents=True, exist_ok=True)
    (esp_dir / "EFI/RXNU").mkdir(parents=True, exist_ok=True)
    shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
    shutil.copy2(kernel_elf, esp_dir / "EFI/RXNU/KERNEL.ELF")
    shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    return esp_dir, tools_img


def run_fb_verifier(
    qmp_sock: Path, extra_args: list[str], json_out: Path, env: dict[str, str], logger: Logger, label: str,
) -> tuple[int, dict[str, Any]]:
    cmd = [sys.executable, "-B", str(REPO_ROOT / "scripts/verify_qemu_framebuffer.py"), "--qmp", str(qmp_sock), *extra_args, "--json-out", str(json_out)]
    res = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=60)
    data: dict[str, Any] = {}
    if json_out.is_file():
        try:
            data = json.loads(json_out.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    an, cd = data.get("analysis", {}), data.get("cursor_diff", {})
    logger.info(
        f"FB [{label}] rc={res.returncode} passed={data.get('passed')} class={an.get('classification')} "
        f"colors={an.get('unique_colors')} menubar_edges={an.get('menubar_region', {}).get('edge_pixels')} "
        f"cursor_moved={cd.get('cursor_moved_ok')}"
    )
    return res.returncode, data


def compare_png_frames(before_png: Path, after_png: Path) -> dict[str, Any]:
    with Image.open(before_png) as im_a, Image.open(after_png) as im_b:
        rgb_a, rgb_b = im_a.convert("RGB"), im_b.convert("RGB")
        rgb_a.load()
        rgb_b.load()
    return compute_cursor_frame_diff(rgb_a, rgb_b)


def find_window_click_target(png_path: Path) -> tuple[int, int]:
    with Image.open(png_path) as im:
        rgb = im.convert("RGB")
        bg_samples = [rgb.getpixel(pt) for pt in ((12, SCREEN_H - 12), (640, SCREEN_H - 40), (960, 400), (SCREEN_W - 40, 200))]
        max_bg_lum = max(sum(px) for px in bg_samples)
        xs, ys = [], []
        for y in range(48, SCREEN_H - 20, 6):
            for x in range(20, SCREEN_W - 20, 6):
                px = rgb.getpixel((x, y))
                if sum(px) >= max_bg_lum + 12:
                    xs.append(x)
                    ys.append(y)
    if len(xs) >= 120:
        xs.sort()
        ys.sort()
        return xs[len(xs) // 2], ys[len(ys) // 2]
    return 325, 245


def parse_first_pid(output: str) -> int | None:
    return next((int(s) for ln in output.splitlines() if (s := ln.strip()).isdigit() and int(s) > 1), None)


def parse_hid_event_count(output: str) -> int:
    m = re.search(r"kern\.hid_input_summary:.*\bevents=(\d+)", output)
    return int(m.group(1)) if m else 0


def parse_sched_exit_code(sched_text: str, pid: int) -> int | None:
    pat = re.compile(rf"^EXIT\s+pid={pid}\b.*\bcode=(-?\d+)\b")
    code: int | None = None
    for raw_ln in sched_text.splitlines():
        m = pat.match(raw_ln.strip())
        if m:
            code = int(m.group(1))
    return code


def build_arg_parser() -> argparse.ArgumentParser:
    default_base = Path(os.environ.get("BASESYSTEM_HFS_IMG", str(REPO_ROOT.parent / "macos15_base" / "BaseSystem_15.2_rxnu.img")))
    env_dt, env_ovmf = os.environ.get("RXNU_DEVTOOLS_IMG"), os.environ.get("OVMF_CODE")
    env_art, env_smp, env_to = os.environ.get("RXNU_GUI_ARTIFACT_DIR"), os.environ.get("RXNU_GUI_SMP"), os.environ.get("QEMU_TIMEOUT")
    p = argparse.ArgumentParser(
        description=(
            "End-to-end 4-Stage (or 3-Stage) macOS 15.2 Sequoia Graphical RecoveryOS verifier: "
            "Language Chooser.app -> Recovery Springboard.app (+ 65s dwell & sysmond/pgrep/pkill) "
            "-> Disk Utility.app (+ /usr/sbin/diskutil list & Cmd+Q handoff) "
            "-> Apple Terminal.app Aqua Window & QMP VirtIO-Keyboard PTY command execution."
        )
    )
    p.add_argument("--stages", choices=("4", "3"), default="4", help="Graphical RecoveryOS pipeline stages: 4 includes Disk Utility.app + diskutil list + Cmd+Q handoff; 3 skips Disk Utility.app (default: 4)")
    p.add_argument("--basesystem-img", type=Path, default=default_base, help="Dual-partition BaseSystem_15.2_rxnu.img path")
    p.add_argument("--devtools-img", type=Path, default=Path(env_dt) if env_dt else None, help="Optional RXNUDEV1 FAT32 disk image")
    p.add_argument("--ovmf-code", type=Path, default=Path(env_ovmf) if env_ovmf else None, help="UEFI OVMF_CODE.fd / edk2-x86_64-code.fd path")
    p.add_argument("--qemu-bin", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64"), help="qemu-system-x86_64 binary")
    p.add_argument("--accel", choices=("auto", "hvf", "kvm", "tcg"), default=os.environ.get("RXNU_ACCEL", "auto"), help="QEMU accelerator mode")
    p.add_argument("--smp", type=int, default=int(env_smp) if env_smp else None, help="Guest vCPU count (default: 4 on kvm/hvf, 2 on tcg)")
    p.add_argument("--memory-mb", type=int, default=int(os.environ.get("RXNU_GUI_MEM_MB", "3072")), help="Guest RAM in MiB (default: 3072)")
    p.add_argument("--skip-build", action="store_true", default=os.environ.get("RXNU_SKIP_BUILD") == "1", help="Skip cargo build and use existing target artifacts")
    p.add_argument("--artifact-dir", type=Path, default=Path(env_art) if env_art else None, help="Directory to export stage PNGs, JSON reports, logs & summary.json")
    p.add_argument("--keep-workdir", action="store_true", help="Retain temporary mkdtemp workspace directory after exit")
    p.add_argument("--timeout-sec", type=int, default=int(env_to) if env_to else None, help="Outer wall-clock timeout in seconds (default: 2200 on tcg for 4-stage, 1800 on tcg for 3-stage, 420 on kvm/hvf)")
    p.add_argument("--springboard-dwell-sec", type=float, default=65.0, help="Mandatory Recovery Springboard survival dwell in seconds past T+60s _fireReleaseTimer: (default: 65.0)")
    p.add_argument("--cursor-settle-ms", type=int, default=None, help="Pointer settle window in ms for --cursor-diff (default: 8000 on tcg, 1200 on kvm/hvf)")
    p.add_argument("--key-delay-ms", type=int, default=None, help="Inter-keystroke delay in ms for VirtIO-Keyboard typing (default: 65 on tcg, 25 on kvm/hvf)")
    p.add_argument("--disk-utility-launch-mode", choices=("auto", "springboard-ui", "aqua-exec"), default="auto", help="Disk Utility.app launch strategy when --stages 4 is enabled (default: auto)")
    p.add_argument("--terminal-launch-mode", choices=("auto", "hotkey", "utilities-menu", "aqua-exec"), default="auto", help="Terminal.app launch strategy (default: auto)")
    p.add_argument("--proof-token", default="RXNU_AQUA_TERMINAL_OK", help="Proof string typed via QMP VirtIO-Keyboard into Terminal.app")
    return p


def run_pipeline(args: argparse.Namespace) -> int:
    pipeline_stages = int(args.stages)
    workdir = Path(tempfile.mkdtemp(prefix="rxnu_gui_verify_"))
    stage_out = workdir / "artifacts"
    stage_out.mkdir(parents=True, exist_ok=True)
    logger, watchdog = Logger(stage_out / "driver.log"), CrashWatchdog()
    qmp_sock, serial_sock = workdir / "qmp.sock", workdir / "serial.sock"
    serial = SerialConsoleClient(serial_sock, stage_out / "serial.log", logger, watchdog)
    proc: subprocess.Popen[str] | None = None
    allowed_sigterm_pids: set[int] = set()
    summary: dict[str, Any] = {"passed": False, "pipeline_stages": pipeline_stages, "stages": {}}
    try:
        env = build_toolchain_env()
        accel_mode, accel_args, virtio_iommu = resolve_accel(args.accel, args.qemu_bin)
        is_tcg = accel_mode == "tcg"
        smp = args.smp if args.smp is not None else (2 if is_tcg else 4)
        default_tcg_to = 2200 if args.stages == "4" else 1800
        timeout_sec = args.timeout_sec if args.timeout_sec is not None else (default_tcg_to if is_tcg else 420)
        cursor_settle_ms = args.cursor_settle_ms if args.cursor_settle_ms is not None else (8000 if is_tcg else 1200)
        key_delay_ms = args.key_delay_ms if args.key_delay_ms is not None else (65 if is_tcg else 25)
        poll_slice_s = 16.0 if is_tcg else 3.5
        serial.min_cmd_timeout_s = 110.0 if is_tcg else 20.0
        ovmf = resolve_ovmf(args.ovmf_code)
        esp_dir, tools_img = ensure_kernel_and_esp(env, args.skip_build, args.basesystem_img.resolve(), workdir, logger)
        qemu_cmd: list[str] = [
            args.qemu_bin, "-machine", "q35", *accel_args,
            "-smp", str(smp), "-m", f"{args.memory_mb}M,maxmem={args.memory_mb + 512}M", "-vga", "std",
            "-device", f"virtio-gpu-pci,id=vgpu0,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-device", f"virtio-keyboard-pci,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-device", f"virtio-tablet-pci,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-device", f"virtio-rng-pci,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-netdev", "user,id=net1,net=10.0.3.0/24", "-device", "e1000e,netdev=net1,mac=52:54:00:e1:00:0e",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}", "-drive", f"format=raw,snapshot=on,file=fat:{esp_dir}",
            "-drive", f"id=sata_basesystem,if=none,format=raw,snapshot=on,file={args.basesystem_img.resolve()}",
            "-device", "ide-hd,drive=sata_basesystem,bus=ide.3",
            "-drive", f"id=sata_test_tools,if=none,format=raw,snapshot=on,file={tools_img}",
            "-device", "ide-hd,drive=sata_test_tools,bus=ide.4",
        ]
        if args.devtools_img is not None:
            if not args.devtools_img.is_file():
                raise HarnessRuntimeError(f"--devtools-img not found: {args.devtools_img}")
            qemu_cmd.extend(["-drive", f"id=sata_devtools,if=none,format=raw,snapshot=on,file={args.devtools_img.resolve()}", "-device", "ide-hd,drive=sata_devtools,bus=ide.5"])
        qemu_cmd.extend([
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=ser0,path={serial_sock},server=on,wait=off", "-serial", "chardev:ser0",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-display", "none", "-no-reboot",
        ])
        summary["config"] = {
            "pipeline_stages": pipeline_stages, "accel": accel_mode, "smp": smp,
            "memory_mb": args.memory_mb, "timeout_sec": timeout_sec,
            "springboard_dwell_sec": args.springboard_dwell_sec, "cursor_settle_ms": cursor_settle_ms,
            "key_delay_ms": key_delay_ms, "disk_utility_launch_mode": args.disk_utility_launch_mode,
            "terminal_launch_mode": args.terminal_launch_mode,
        }
        logger.info(f"Booting QEMU Graphical RecoveryOS [stages={pipeline_stages}, accel={accel_mode}, smp={smp}, timeout={timeout_sec}s]...")
        boot_t0 = time.monotonic()
        hard_deadline = boot_t0 + timeout_sec - 10.0

        def check_alive(phase: str) -> float:
            serial.audit_crashes()
            rem = hard_deadline - time.monotonic()
            if rem <= 0:
                raise HarnessRuntimeError(f"Outer timeout ({timeout_sec}s) exhausted during {phase}")
            if proc is None or proc.poll() is not None:
                raise HarnessRuntimeError(f"QEMU exited unexpectedly (rc={proc.poll() if proc else None}) during {phase}")
            return rem

        proc = subprocess.Popen(qemu_cmd, cwd=str(REPO_ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        serial.connect(timeout_s=25.0, proc=proc)
        if not serial.wait_for_any(["[org.rxnu.console] /bin/bash GUI+CLI console ready"], timeout_s=130.0 if is_tcg else 45.0, proc=proc):
            raise HarnessRuntimeError("Timed out waiting for launchd GUI+CLI console banner")
        if not serial.wait_for_any(["bash-3.2#"], timeout_s=30.0, proc=proc):
            raise HarnessRuntimeError("Timed out waiting for interactive bash-3.2# prompt")

        # ==================== STAGE 1: Language Chooser.app ====================
        lc_budget = min(check_alive("stage1_spawn"), 240.0 if is_tcg else 75.0)
        logger.info(f"[Stage 1] Waiting uncontended (up to {lc_budget:.1f}s) for Language Chooser.app spawn...")
        if serial.wait_for_any(["Language Chooser.app/Contents/MacOS/Language Chooser", "launchprogresswindow"], timeout_s=lc_budget, proc=proc) is None:
            raise GateAssertionError("RecoveryOS Agent never spawned Language Chooser.app")
        s1_mid_png, s1_mid_json, s1_ready = stage_out / "stage1_poll_gop.png", stage_out / "stage1_poll_gop.json", False
        for poll_idx in range(1, 38):
            check_alive("stage1_render_poll")
            time.sleep(poll_slice_s)
            _, rep = run_fb_verifier(qmp_sock, ["--pmemsave-gop", "--out-png", str(s1_mid_png)], s1_mid_json, env, logger, f"stage1-poll-{poll_idx}")
            if rep.get("analysis", {}).get("classification") == "gui_window":
                s1_ready = True
                break
        if not s1_ready:
            raise GateAssertionError("Stage 1 failed: Language Chooser.app never rendered classification=='gui_window'")
        s1_png, s1_after_png, s1_json = stage_out / "stage1_language_chooser_gop.png", stage_out / "stage1_language_chooser_after_cursor.png", stage_out / "stage1_language_chooser.json"
        qmp_move_and_click(qmp_sock, 520, 340, click=False)
        time.sleep(5.0 if is_tcg else 1.0)
        s1_rc, s1_rep = run_fb_verifier(qmp_sock, [
            "--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "720", "--cursor-abs-y", "440",
            "--cursor-settle-ms", str(cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(s1_png), "--out-after-png", str(s1_after_png),
        ], s1_json, env, logger, "stage1-gate")
        if s1_rc != 0 or not s1_rep.get("passed"):
            raise GateAssertionError(f"Stage 1 GOP framebuffer/cursor gate failed: {s1_rep.get('failures')}")
        s1_sha = s1_rep["analysis"]["rgb_sha256"]
        logger.info("[Stage 1] Clicking Language Chooser default row (640, 344) + sending Return...")
        qmp_move_and_click(qmp_sock, 640, 344, click=True)
        time.sleep(4.0 if is_tcg else 0.7)
        with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
            qmp_send_key_chord(qmp, "ret", hold_ms=150, inter_delay_ms=60)
        summary["stages"]["stage1_language_chooser"] = {
            "passed": True, "elapsed_sec": round(time.monotonic() - boot_t0, 2), "rgb_sha256": s1_sha,
            "unique_colors": s1_rep["analysis"]["unique_colors"], "cursor_changed_pixels": s1_rep["cursor_diff"]["changed_pixels"],
            "png": s1_png.name, "report": s1_json.name,
        }

        # ==================== STAGE 2: Recovery Springboard.app + sysmond ====================
        s2_poll_png, s2_poll_json = stage_out / "stage2_poll_gop.png", stage_out / "stage2_poll_gop.json"
        s2_visual_ok, sb_started_t0 = False, None
        for sb_poll in range(1, 28):
            check_alive("stage2_transition_poll")
            time.sleep(poll_slice_s)
            _, poll_rep = run_fb_verifier(qmp_sock, ["--pmemsave-gop", "--out-png", str(s2_poll_png)], s2_poll_json, env, logger, f"stage2-poll-{sb_poll}")
            an2 = poll_rep.get("analysis", {})
            sha2, mb_edges2 = an2.get("rgb_sha256", ""), int(an2.get("menubar_region", {}).get("edge_pixels", 0))
            colors2 = int(an2.get("unique_colors", 0))
            if sha2 and sha2 != s1_sha and s2_poll_png.is_file() and (colors2 >= 2000 or mb_edges2 >= 850):
                sb_started_t0 = sb_started_t0 or time.monotonic()
                s2_visual_ok = True
                break
            if sb_poll in (9, 16) and not s2_visual_ok and an2.get("classification") == "gui_window":
                logger.info("[Stage 2] Language Chooser still visible; re-focusing (640, 344) + retrying Return...")
                qmp_move_and_click(qmp_sock, 640, 344, click=True)
                time.sleep(3.5 if is_tcg else 0.6)
                with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "ret", hold_ms=160, inter_delay_ms=60)
        if not s2_visual_ok or sb_started_t0 is None:
            raise GateAssertionError("Stage 2 failed: Recovery Springboard 4-row Utilities window + Menu Bar not observed")
        logger.info(f"[Stage 2] Dwelling >= {args.springboard_dwell_sec:.1f}s since Springboard start (T+60s _fireReleaseTimer: 0-#UD check)...")
        while (elapsed_sb := time.monotonic() - sb_started_t0) < args.springboard_dwell_sec:
            check_alive("stage2_springboard_dwell")
            time.sleep(min(2.0, args.springboard_dwell_sec - elapsed_sb))
        s2_png, s2_after_png, s2_json = stage_out / "stage2_recovery_springboard_gop.png", stage_out / "stage2_recovery_springboard_after_cursor.png", stage_out / "stage2_recovery_springboard.json"
        qmp_move_and_click(qmp_sock, 480, 320, click=False)
        time.sleep(5.0 if is_tcg else 1.0)
        s2_rc, s2_rep = run_fb_verifier(qmp_sock, [
            "--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "600", "--cursor-abs-y", "380",
            "--cursor-settle-ms", str(cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(s2_png), "--out-after-png", str(s2_after_png),
        ], s2_json, env, logger, "stage2-gate")
        if s2_rc != 0 or not s2_rep.get("passed"):
            raise GateAssertionError(f"Stage 2 GOP framebuffer/cursor gate failed: {s2_rep.get('failures')}")
        s1_to_s2_diff = compare_png_frames(s1_png, s2_png)
        s2_mb_edges = int(s2_rep["analysis"]["menubar_region"]["edge_pixels"])
        s2_sha = s2_rep["analysis"]["rgb_sha256"]
        if s2_sha == s1_sha or (s1_to_s2_diff.get("changed_pixels", 0) < 5000 and s2_mb_edges < 80):
            raise GateAssertionError(f"Stage 2 frame failed visual diff vs Stage 1 (changed={s1_to_s2_diff.get('changed_pixels')}, mb_edges={s2_mb_edges})")
        _, ps_s2 = serial.run_cmd("/bin/ps auxww; /usr/sbin/sysctl kern.rxnu_sched_dump", "s2_ps", proc, timeout_s=35.0)
        watchdog.check_sched_exits(ps_s2)
        if "Recovery Springboard.app/Contents/MacOS/Recovery Springboard" not in ps_s2.split("kern.rxnu_sched_dump:")[0]:
            raise GateAssertionError("Stage 2 failed: Recovery Springboard.app is NOT alive after dwell window")
        rc_pg_ws, out_pg_ws = serial.run_cmd("/usr/bin/pgrep -x WindowServer", "s2_pgrep_ws", proc, timeout_s=25.0)
        ws_pid = parse_first_pid(out_pg_ws)
        if rc_pg_ws != 0 or ws_pid is None:
            raise GateAssertionError(f"Stage 2 /usr/bin/pgrep -x WindowServer failed (rc={rc_pg_ws}):\n{out_pg_ws}")
        rc_pg_sb, out_pg_sb = serial.run_cmd('/usr/bin/pgrep -f "Recovery Springboard"', "s2_pgrep_sb", proc, timeout_s=25.0)
        sb_pid = parse_first_pid(out_pg_sb)
        if rc_pg_sb != 0 or sb_pid is None:
            raise GateAssertionError(f'Stage 2 /usr/bin/pgrep -f "Recovery Springboard" failed (rc={rc_pg_sb}):\n{out_pg_sb}')
        rc_pk_ws, out_pk_ws = serial.run_cmd("/usr/bin/pkill -0 WindowServer", "s2_pkill0_ws", proc, timeout_s=25.0)
        if rc_pk_ws != 0 or "sysmond service not found" in out_pk_ws or "Cannot get process list" in out_pk_ws:
            raise GateAssertionError(f"Stage 2 /usr/bin/pkill -0 WindowServer failed (rc={rc_pk_ws}):\n{out_pk_ws}")
        summary["stages"]["stage2_recovery_springboard"] = {
            "passed": True, "elapsed_sec": round(time.monotonic() - boot_t0, 2),
            "dwell_elapsed_sec": round(time.monotonic() - sb_started_t0, 2),
            "windowserver_pid": ws_pid, "springboard_pid": sb_pid, "rgb_sha256": s2_sha,
            "changed_pixels_vs_stage1": s1_to_s2_diff["changed_pixels"], "menubar_edge_pixels": s2_mb_edges,
            "sysmond_pgrep_pkill_rc": 0, "png": s2_png.name, "report": s2_json.name,
        }

        pre_terminal_png, pre_terminal_sha = s2_png, s2_sha

        # ==================== STAGE 3 (when --stages 4): Disk Utility.app + diskutil list + Cmd+Q ====================
        if args.stages == "4":
            def query_disk_utility_pid(tag: str) -> int | None:
                rc_d, out_d = serial.run_cmd(
                    '/usr/bin/pgrep -x "Disk Utility" || /usr/bin/pgrep -f "Disk Utility.app/Contents/MacOS/Disk Utility"',
                    tag, proc, timeout_s=25.0,
                )
                return parse_first_pid(out_d) if rc_d == 0 else None

            def poll_disk_utility_pid(wait_budget_s: float, tag_prefix: str) -> int | None:
                t_end = time.monotonic() + wait_budget_s
                attempt = 0
                while time.monotonic() < t_end:
                    check_alive("stage_du_poll_pid")
                    time.sleep(12.0 if is_tcg else 1.5)
                    attempt += 1
                    if (d_pid := query_disk_utility_pid(f"{tag_prefix}_{attempt}")) is not None:
                        return d_pid
                return None

            du_pid, du_launch_used, du_mode = None, "", args.disk_utility_launch_mode
            r4_x, r4_y = SPRINGBOARD_ROW4_DISK_UTILITY_CENTER
            cont_x, cont_y = SPRINGBOARD_CONTINUE_BUTTON_CENTER
            if du_mode in ("auto", "springboard-ui") and du_pid is None:
                logger.info(f"[Stage Disk Utility] Clicking Row 4 'Disk Utility' ({r4_x}, {r4_y}) -> Continue ({cont_x}, {cont_y})...")
                qmp_move_and_click(qmp_sock, r4_x, r4_y, click=True)
                time.sleep(2.0 if is_tcg else 0.5)
                qmp_move_and_click(qmp_sock, cont_x, cont_y, click=True)
                if (du_pid := poll_disk_utility_pid(36.0 if is_tcg else 10.0, "du_pgrep_ui1")) is not None:
                    du_launch_used = "springboard_row4_continue"
            if du_mode in ("auto", "springboard-ui") and du_pid is None:
                r1_x, r1_y = SPRINGBOARD_ROW1_CENTER
                logger.info(f"[Stage Disk Utility] Retrying UI launch via Row 1 ({r1_x}, {r1_y}) + Tabx3 + Space & double-click ({r4_x}, {r4_y})...")
                qmp_move_and_click(qmp_sock, r1_x, r1_y, click=True)
                time.sleep(1.5 if is_tcg else 0.4)
                with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
                    for _ in range(3):
                        qmp_send_key_chord(qmp, "tab", hold_ms=70, inter_delay_ms=140 if is_tcg else 45)
                    qmp_send_key_chord(qmp, "spc", hold_ms=90, inter_delay_ms=80)
                if (du_pid := poll_disk_utility_pid(24.0 if is_tcg else 7.0, "du_pgrep_tab")) is not None:
                    du_launch_used = "springboard_tab3_space"
                else:
                    qmp_move_and_click(qmp_sock, r4_x, r4_y, click=True, clicks=2)
                    time.sleep(1.5 if is_tcg else 0.4)
                    qmp_move_and_click(qmp_sock, cont_x, cont_y, click=True)
                    if (du_pid := poll_disk_utility_pid(24.0 if is_tcg else 7.0, "du_pgrep_dbl")) is not None:
                        du_launch_used = "springboard_row4_double_click"
            if du_mode in ("auto", "aqua-exec") and du_pid is None:
                logger.info(f"[Stage Disk Utility] Launching Disk Utility.app inside Aqua bootstrap (bsexec {sb_pid})...")
                serial.run_cmd(
                    f"/bin/launchctl bsexec {sb_pid} '{DISK_UTILITY_MACHO_PATH}' -NSDisabledCharacterPaletteMenuItem YES -AppleKeyboardUIMode 2 -ApplePersistenceIgnoreState YES </dev/null >{GUEST_DISK_UTILITY_LOG_PATH} 2>&1 &",
                    "du_bsexec", proc, timeout_s=25.0,
                )
                if (du_pid := poll_disk_utility_pid(36.0 if is_tcg else 12.0, "du_pgrep_bs")) is not None:
                    du_launch_used = f"launchctl_bsexec_{sb_pid}"
            if du_pid is None:
                raise GateAssertionError(f"Stage Disk Utility failed: Disk Utility.app did not start (mode={du_mode})")

            du_poll_png = stage_out / "stage_disk_utility_poll_gop.png"
            du_prev_png = stage_out / "stage_disk_utility_prev_gop.png"
            du_poll_json = stage_out / "stage_disk_utility_poll.json"
            du_window_seen, du_window_settled, du_settle_polls, s2_to_du_pixels = False, False, 0, 0
            for du_poll in range(1, 32):
                check_alive("stage_du_window_poll")
                time.sleep(poll_slice_s)
                _, du_poll_rep = run_fb_verifier(qmp_sock, ["--pmemsave-gop", "--out-png", str(du_poll_png)], du_poll_json, env, logger, f"stage-du-poll-{du_poll}")
                an_du = du_poll_rep.get("analysis", {})
                cur_du_sha = an_du.get("rgb_sha256", "")
                if an_du.get("classification") == "gui_window" and cur_du_sha and cur_du_sha != s2_sha and du_poll_png.is_file():
                    cur_delta = int(compare_png_frames(s2_png, du_poll_png).get("changed_pixels", 0))
                    if cur_delta >= 25000:
                        s2_to_du_pixels = cur_delta
                        if not du_window_seen:
                            du_window_seen = True
                            shutil.copy2(du_poll_png, du_prev_png)
                            logger.info(
                                f"[Stage Disk Utility] Window rendered (delta={cur_delta} px vs Stage 2); "
                                "waiting extra settle poll for storagekitd initialPopulateComplete..."
                            )
                            continue
                        du_settle_polls += 1
                        inter_delta = int(compare_png_frames(du_prev_png, du_poll_png).get("changed_pixels", 0)) if du_prev_png.is_file() else 0
                        shutil.copy2(du_poll_png, du_prev_png)
                        logger.info(f"[Stage Disk Utility] Settle poll {du_settle_polls}: inter_frame_changed={inter_delta} px")
                        if inter_delta <= 150 or du_settle_polls >= 3:
                            du_window_settled = True
                            break
            if not du_window_seen or not du_window_settled:
                raise GateAssertionError(
                    f"Stage Disk Utility failed: Aqua split-view window never rendered/settled (seen={du_window_seen}, delta={s2_to_du_pixels})"
                )

            rc_du_cli, out_du_cli = serial.run_cmd("/usr/sbin/diskutil list", "du_diskutil_list", proc, timeout_s=75.0)
            if rc_du_cli != 0 or "disk0" not in out_du_cli or "Apple_HFS" not in out_du_cli:
                raise GateAssertionError(
                    f"Stage Disk Utility /usr/sbin/diskutil list failed (rc={rc_du_cli}, expected disk0 + Apple_HFS):\n{out_du_cli[-900:]}"
                )
            _, out_sk = serial.run_cmd('/usr/bin/pgrep -x storagekitd || true', "du_pgrep_sk", proc, timeout_s=25.0)
            sk_pid = parse_first_pid(out_sk)
            if query_disk_utility_pid("du_alive_pre_gate") is None:
                raise GateAssertionError("Stage Disk Utility failed: Disk Utility.app exited unexpectedly before GOP gate")

            du_png = stage_out / "stage_disk_utility_gop.png"
            du_after_png = stage_out / "stage_disk_utility_after_cursor.png"
            du_json = stage_out / "stage_disk_utility.json"
            qmp_move_and_click(qmp_sock, 500, 330, click=False)
            time.sleep(5.0 if is_tcg else 1.0)
            du_rc, du_rep = run_fb_verifier(qmp_sock, [
                "--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "680", "--cursor-abs-y", "420",
                "--cursor-settle-ms", str(cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
                "--out-png", str(du_png), "--out-after-png", str(du_after_png),
            ], du_json, env, logger, "stage-disk-utility-gate")
            if du_rc != 0 or not du_rep.get("passed"):
                raise GateAssertionError(f"Stage Disk Utility GOP framebuffer/cursor gate failed: {du_rep.get('failures')}")
            du_sha = du_rep["analysis"]["rgb_sha256"]
            s2_to_du_pixels = int(compare_png_frames(s2_png, du_png).get("changed_pixels", 0))
            if du_sha == s2_sha or s2_to_du_pixels < 25000:
                raise GateAssertionError(f"Stage Disk Utility frame failed visual diff vs Stage 2 (changed={s2_to_du_pixels} < 25000)")

            logger.info("[Stage Disk Utility] Focusing Disk Utility (640, 360) + injecting Cmd+Q to return to Recovery Springboard...")
            qmp_move_and_click(qmp_sock, 640, 360, click=True)
            time.sleep(2.0 if is_tcg else 0.5)
            with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

            def wait_disk_utility_exit(wait_budget_s: float, prefix: str) -> bool:
                t_end = time.monotonic() + wait_budget_s
                idx = 0
                while time.monotonic() < t_end:
                    check_alive("stage_du_wait_exit")
                    time.sleep(5.0 if is_tcg else 1.0)
                    idx += 1
                    if query_disk_utility_pid(f"{prefix}_{idx}") is None:
                        return True
                return False

            du_exited, du_quit_method = wait_disk_utility_exit(22.0 if is_tcg else 6.0, "du_quit_poll1"), "cmd_q"
            if not du_exited:
                logger.info("[Stage Disk Utility] Disk Utility still running after 1st Cmd+Q; re-focusing (640, 360) and retrying Cmd+Q...")
                qmp_move_and_click(qmp_sock, 640, 360, click=True)
                time.sleep(1.5 if is_tcg else 0.4)
                with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=110, inter_delay_ms=80)
                if wait_disk_utility_exit(22.0 if is_tcg else 6.0, "du_quit_poll2"):
                    du_exited, du_quit_method = True, "cmd_q_retry"
            if not du_exited:
                logger.info("[Stage Disk Utility] Sending pkill -TERM -x 'Disk Utility' fallback...")
                allowed_sigterm_pids.add(du_pid)
                serial.run_cmd('/usr/bin/pkill -TERM -x "Disk Utility" || true', "du_pkill_term", proc, timeout_s=25.0)
                if wait_disk_utility_exit(18.0 if is_tcg else 5.0, "du_quit_poll3"):
                    du_exited, du_quit_method = True, "pkill_term_fallback"
            if not du_exited:
                raise GateAssertionError(f"Stage Disk Utility failed: Disk Utility (pid={du_pid}) did not exit after Cmd+Q")

            _, out_du_sched = serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", "du_sched_audit", proc, timeout_s=30.0)
            watchdog.check_sched_exits(out_du_sched, allowed_sigterm_pids=allowed_sigterm_pids)
            du_exit_code = parse_sched_exit_code(out_du_sched, du_pid)
            if du_quit_method != "pkill_term_fallback" and du_exit_code is not None and du_exit_code != 0:
                raise GateAssertionError(f"Stage Disk Utility exited with non-zero code={du_exit_code} after {du_quit_method}")

            post_du_png = stage_out / "stage_post_disk_utility_springboard_gop.png"
            post_du_json = stage_out / "stage_post_disk_utility_springboard.json"
            sb_restored, du_to_sb_pixels, post_du_sha = False, 0, ""
            for rs_poll in range(1, 18):
                check_alive("stage_du_restore_springboard_poll")
                time.sleep(poll_slice_s)
                _, rs_rep = run_fb_verifier(qmp_sock, ["--pmemsave-gop", "--out-png", str(post_du_png)], post_du_json, env, logger, f"stage-du-restore-{rs_poll}")
                an_rs = rs_rep.get("analysis", {})
                rs_sha = an_rs.get("rgb_sha256", "")
                rs_colors = int(an_rs.get("unique_colors", 0))
                rs_mb_edges = int(an_rs.get("menubar_region", {}).get("edge_pixels", 0))
                if an_rs.get("classification") == "gui_window" and rs_sha and rs_sha != du_sha and post_du_png.is_file():
                    du_to_sb_pixels = int(compare_png_frames(du_png, post_du_png).get("changed_pixels", 0))
                    if du_to_sb_pixels >= 20000 and (rs_colors >= 1500 or rs_mb_edges >= 80):
                        sb_restored, post_du_sha = True, rs_sha
                        break
            if not sb_restored:
                raise GateAssertionError(
                    f"Stage Disk Utility handoff failed: Recovery Springboard window did not restore after Cmd+Q (delta={du_to_sb_pixels})"
                )
            pre_terminal_png, pre_terminal_sha = post_du_png, post_du_sha
            summary["stages"]["stage_disk_utility"] = {
                "passed": True, "elapsed_sec": round(time.monotonic() - boot_t0, 2),
                "disk_utility_pid": du_pid, "storagekitd_pid": sk_pid,
                "launch_method": du_launch_used, "quit_method": du_quit_method,
                "exit_code": du_exit_code if du_exit_code is not None else 0,
                "diskutil_list_rc": rc_du_cli, "changed_pixels_vs_stage2": s2_to_du_pixels,
                "restored_springboard_changed_pixels": du_to_sb_pixels,
                "restored_springboard_rgb_sha256": pre_terminal_sha,
                "rgb_sha256": du_sha, "cursor_changed_pixels": du_rep["cursor_diff"]["changed_pixels"],
                "png": du_png.name, "report": du_json.name,
            }

        # ==================== FINAL STAGE: Terminal.app Aqua Window & VirtIO-Keyboard ====================
        term_stage_tag = "Stage 4" if args.stages == "4" else "Stage 3"
        rc_prep, out_prep = serial.run_cmd(f"/bin/rm -f {GUEST_PROOF_PATH} && /usr/sbin/sysctl kern.hid_input_summary", "s3_prep", proc, timeout_s=25.0)
        if rc_prep != 0:
            raise HarnessRuntimeError(f"Failed to clear {term_stage_tag} proof path before Terminal launch")
        hid_events_before = parse_hid_event_count(out_prep)

        def poll_terminal_pid(wait_budget_s: float) -> int | None:
            t_end = time.monotonic() + wait_budget_s
            while time.monotonic() < t_end:
                check_alive("stage3_poll_terminal_pid")
                time.sleep(15.0 if is_tcg else 1.5)
                rc_t, out_t = serial.run_cmd("/usr/bin/pgrep -x Terminal", "s3_pgrep_term", proc, timeout_s=25.0)
                if rc_t == 0 and (t_pid := parse_first_pid(out_t)) is not None:
                    return t_pid
            return None

        term_pid, launch_used, mode = None, "", args.terminal_launch_mode
        if mode in ("auto", "hotkey") and term_pid is None:
            logger.info(f"[{term_stage_tag}] Focusing Recovery Springboard (520, 160) + injecting Cmd+Shift+T...")
            qmp_move_and_click(qmp_sock, 520, 160, click=True)
            time.sleep(2.0 if is_tcg else 0.8)
            with QmpSession(qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
            if (term_pid := poll_terminal_pid(36.0 if is_tcg else 10.0)) is not None:
                launch_used = "hotkey_cmd_shift_t"
        if mode in ("auto", "utilities-menu") and term_pid is None:
            mb_ux, mb_uy = MENUBAR_UTILITIES_CENTER
            logger.info(f"[{term_stage_tag}] Clicking Menu Bar Utilities ({mb_ux}, {mb_uy}) -> Terminal ({mb_ux}, 56)...")
            qmp_move_and_click(qmp_sock, mb_ux, mb_uy, click=True)
            time.sleep(2.5 if is_tcg else 0.8)
            qmp_move_and_click(qmp_sock, mb_ux, 56, click=True)
            if (term_pid := poll_terminal_pid(36.0 if is_tcg else 10.0)) is not None:
                launch_used = "menubar_utilities_click"
        if mode in ("auto", "aqua-exec") and term_pid is None:
            logger.info(f"[{term_stage_tag}] Launching Terminal.app inside Aqua bootstrap (bsexec {sb_pid})...")
            serial.run_cmd(
                f"/bin/launchctl bsexec {sb_pid} '{TERMINAL_MACHO_PATH}' -StartupAction 1 -ApplePersistenceIgnoreState YES </dev/null >{GUEST_TERM_LOG_PATH} 2>&1 &",
                "s3_bsexec_term", proc, timeout_s=25.0,
            )
            if (term_pid := poll_terminal_pid(32.0 if is_tcg else 12.0)) is not None:
                launch_used = f"launchctl_bsexec_{sb_pid}"
        if term_pid is None:
            raise GateAssertionError(f"{term_stage_tag} failed: Terminal.app did not start (mode={mode})")
        s3_pre_png, s3_pre_json = stage_out / "stage3_terminal_pre_input_gop.png", stage_out / "stage3_terminal_pre_input.json"
        pty_ready, s3_window_ready, pre_to_s3_pixels = False, False, 0
        for t_poll in range(1, 30):
            check_alive("stage3_pty_and_window_poll")
            time.sleep(poll_slice_s)
            _, rep3 = run_fb_verifier(qmp_sock, ["--pmemsave-gop", "--out-png", str(s3_pre_png)], s3_pre_json, env, logger, f"stage3-window-poll-{t_poll}")
            an3 = rep3.get("analysis", {})
            if an3.get("classification") == "gui_window" and an3.get("rgb_sha256") != pre_terminal_sha and int(an3.get("unique_colors", 0)) >= 235 and s3_pre_png.is_file():
                if (pre_to_s3_pixels := int(compare_png_frames(pre_terminal_png, s3_pre_png).get("changed_pixels", 0))) >= 15000:
                    s3_window_ready = True
            if s3_window_ready and not pty_ready:
                rc_pty, _ = serial.run_cmd("([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ]) && /usr/bin/pgrep -P " + str(term_pid), f"s3_pty_{t_poll}", proc, timeout_s=30.0)
                if rc_pty == 0:
                    pty_ready = True
            if pty_ready and s3_window_ready:
                break
        if not s3_window_ready:
            raise GateAssertionError(f"{term_stage_tag} failed: Terminal.app Aqua gui_window never composited (delta={pre_to_s3_pixels})")
        if not pty_ready:
            raise GateAssertionError(f"{term_stage_tag} failed: Terminal.app child PTY (/dev/ttys000 / -bash) never materialized")
        term_cx, term_cy = find_window_click_target(s3_pre_png)
        typed_cmd = f"echo {args.proof_token} > {GUEST_PROOF_PATH}\r"
        logger.info(f"[{term_stage_tag}] Clicking Terminal TTView ({term_cx}, {term_cy}) + streaming QMP keystrokes ({len(typed_cmd)} chars)...")
        qmp_move_and_click(qmp_sock, term_cx, term_cy, click=True)
        time.sleep(3.5 if is_tcg else 0.8)
        with QmpSession(qmp_sock, timeout_sec=20.0) as qmp:
            sent_ev_count = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=key_delay_ms)
            time.sleep(1.2 if is_tcg else 0.3)
            sent_ev_count += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(key_delay_ms, 75 if is_tcg else 25))
        proof_verified, retried_typing = False, False
        for p_idx in range(1, 19):
            check_alive("stage3_proof_poll")
            time.sleep(8.5 if is_tcg else 1.5)
            rc_pf, out_pf = serial.run_cmd(f"[ -s {GUEST_PROOF_PATH} ] && /bin/cat {GUEST_PROOF_PATH}", f"s3_proof_{p_idx}", proc, timeout_s=25.0)
            if rc_pf == 0 and args.proof_token in [ln.strip() for ln in out_pf.splitlines()]:
                proof_verified = True
                break
            if not retried_typing and p_idx == 10:
                retried_typing = True
                logger.info(f"[{term_stage_tag}] Re-focusing Terminal TTView ({term_cx}, {term_cy}) + re-streaming command once...")
                qmp_move_and_click(qmp_sock, term_cx, term_cy, click=True)
                time.sleep(3.0 if is_tcg else 0.8)
                with QmpSession(qmp_sock, timeout_sec=20.0) as qmp:
                    sent_ev_count += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(key_delay_ms, 85 if is_tcg else 25))
        if not proof_verified:
            raise GateAssertionError(f"{term_stage_tag} failed: Terminal.app PTY shell did not write {args.proof_token!r} to {GUEST_PROOF_PATH}")
        s3_png, s3_after_png, s3_json = stage_out / "stage3_terminal_aqua_gop.png", stage_out / "stage3_terminal_aqua_after_cursor.png", stage_out / "stage3_terminal_aqua.json"
        qmp_move_and_click(qmp_sock, 540, 350, click=False)
        time.sleep(5.0 if is_tcg else 1.0)
        s3_rc, s3_rep = run_fb_verifier(qmp_sock, [
            "--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "700", "--cursor-abs-y", "430",
            "--cursor-settle-ms", str(cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(s3_png), "--out-after-png", str(s3_after_png),
        ], s3_json, env, logger, "stage3-gop-gate")
        if s3_rc != 0 or not s3_rep.get("passed"):
            raise GateAssertionError(f"{term_stage_tag} GOP framebuffer/cursor gate failed: {s3_rep.get('failures')}")
        s3_both_png, s3_both_json = stage_out / "stage3_screendump_both.png", stage_out / "stage3_screendump_both.json"
        s3_b_rc, s3_b_rep = run_fb_verifier(qmp_sock, [
            "--device", "both", "--cursor-diff", "--cursor-abs-x", "760", "--cursor-abs-y", "460",
            "--cursor-settle-ms", str(cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(s3_both_png),
        ], s3_both_json, env, logger, "stage3-both-gate")
        if s3_b_rc != 0 or not s3_b_rep.get("passed"):
            raise GateAssertionError(f"{term_stage_tag} multi-head (--device both) gate failed: {s3_b_rep.get('failures')}")
        rc_end, out_end = serial.run_cmd(
            "/usr/sbin/sysctl kern.hid_input_summary kern.rxnu_sched_dump",
            "s3_final_audit", proc, timeout_s=75.0,
        )
        watchdog.check_sched_exits(out_end, allowed_sigterm_pids=allowed_sigterm_pids)
        sched_section = out_end.split("kern.rxnu_sched_dump:", 1)[1] if "kern.rxnu_sched_dump:" in out_end else ""
        alive_checks = (
            any(ln.startswith(f"{ws_pid}\t") and "WindowServer" in ln for ln in sched_section.splitlines())
            and any(ln.startswith(f"{sb_pid}\t") and "Recovery Springboard" in ln for ln in sched_section.splitlines())
            and any(ln.startswith(f"{term_pid}\t") and "Terminal" in ln for ln in sched_section.splitlines())
        )
        if rc_end != 0 or not alive_checks:
            raise GateAssertionError(f"{term_stage_tag} final process liveness audit failed (Terminal/Springboard/WindowServer)")
        hid_events_after = parse_hid_event_count(out_end)
        summary["stages"]["stage3_terminal_aqua"] = {
            "passed": True, "elapsed_sec": round(time.monotonic() - boot_t0, 2),
            "terminal_pid": term_pid, "launch_method": launch_used,
            "changed_pixels_vs_stage2": pre_to_s3_pixels,
            "changed_pixels_vs_pre_terminal": pre_to_s3_pixels,
            "sent_ev_key_transitions": sent_ev_count,
            "hid_events_delta": hid_events_after - hid_events_before, "proof_token": args.proof_token,
            "rgb_sha256": s3_rep["analysis"]["rgb_sha256"], "gop_png": s3_png.name,
            "gop_report": s3_json.name, "multihead_report": s3_both_json.name,
        }
        summary["passed"], summary["crash_count"], summary["total_elapsed_sec"] = True, 0, round(time.monotonic() - boot_t0, 2)
        logger.info(
            f"ALL {pipeline_stages} GRAPHICAL RECOVERYOS STAGES PASSED in {summary['total_elapsed_sec']:.1f}s "
            f"(ws={ws_pid}, sb={sb_pid}, term={term_pid}, crashes=0)!"
        )
        return EXIT_OK
    except GateAssertionError as exc:
        summary["error"] = str(exc)
        logger.info(f"[GATE-ASSERTION-FAILED] {exc}")
        return EXIT_ASSERTION_FAILED
    except (HarnessRuntimeError, QmpError, subprocess.SubprocessError, OSError, ValueError) as exc:
        summary["error"] = str(exc)
        logger.info(f"[HARNESS-RUNTIME-ERROR] {exc}")
        return EXIT_RUNTIME_ERROR
    finally:
        (stage_out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        if proc is not None and proc.poll() is None:
            try:
                serial.send_paced("/sbin/reboot -q")
                proc.wait(timeout=4.0)
            except Exception:
                pass
        if proc is not None and proc.poll() is None and qmp_sock.exists():
            try:
                with QmpSession(qmp_sock, timeout_sec=3.0) as qmp:
                    qmp.execute("quit")
                proc.wait(timeout=3.0)
            except Exception:
                pass
        serial.close()
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=4.0)
        if args.artifact_dir is not None:
            out_dir = args.artifact_dir.resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
            for item in stage_out.iterdir():
                if item.is_file():
                    shutil.copy2(item, out_dir / item.name)
        if not args.keep_workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    return run_pipeline(build_arg_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
