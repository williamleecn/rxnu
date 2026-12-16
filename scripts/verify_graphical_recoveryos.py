#!/usr/bin/env python3
"""Portable 3..10-Stage macOS 15.2 Sequoia Graphical RecoveryOS Golden Jubilee Verifier.

Drives and asserts the complete unmodified Apple Graphical RecoveryOS pipeline on RXNU:
  - Stage 1 (`Language Chooser.app`): GOP `--pmemsave-gop --cursor-diff --assert-gui-window
    --assert-cursor-move` (`(520, 340)` -> `(720, 440)`), click `(640, 344)` + `Return`.
  - Stage 2 (`Recovery Springboard.app` + `sysmond` `pgrep`/`pkill`): Clean `status:0` exit of
    `Language Chooser`, visual/menubar change vs Stage 1, survival past `T + 60.0s`
    `_fireReleaseTimer:` (`--springboard-dwell-sec`, default 65s) with 0 `#UD` crashes, GOP
    cursor gate, and batched `RC=0` on `/usr/bin/pgrep` & `/usr/bin/pkill -0` via `sysmond`.
  - Stage 3 (`--stages 10` default: `Recovery Log` / `IFXLogWindowController` Dual-Window Aqua
    Compositing): `Cmd+L` (or `Window -> Installer Log` `(310, 12) -> (310, 40)`), asserts
    `16000 <= open_changed_pixels <= 620000` simultaneous floating window compositing, GOP cursor
    gate, and `Cmd+W` / traffic-light close restoration (`residual_pixels <= 4500`).
  - Utility Stages (`--stages 4..10`, default `10`, or `--utilities`):
    * `Disk Utility.app` v22.7 (Row 4 `(640, 451)` + `Continue` `(825, 522)`, `diskutil list`, `Cmd+Q`)
    * `Safari.app` v18.2 (Row 3 `(640, 359)` + `Continue`, `RecoveryInformationIntel.html`, WebKit XPC, `Cmd+Q`)
    * `Time Machine System Restore.app` (Row 1 `(640, 175)` + `Continue`, GOP cursor gate, `Cmd+Q`)
    * `Install macOS Sequoia.app` (Row 2 `(640, 267)` + `Continue`, `InstallAssistant`, `Cmd+Q` + `NSAlert` Quit `exit_code=0`)
    * `Startup Disk.app` (Apple Menu `(18, 12)` + safe `NSMenu` `"sta"` / `Up` + `Return`, GOP cursor gate, `Cmd+Q`)
    * `Startup Security Utility.app` (Menu Bar `Utilities` `(244, 12) -> (244, 40)`, GOP cursor gate, `Cmd+Q`)
  - Final Stage (`Terminal.app` v2.14 Aqua Window, VirtIO-Keyboard PTY & Loopback TCP/HTTP `200 OK`):
    `Cmd+Shift+T`, `TTView` `(638, 330)` VirtIO-Keyboard execution of `nc -l` + `curl` loopback HTTP
    `200 OK` (`RXNU_LOOPBACK_HTTP_200_OK:RXNU_AQUA_TERMINAL_OK`), and GOP + `--device both` gates.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from recoveryos_gui_stages import (  # noqa: E402,F401
    ALL_RECOVERY_UTILITY_SPECS, ASCII_TO_QCODE, DISK_UTILITY_SPEC, GUEST_HTTP_RESP_PATH,
    GUEST_HTTP_SCRIPT_PATH, GUEST_PROOF_PATH, GUEST_TERM_LOG_PATH, GUEST_VAR_TMP_ROOT,
    INSTALL_MACOS_MACHO_PATH, INSTALL_MACOS_SPEC, LOOPBACK_HTTP_TOKEN, MENUBAR_APPLE_CENTER,
    MENUBAR_APPLE_STARTUP_DISK_CENTER, MENUBAR_UTILITIES_CENTER, MENUBAR_UTILITIES_STARTUP_SECURITY_CENTER,
    MENUBAR_UTILITIES_TERMINAL_CENTER, MENUBAR_WINDOW_CENTER, MENUBAR_WINDOW_RECOVERY_LOG_CENTER,
    RECOVERY_LOG_CLOSE_BTN_FALLBACK, RECOVERY_LOG_VIEW_CENTER, SAFARI_RECOVERY_HTML_URL,
    SAFARI_SPEC, SCREEN_H, SCREEN_W, SPRINGBOARD_CONTINUE_BUTTON_CENTER,
    SPRINGBOARD_ROW1_TIME_MACHINE_CENTER, SPRINGBOARD_ROW2_INSTALL_MACOS_CENTER,
    SPRINGBOARD_ROW3_SAFARI_CENTER, SPRINGBOARD_ROW4_DISK_UTILITY_CENTER,
    SPRINGBOARD_TITLEBAR_FOCUS_CENTER, STAGE4_APP_SPECS, STARTUP_DISK_MACHO_PATH,
    STARTUP_DISK_SPEC, STARTUP_SECURITY_SPEC, TABLET_ABS_MAX, TERMINAL_TTVIEW_CENTER,
    TIME_MACHINE_SPEC, UTILITY_SPECS_BY_KEY, GateAssertionError, HarnessRuntimeError,
    PipelineContext, SpringboardUtilitySpec, compare_png_frames, dump_guest_diagnostics_on_failure,
    extract_marked_section, find_window_click_target, locate_alert_quit_button, parse_first_pid,
    parse_hid_event_count, parse_sched_exit_code, parse_tag_int, qmp_key_event, qmp_move_and_click,
    qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier, run_final_stage_terminal_aqua,
    run_springboard_utility_cycle, run_stage3_recovery_log_compositing,
)
from verify_qemu_framebuffer import EXIT_ASSERTION_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, QmpError, QmpSession  # noqa: E402

DEFAULT_PIPELINE_STAGES = 10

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
    "Disk Utility", "storagekitd", "Safari",
    "Time Machine System Restore", "InstallAssistant",
    "Startup Disk", "Startup Security Utility", "Terminal",
)
CLEAN_CHILD_TEARDOWN_PREFIXES = (
    "com.apple.WebKit",
    "com.apple.Safari",
    "com.apple.OSInstallerSetup",
    "osinstallersetupd",
)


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
            if m := pattern.search(chunk):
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
                if allowed_sigterm_pids and pid_val in allowed_sigterm_pids and code_val in (-15, -9):
                    continue
                if (
                    comm.startswith(CLEAN_CHILD_TEARDOWN_PREFIXES)
                    or "osinstallersetupd" in comm
                    or "OSInstallerSetup" in comm
                ) and code_val in (-15, -9):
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
        start_offset: int = 0, poll_s: float = 0.35,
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
        return next((sub for sub in substrings if sub in self.text(start_offset)), None)

    def send_paced(self, line: str, chunk_size: int = 24, delay_s: float = 0.015) -> None:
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
        stripped = cmd.rstrip()
        sep = " " if stripped.endswith("&") else "; "
        self.send_paced(f'{stripped}{sep}echo "{marker[:half]}""{marker[half:]}_RC=$?"')
        tok, eff_to = f"{marker}_RC=", max(timeout_s, self.min_cmd_timeout_s)
        hit = self.wait_for_any([tok], timeout_s=eff_to, proc=proc, start_offset=off, poll_s=0.2)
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
    env: dict[str, str], skip_build: bool, basesystem_img: Path, workdir: Path, logger: Logger, no_cs_verify: bool = False,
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
    subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui", *(("--no-cs-verify",) if no_cs_verify else ()), "--out", str(tools_img)],
        cwd=str(REPO_ROOT), env=env, check=True, timeout=90,
    )
    esp_dir = workdir / "esp_root"
    (esp_dir / "EFI/BOOT").mkdir(parents=True, exist_ok=True)
    (esp_dir / "EFI/RXNU").mkdir(parents=True, exist_ok=True)
    shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
    shutil.copy2(kernel_elf, esp_dir / "EFI/RXNU/KERNEL.ELF")
    shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    return esp_dir, tools_img


def run_stage1_language_chooser(ctx: PipelineContext) -> tuple[dict[str, Any], Path, str]:
    lc_budget = min(ctx.check_alive("stage1_spawn"), 240.0 if ctx.is_tcg else 75.0)
    ctx.logger.info(f"[Stage 1] Waiting uncontended (up to {lc_budget:.1f}s) for Language Chooser.app spawn...")
    if ctx.serial.wait_for_any(
        ["Language Chooser.app/Contents/MacOS/Language Chooser", "launchprogresswindow"],
        timeout_s=lc_budget, proc=ctx.proc,
    ) is None:
        dump_guest_diagnostics_on_failure(ctx, "stage1_spawn_timeout")
        raise GateAssertionError("RecoveryOS Agent never spawned Language Chooser.app")
    s1_mid_png, s1_mid_json, s1_ready = ctx.stage_out / "stage1_poll_gop.png", ctx.stage_out / "stage1_poll_gop.json", False
    for poll_idx in range(1, 76):
        ctx.check_alive("stage1_render_poll")
        time.sleep(ctx.poll_slice_s)
        _, rep = run_fb_verifier(
            ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s1_mid_png)],
            s1_mid_json, ctx.env, ctx.logger, f"stage1-poll-{poll_idx}", ctx.repo_root,
        )
        if rep.get("analysis", {}).get("classification") == "gui_window":
            s1_ready = True
            break
    if not s1_ready:
        dump_guest_diagnostics_on_failure(ctx, "stage1_render_timeout")
        raise GateAssertionError("Stage 1 failed: Language Chooser.app never rendered classification=='gui_window'")
    s1_png = ctx.stage_out / "stage1_language_chooser_gop.png"
    s1_after_png = ctx.stage_out / "stage1_language_chooser_after_cursor.png"
    s1_json = ctx.stage_out / "stage1_language_chooser.json"
    qmp_move_and_click(ctx.qmp_sock, 520, 340, click=False)
    time.sleep(1.1 if ctx.is_tcg else 0.45)
    s1_rc, s1_rep = run_fb_verifier(ctx.qmp_sock, [
        "--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "720", "--cursor-abs-y", "440",
        "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
        "--out-png", str(s1_png), "--out-after-png", str(s1_after_png),
    ], s1_json, ctx.env, ctx.logger, "stage1-gate", ctx.repo_root)
    if s1_rc != 0 or not s1_rep.get("passed"):
        dump_guest_diagnostics_on_failure(ctx, "stage1_gop_gate")
        raise GateAssertionError(f"Stage 1 GOP framebuffer/cursor gate failed: {s1_rep.get('failures')}")
    s1_sha = s1_rep["analysis"]["rgb_sha256"]
    ctx.logger.info("[Stage 1] Clicking Language Chooser default row (640, 344) + sending Return...")
    qmp_move_and_click(ctx.qmp_sock, 640, 344, click=True)
    time.sleep(2.2 if ctx.is_tcg else 0.55)
    with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "ret", hold_ms=150, inter_delay_ms=60)
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), "rgb_sha256": s1_sha,
        "unique_colors": s1_rep["analysis"]["unique_colors"],
        "cursor_changed_pixels": s1_rep["cursor_diff"]["changed_pixels"],
        "png": s1_png.name, "report": s1_json.name,
    }, s1_png, s1_sha


def run_stage2_recovery_springboard(
    ctx: PipelineContext, s1_png: Path, s1_sha: str, dwell_sec: float,
) -> tuple[dict[str, Any], Path, str, int, int]:
    s2_poll_png, s2_poll_json = ctx.stage_out / "stage2_poll_gop.png", ctx.stage_out / "stage2_poll_gop.json"
    s2_visual_ok, sb_started_t0 = False, None
    for sb_poll in range(1, 56):
        ctx.check_alive("stage2_transition_poll")
        time.sleep(ctx.poll_slice_s)
        _, poll_rep = run_fb_verifier(
            ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s2_poll_png)],
            s2_poll_json, ctx.env, ctx.logger, f"stage2-poll-{sb_poll}", ctx.repo_root,
        )
        an2 = poll_rep.get("analysis", {})
        sha2 = an2.get("rgb_sha256", "")
        colors2 = int(an2.get("unique_colors", 0))
        if sha2 and sha2 != s1_sha:
            sb_started_t0 = sb_started_t0 or time.monotonic()
        if sha2 and sha2 != s1_sha and s2_poll_png.is_file() and an2.get("classification") == "gui_window" and colors2 >= 1800:
            s2_visual_ok = True
            break
        if sb_poll in (18, 32) and not s2_visual_ok and sha2 == s1_sha and an2.get("classification") == "gui_window":
            ctx.logger.info("[Stage 2] Language Chooser still visible; re-focusing (640, 344) + retrying Return...")
            qmp_move_and_click(ctx.qmp_sock, 640, 344, click=True)
            time.sleep(2.2 if ctx.is_tcg else 0.55)
            with QmpSession(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "ret", hold_ms=160, inter_delay_ms=60)
    if not s2_visual_ok or sb_started_t0 is None:
        dump_guest_diagnostics_on_failure(ctx, "stage2_springboard_timeout")
        raise GateAssertionError("Stage 2 failed: Recovery Springboard 4-row Utilities window + Menu Bar not observed")
    # Preserve >= 65.0s _fireReleaseTimer: dwell 100% untouched from initial Springboard transition
    ctx.logger.info(f"[Stage 2] Dwelling >= {dwell_sec:.1f}s since Springboard transition (T+60s _fireReleaseTimer: 0-#UD check)...")
    while (elapsed_sb := time.monotonic() - sb_started_t0) < dwell_sec:
        ctx.check_alive("stage2_springboard_dwell")
        time.sleep(min(2.0, dwell_sec - elapsed_sb))
    s2_png = ctx.stage_out / "stage2_recovery_springboard_gop.png"
    s2_after_png = ctx.stage_out / "stage2_recovery_springboard_after_cursor.png"
    s2_json = ctx.stage_out / "stage2_recovery_springboard.json"
    qmp_move_and_click(ctx.qmp_sock, 480, 320, click=False)
    time.sleep(1.1 if ctx.is_tcg else 0.45)
    s2_rc, s2_rep = run_fb_verifier(ctx.qmp_sock, [
        "--pmemsave-gop", "--cursor-diff", "--cursor-abs-x", "600", "--cursor-abs-y", "380",
        "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
        "--out-png", str(s2_png), "--out-after-png", str(s2_after_png),
    ], s2_json, ctx.env, ctx.logger, "stage2-gate", ctx.repo_root)
    if s2_rc != 0 or not s2_rep.get("passed"):
        dump_guest_diagnostics_on_failure(ctx, "stage2_gop_gate")
        raise GateAssertionError(f"Stage 2 GOP framebuffer/cursor gate failed: {s2_rep.get('failures')}")
    s1_to_s2_diff = compare_png_frames(s1_png, s2_png)
    s2_mb_edges = int(s2_rep["analysis"]["menubar_region"]["edge_pixels"])
    s2_sha = s2_rep["analysis"]["rgb_sha256"]
    if s2_sha == s1_sha or (s1_to_s2_diff.get("changed_pixels", 0) < 5000 and s2_mb_edges < 80):
        dump_guest_diagnostics_on_failure(ctx, "stage2_visual_diff")
        raise GateAssertionError(f"Stage 2 frame failed visual diff vs Stage 1 (changed={s1_to_s2_diff.get('changed_pixels')}, mb_edges={s2_mb_edges})")
    batched_s2_cmd = (
        'echo "__S2_PS__"; /bin/ps auxww; '
        'echo "__S2_SCHED__"; /usr/sbin/sysctl kern.rxnu_sched_dump; '
        'echo "__S2_PG_WS__"; /usr/bin/pgrep -x WindowServer; echo "S2_PG_WS_RC=$?"; '
        'echo "__S2_PG_SB__"; /usr/bin/pgrep -f "[R]ecovery Springboard"; echo "S2_PG_SB_RC=$?"; '
        'echo "__S2_PK_WS__"; /usr/bin/pkill -0 WindowServer 2>&1; echo "S2_PK_WS_RC=$?"; echo "__S2_END__"'
    )
    _, s2_out = ctx.serial.run_cmd(batched_s2_cmd, "s2_batch_audit", ctx.proc, timeout_s=45.0)
    ps_sec = extract_marked_section(s2_out, "__S2_PS__", "__S2_SCHED__")
    sched_sec = extract_marked_section(s2_out, "__S2_SCHED__", "__S2_PG_WS__")
    pg_ws_sec = extract_marked_section(s2_out, "__S2_PG_WS__", "__S2_PG_SB__")
    pg_sb_sec = extract_marked_section(s2_out, "__S2_PG_SB__", "__S2_PK_WS__")
    pk_ws_sec = extract_marked_section(s2_out, "__S2_PK_WS__", "__S2_END__")
    ctx.watchdog.check_sched_exits(sched_sec, allowed_sigterm_pids=ctx.allowed_sigterm_pids)
    if "Recovery Springboard.app/Contents/MacOS/Recovery Springboard" not in ps_sec:
        dump_guest_diagnostics_on_failure(ctx, "stage2_dwell_liveness")
        raise GateAssertionError("Stage 2 failed: Recovery Springboard.app is NOT alive after dwell window")
    ws_pid = parse_first_pid(pg_ws_sec)
    if parse_tag_int(pg_ws_sec, "S2_PG_WS_RC") != 0 or ws_pid is None:
        dump_guest_diagnostics_on_failure(ctx, "stage2_pgrep_ws")
        raise GateAssertionError(f"Stage 2 /usr/bin/pgrep -x WindowServer failed:\n{pg_ws_sec}")
    sb_pid = parse_first_pid(pg_sb_sec)
    if parse_tag_int(pg_sb_sec, "S2_PG_SB_RC") != 0 or sb_pid is None:
        dump_guest_diagnostics_on_failure(ctx, "stage2_pgrep_sb")
        raise GateAssertionError(f'Stage 2 /usr/bin/pgrep -f "[R]ecovery Springboard" failed:\n{pg_sb_sec}')
    if parse_tag_int(pk_ws_sec, "S2_PK_WS_RC") != 0 or "sysmond service not found" in pk_ws_sec or "Cannot get process list" in pk_ws_sec:
        dump_guest_diagnostics_on_failure(ctx, "stage2_pkill_ws")
        raise GateAssertionError(f"Stage 2 /usr/bin/pkill -0 WindowServer failed:\n{pk_ws_sec}")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "dwell_elapsed_sec": round(time.monotonic() - sb_started_t0, 2),
        "windowserver_pid": ws_pid, "springboard_pid": sb_pid, "rgb_sha256": s2_sha,
        "changed_pixels_vs_stage1": s1_to_s2_diff["changed_pixels"], "menubar_edge_pixels": s2_mb_edges,
        "sysmond_pgrep_pkill_rc": 0, "png": s2_png.name, "report": s2_json.name,
    }, s2_png, s2_sha, ws_pid, sb_pid


def resolve_utility_pipeline(args: argparse.Namespace) -> list[SpringboardUtilitySpec]:
    """Resolves the ordered list of RecoveryOS utility apps to run between Stage 2/3 and Terminal.app."""
    if getattr(args, "utilities", None):
        tokens = [tok.strip().lower() for tok in str(args.utilities).split(",") if tok.strip()]
        if not tokens:
            raise HarnessRuntimeError("--utilities must specify at least one utility key")
        unknown = [tok for tok in tokens if tok not in UTILITY_SPECS_BY_KEY]
        if unknown:
            valid = ", ".join(sorted(UTILITY_SPECS_BY_KEY))
            raise HarnessRuntimeError(f"Unknown --utilities key(s) {unknown}; valid keys: {valid}")
        return [UTILITY_SPECS_BY_KEY[tok] for tok in tokens]
    stages_n = int(args.stages)
    if stages_n <= 3:
        return []
    if stages_n == 4:
        return [DISK_UTILITY_SPEC]
    if stages_n == 5:
        return [DISK_UTILITY_SPEC, STAGE4_APP_SPECS[args.stage4_app]]
    if stages_n >= 10:
        return list(ALL_RECOVERY_UTILITY_SPECS)
    return list(ALL_RECOVERY_UTILITY_SPECS[: stages_n - 3])


def build_arg_parser() -> argparse.ArgumentParser:
    default_base = Path(os.environ.get("BASESYSTEM_HFS_IMG", str(REPO_ROOT.parent / "macos15_base" / "BaseSystem_15.2_rxnu.img")))
    env_dt, env_ovmf = os.environ.get("RXNU_DEVTOOLS_IMG"), os.environ.get("OVMF_CODE")
    env_art, env_smp, env_to = os.environ.get("RXNU_GUI_ARTIFACT_DIR"), os.environ.get("RXNU_GUI_SMP"), os.environ.get("QEMU_TIMEOUT")
    p = argparse.ArgumentParser(
        description=(
            "End-to-end 3..10-Stage macOS 15.2 Sequoia Graphical RecoveryOS Golden Jubilee verifier: "
            "Language Chooser.app -> Recovery Springboard.app (+ >=65s dwell & sysmond/pgrep/pkill) "
            "-> Recovery Log (Cmd+L/Cmd+W dual-window compositing) -> Disk Utility.app -> Safari.app "
            "-> Time Machine System Restore.app -> Install macOS Sequoia.app (Cmd+Q NSAlert Quit) "
            "-> Startup Disk.app -> Startup Security Utility.app -> Terminal.app + Loopback HTTP 200 OK."
        )
    )
    p.add_argument("--stages", choices=("10", "9", "8", "7", "6", "5", "4", "3"), default=str(DEFAULT_PIPELINE_STAGES), help="Graphical RecoveryOS pipeline stages: 10 runs Chooser -> Springboard -> Recovery Log -> all 6 utilities -> Terminal + Loopback HTTP 200 OK (default: 10); 9 runs all 6 utilities + Terminal; 8..6 run first 5..3 utilities + Terminal; 5 runs Disk Utility + --stage4-app + Terminal; 4 runs Disk Utility + Terminal; 3 runs Chooser -> Springboard -> Terminal")
    p.add_argument("--stage4-app", choices=tuple(STAGE4_APP_SPECS.keys()), default="safari", help="Official Apple RecoveryOS GUI app launched in Stage 4 when --stages 5 is active (default: safari)")
    p.add_argument("--stage4-launch-mode", choices=("auto", "springboard-ui", "aqua-exec"), default="auto", help="Stage 4+ RecoveryOS GUI app launch strategy (default: auto)")
    p.add_argument("--utilities", default=None, help="Optional comma-separated utility list overriding intermediate stages (e.g. disk_utility,safari,time_machine,install_macos,startup_disk,startup_security)")
    p.add_argument("--utility-launch-mode", choices=("auto", "springboard-ui", "aqua-exec"), default=None, help="Optional unified launch strategy override for all intermediate utility stages")
    p.add_argument("--basesystem-img", type=Path, default=default_base, help="Dual-partition BaseSystem_15.2_rxnu.img path")
    p.add_argument("--devtools-img", type=Path, default=Path(env_dt) if env_dt else None, help="Optional RXNUDEV1 FAT32 disk image")
    p.add_argument("--ovmf-code", type=Path, default=Path(env_ovmf) if env_ovmf else None, help="UEFI OVMF_CODE.fd / edk2-x86_64-code.fd path")
    p.add_argument("--qemu-bin", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64"), help="qemu-system-x86_64 binary")
    p.add_argument("--accel", choices=("auto", "hvf", "kvm", "tcg"), default=os.environ.get("RXNU_ACCEL", "auto"), help="QEMU accelerator mode")
    p.add_argument("--smp", type=int, default=int(env_smp) if env_smp else None, help="Guest vCPU count (default: 4 on kvm/hvf, 2 on tcg)")
    p.add_argument("--memory-mb", type=int, default=int(os.environ.get("RXNU_GUI_MEM_MB", "3072")), help="Guest RAM in MiB (default: 3072)")
    p.add_argument("--skip-build", action="store_true", default=os.environ.get("RXNU_SKIP_BUILD") == "1", help="Skip cargo build and use existing target artifacts")
    p.add_argument("--no-cs-verify", action="store_true", default=os.environ.get("RXNU_NO_CS_VERIFY") == "1", help="Pack rxnu_no_cs_verify sentinel to bypass SHA-256 code-signature verification (fast dev mode)")
    p.add_argument("--artifact-dir", type=Path, default=Path(env_art) if env_art else None, help="Directory to export stage PNGs, JSON reports, logs & summary.json")
    p.add_argument("--keep-workdir", action="store_true", help="Retain temporary mkdtemp workspace directory after exit")
    p.add_argument("--timeout-sec", type=int, default=int(env_to) if env_to else None, help="Outer wall-clock timeout in seconds (default on tcg: 5000 for 10-stage .. 1600 for 3-stage; 480-960 on kvm/hvf)")
    p.add_argument("--springboard-dwell-sec", type=float, default=65.0, help="Mandatory Recovery Springboard survival dwell in seconds past T+60s _fireReleaseTimer: (default: 65.0)")
    p.add_argument("--cursor-settle-ms", type=int, default=None, help="Pointer settle window in ms for --cursor-diff (default: 3000 on tcg, 1200 on kvm/hvf)")
    p.add_argument("--key-delay-ms", type=int, default=None, help="Inter-keystroke delay in ms for VirtIO-Keyboard typing (default: 65 on tcg, 25 on kvm/hvf)")
    p.add_argument("--disk-utility-launch-mode", choices=("auto", "springboard-ui", "aqua-exec"), default="auto", help="Disk Utility.app launch strategy when --utility-launch-mode is unset (default: auto)")
    p.add_argument("--terminal-launch-mode", choices=("auto", "hotkey", "utilities-menu", "aqua-exec"), default="auto", help="Terminal.app launch strategy (default: auto)")
    p.add_argument("--proof-token", default="RXNU_AQUA_TERMINAL_OK", help="Proof string typed via QMP VirtIO-Keyboard into Terminal.app")
    return p


def run_pipeline(args: argparse.Namespace) -> int:
    workdir = Path(tempfile.mkdtemp(prefix="rxnu_gui_verify_"))
    stage_out = workdir / "artifacts"
    stage_out.mkdir(parents=True, exist_ok=True)
    logger, watchdog = Logger(stage_out / "driver.log"), CrashWatchdog()
    qmp_sock, serial_sock = workdir / "qmp.sock", workdir / "serial.sock"
    serial = SerialConsoleClient(serial_sock, stage_out / "serial.log", logger, watchdog)
    proc: subprocess.Popen[str] | None = None
    allowed_sigterm_pids: set[int] = set()
    summary: dict[str, Any] = {"passed": False, "pipeline_stages": int(args.stages), "stages": {}}
    try:
        utility_specs = resolve_utility_pipeline(args)
        run_recovery_log = not bool(args.utilities) and int(args.stages) >= 10
        pipeline_stages = 3 + (1 if run_recovery_log else 0) + len(utility_specs)
        summary["pipeline_stages"] = pipeline_stages
        summary["recovery_log_enabled"] = run_recovery_log
        summary["utilities_executed"] = [u.slug for u in utility_specs]
        if int(args.stages) >= 5 and not args.utilities:
            summary["stage4_app"] = args.stage4_app.replace("_", "-")
        env = build_toolchain_env()
        accel_mode, accel_args, virtio_iommu = resolve_accel(args.accel, args.qemu_bin)
        is_tcg = accel_mode == "tcg"
        smp = args.smp if args.smp is not None else (2 if is_tcg else 4)
        base_tcg_to = {"10": 5000, "9": 4600, "8": 4100, "7": 3600, "6": 3100, "5": 2600, "4": 2100, "3": 1600}[str(args.stages)]
        default_tcg_to = max(base_tcg_to, 1600 + (400 if run_recovery_log else 0) + 500 * len(utility_specs))
        default_hw_to = 960 if pipeline_stages >= 10 else (900 if len(utility_specs) >= 5 else (720 if len(utility_specs) >= 3 else 480))
        timeout_sec = args.timeout_sec if args.timeout_sec is not None else (default_tcg_to if is_tcg else default_hw_to)
        cursor_settle_ms = args.cursor_settle_ms if args.cursor_settle_ms is not None else (3000 if is_tcg else 1200)
        key_delay_ms = args.key_delay_ms if args.key_delay_ms is not None else (65 if is_tcg else 25)
        poll_slice_s = 7.0 if is_tcg else 2.5
        serial.min_cmd_timeout_s = 110.0 if is_tcg else 20.0
        ovmf = resolve_ovmf(args.ovmf_code)
        esp_dir, tools_img = ensure_kernel_and_esp(env, args.skip_build, args.basesystem_img.resolve(), workdir, logger, args.no_cs_verify)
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
            qemu_cmd.extend([
                "-drive", f"id=sata_devtools,if=none,format=raw,snapshot=on,file={args.devtools_img.resolve()}",
                "-device", "ide-hd,drive=sata_devtools,bus=ide.5",
            ])
        qemu_cmd.extend([
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=ser0,path={serial_sock},server=on,wait=off", "-serial", "chardev:ser0",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-display", "none", "-no-reboot",
        ])
        summary["config"] = {
            "pipeline_stages": pipeline_stages, "requested_stages": int(args.stages),
            "recovery_log": run_recovery_log, "stage4_app": summary.get("stage4_app"),
            "utilities": [u.slug for u in utility_specs], "accel": accel_mode, "smp": smp,
            "memory_mb": args.memory_mb, "timeout_sec": timeout_sec,
            "springboard_dwell_sec": args.springboard_dwell_sec, "cursor_settle_ms": cursor_settle_ms,
            "key_delay_ms": key_delay_ms, "poll_slice_sec": poll_slice_s,
            "disk_utility_launch_mode": args.disk_utility_launch_mode,
            "stage4_launch_mode": args.stage4_launch_mode, "utility_launch_mode": args.utility_launch_mode,
            "terminal_launch_mode": args.terminal_launch_mode,
        }
        logger.info(
            f"Booting QEMU Graphical RecoveryOS [stages={pipeline_stages}, recovery_log={run_recovery_log}, "
            f"utilities={[u.slug for u in utility_specs]}, accel={accel_mode}, smp={smp}, timeout={timeout_sec}s]..."
        )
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

        ctx = PipelineContext(
            qmp_sock=qmp_sock, serial=serial, proc=proc, watchdog=watchdog, logger=logger,
            stage_out=stage_out, env=env, repo_root=REPO_ROOT, is_tcg=is_tcg,
            poll_slice_s=poll_slice_s, cursor_settle_ms=cursor_settle_ms, key_delay_ms=key_delay_ms,
            boot_t0=boot_t0, check_alive=check_alive, allowed_sigterm_pids=allowed_sigterm_pids,
            artifact_dir=args.artifact_dir.resolve() if args.artifact_dir is not None else stage_out,
        )

        s1_rec, s1_png, s1_sha = run_stage1_language_chooser(ctx)
        summary["stages"]["stage1_language_chooser"] = s1_rec

        s2_rec, s2_png, s2_sha, ws_pid, sb_pid = run_stage2_recovery_springboard(
            ctx, s1_png, s1_sha, args.springboard_dwell_sec,
        )
        summary["stages"]["stage2_recovery_springboard"] = s2_rec
        cur_base_png, cur_base_sha = s2_png, s2_sha

        if run_recovery_log:
            s3_log_rec, cur_base_png, cur_base_sha = run_stage3_recovery_log_compositing(
                ctx, sb_pid, cur_base_png, cur_base_sha, stage_label="Stage 3 (Recovery Log)",
            )
            summary["stages"]["stage_recovery_log"] = s3_log_rec

        first_util_stage = 4 if run_recovery_log else 3
        for stage_idx, u_spec in enumerate(utility_specs, start=first_util_stage):
            u_mode = args.utility_launch_mode or (
                args.disk_utility_launch_mode if u_spec.slug == "disk_utility" else args.stage4_launch_mode
            )
            u_rec, cur_base_png, cur_base_sha = run_springboard_utility_cycle(
                ctx, u_spec, f"Stage {stage_idx} ({u_spec.display_name})", u_mode,
                sb_pid, cur_base_png, cur_base_sha, s2_png,
            )
            summary["stages"][u_spec.summary_key] = u_rec
            if "webkit_pids" in u_rec:
                summary["webkit_pids"] = u_rec["webkit_pids"]
            if "osinstallersetup_pids" in u_rec:
                summary["osinstallersetup_pids"] = u_rec["osinstallersetup_pids"]

        term_stage_label = f"Stage {pipeline_stages} (Terminal.app)"
        term_rec = run_final_stage_terminal_aqua(
            ctx, term_stage_label, args.terminal_launch_mode, args.proof_token,
            ws_pid, sb_pid, cur_base_png, cur_base_sha,
        )
        summary["stages"]["stage3_terminal_aqua"] = term_rec
        summary["passed"], summary["crash_count"] = True, 0
        summary["total_elapsed_sec"] = round(time.monotonic() - boot_t0, 2)
        logger.info(
            f"ALL {pipeline_stages} GRAPHICAL RECOVERYOS STAGES PASSED in {summary['total_elapsed_sec']:.1f}s "
            f"(ws={ws_pid}, sb={sb_pid}, recovery_log={run_recovery_log}, utilities={[u.slug for u in utility_specs]}, "
            f"term={term_rec['terminal_pid']}, http={term_rec.get('loopback_http_verified')}, crashes=0)!"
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
