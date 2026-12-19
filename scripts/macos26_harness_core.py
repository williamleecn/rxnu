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


class HarnessRuntimeError(RuntimeError): pass  # noqa: E701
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


def build_toolchain_env() -> dict[str, str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if "RUSTUP_HOME" not in env and Path("/usr/local/rustup").is_dir():
        env["RUSTUP_HOME"] = "/usr/local/rustup"
    cur_parts = env.get("PATH", "").split(os.pathsep)
    for b in reversed((
        str(Path.home() / ".cargo" / "bin"), "/usr/local/cargo/bin",
        "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin",
        "/opt/homebrew/opt/lld/bin", "/opt/homebrew/opt/lld@20/bin", "/opt/homebrew/opt/llvm/bin",
        "/opt/homebrew/bin", "/usr/local/opt/lld/bin", "/usr/local/opt/lld@20/bin",
        "/usr/local/opt/llvm/bin", "/usr/local/bin",
    )):
        if os.path.isdir(b) and b not in cur_parts:
            cur_parts.insert(0, b)
    env["PATH"] = os.pathsep.join(p for p in cur_parts if p)
    return env


def resolve_accel(requested: str, qemu_bin: str) -> tuple[str, list[str], str]:
    mode = requested.lower()
    if mode == "auto":
        sys_name, accels = platform.system(), set()
        with contextlib.suppress(OSError):
            accels = {ln.strip() for ln in (subprocess.run([qemu_bin, "-accel", "help"], capture_output=True, text=True, timeout=10).stdout or "").splitlines()}
        if sys_name == "Darwin" and "hvf" in accels and subprocess.run(["sysctl", "-n", "kern.hv_support"], capture_output=True, text=True, timeout=5).stdout.strip() == "1":
            mode = "hvf"
        elif sys_name == "Linux" and "kvm" in accels and os.access("/dev/kvm", os.R_OK | os.W_OK):
            mode = "kvm"
        else:
            mode = "tcg"
    if mode == "hvf":
        return "hvf", ["-accel", "hvf", "-cpu", "host"], "off"
    if mode == "kvm":
        return "kvm", ["-accel", "kvm,kernel-irqchip=split", "-device", "intel-iommu,intremap=off", "-cpu", "host"], "on"
    return "tcg", ["-accel", "tcg,thread=multi,tb-size=512", "-device", "intel-iommu,intremap=off", "-cpu", "Haswell-noTSX,+rdtscp,+rdrand,+aes,+pclmulqdq"], "on"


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
        raise HarnessRuntimeError(f"BaseSystem image not found at {basesystem_img}; pass --basesystem-img or BASESYSTEM_APFS_IMG")
    verify_res = subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"), "--verify-only", str(basesystem_img)],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30,
    )
    if verify_res.returncode != 0:
        raise HarnessRuntimeError(f"RootFS {basesystem_img.name} failed RXNUOVL1 check:\n{verify_res.stderr.strip()}")
    efi_bin = REPO_ROOT / "target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
    kernel_elf = REPO_ROOT / "target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
    rkext_dir, rkext_elf = REPO_ROOT / "target/rkext_build", REPO_ROOT / "target/rkext_build/q35_ahci.rkext"
    if not skip_build:
        logger.info("Building UEFI bootloader, q35_ahci.rkext, 4 core Darwin tools & 0-ctl rxnu-kernel...")
        rkext_dir.mkdir(parents=True, exist_ok=True)
        ahci_t = REPO_ROOT / "target/rkext_ahci_build"
        k_env = {
            "RXNU_CODESIGN_ALLOCATE_MACHO": str(rkext_dir / "codesign_allocate.macho"),
            "RXNU_VM_STAT_MACHO": str(rkext_dir / "vm_stat.macho"),
            "RXNU_XATTR_MACHO": str(rkext_dir / "xattr.macho"),
            "RXNU_SANDBOX_EXEC_MACHO": str(rkext_dir / "sandbox_exec.macho"),
            "CARGO_TARGET_DIR": str(REPO_ROOT / "target/prod_build"),
            "RUSTFLAGS": f"-D warnings -C relocation-model=static -C code-model=large -C link-arg=-T{REPO_ROOT / 'kernel/rxnu-kernel/linker.ld'} -C link-arg=--no-rosegment",
        }
        for cmd, extra in (
            (["cargo", "build", "--release", "-p", "rxnu-boot-uefi", "--target", "x86_64-unknown-uefi"], {"RUSTFLAGS": "-D warnings"}),
            (["cargo", "build", "--release", "-p", "elf2macho"], {"RUSTFLAGS": "-D warnings"}),
            (["cargo", "build", "--release", "-p", "drv-q35-ahci-rkext", "--target", "x86_64-unknown-none"], {"CARGO_TARGET_DIR": str(ahci_t), "RUSTFLAGS": "-D warnings -C relocation-model=pic"}),
            (["ld.lld", "-m", "elf_x86_64", "-r", "-S", "-T", str(REPO_ROOT / "drivers/rkext.ld"), "-u", "__rkext_module_init", "-u", "__rkext_meta_header", str(ahci_t / "x86_64-unknown-none/release/libdrv_q35_ahci_rkext.a"), "-o", str(rkext_elf)], {}),
            ([sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--ensure-core", "--profile", "none"], {}),
            (["cargo", "build", "--release", "-p", "rxnu-kernel", "--target", "x86_64-unknown-none"], k_env),
        ):
            subprocess.run(cmd, cwd=str(REPO_ROOT), env={**env, **extra}, check=True)
    for artifact in (efi_bin, kernel_elf, rkext_elf):
        if not artifact.is_file():
            raise HarnessRuntimeError(f"Missing required boot artifact: {artifact} (omit --skip-build to compile)")
    tools_img, esp_dir = workdir / "rxnu_gui_tools.img", workdir / "esp_root"
    subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui", *(("--no-cs-verify",) if no_cs_verify else ()), "--out", str(tools_img)],
        cwd=str(REPO_ROOT), env=env, check=True, timeout=90,
    )
    for sub in ("EFI/BOOT", "EFI/RXNU"):
        (esp_dir / sub).mkdir(parents=True, exist_ok=True)
    shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
    shutil.copy2(kernel_elf, esp_dir / "EFI/RXNU/KERNEL.ELF")
    shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    return esp_dir, tools_img


def parse_memory_mib(raw_spec: str | int) -> int:
    m = re.fullmatch(r"(\d+)\s*([MG]?B?)?", str(raw_spec).strip().upper())
    if not m:
        raise ValueError(f"Invalid --memory specification: {raw_spec!r} (expected e.g. 3072M or 4096M)")
    val = int(m.group(1)) * (1024 if (m.group(2) or "M").startswith("G") else 1)
    if val < 1024:
        raise ValueError(f"--memory must be >= 1024M for macOS 26.7.3 Tahoe GUI (got {val}M)")
    return val
