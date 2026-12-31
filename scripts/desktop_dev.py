#!/usr/bin/env python3
"""Unified RXNU macOS 26.7.3 Desktop Dev, Debug & Regression CLI.

Subcommands:
  boot [--gui|--headless] [--mem 8192] [--keep-overlay] [--restart] [--wait-ready]
  stop
  ssh <cmd...>
  diag [--all-windows] [--sched]
  bt <pid_or_name> [--regs]
  truss <pid_or_name> [secs]
  crashes [--tail N]
  shot <out.png>
  click <x> <y> [--clicks N] [--move-only]
  key <qcode> [--mods m1,m2]
  smoke
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

RUN_DIR = Path("/Volumes/RamDisk2/rxnu_run")
BASE_IMG = Path("/Volumes/DATA1/rxnu_desktop_26/macOS_26.7.3_Desktop_rxnu.img")
OVERLAY_IMG = RUN_DIR / "macOS_26.7.3_Desktop_rxnu.overlay.qcow2"
ESP_ROOT = RUN_DIR / "esp_root"
TOOLS_IMG = RUN_DIR / "rxnu_gui_tools.img"
QMP_SOCK = RUN_DIR / "qmp.sock"
SERIAL_LOG = RUN_DIR / "serial.log"
PID_FILE = RUN_DIR / "qemu.pid"
DISPLAY_META_FILE = RUN_DIR / "display_res.json"
OVMF_CODE = Path("/usr/local/share/qemu/edk2-x86_64-code.fd")

SCREEN_W, SCREEN_H, ABS_MAX = 1280, 800, 32767
SSH_PORT = 2222
FRIDA_PORT = 27042
# Development boot-args (default): skip SHA-256 code-signature hashing and let dyld honor
# DYLD_* / interposing in every process (rxnu-early.dylib, rxnu-exc-hook.dylib, Frida gadgets).
DEV_BOOT_ARGS = "dyld_flags=0x00000008 profile=gui rxnu_no_cs_verify=1 amfi_get_out_of_my_way=1"
STRICT_BOOT_ARGS = "dyld_flags=0x00000008 profile=gui"


def write_nvram_boot_args(boot_args: str) -> None:
    """Writes the CRC-32 authenticated `RXNV` v1 NVRAM handoff image read by the RXNU loader."""
    import struct
    import zlib

    key, val = b"boot-args", boot_args.encode("ascii")
    payload = struct.pack("<BBHI", 1, 0, len(key), len(val)) + key + val
    blob = b"RXNV" + struct.pack("<IIII", 1, 1, len(payload), zlib.crc32(payload) & 0xFFFFFFFF) + payload
    (ESP_ROOT / "EFI/RXNU/NVRAM.BIN").write_bytes(blob)


def ssh_base_args(timeout: int = 10) -> list[str]:
    return [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", f"ConnectTimeout={timeout}",
        "-o", "BatchMode=yes",
        "-p", str(SSH_PORT),
        "root@127.0.0.1",
    ]


def ssh_run(cmd: str, timeout: int = 30, check: bool = False) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [*ssh_base_args(timeout=min(timeout, 10)), cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"SSH command failed (rc={proc.returncode}): {cmd}\n{proc.stderr}")
    return proc


def qmp_call(commands: list[tuple[str, dict | None]], timeout: float = 10.0) -> list[dict]:
    if not QMP_SOCK.exists():
        raise RuntimeError(f"QMP socket missing: {QMP_SOCK}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(str(QMP_SOCK))
    f = s.makefile("rwb", buffering=0)

    def recv_resp() -> dict:
        while True:
            line = f.readline()
            if not line:
                raise RuntimeError("QMP EOF")
            msg = json.loads(line.decode("utf-8"))
            if "event" in msg:
                continue
            return msg

    try:
        recv_resp()  # QMP greeting
        f.write(b'{"execute":"qmp_capabilities"}\n')
        recv_resp()
        out = []
        for name, args in commands:
            payload: dict = {"execute": name}
            if args is not None:
                payload["arguments"] = args
            f.write((json.dumps(payload) + "\n").encode("utf-8"))
            out.append(recv_resp())
        return out
    finally:
        f.close()
        s.close()


def qemu_pid() -> int | None:
    if PID_FILE.exists():
        try:
            pid = int(PID_FILE.read_text().strip())
            os.kill(pid, 0)
            return pid
        except Exception:
            pass
    r = subprocess.run(["pgrep", "-x", "qemu-system-x86_64"], capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        return int(r.stdout.strip().splitlines()[0])
    return None


def cmd_stop(_args: argparse.Namespace) -> int:
    pid = qemu_pid()
    if pid is None:
        print("QEMU is not running.")
        return 0
    if QMP_SOCK.exists():
        try:
            qmp_call([("quit", None)], timeout=3.0)
        except Exception:
            pass
    for _ in range(30):
        try:
            os.kill(pid, 0)
            time.sleep(0.1)
        except OSError:
            PID_FILE.unlink(missing_ok=True)
            print(f"Stopped QEMU pid={pid}.")
            return 0
    try:
        os.kill(pid, signal.SIGTERM)
        time.sleep(0.5)
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    PID_FILE.unlink(missing_ok=True)
    print(f"Force-stopped QEMU pid={pid}.")
    return 0


def wait_for_desktop_ready(timeout_s: float = 90.0) -> float:
    t0 = time.monotonic()
    ssh_ok = False
    while time.monotonic() - t0 < timeout_s:
        if qemu_pid() is None:
            raise RuntimeError("QEMU exited prematurely during boot!")
        if not ssh_ok:
            try:
                r = ssh_run("echo OK", timeout=5)
                if r.returncode == 0 and "OK" in r.stdout:
                    ssh_ok = True
                    print(f"[+{time.monotonic() - t0:.1f}s] SSH ready.")
            except Exception:
                pass
        if ssh_ok:
            try:
                r = ssh_run(
                    "pgrep -x WindowServer >/dev/null && pgrep -x Finder >/dev/null && pgrep -x Dock >/dev/null && echo GUI_UP",
                    timeout=6,
                )
                if r.returncode == 0 and "GUI_UP" in r.stdout:
                    elapsed = time.monotonic() - t0
                    print(f"[+{elapsed:.1f}s] Desktop ready (WindowServer + Finder + Dock alive).")
                    return elapsed
            except Exception:
                pass
        time.sleep(1.5)
    raise RuntimeError(f"Timed out ({timeout_s}s) waiting for desktop ready")


def cmd_boot(args: argparse.Namespace) -> int:
    existing = qemu_pid()
    if existing is not None:
        if not args.restart:
            print(f"QEMU already running (pid={existing}). Pass --restart to reboot.")
            return 1
        cmd_stop(args)

    base_img = Path(args.base_img).resolve() if getattr(args, "base_img", None) else BASE_IMG
    if not base_img.exists():
        print(f"ERROR: base image not found: {base_img}", file=sys.stderr)
        return 1
    if not (ESP_ROOT / "EFI/RXNU/KERNEL.ELF").exists():
        print(f"ERROR: KERNEL.ELF missing in {ESP_ROOT}/EFI/RXNU/", file=sys.stderr)
        return 1

    if not args.keep_overlay or not OVERLAY_IMG.exists():
        OVERLAY_IMG.unlink(missing_ok=True)
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", str(base_img), str(OVERLAY_IMG)],
            check=True,
            capture_output=True,
        )

    QMP_SOCK.unlink(missing_ok=True)
    SERIAL_LOG.write_bytes(b"")
    vga_mode = getattr(args, "vga", "virtio")
    res_arg = getattr(args, "res", None)
    hidpi = getattr(args, "hidpi", False)
    if res_arg:
        try:
            rw_s, rh_s = res_arg.lower().split("x", 1)
            res_w, res_h = int(rw_s), int(rh_s)
        except ValueError:
            print(f"ERROR: invalid --res '{res_arg}' (expected WxH, e.g. 1440x900 or 2560x1600)", file=sys.stderr)
            return 1
    elif hidpi:
        res_w, res_h = 2560, 1600
    else:
        res_w, res_h = 1440, 900

    boot_args = STRICT_BOOT_ARGS if args.strict else DEV_BOOT_ARGS
    if vga_mode in ("virtio", "none") and "rxnu_gpu=" not in (args.boot_args or ""):
        boot_args += " rxnu_gpu=virtio"
    if getattr(args, "boot_audit", False):
        boot_args += " rxnu_boot_audit=1"
    if args.boot_args:
        boot_args += " " + args.boot_args
    write_nvram_boot_args(boot_args)
    DISPLAY_META_FILE.write_text(
        json.dumps({"width": res_w, "height": res_h, "logical_width": res_w, "logical_height": res_h, "hidpi": hidpi, "vga": vga_mode})
    )

    mem_mb = args.mem
    maxmem_mb = mem_mb + 512
    display = "cocoa" if args.gui else "none"
    if args.gui and sys.platform == "darwin":
        # Prevent macOS App Nap (PRI=4T) from coalescing QEMU's g_poll/apic_timer when occluded.
        subprocess.run(
            ["defaults", "write", "qemu-system-x86_64", "NSAppSleepDisabled", "-bool", "YES"],
            check=False,
            capture_output=True,
        )
    storage = getattr(args, "storage", "nvme")
    if storage == "nvme":
        root_disk_args = [
            "-drive", f"id=nvme_basesystem,if=none,format=qcow2,file={OVERLAY_IMG}",
            "-device", "nvme,id=nvme0,serial=RXNU-NVME-ROOT,max_ioqpairs=16,drive=nvme_basesystem",
        ]
    else:
        root_disk_args = [
            "-drive", f"id=sata_basesystem,if=none,format=qcow2,file={OVERLAY_IMG}",
            "-device", "ide-hd,drive=sata_basesystem,bus=ide.3",
        ]
    if vga_mode == "virtio":
        gpu_args = [
            "-vga", "none",
            "-device", f"virtio-vga,id=vgpu0,edid=on,xres={res_w},yres={res_h},disable-legacy=on,iommu_platform=off",
        ]
    elif vga_mode == "none":
        gpu_args = [
            "-vga", "none",
            "-device", f"virtio-gpu-pci,id=vgpu0,edid=on,xres={res_w},yres={res_h},disable-legacy=on,iommu_platform=off",
        ]
    else:
        gpu_args = [
            "-vga", "std",
            "-device", f"virtio-gpu-pci,id=vgpu0,edid=on,xres={res_w},yres={res_h},disable-legacy=on,iommu_platform=off",
        ]
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-accel", "hvf", "-cpu", "host",
        "-smp", str(getattr(args, "smp", 8)),
        "-m", f"{mem_mb}M,maxmem={maxmem_mb}M",
        *gpu_args,
        "-device", "virtio-tablet-pci,id=vtab0,disable-legacy=on,iommu_platform=off",
        "-device", "qemu-xhci,id=xhci0",
        "-device", "usb-tablet,bus=xhci0.0,id=usbtab0",
        "-device", "virtio-keyboard-pci,id=vkbd0,disable-legacy=on,iommu_platform=off",
        "-device", "virtio-rng-pci,disable-legacy=on,iommu_platform=off",
        "-netdev", f"user,id=net1,net=10.0.3.0/24,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:{FRIDA_PORT}-:{FRIDA_PORT}",
        "-device", "e1000e,netdev=net1,mac=52:54:00:e1:00:26",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"id=sata_esp,if=none,format=raw,snapshot=on,file=fat:{ESP_ROOT}",
        "-device", "ide-hd,drive=sata_esp,bus=ide.0,bootindex=1",
        *root_disk_args,
        "-drive", f"id=sata_test_tools,if=none,format=raw,snapshot=on,file={TOOLS_IMG}",
        "-device", "ide-hd,drive=sata_test_tools,bus=ide.4",
        "-qmp", f"unix:{QMP_SOCK},server=on,wait=off",
        "-serial", f"file:{SERIAL_LOG}",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-display", display,
    ]
    if getattr(args, "no_reboot", False):
        cmd.append("-no-reboot")
    log_stderr = (RUN_DIR / "qemu_stderr.log").open("wb")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=log_stderr,
        start_new_session=True,
    )
    PID_FILE.write_text(f"{proc.pid}\n")
    print(f"Started QEMU pid={proc.pid} display={display} vga={vga_mode} res={res_w}x{res_h} storage={storage} ram={mem_mb}MiB ssh=127.0.0.1:{SSH_PORT}")

    if args.wait_ready:
        wait_for_desktop_ready(timeout_s=args.timeout)
    return 0


def cmd_ssh(args: argparse.Namespace) -> int:
    cmd = " ".join(args.command)
    r = ssh_run(cmd, timeout=args.timeout)
    if r.stdout:
        sys.stdout.write(r.stdout)
    if r.stderr:
        sys.stderr.write(r.stderr)
    return r.returncode


def resolve_guest_pid(target: str) -> int:
    if target.isdigit():
        return int(target)
    r = ssh_run(f"pgrep -x '{target}' | head -n 1", timeout=10)
    out = r.stdout.strip()
    if not out:
        r = ssh_run(f"pgrep -f '{target}' | head -n 1", timeout=10)
        out = r.stdout.strip()
    if not out or not out.isdigit():
        raise RuntimeError(f"Process not found in guest: {target}")
    return int(out)


def cmd_diag(args: argparse.Namespace) -> int:
    extra = []
    if args.all_windows:
        extra.append("--all-windows")
    if args.sched:
        extra.append("--sched")
    r = ssh_run(f"/usr/local/bin/rxnu-diag {' '.join(extra)}", timeout=20)
    sys.stdout.write(r.stdout)
    if r.stderr:
        sys.stderr.write(r.stderr)
    return r.returncode


def cmd_bt(args: argparse.Namespace) -> int:
    pid = resolve_guest_pid(args.target)
    flags = "--regs" if args.regs else ""
    r = ssh_run(f"/usr/local/bin/rxnu-bt {pid} {flags}", timeout=15)
    sys.stdout.write(r.stdout)
    if r.stderr:
        sys.stderr.write(r.stderr)
    return r.returncode


def cmd_truss(args: argparse.Namespace) -> int:
    pid = resolve_guest_pid(args.target)
    r = ssh_run(f"/usr/local/bin/rxnu-truss {pid} {args.seconds}", timeout=int(args.seconds) + 15)
    sys.stdout.write(r.stdout)
    if r.stderr:
        sys.stderr.write(r.stderr)
    return r.returncode


def parse_crashes() -> list[str]:
    if not SERIAL_LOG.exists():
        return []
    text = SERIAL_LOG.read_text(errors="replace")
    hits = []
    for ln in text.splitlines():
        if any(k in ln for k in ("[RXNU-CRASH]", "User exception vec=", "abort_with_payload", "KERNEL PANIC", "DOUBLE FAULT")):
            hits.append(ln)
    return hits


def cmd_crashes(args: argparse.Namespace) -> int:
    hits = parse_crashes()
    if not hits:
        print("No crashes found in serial.log.")
        return 0
    for ln in hits[-args.tail :]:
        print(ln)
    print(f"--- total crash lines: {len(hits)} ---")
    return 0


def cmd_shot(args: argparse.Namespace) -> int:
    out_png = Path(args.output).resolve()
    ppm_tmp = RUN_DIR / f"_shot_{os.getpid()}.ppm"
    qmp_call([("screendump", {"filename": str(ppm_tmp)})])
    time.sleep(0.1)
    subprocess.run(
        ["sips", "-s", "format", "png", str(ppm_tmp), "--out", str(out_png)],
        check=True,
        capture_output=True,
    )
    ppm_tmp.unlink(missing_ok=True)
    print(f"Saved screenshot -> {out_png}")
    return 0


def active_logical_screen_dims() -> tuple[int, int]:
    try:
        if DISPLAY_META_FILE.exists():
            meta = json.loads(DISPLAY_META_FILE.read_text())
            lw = int(meta.get("logical_width") or meta.get("width") or SCREEN_W)
            lh = int(meta.get("logical_height") or meta.get("height") or SCREEN_H)
            if lw > 0 and lh > 0:
                return (lw, lh)
    except Exception:
        pass
    return (SCREEN_W, SCREEN_H)


def do_click(x: int, y: int, clicks: int = 1, move_only: bool = False, dims: tuple[int, int] | None = None) -> None:
    sw, sh = dims if dims else active_logical_screen_dims()
    sx = int(round(max(0, min(sw - 1, x)) * ABS_MAX / (sw - 1)))
    sy = int(round(max(0, min(sh - 1, y)) * ABS_MAX / (sh - 1)))
    qmp_call([("input-send-event", {"events": [
        {"type": "abs", "data": {"axis": "x", "value": sx}},
        {"type": "abs", "data": {"axis": "y", "value": sy}},
    ]})])
    if move_only:
        return
    time.sleep(0.12)
    for idx in range(max(1, clicks)):
        if idx > 0:
            time.sleep(0.08)
        qmp_call([("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})])
        time.sleep(0.07)
        qmp_call([("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})])


def cmd_click(args: argparse.Namespace) -> int:
    dims = None
    if getattr(args, "screen", None):
        sw_s, sh_s = args.screen.lower().split("x", 1)
        dims = (int(sw_s), int(sh_s))
    do_click(args.x, args.y, clicks=args.clicks, move_only=args.move_only, dims=dims)
    print(f"{'Moved' if args.move_only else 'Clicked'} ({args.x}, {args.y})")
    return 0


def cmd_key(args: argparse.Namespace) -> int:
    mods = [m.strip() for m in args.mods.split(",") if m.strip()] if args.mods else []
    for m in mods:
        qmp_call([("input-send-event", {"events": [{"type": "key", "data": {"down": True, "key": {"type": "qcode", "data": m}}}]})])
        time.sleep(0.03)
    qmp_call([("input-send-event", {"events": [{"type": "key", "data": {"down": True, "key": {"type": "qcode", "data": args.qcode}}}]})])
    time.sleep(0.05)
    qmp_call([("input-send-event", {"events": [{"type": "key", "data": {"down": False, "key": {"type": "qcode", "data": args.qcode}}}]})])
    for m in reversed(mods):
        qmp_call([("input-send-event", {"events": [{"type": "key", "data": {"down": False, "key": {"type": "qcode", "data": m}}}]})])
    print(f"Sent key {args.qcode} mods={mods}")
    return 0


def cmd_smoke(_args: argparse.Namespace) -> int:
    fails: list[str] = []
    crashes_before = len(parse_crashes())

    def check(name: str, ok: bool, detail: str = "") -> None:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}" + (f" — {detail}" if detail else ""))
        if not ok:
            fails.append(f"{name}: {detail}")

    # 1. Core GUI daemons & zero hang
    diag = ssh_run("/usr/local/bin/rxnu-diag", timeout=20).stdout
    check("Core GUI alive", all(k in diag for k in ("Finder", "Dock", "Window Server")), "")
    check("Zero unresponsive apps", "YES(HANG!)" not in diag, "")

    # 2. rxnu-bt multi-thread + symbols
    finder_pid = resolve_guest_pid("Finder")
    bt_out = ssh_run(f"/usr/local/bin/rxnu-bt {finder_pid}", timeout=15).stdout
    m_thr = re.search(r"threads=(\d+)", bt_out)
    nthr = int(m_thr.group(1)) if m_thr else 0
    check("rxnu-bt multi-thread & symbols", nthr >= 2 and "`" in bt_out, f"threads={nthr}")

    # 3. rxnu-truss syscall capture
    tr_out = ssh_run(f"/usr/local/bin/rxnu-truss {finder_pid} 0.3", timeout=15).stdout
    check("rxnu-truss kernel trace", "trace_pid=" in tr_out, tr_out.splitlines()[0] if tr_out else "empty")

    # 4. Frida live attach + introspection on running Finder.app
    frida_probe = (
        "import frida, subprocess; "
        "pid = int(subprocess.check_output(['pgrep', '-x', 'Finder'], text=True).split()[0]); "
        "s = frida.attach(pid); "
        "sc = s.create_script('send({m: Process.enumerateModules().length, t: Process.enumerateThreads().length})'); "
        "res = []; sc.on('message', lambda m, d: res.append(m)); sc.load(); sc.unload(); s.detach(); "
        "print('FRIDA_OK', res)"
    )
    fps = ssh_run(
        f"/usr/local/bin/python3 -c \"{frida_probe}\" </dev/null",
        timeout=45,
    )
    check(
        "Frida live attach & introspect Finder",
        fps.returncode == 0 and "FRIDA_OK" in fps.stdout,
        fps.stdout.strip() or f"rc={fps.returncode}",
    )

    # 5. Terminal.app launch + live shell (poll up to 10s for onscreen window)
    ssh_run("launchctl asuser 501 /usr/bin/open -a Terminal", timeout=15)
    term_alive, term_onscreen = "", False
    for _ in range(10):
        time.sleep(1.0)
        term_alive = ssh_run("pgrep -x Terminal", timeout=10).stdout.strip()
        term_win = ssh_run("launchctl asuser 501 /usr/local/bin/rxnu-gui-probe", timeout=10).stdout
        if term_alive and "owner='Terminal'" in term_win:
            term_onscreen = True
            break
    check("Terminal.app onscreen & alive", bool(term_alive) and term_onscreen, f"pid={term_alive}")

    # 6. Click desktop -> focus switches back to Finder
    do_click(900, 300)
    time.sleep(1.0)
    front = ssh_run("launchctl asuser 501 /usr/bin/lsappinfo front", timeout=10).stdout.strip()
    check("Desktop click switches front to Finder", "Finder" in front or "0x0-" in front, front)

    # 7. Finder menu File (118, 12) & Edit (168, 12) click with zero crash
    do_click(118, 12)
    time.sleep(0.8)
    do_click(168, 12)
    time.sleep(1.0)
    do_click(900, 300)
    time.sleep(0.5)
    finder_after = ssh_run("pgrep -x Finder", timeout=10).stdout.strip()
    crashes_after = parse_crashes()
    new_crashes = crashes_after[crashes_before:]
    check("Finder alive after File+Edit menus", finder_after == str(finder_pid), f"before={finder_pid} after={finder_after}")
    check("Zero new crashes in serial.log", len(new_crashes) == 0, f"new={len(new_crashes)}")
    if new_crashes:
        for ln in new_crashes[-6:]:
            print("  CRASH:", ln)

    print(f"\nSmoke summary: {len(fails)} failure(s).")
    return 0 if not fails else 1


def main() -> int:
    p = argparse.ArgumentParser(description="RXNU macOS 26.7.3 Desktop Dev & Debug CLI")
    sub = p.add_subparsers(dest="subcmd", required=True)

    pb = sub.add_parser("boot", help="Start QEMU desktop VM")
    pb.add_argument("--gui", action="store_true", help="Show Cocoa GUI window (default: headless)")
    pb.add_argument("--headless", action="store_true", help="Headless (-display none)")
    pb.add_argument("--mem", type=int, default=8192, help="Guest RAM in MiB (default: 8192)")
    pb.add_argument("--smp", type=int, default=8, help="Guest vCPU count (default: 8, max 8)")
    pb.add_argument("--vga", choices=("virtio", "std", "none"), default="virtio",
                    help="QEMU display mode: virtio (virtio-vga GOP splash + VirtIO-GPU primary, default), std (Bochs VGA GOP), or none (virtio-gpu-pci primary)")
    pb.add_argument("--res", default=None,
                    help="Initial VirtIO-GPU display resolution WxH (default: 1440x900, or 2560x1600 with --hidpi)")
    pb.add_argument("--hidpi", action="store_true",
                    help="Configure 2x Retina HiDPI canvas (default 2560x1600 -> 1280x800@2x logical)")
    pb.add_argument("--storage", choices=("nvme", "sata"), default="nvme",
                    help="Root disk controller: nvme (multi-queue PCIe NVMe, default) or sata (AHCI)")
    pb.add_argument("--keep-overlay", action="store_true", help="Reuse existing qcow2 overlay")
    pb.add_argument("--no-reboot", action="store_true", help="Exit QEMU instead of rebooting on guest hardware reset")
    pb.add_argument("--restart", action="store_true", help="Stop running VM first")
    pb.add_argument("--wait-ready", action="store_true", help="Wait for SSH + WindowServer/Finder/Dock")
    pb.add_argument("--timeout", type=float, default=90.0)
    pb.add_argument("--strict", action="store_true",
                    help="Production-like boot: SHA-256 code-signature checks + default AMFI dyld policy")
    pb.add_argument("--boot-args", default="", help="Extra NVRAM boot-args appended to the selected profile")
    pb.add_argument("--boot-audit", action="store_true",
                    help="Arm kernel boot audit tracer from PID 1 (rxnu_boot_audit=1)")
    pb.add_argument("--base-img", type=Path, default=None,
                    help="Override raw base image path (default: BASE_IMG)")
    pb.set_defaults(func=cmd_boot)

    ps = sub.add_parser("stop", help="Stop running QEMU VM")
    ps.set_defaults(func=cmd_stop)

    pssh = sub.add_parser("ssh", help="Run shell command inside guest")
    pssh.add_argument("--timeout", type=int, default=30)
    pssh.add_argument("command", nargs=argparse.REMAINDER)
    pssh.set_defaults(func=cmd_ssh)

    pd = sub.add_parser("diag", help="Run rxnu-diag health report")
    pd.add_argument("--all-windows", action="store_true")
    pd.add_argument("--sched", action="store_true")
    pd.set_defaults(func=cmd_diag)

    pbt = sub.add_parser("bt", help="Dump all-thread backtrace via rxnu-bt")
    pbt.add_argument("target", help="PID or process name")
    pbt.add_argument("--regs", action="store_true")
    pbt.set_defaults(func=cmd_bt)

    ptr = sub.add_parser("truss", help="Trace kernel syscalls via rxnu-truss")
    ptr.add_argument("target", help="PID or process name")
    ptr.add_argument("seconds", nargs="?", type=float, default=1.0)
    ptr.set_defaults(func=cmd_truss)

    pc = sub.add_parser("crashes", help="Show [RXNU-CRASH] entries from serial.log")
    pc.add_argument("--tail", type=int, default=30)
    pc.set_defaults(func=cmd_crashes)

    psh = sub.add_parser("shot", help="Capture GOP/QMP screenshot as PNG")
    psh.add_argument("output", help="Destination PNG path")
    psh.set_defaults(func=cmd_shot)

    pcl = sub.add_parser("click", help="Move/click pointer via QMP usb-tablet")
    pcl.add_argument("x", type=int)
    pcl.add_argument("y", type=int)
    pcl.add_argument("--clicks", type=int, default=1)
    pcl.add_argument("--move-only", action="store_true")
    pcl.add_argument("--screen", default=None, help="Override logical screen bounds WxH for abs scaling")
    pcl.set_defaults(func=cmd_click)

    pk = sub.add_parser("key", help="Send QMP key chord")
    pk.add_argument("qcode")
    pk.add_argument("--mods", default="")
    pk.set_defaults(func=cmd_key)

    psm = sub.add_parser("smoke", help="Run fast automated desktop & Frida smoke test")
    psm.set_defaults(func=cmd_smoke)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
