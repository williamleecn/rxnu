#!/usr/bin/env python3
"""Automated 56-Stage macOS 26.7.3 Tahoe (`25G342`, Darwin `25.6.0`) Aqua Desktop & 138-CLI Verifier.

Supports `--stages {56,54,52,50,48,46,44,42,40,38,36,34,32,30,28,26,24,22,20,16,14,12,10,5}` (default `56`: Stages 1..55 Aqua apps + Stage 56
`Terminal.app` running `138/138` Darwin 25 CLIs, IPv4/IPv6 HTTP, Base64 SHA-256 readout & `--device both`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import argparse, contextlib, json, os, re, shutil, struct, subprocess, tempfile, time, zlib  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import (  # noqa: E402
    CrashWatchdog, GateAssertionError, HarnessRuntimeError, Logger, PipelineContext, SerialConsoleClient,
    build_toolchain_env, ensure_kernel_and_esp, resolve_accel, resolve_ovmf,
)
from macos26_gui_apps import check_tahoe_sched_exits  # noqa: E402
from macos26_gui_pipeline import (  # noqa: E402,F401
    STAGE_META_KEYS, TERMINAL_SUMMARY_KEYS, _execute_tahoe_stages, _record_stage,
    _record_terminal_summary, _resolve_pipeline_mode, run_stage1_language_chooser, run_stage2_recovery_springboard,
)
from verify_qemu_framebuffer import EXIT_ASSERTION_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, QmpError, QmpSession as QmpClient  # noqa: E402

DEFAULT_TAHOE_STAGES = "56"
VALID_STAGE_CHOICES = ("56", "54", "52", "50", "48", "46", "44", "42", "40", "38", "36", "34", "32", "30", "28", "26", "24", "22", "20", "16", "14", "12", "10", "5")
DEVTOOLS_IMG_NAME = "rxnu_macos_devtools_v1.img"
UNIFIED_BASESYSTEM_MIN_BYTES = 2_500_000_000
PBS_EXIT1_SUBSTR = "('/System/Library/CoreServices/pbs') code=1"


def default_basesystem_candidates() -> tuple[Path, ...]:
    return (REPO_ROOT / "target" / "BaseSystem_26.7.3_rxnu.img", REPO_ROOT.parent / "macos26_base" / "BaseSystem_26.7.3_rxnu.img")


def resolve_default_basesystem() -> Path:
    if env_override := os.environ.get("BASESYSTEM_APFS_IMG"):
        return Path(env_override)
    cands = default_basesystem_candidates()
    return next((cand for cand in cands if cand.is_file()), cands[0])


def resolve_default_devtools_img(basesystem_img: Path | None = None) -> Path | None:
    if env_dt := os.environ.get("RXNU_DEVTOOLS_IMG"):
        return Path(env_dt).resolve() if Path(env_dt).is_file() else None
    bs = basesystem_img if basesystem_img is not None else resolve_default_basesystem()
    if bs.is_file() and bs.stat().st_size >= UNIFIED_BASESYSTEM_MIN_BYTES:
        return None
    direct_cands = (
        REPO_ROOT / "target" / DEVTOOLS_IMG_NAME,
        REPO_ROOT.parent / "rxnu_macos_devtools_cache" / DEVTOOLS_IMG_NAME,
        Path(tempfile.gettempdir()) / "rxnu_macos_devtools_cache" / DEVTOOLS_IMG_NAME,
    )
    for cand in direct_cands:
        if cand.is_file():
            return cand.resolve()
    for depth in range(1, 6):
        for match in sorted(REPO_ROOT.parent.glob("/".join(["*"] * depth + ["rxnu_macos_devtools_cache", DEVTOOLS_IMG_NAME]))):
            if match.is_file():
                return match.resolve()
    return None


def parse_memory_mib(raw_spec: str | int) -> int:
    m = re.fullmatch(r"(\d+)\s*([MG]?B?)?", str(raw_spec).strip().upper())
    if not m:
        raise ValueError(f"Invalid --memory specification: {raw_spec!r} (expected e.g. 3072M or 4096M)")
    val = int(m.group(1)) * (1024 if (m.group(2) or "M").startswith("G") else 1)
    if val < 1024:
        raise ValueError(f"--memory must be >= 1024M for macOS 26.7.3 Tahoe GUI (got {val}M)")
    return val


def pack_rxnv_nvram_blob(boot_args: str) -> bytes:
    """Packs an IEEE CRC-32 authenticated `RXNV` v1 NVRAM handoff image for `EFI/RXNU/NVRAM.BIN`."""
    key_b, val_b = b"boot-args", boot_args.encode("ascii")
    payload = struct.pack("<BBHI", 1, 0, len(key_b), len(val_b)) + key_b + val_b
    return b"RXNV" + struct.pack("<IIII", 1, 1, len(payload), zlib.crc32(payload) & 0xFFFFFFFF) + payload


def _default_timeout_for_stages(stages_n: int, is_tcg: bool) -> int:
    if is_tcg:
        floor = 8600 if stages_n >= 56 else (8200 if stages_n >= 54 else (7800 if stages_n >= 52 else (7400 if stages_n >= 50 else (7000 if stages_n >= 48 else (6600 if stages_n >= 46 else (6200 if stages_n >= 44 else (5800 if stages_n >= 42 else (5400 if stages_n >= 40 else (5000 if stages_n >= 38 else (4600 if stages_n >= 36 else (4200 if stages_n >= 34 else (3800 if stages_n >= 32 else (3400 if stages_n >= 30 else 1600)))))))))))))
        return max(floor, 800 + 220 * stages_n)
    floor = 4400 if stages_n >= 56 else (4200 if stages_n >= 54 else (4000 if stages_n >= 52 else (3800 if stages_n >= 50 else (3600 if stages_n >= 48 else (3400 if stages_n >= 46 else (3200 if stages_n >= 44 else (3000 if stages_n >= 42 else (2800 if stages_n >= 40 else (2600 if stages_n >= 38 else (2400 if stages_n >= 36 else (2200 if stages_n >= 34 else (2000 if stages_n >= 32 else (1800 if stages_n >= 30 else 400)))))))))))))
    return max(floor, 240 + 80 * stages_n)


def ensure_kernel_and_gui_esp(
    env: dict[str, str], skip_build: bool, basesystem_img: Path, workdir: Path, logger: Logger,
    no_cs_verify: bool = False, kernel_override: Path | None = None,
) -> tuple[Path, Path]:
    if not basesystem_img.is_file():
        raise HarnessRuntimeError(f"BaseSystem_26.7.3_rxnu.img not found at {basesystem_img}")
    if kernel_override is not None and not kernel_override.is_file():
        raise HarnessRuntimeError(f"Explicit --kernel binary not found at {kernel_override}")
    prod_k = REPO_ROOT / "target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
    alt_k = REPO_ROOT / "target/x86_64-unknown-none/release/rxnu-kernel"
    chosen_k = kernel_override.resolve() if kernel_override is not None else (prod_k if prod_k.is_file() else alt_k)
    if not skip_build and kernel_override is None:
        esp_dir, tools_img = ensure_kernel_and_esp(env, skip_build, basesystem_img, workdir, logger, no_cs_verify)
    else:
        v_cmd = [sys.executable, "-B", str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"), "--verify-only", str(basesystem_img)]
        v_res = subprocess.run(v_cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30)
        if v_res.returncode != 0:
            raise HarnessRuntimeError(f"RootFS {basesystem_img.name} failed RXNUOVL1 check:\n{v_res.stderr.strip()}")
        efi_bin = REPO_ROOT / "target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
        rkext_elf = REPO_ROOT / "target/rkext_build/q35_ahci.rkext"
        for artifact in (efi_bin, chosen_k, rkext_elf):
            if not artifact.is_file():
                raise HarnessRuntimeError(f"Missing required boot artifact: {artifact} (omit --skip-build to compile)")
        tools_img, esp_dir = workdir / "rxnu_gui_tools.img", workdir / "esp_root"
        pack_cmd = [sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui", *(("--no-cs-verify",) if no_cs_verify else ())]
        subprocess.run([*pack_cmd, "--out", str(tools_img)], cwd=str(REPO_ROOT), env=env, check=True, timeout=90)
        for sub in ("EFI/BOOT", "EFI/RXNU"):
            (esp_dir / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
        shutil.copy2(chosen_k, esp_dir / "EFI/RXNU/KERNEL.ELF")
        shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    boot_args = "dyld_flags=0x00000008 profile=gui" + (" rxnu_no_cs_verify=1" if no_cs_verify else "")
    (esp_dir / "EFI/RXNU/NVRAM.BIN").write_bytes(pack_rxnv_nvram_blob(boot_args))
    return esp_dir, tools_img


def build_arg_parser() -> argparse.ArgumentParser:
    env_rep = os.environ.get("RXNU_GUI_REPORT_DIR") or os.environ.get("RXNU_GUI_ARTIFACT_DIR")
    env_ovmf, env_smp, env_to = os.environ.get("OVMF_CODE"), os.environ.get("RXNU_GUI_SMP"), os.environ.get("QEMU_TIMEOUT")
    p = argparse.ArgumentParser(description="Automated 56-Stage macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Aqua Desktop & 138-CLI Verifier.")
    p.add_argument("--basesystem", "--basesystem-img", dest="basesystem", type=Path, default=resolve_default_basesystem(), help="Path to BaseSystem_26.7.3_rxnu.img")
    p.add_argument("--devtools-img", type=Path, default=None, help="Optional RXNUDEV1 FAT32 disk image override (skipped automatically on unified >= 2.5 GB BaseSystem_26.7.3_rxnu.img)")
    p.add_argument("--no-devtools-disk", action="store_true", default=os.environ.get("RXNU_NO_DEVTOOLS_DISK") == "1", help="Disable auto-attaching RXNUDEV1 devtools disk on SATA bus=ide.5")
    p.add_argument("--kernel", type=Path, default=None, help="Explicit rxnu-kernel ELF path override")
    p.add_argument("--report-dir", "--artifact-dir", dest="report_dir", type=Path, default=Path(env_rep) if env_rep else None, help="Directory to export stage PNGs, JSON reports, sched_dump.txt, logs & summary.json")
    p.add_argument("--skip-build", action="store_true", default=os.environ.get("RXNU_SKIP_BUILD") == "1", help="Skip cargo build and reuse existing UEFI/rkext/kernel artifacts")
    p.add_argument("--stages", choices=VALID_STAGE_CHOICES, default=DEFAULT_TAHOE_STAGES, help="Tahoe GUI stages to execute ({56,54,52,50,48,46,44,42,40,38,36,34,32,30,28,26,24,22,20,16,14,12,10,5}, default: 56; 56 runs 56 stages + 138 CLIs; 54..5 preserve Phases LXXIII..LII)")
    p.add_argument("--utility-launch-mode", choices=("auto", "springboard-ui", "aqua-bootstrap"), default="auto", help="Launch mode for RecoveryOS Springboard/Menu utilities (default: auto)")
    p.add_argument("--memory", default=os.environ.get("RXNU_GUI_MEM", "4608M"), help="Guest RAM size (default: 4608M)")
    p.add_argument("--smp", type=int, default=int(env_smp) if env_smp else None, help="Guest vCPU count (default: 4 on kvm/hvf, 2 on tcg)")
    p.add_argument("--accel", choices=("auto", "hvf", "kvm", "tcg"), default=os.environ.get("RXNU_ACCEL", "auto"), help="QEMU accelerator mode (default: auto)")
    p.add_argument("--ovmf-code", type=Path, default=Path(env_ovmf) if env_ovmf else None, help="UEFI OVMF_CODE.fd path")
    p.add_argument("--qemu-bin", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64"), help="qemu-system-x86_64 binary")
    p.add_argument("--no-cs-verify", action="store_true", default=os.environ.get("RXNU_NO_CS_VERIFY") == "1", help="Enable fast-dev code-signature SHA-256 bypass sentinel")
    p.add_argument("--keep-workdir", action="store_true", help="Retain temporary rx26_ host workspace directory after exit")
    p.add_argument("--timeout-sec", "--timeout", dest="timeout_sec", type=int, default=int(env_to) if env_to else None, help="Outer wall-clock timeout in seconds (default on tcg: >= 8600s for 56 stages)")
    p.add_argument("--cursor-settle-ms", type=int, default=None, help="Pointer settle window in ms for --cursor-diff (default: 1000 on tcg, 750 on kvm/hvf)")
    p.add_argument("--key-delay-ms", type=int, default=None, help="Inter-keystroke delay in ms for VirtIO-Keyboard typing (default: 55 on tcg, 25 on kvm/hvf)")
    return p


def _shutdown_qemu_and_export(
    proc: subprocess.Popen[str] | None, serial: SerialConsoleClient, qmp_sock: Path,
    stage_out: Path, workdir: Path, report_dir: Path | None, keep_workdir: bool, summary: dict[str, Any],
) -> None:
    summary["stage_count"] = len(summary.get("stages", {}))
    rep_txt = json.dumps(summary, indent=2) + "\n"
    (stage_out / "summary.json").write_text(rep_txt, encoding="utf-8")
    (stage_out / "gui_verification_report.json").write_text(rep_txt, encoding="utf-8")
    if proc is not None and proc.poll() is None:
        with contextlib.suppress(Exception):
            serial.send_paced("/sbin/reboot -q")
            proc.wait(timeout=4.0)
    if proc is not None and proc.poll() is None and qmp_sock.exists():
        with contextlib.suppress(Exception):
            with QmpClient(qmp_sock, timeout_sec=3.0) as qmp:
                qmp.execute("quit")
            proc.wait(timeout=3.0)
    serial.close()
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4.0)
    if report_dir is not None:
        out_dir = report_dir.resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        for item in stage_out.iterdir():
            if item.is_file():
                shutil.copy2(item, out_dir / item.name)
    if not keep_workdir:
        shutil.rmtree(workdir, ignore_errors=True)


def run_pipeline(args: argparse.Namespace) -> int:
    workdir = Path(tempfile.mkdtemp(prefix="rx26_", dir=tempfile.gettempdir()))
    stage_out = workdir / "reports"
    stage_out.mkdir(parents=True, exist_ok=True)
    logger, watchdog = Logger(stage_out / "driver.log"), CrashWatchdog()
    qmp_sock, serial_sock, serial_log_path = workdir / "qmp.sock", workdir / "serial.sock", stage_out / "serial.log"
    serial = SerialConsoleClient(serial_sock, serial_log_path, logger, watchdog)
    proc: subprocess.Popen[str] | None = None
    allowed_sigterm_pids: set[int] = set()
    stages_n = int(args.stages)
    profile_name, _ = _resolve_pipeline_mode(stages_n)
    summary: dict[str, Any] = {
        "os": "macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0)", "passed": False,
        "requested_stages": stages_n, "stage_count": 0, "pipeline_profile": profile_name, "stages": {},
    }
    try:
        mem_mb, env = parse_memory_mib(args.memory), build_toolchain_env()
        accel_mode, accel_args, virtio_iommu = resolve_accel(args.accel, args.qemu_bin)
        is_tcg = accel_mode == "tcg"
        smp = max(1, int(args.smp) if args.smp is not None else (2 if is_tcg else 4))
        timeout_sec = args.timeout_sec if args.timeout_sec is not None else _default_timeout_for_stages(stages_n, is_tcg)
        cursor_settle_ms = args.cursor_settle_ms if args.cursor_settle_ms is not None else (1000 if is_tcg else 750)
        key_delay_ms = args.key_delay_ms if args.key_delay_ms is not None else (55 if is_tcg else 25)
        poll_slice_s = 2.0 if is_tcg else 1.0
        serial.min_cmd_timeout_s = 110.0 if is_tcg else 20.0

        ovmf, basesystem_img = resolve_ovmf(args.ovmf_code), args.basesystem.resolve()
        if args.no_devtools_disk:
            devtools_img: Path | None = None
        elif args.devtools_img is not None:
            if not args.devtools_img.is_file():
                raise HarnessRuntimeError(f"--devtools-img not found: {args.devtools_img}")
            devtools_img = args.devtools_img.resolve()
        else:
            devtools_img = resolve_default_devtools_img(basesystem_img)

        esp_dir, tools_img = ensure_kernel_and_gui_esp(env, args.skip_build, basesystem_img, workdir, logger, args.no_cs_verify, args.kernel)
        qemu_cmd: list[str] = [
            args.qemu_bin, "-machine", "q35", *accel_args, "-smp", str(smp), "-m", f"{mem_mb}M,maxmem={mem_mb + 512}M", "-vga", "std",
            "-device", f"virtio-gpu-pci,id=vgpu0,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-device", f"virtio-tablet-pci,id=vtab0,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-device", "qemu-xhci,id=xhci0", "-device", "usb-tablet,bus=xhci0.0,id=usbtab0",
            "-device", f"virtio-keyboard-pci,id=vkbd0,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-device", f"virtio-rng-pci,disable-legacy=on,iommu_platform={virtio_iommu}",
            "-netdev", "user,id=net1,net=10.0.3.0/24", "-device", "e1000e,netdev=net1,mac=52:54:00:e1:00:26",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
            "-drive", f"id=sata_esp,if=none,format=raw,snapshot=on,file=fat:{esp_dir}", "-device", "ide-hd,drive=sata_esp,bus=ide.0",
            "-drive", f"id=sata_basesystem,if=none,format=raw,snapshot=on,file={basesystem_img}", "-device", "ide-hd,drive=sata_basesystem,bus=ide.3",
            "-drive", f"id=sata_test_tools,if=none,format=raw,snapshot=on,file={tools_img}", "-device", "ide-hd,drive=sata_test_tools,bus=ide.4",
            *(["-drive", f"id=sata_devtools,if=none,format=raw,snapshot=on,file={devtools_img}", "-device", "ide-hd,drive=sata_devtools,bus=ide.5"] if devtools_img else []),
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=ser0,path={serial_sock},server=on,wait=off", "-serial", "chardev:ser0",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-display", "none", "-no-reboot",
        ]
        summary["config"] = {
            "basesystem": str(basesystem_img), "devtools_img": str(devtools_img) if devtools_img else None,
            "stages": stages_n, "pipeline_profile": profile_name, "accel": accel_mode, "smp": smp,
            "memory_mb": mem_mb, "timeout_sec": timeout_sec, "poll_slice_sec": poll_slice_s,
            "cursor_settle_ms": cursor_settle_ms, "key_delay_ms": key_delay_ms, "utility_launch_mode": args.utility_launch_mode,
        }
        logger.info(f"Booting QEMU macOS 26.7.3 Tahoe GUI [stages={stages_n} ({profile_name}), devtools={devtools_img is not None}, accel={accel_mode}, smp={smp}, mem={mem_mb}M, timeout={timeout_sec}s]...")
        boot_t0, hard_deadline = time.monotonic(), time.monotonic() + timeout_sec - 10.0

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
        if not serial.wait_for_any(["[org.rxnu.console]"], timeout_s=160.0 if is_tcg else 55.0, proc=proc):
            raise HarnessRuntimeError("Timed out waiting for [org.rxnu.console] launchd banner")
        if not serial.wait_for_any(["bash-3.2#", "# "], timeout_s=35.0, proc=proc):
            raise HarnessRuntimeError("Timed out waiting for interactive serial bash prompt")

        ctx = PipelineContext(
            qmp_sock=qmp_sock, serial=serial, proc=proc, watchdog=watchdog, logger=logger,
            stage_out=stage_out, env=env, repo_root=REPO_ROOT, is_tcg=is_tcg,
            poll_slice_s=poll_slice_s, cursor_settle_ms=cursor_settle_ms, key_delay_ms=key_delay_ms,
            boot_t0=boot_t0, check_alive=check_alive, allowed_sigterm_pids=allowed_sigterm_pids,
            artifact_dir=args.report_dir.resolve() if args.report_dir is not None else stage_out,
            no_devtools_disk=bool(args.no_devtools_disk),
        )
        _execute_tahoe_stages(ctx, stages_n, args.utility_launch_mode, summary)

        _, sched_final = serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", "final_sched_dump", proc, timeout_s=60.0)
        check_tahoe_sched_exits(sched_final, allowed_sigterm_pids)
        (stage_out / "sched_dump.txt").write_text(sched_final, encoding="utf-8")
        serial_txt = serial_log_path.read_text(encoding="utf-8", errors="replace") if serial_log_path.is_file() else ""
        pbs_exit1_count = serial_txt.count(PBS_EXIT1_SUBSTR)
        summary["pbs_exit1_count"] = pbs_exit1_count
        if pbs_exit1_count != 0:
            raise GateAssertionError(f"Expected pbs_exit1_count == 0 in serial.log, found {pbs_exit1_count}")
        summary["stage_count"] = len(summary["stages"])
        summary["sched_dump_file"], summary["passed"] = "sched_dump.txt", True
        summary["crash_count"], summary["crash_reports_count"] = 0, 0
        summary["total_elapsed_sec"] = round(time.monotonic() - boot_t0, 2)
        logger.info(f"ALL {stages_n} MACOS 26.7.3 TAHOE GUI STAGES PASSED in {summary['total_elapsed_sec']:.1f}s (crashes=0, pbs_exit1={pbs_exit1_count})!")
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
        _shutdown_qemu_and_export(proc, serial, qmp_sock, stage_out, workdir, args.report_dir, args.keep_workdir, summary)


def main(argv: list[str] | None = None) -> int:
    return run_pipeline(build_arg_parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
