#!/usr/bin/env python3
"""Automated 26-Stage macOS 26.7.3 Tahoe (`25G342`, Darwin `25.6.0`) Aqua Desktop & 48-CLI Verifier.

Supports `--stages {26,24,22,20,16,14,12,10,5}` (default `26`), preserving `--stages {24,22}` (Phase LVIII),
`--stages 20` (Phase LVII), `--stages 16` (Phase LVI), `--stages 14` (Phase LV), `--stages 12` (Phase LIV),
`--stages 10` (Phase LIII), and `--stages 5` (Phase LII):
  1. `Language Chooser.app`  2. `Recovery Springboard.app`  3. `Recovery Log`  4. `Disk Utility.app`
  5. `Web Browser.app` (`WebKit2` direct `http://127.0.0.1:18085/` HTML5 + SVG DOM)  6. `Time Machine System Restore.app`
  7. `Install macOS Tahoe.app` (deterministic `NSAlert` `Cmd+Q` `0`)  8. `Startup Disk.app`
  9. `Startup Security Utility.app`  10. `TextEdit.app`  11. `Activity Monitor.app` (`5.0s` `sysmond` + `% idle`)
 12. `Device Recovery Assistant.app`  13. `Share Disk.app`  14. `macOS Update Assistant.app` (`configd` live)
 15. `Recovery Diagnose.app` (`__RD_DIAGNOSTIC_UI=1`)  16. `Installation Log.app` (UDP `127.0.0.1:32376` + `Cmd+Q` `0`)
 17. `Boot Picker.app` (1TR dark canvas + `Cmd+Q` `0`)  18. `macEACS.app` (`-obliterationErrorCode 1` + `Cmd+Q` `0`)
 19. `KeyRecoveryAssistant.app` (unmasked APFS Mach-O `-reset` + `Cmd+Q` `0`)
 20. `Boot Recovery Assistant.app`  21. `Lock.app`  22. `FindMyMacMessenger.app`  23. `eaptlstrust.app`
 24. `webdav_cert_ui.app` (`SFCertificateTrustPanel`)  25. `DiskImages UI Agent.app` (`SLAPane.nib` `652x430` Aqua SLA)
 26. `Terminal.app` (`/bin/zsh` `5.9` + `48/48` Darwin 25 CLIs + IPv4/IPv6 HTTP + Base64 SHA-256 readout + `--device both`).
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
    CrashWatchdog, GateAssertionError, HarnessRuntimeError, Logger, PipelineContext,
    SerialConsoleClient, _fail_gate, build_toolchain_env, compare_png_frames,
    ensure_kernel_and_esp, extract_marked_section, parse_first_pid, parse_tag_int,
    qmp_move_and_click, qmp_send_key_chord, resolve_accel, resolve_ovmf, run_fb_verifier,
)
from macos26_gui_workloads import (  # noqa: E402
    EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE, EXPECTED_PRODUCT_VERSION,
    build_stage2_fixtures_cmd, build_terminal_zsh_script_cmd,
)
from macos26_gui_apps import (  # noqa: E402
    SPRINGBOARD_MACHO, capture_gop_cursor_gate, check_tahoe_sched_exits, wait_pid_in_guest,
)
from macos26_gui_stages import (  # noqa: E402
    run_stage3_tahoe_recovery_log, run_stage4_disk_utility, run_stage5_web_browser,
    run_stage6_time_machine, run_stage7_install_tahoe, run_stage12_device_recovery,
    run_stage13_share_disk, run_stage14_macos_update_assistant, run_stage15_recovery_diagnose,
    run_stage16_installation_log, run_stage17_boot_picker, run_stage18_maceacs,
    run_stage19_key_recovery_assistant, run_stage_activity_monitor,
    run_stage_startup_disk, run_stage_startup_security, run_stage_textedit,
)
from macos26_gui_terminal import run_stage_terminal  # noqa: E402
from verify_qemu_framebuffer import (  # noqa: E402
    EXIT_ASSERTION_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, QmpError, QmpSession as QmpClient,
)

try:
    from macos26_gui_cdis_stages import (  # noqa: E402
        run_stage20_boot_recovery_assistant,
        run_stage21_lock_app,
        run_stage22_findmymac_messenger,
        run_stage23_eaptlstrust,
    )
except ImportError:  # pragma: no cover
    run_stage20_boot_recovery_assistant = None  # type: ignore[assignment]
    run_stage21_lock_app = None  # type: ignore[assignment]
    run_stage22_findmymac_messenger = None  # type: ignore[assignment]
    run_stage23_eaptlstrust = None  # type: ignore[assignment]

try:
    from macos26_gui_p59_stages import (  # noqa: E402
        run_stage24_webdav_cert_ui,
        run_stage25_diskimages_ui_agent,
    )
except ImportError:  # pragma: no cover
    run_stage24_webdav_cert_ui = None  # type: ignore[assignment]
    run_stage25_diskimages_ui_agent = None  # type: ignore[assignment]

DEFAULT_TAHOE_STAGES = "26"
VALID_STAGE_CHOICES = ("26", "24", "22", "20", "16", "14", "12", "10", "5")
DEVTOOLS_IMG_NAME = "rxnu_macos_devtools_v1.img"
PBS_EXIT1_SUBSTR = "('/System/Library/CoreServices/pbs') code=1"


def default_basesystem_candidates() -> tuple[Path, ...]:
    return (
        REPO_ROOT / "target" / "BaseSystem_26.7.3_rxnu.img",
        REPO_ROOT.parent / "macos26_base" / "BaseSystem_26.7.3_rxnu.img",
    )


def resolve_default_basesystem() -> Path:
    if env_override := os.environ.get("BASESYSTEM_APFS_IMG"):
        return Path(env_override)
    cands = default_basesystem_candidates()
    return next((cand for cand in cands if cand.is_file()), cands[0])


def resolve_default_devtools_img() -> Path | None:
    if env_dt := os.environ.get("RXNU_DEVTOOLS_IMG"):
        return Path(env_dt) if Path(env_dt).is_file() else None
    for cand in (
        REPO_ROOT / "target" / DEVTOOLS_IMG_NAME,
        REPO_ROOT.parent / "rxnu_macos_devtools_cache" / DEVTOOLS_IMG_NAME,
        Path(tempfile.gettempdir()) / "rxnu_macos_devtools_cache" / DEVTOOLS_IMG_NAME,
    ):
        if cand.is_file():
            return cand.resolve()
    for depth in range(1, 6):
        pattern = "/".join(["*"] * depth + ["rxnu_macos_devtools_cache", DEVTOOLS_IMG_NAME])
        for match in sorted(REPO_ROOT.parent.glob(pattern)):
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
        floor = 2700 if stages_n >= 26 else (2400 if stages_n >= 22 else 1600)
        return max(floor, 800 + 220 * stages_n)
    floor = 1400 if stages_n >= 26 else (1200 if stages_n >= 22 else 400)
    return max(floor, 240 + 80 * stages_n)


def ensure_kernel_and_gui_esp(
    env: dict[str, str], skip_build: bool, basesystem_img: Path, workdir: Path, logger: Logger,
    no_cs_verify: bool = False, kernel_override: Path | None = None,
) -> tuple[Path, Path]:
    if not basesystem_img.is_file():
        searched = ", ".join(str(p) for p in default_basesystem_candidates())
        raise HarnessRuntimeError(f"BaseSystem_26.7.3_rxnu.img not found at {basesystem_img} (searched: {searched})")
    if kernel_override is not None and not kernel_override.is_file():
        raise HarnessRuntimeError(f"Explicit --kernel binary not found at {kernel_override}")
    prod_k = REPO_ROOT / "target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
    alt_k = REPO_ROOT / "target/x86_64-unknown-none/release/rxnu-kernel"
    chosen_k = kernel_override.resolve() if kernel_override is not None else (prod_k if prod_k.is_file() else alt_k)
    if not skip_build and kernel_override is None:
        esp_dir, tools_img = ensure_kernel_and_esp(env, skip_build, basesystem_img, workdir, logger, no_cs_verify)
    else:
        v_res = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"), "--verify-only", str(basesystem_img)],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30,
        )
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
    _, s2_out = ctx.serial.run_cmd(batch_cmd, "s2_batch_audit", ctx.proc, timeout_s=50.0)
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


def build_arg_parser() -> argparse.ArgumentParser:
    env_rep = os.environ.get("RXNU_GUI_REPORT_DIR") or os.environ.get("RXNU_GUI_ARTIFACT_DIR")
    env_ovmf, env_smp, env_to = os.environ.get("OVMF_CODE"), os.environ.get("RXNU_GUI_SMP"), os.environ.get("QEMU_TIMEOUT")
    p = argparse.ArgumentParser(
        description="Automated 26-Stage macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Aqua Desktop & 48-CLI Verifier.",
    )
    p.add_argument("--basesystem", "--basesystem-img", dest="basesystem", type=Path, default=resolve_default_basesystem(), help="Path to BaseSystem_26.7.3_rxnu.img")
    p.add_argument("--devtools-img", type=Path, default=None, help="Optional RXNUDEV1 FAT32 disk image (auto-discovered from rxnu_macos_devtools_cache when omitted)")
    p.add_argument("--no-devtools-disk", action="store_true", default=os.environ.get("RXNU_NO_DEVTOOLS_DISK") == "1", help="Disable auto-attaching RXNUDEV1 devtools disk on SATA bus=ide.5")
    p.add_argument("--kernel", type=Path, default=None, help="Explicit rxnu-kernel ELF path override")
    p.add_argument("--report-dir", "--artifact-dir", dest="report_dir", type=Path, default=Path(env_rep) if env_rep else None, help="Directory to export stage PNGs, JSON reports, sched_dump.txt, logs & summary.json")
    p.add_argument("--skip-build", action="store_true", default=os.environ.get("RXNU_SKIP_BUILD") == "1", help="Skip cargo build and reuse existing UEFI/rkext/kernel artifacts")
    p.add_argument("--stages", choices=VALID_STAGE_CHOICES, default=DEFAULT_TAHOE_STAGES, help="Tahoe GUI stages to execute ({26,24,22,20,16,14,12,10,5}, default: 26; 26 runs 26 stages + 48 CLIs; 24/22/20/16/14/12/10/5 preserve Phases LVIII..LII)")
    p.add_argument("--utility-launch-mode", choices=("auto", "springboard-ui", "aqua-bootstrap"), default="auto", help="Launch mode for RecoveryOS Springboard/Menu utilities (default: auto)")
    p.add_argument("--memory", default=os.environ.get("RXNU_GUI_MEM", "3072M"), help="Guest RAM size (default: 3072M)")
    p.add_argument("--smp", type=int, default=int(env_smp) if env_smp else None, help="Guest vCPU count (default: 4 on kvm/hvf, 2 on tcg)")
    p.add_argument("--accel", choices=("auto", "hvf", "kvm", "tcg"), default=os.environ.get("RXNU_ACCEL", "auto"), help="QEMU accelerator mode (default: auto)")
    p.add_argument("--ovmf-code", type=Path, default=Path(env_ovmf) if env_ovmf else None, help="UEFI OVMF_CODE.fd path")
    p.add_argument("--qemu-bin", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64"), help="qemu-system-x86_64 binary")
    p.add_argument("--no-cs-verify", action="store_true", default=os.environ.get("RXNU_NO_CS_VERIFY") == "1", help="Enable fast-dev code-signature SHA-256 bypass sentinel")
    p.add_argument("--keep-workdir", action="store_true", help="Retain temporary rx26_ host workspace directory after exit")
    p.add_argument("--timeout-sec", "--timeout", dest="timeout_sec", type=int, default=int(env_to) if env_to else None, help="Outer wall-clock timeout in seconds (default on tcg: >= 2700s for 26 stages)")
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


def _resolve_pipeline_mode(stages_n: int) -> tuple[str, int]:
    return {
        5: ("phase52_legacy5", 0),
        10: ("phase53_tahoe10", 8),
        12: ("phase54_tahoe12", 14),
        14: ("phase55_tahoe14", 20),
        16: ("phase56_tahoe16", 25),
        20: ("phase57_tahoe20", 35),
        22: ("phase58_tahoe22", 42),
        24: ("phase58_tahoe24", 42),
        26: ("phase59_tahoe26", 48),
    }.get(stages_n, ("phase59_tahoe26", 48))


def _record_terminal_summary(summary: dict[str, Any], key: str, t_rec: dict[str, Any]) -> None:
    summary["stages"][key] = t_rec
    summary["stage_count"] = len(summary["stages"])
    for k in (
        "loopback_http_verified", "ipv6_loopback_http_verified",
        "profiling_cli_results", "cli_tools_verified",
        "profiling_8_verified", "profiling_14_verified", "profiling_20_verified",
        "profiling_25_verified", "profiling_35_verified", "profiling_42_verified", "profiling_48_verified",
        "devtools_clang_macho_verified", "devtools_clangxx_cpp20_verified", "devtools_python312_go123_verified",
        "gobuild_verified", "gomaxprocs2_preempt_verified", "cpp20_threads_verified",
        "sqlite_wal_asyncio_verified", "writable_apfs_verified", "apfs_mount_df_verified",
        "aa_archive_verified", "ditto_bom_verified", "malloc_history_verified",
        "df_mount_ps_verified", "xar_bsdtar_verified", "security_hdiutil_plist_verified",
        "sandbox_exec_uptime_verified",
        "clonefile_evfilt_proc_verified", "notifyutil_state_ipc_verified", "defaults_cfprefs_verified",
        "bintrans_md5_sha512_cksum_verified", "chflags_truncate_lockf_stat_verified", "cpio_pax_derq_arch_verified",
        "cssymbolicator_clean", "vmmap_pid1_load_address", "top_idle_pct",
        "dual_head_parity", "virtio_gpu_unique_colors",
        "virtio_gpu_dirty_flushes", "virtio_gpu_saved_bytes", "virtio_gpu_summary",
        "snippets_sha256",
    ):
        if k in t_rec:
            summary[k] = t_rec[k]


def _propagate_stage_meta(summary: dict[str, Any], rec: dict[str, Any]) -> None:
    for meta_k in (
        "webkit_pids", "osinstallersetup_pids", "apfs_volume_verified",
        "software_bitmap_colorful_pixels", "web_content_colorful_pixels", "rendered_url",
        "cpu_idle_pct", "configd_alive", "nvram_diagnostic_ui_enabled",
        "instlog_shim_loaded", "bootpicker_shim_loaded", "unmasked_macho_bytes", "ramfs_stub_restored",
        "boot_recovery_shim_loaded", "lock_app_shim_loaded", "findmymac_shim_loaded", "eaptlstrust_shim_loaded",
        "webdav_cert_shim_loaded", "diskimages_ui_shim_loaded",
    ):
        if meta_k in rec:
            summary[meta_k] = rec[meta_k]


def _record_stage(summary: dict[str, Any], key: str, rec: dict[str, Any]) -> None:
    summary["stages"][key] = rec
    summary["stage_count"] = len(summary["stages"])
    _propagate_stage_meta(summary, rec)


def _load_p58_cdis_runners() -> tuple[Any, Any, Any, Any]:
    if (
        run_stage20_boot_recovery_assistant is not None
        and run_stage21_lock_app is not None
        and run_stage22_findmymac_messenger is not None
        and run_stage23_eaptlstrust is not None
    ):
        return (
            run_stage20_boot_recovery_assistant, run_stage21_lock_app,
            run_stage22_findmymac_messenger, run_stage23_eaptlstrust,
        )
    from macos26_gui_cdis_stages import (
        run_stage20_boot_recovery_assistant as s20_fn,
        run_stage21_lock_app as s21_fn,
        run_stage22_findmymac_messenger as s22_fn,
        run_stage23_eaptlstrust as s23_fn,
    )
    return s20_fn, s21_fn, s22_fn, s23_fn


def _load_p59_stage_runners() -> tuple[Any, Any]:
    if run_stage24_webdav_cert_ui is not None and run_stage25_diskimages_ui_agent is not None:
        return run_stage24_webdav_cert_ui, run_stage25_diskimages_ui_agent
    from macos26_gui_p59_stages import (
        run_stage24_webdav_cert_ui as s24_fn,
        run_stage25_diskimages_ui_agent as s25_fn,
    )
    return s24_fn, s25_fn


def _execute_tahoe_stages(ctx: PipelineContext, stages_n: int, launch_mode: str, summary: dict[str, Any]) -> None:
    _, cli_count = _resolve_pipeline_mode(stages_n)
    s1_rec, cur_png, cur_sha = run_stage1_language_chooser(ctx)
    _record_stage(summary, "stage1_language_chooser", s1_rec)
    if stages_n < 2:
        return
    s2_rec, s2_png, s2_sha, ws_pid, sb_pid = run_stage2_recovery_springboard(ctx, cur_png, cur_sha, cli_count=cli_count)
    _record_stage(summary, "stage2_recovery_springboard", s2_rec)
    cur_png, cur_sha = s2_png, s2_sha

    if stages_n == 5:
        s3_rec, cur_png, cur_sha = run_stage_textedit(ctx, "stage3_textedit", sb_pid, s2_png, cur_png, cur_sha)
        _record_stage(summary, "stage3_textedit", s3_rec)
        s4_rec, cur_png, cur_sha = run_stage_activity_monitor(ctx, "stage4_activity_monitor", sb_pid, s2_png, cur_png, cur_sha)
        _record_stage(summary, "stage4_activity_monitor", s4_rec)
        _record_terminal_summary(summary, "stage5_terminal", run_stage_terminal(ctx, "stage5_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=0))
        return

    if stages_n == 10:
        runners_10 = (
            ("stage3_recovery_log", lambda c_png, c_sha: run_stage3_tahoe_recovery_log(ctx, sb_pid, c_png, c_sha)),
            ("stage4_disk_utility", lambda c_png, c_sha: run_stage4_disk_utility(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
            ("stage5_web_browser", lambda c_png, c_sha: run_stage5_web_browser(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
            ("stage6_startup_disk", lambda c_png, c_sha: run_stage_startup_disk(ctx, "stage6_startup_disk", sb_pid, s2_png, c_png, c_sha, launch_mode)),
            ("stage7_startup_security", lambda c_png, c_sha: run_stage_startup_security(ctx, "stage7_startup_security", sb_pid, s2_png, c_png, c_sha, launch_mode)),
            ("stage8_textedit", lambda c_png, c_sha: run_stage_textedit(ctx, "stage8_textedit", sb_pid, s2_png, c_png, c_sha)),
            ("stage9_activity_monitor", lambda c_png, c_sha: run_stage_activity_monitor(ctx, "stage9_activity_monitor", sb_pid, s2_png, c_png, c_sha)),
        )
        for key, fn in runners_10:
            rec, cur_png, cur_sha = fn(cur_png, cur_sha)
            _record_stage(summary, key, rec)
        _record_terminal_summary(summary, "stage10_terminal", run_stage_terminal(ctx, "stage10_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=8))
        return

    runners_base = (
        (3, "stage3_recovery_log", lambda c_png, c_sha: run_stage3_tahoe_recovery_log(ctx, sb_pid, c_png, c_sha)),
        (4, "stage4_disk_utility", lambda c_png, c_sha: run_stage4_disk_utility(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (5, "stage5_web_browser", lambda c_png, c_sha: run_stage5_web_browser(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (6, "stage6_time_machine", lambda c_png, c_sha: run_stage6_time_machine(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (7, "stage7_install_tahoe", lambda c_png, c_sha: run_stage7_install_tahoe(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (8, "stage8_startup_disk", lambda c_png, c_sha: run_stage_startup_disk(ctx, "stage8_startup_disk", sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (9, "stage9_startup_security", lambda c_png, c_sha: run_stage_startup_security(ctx, "stage9_startup_security", sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (10, "stage10_textedit", lambda c_png, c_sha: run_stage_textedit(ctx, "stage10_textedit", sb_pid, s2_png, c_png, c_sha)),
        (11, "stage11_activity_monitor", lambda c_png, c_sha: run_stage_activity_monitor(ctx, "stage11_activity_monitor", sb_pid, s2_png, c_png, c_sha)),
    )
    for idx, key, fn in runners_base:
        if stages_n >= idx:
            rec, cur_png, cur_sha = fn(cur_png, cur_sha)
            _record_stage(summary, key, rec)
    if stages_n == 12:
        _record_terminal_summary(summary, "stage12_terminal", run_stage_terminal(ctx, "stage12_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=14))
        return
    if stages_n >= 13:
        s12_rec, cur_png, cur_sha = run_stage12_device_recovery(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
        _record_stage(summary, "stage12_device_recovery", s12_rec)
    if stages_n >= 14:
        s13_rec, cur_png, cur_sha = run_stage13_share_disk(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
        _record_stage(summary, "stage13_share_disk", s13_rec)
    if stages_n == 14:
        _record_terminal_summary(summary, "stage14_terminal", run_stage_terminal(ctx, "stage14_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=20))
        return
    if stages_n >= 16:
        s14_rec, cur_png, cur_sha = run_stage14_macos_update_assistant(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
        _record_stage(summary, "stage14_macos_update_assistant", s14_rec)
        s15_rec, cur_png, cur_sha = run_stage15_recovery_diagnose(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
        _record_stage(summary, "stage15_recovery_diagnose", s15_rec)
    if stages_n == 16:
        _record_terminal_summary(summary, "stage16_terminal", run_stage_terminal(ctx, "stage16_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=25))
        return
    if stages_n >= 20:
        runners_cdis_p57 = (
            ("stage16_installation_log", run_stage16_installation_log),
            ("stage17_boot_picker", run_stage17_boot_picker),
            ("stage18_maceacs", run_stage18_maceacs),
            ("stage19_key_recovery_assistant", run_stage19_key_recovery_assistant),
        )
        for key, cdis_fn in runners_cdis_p57:
            rec, cur_png, cur_sha = cdis_fn(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
            _record_stage(summary, key, rec)
    if stages_n == 20:
        _record_terminal_summary(summary, "stage20_terminal", run_stage_terminal(ctx, "stage20_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=35))
        return
    if stages_n >= 22:
        s20_fn, s21_fn, s22_fn, s23_fn = _load_p58_cdis_runners()
        for key, p58_fn in (("stage20_boot_recovery_assistant", s20_fn), ("stage21_lock_app", s21_fn)):
            rec, cur_png, cur_sha = p58_fn(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
            _record_stage(summary, key, rec)
        if stages_n == 22:
            _record_terminal_summary(summary, "stage22_terminal", run_stage_terminal(ctx, "stage22_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=42))
            return
        for key, p58_fn in (("stage22_findmymac_messenger", s22_fn), ("stage23_eaptlstrust", s23_fn)):
            rec, cur_png, cur_sha = p58_fn(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
            _record_stage(summary, key, rec)
        if stages_n == 24:
            _record_terminal_summary(summary, "stage24_terminal", run_stage_terminal(ctx, "stage24_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=42))
            return
        if stages_n >= 26:
            s24_fn, s25_fn = _load_p59_stage_runners()
            for key, p59_fn in (("stage24_webdav_cert_ui", s24_fn), ("stage25_diskimages_ui_agent", s25_fn)):
                rec, cur_png, cur_sha = p59_fn(ctx, sb_pid, s2_png, cur_png, cur_sha, launch_mode)
                _record_stage(summary, key, rec)
            _record_terminal_summary(summary, "stage26_terminal", run_stage_terminal(ctx, "stage26_terminal", ws_pid, sb_pid, cur_png, cur_sha, cli_count=48))


def run_pipeline(args: argparse.Namespace) -> int:
    workdir = Path(tempfile.mkdtemp(prefix="rx26_", dir=tempfile.gettempdir()))
    stage_out = workdir / "reports"
    stage_out.mkdir(parents=True, exist_ok=True)
    logger, watchdog = Logger(stage_out / "driver.log"), CrashWatchdog()
    qmp_sock, serial_sock = workdir / "qmp.sock", workdir / "serial.sock"
    serial_log_path = stage_out / "serial.log"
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
        default_to = _default_timeout_for_stages(stages_n, is_tcg)
        timeout_sec = args.timeout_sec if args.timeout_sec is not None else default_to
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
            devtools_img = resolve_default_devtools_img()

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
