#!/usr/bin/env python3
"""Automated 1..5-Stage macOS 26.7.3 Tahoe (`25G342`, Darwin `25.6.0`) Graphical Desktop Verifier.

  1. `stage1_language_chooser`: Uncontended cold-boot wait for `Language Chooser.app` + `WindowServer`
     `CompositorSW` rendering on `AppleGOPFramebuffer@0` (`non_black_ratio >= 0.35`, `--cursor-diff`),
     asserts `26.7.3` / `25G342` / `25.6.0`, saves `stage1_language_chooser_gop.png` & `.json`.
  2. `stage2_recovery_springboard`: Click `(640, 344)` + `Return` (`ret`) -> `Recovery Springboard` (`sb_pid`)
     spawns in `gui/0` `Aqua` and renders 4-row Utilities window (`unique_colors >= 1800`); saves PNG & `.json`.
  3. `stage3_textedit`: Pre-creates verification document via `GUEST_VAR_TMP`, bootstraps `TextEdit.app` `v1.20`
     via `/bin/launchctl bootstrap gui/0` (`org.rxnu.tahoe.textedit`), asserts `changed_pixels >= 12000` vs
     Stage 2 + `--cursor-diff` (`stage3_textedit_gop.png`), quits via `Cmd+Q` + `launchctl bootout`.
  4. `stage4_activity_monitor`: Bootstraps `Activity Monitor.app` `v10.14` via `/bin/launchctl bootstrap gui/0`
     (`org.rxnu.tahoe.activitymonitor`), asserts `changed_pixels >= 16000` + `Activity Monitor` & `sysmond` v2
     alive across `5.0s` `libsysmon` ticks (`stage4_activity_monitor_gop.png`), quits via `Cmd+Q` + `bootout`.
  5. `stage5_terminal`: Foregrounds `Terminal.app` `v2.15` via `Recovery Springboard` `Cmd+Shift+T` (or Menu Bar
     `Utilities -> Terminal` `(243, 12) -> (243, 60)`, falling back after `10s` to `launchctl bootstrap gui/0`
     `org.rxnu.tahoe.terminal` + `Cmd+N`), types `/bin/zsh` `5.9` verification command via VirtIO-Keyboard QMP,
     verifies `26.7.3` / `25G342` / `25.6.0` / `$ZSH_VERSION`, captures `stage5_terminal_zsh_gop.png` & `--device both`.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import argparse, contextlib, json, os, plistlib, posixpath, re, shutil, struct, subprocess, tempfile, time, zlib  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from PIL import Image  # noqa: E402
from recoveryos_gui_actions import (  # noqa: E402
    TERMINAL_TTVIEW_CENTER, compare_png_frames, compute_window_diff_bbox, dump_guest_diagnostics_on_failure,
    extract_marked_section, parse_first_pid, parse_hid_event_count, parse_sched_exit_code, parse_tag_int,
    qmp_key_event, qmp_move_and_click, qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier,
)
from recoveryos_gui_stages import GateAssertionError, HarnessRuntimeError, PipelineContext, _fail_gate  # noqa: E402
from verify_graphical_recoveryos import (  # noqa: E402
    CrashWatchdog, Logger, SerialConsoleClient, build_toolchain_env, ensure_kernel_and_esp, resolve_accel, resolve_ovmf,
)
from verify_qemu_framebuffer import (  # noqa: E402
    EXIT_ASSERTION_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, QmpError, QmpSession as QmpClient,
)

GUEST_VAR_TMP = posixpath.join("/private/var", "tmp")
GUEST_TEXTEDIT_DOC = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_26.txt")
GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_zsh_proof.txt")
GUEST_PROOF_SCRIPT = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_proof.zsh")

TEXTEDIT_AGENT_LABEL = "org.rxnu.tahoe.textedit"
ACTIVITY_MONITOR_AGENT_LABEL = "org.rxnu.tahoe.activitymonitor"
TERMINAL_AGENT_LABEL = "org.rxnu.tahoe.terminal"

SPRINGBOARD_FOCUS_XY = (640, 218)
TAHOE_MENUBAR_UTILITIES_XY = (243, 12)
TAHOE_MENUBAR_TERMINAL_XY = (243, 60)

EXPECTED_PRODUCT_VERSION, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE = "26.7.3", "25G342", "25.6.0"
EXPECTED_ZSH_MAJOR_MINOR = "5.9"
TAHOE_PROOF_TOKEN = "RXNU_TAHOE_AQUA_OK"
EXPECTED_PROOF_PREFIX = f"{EXPECTED_PRODUCT_VERSION}:{EXPECTED_BUILD_VERSION}:{EXPECTED_DARWIN_RELEASE}:zsh-"

SPRINGBOARD_MACHO = "/System/Installation/CDIS/Recovery Springboard.app/Contents/MacOS/Recovery Springboard"
TEXTEDIT_MACHO = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"
ACTIVITY_MONITOR_MACHO = "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor"
TERMINAL_MACHO = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
CRITICAL_TAHOE_COMMS = (
    "WindowServer", "recoveryosd", "RecoveryOS Agent", "Language Chooser",
    "Recovery Springboard", "sysmond", "TextEdit", "Activity Monitor", "Terminal",
)


def default_basesystem_candidates() -> tuple[Path, ...]:
    return (
        REPO_ROOT / "target" / "BaseSystem_26.7.3_rxnu.img",
        REPO_ROOT.parent / "macos26_base" / "BaseSystem_26.7.3_rxnu.img",
        REPO_ROOT.parent / "macos15_base" / "BaseSystem_26.7.3_rxnu.img",
    )


def resolve_default_basesystem() -> Path:
    if env_override := os.environ.get("BASESYSTEM_APFS_IMG"):
        return Path(env_override)
    cands = default_basesystem_candidates()
    return next((cand for cand in cands if cand.is_file()), cands[0])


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


def ensure_kernel_and_gui_esp(
    env: dict[str, str], skip_build: bool, basesystem_img: Path, workdir: Path, logger: Logger, no_cs_verify: bool = False,
) -> tuple[Path, Path]:
    if not basesystem_img.is_file():
        searched = ", ".join(str(p) for p in default_basesystem_candidates())
        raise HarnessRuntimeError(f"BaseSystem_26.7.3_rxnu.img not found at {basesystem_img} (searched: {searched})")
    prod_k = REPO_ROOT / "target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
    alt_k = REPO_ROOT / "target/x86_64-unknown-none/release/rxnu-kernel"
    if not skip_build or prod_k.is_file() or not alt_k.is_file():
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
        for artifact in (efi_bin, alt_k, rkext_elf):
            if not artifact.is_file():
                raise HarnessRuntimeError(f"Missing required boot artifact: {artifact} (omit --skip-build to compile)")
        tools_img, esp_dir = workdir / "rxnu_gui_tools.img", workdir / "esp_root"
        pack_cmd = [sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui"]
        if no_cs_verify:
            pack_cmd.append("--no-cs-verify")
        subprocess.run([*pack_cmd, "--out", str(tools_img)], cwd=str(REPO_ROOT), env=env, check=True, timeout=90)
        for sub in ("EFI/BOOT", "EFI/RXNU"):
            (esp_dir / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
        shutil.copy2(alt_k, esp_dir / "EFI/RXNU/KERNEL.ELF")
        shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    boot_args = "dyld_flags=0x00000008 profile=gui" + (" rxnu_no_cs_verify=1" if no_cs_verify else "")
    (esp_dir / "EFI/RXNU/NVRAM.BIN").write_bytes(pack_rxnv_nvram_blob(boot_args))
    return esp_dir, tools_img


def check_tahoe_sched_exits(sched_text: str, allowed_sigterm_pids: set[int]) -> None:
    CrashWatchdog.check_sched_exits(sched_text, allowed_sigterm_pids=allowed_sigterm_pids)
    for raw_ln in sched_text.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, code_v, comm = int(m.group(1)), int(m.group(2)), m.group(3)
            if pid_v in allowed_sigterm_pids and code_v in (-15, -9):
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in CRITICAL_TAHOE_COMMS):
                raise GateAssertionError(f"Critical Tahoe GUI process fatal exit: {ln}")


def _poll_pgrep_pid(ctx: PipelineContext, pgrep_cmd: str, label: str, budget_s: float) -> int | None:
    deadline, idx = time.monotonic() + budget_s, 0
    while time.monotonic() < deadline:
        ctx.check_alive(f"{label}_poll_pid")
        time.sleep((2.0 if idx == 0 else 3.0) if ctx.is_tcg else (0.5 if idx == 0 else 0.85))
        idx += 1
        rc, out = ctx.serial.run_cmd(pgrep_cmd, f"{label}_{idx}", ctx.proc, timeout_s=25.0)
        if rc == 0 and (pid := parse_first_pid(out)) is not None:
            return pid
    return None


def _build_aqua_agent_plist_lines(label: str, program_args: tuple[str, ...], log_path: str) -> str:
    plist_xml = plistlib.dumps(
        {
            "Label": label,
            "LimitLoadToSessionType": "Aqua",
            "RunAtLoad": True,
            "ProgramArguments": list(program_args),
            "StandardOutPath": log_path,
            "StandardErrorPath": log_path,
        },
        fmt=plistlib.FMT_XML,
    ).decode("utf-8").replace("\t", "  ")
    return " ".join("'" + ln.replace("'", "'\"'\"'") + "'" for ln in plist_xml.splitlines())


def _bootstrap_aqua_launch_agent(
    ctx: PipelineContext, slug: str, app_name: str, label: str, program_args: tuple[str, ...], pre_cmd: str = "",
) -> tuple[str, str]:
    plist_path = posixpath.join(GUEST_VAR_TMP, f"{label}.plist")
    log_path = posixpath.join(GUEST_VAR_TMP, f"rxnu_{slug}_26.log")
    quoted_lines = _build_aqua_agent_plist_lines(label, program_args, log_path)
    parts = [
        f"(/bin/launchctl bootout gui/0/{label} >/dev/null 2>&1 || true)",
        f"/bin/rm -f {plist_path} {log_path}",
    ]
    if pre_cmd:
        parts.append(pre_cmd)
    parts.extend([
        f"printf '%s\\n' {quoted_lines} > {plist_path}",
        f"/bin/chmod 0644 {plist_path}",
        f"/bin/launchctl bootstrap gui/0 {plist_path}",
    ])
    rc, out = ctx.serial.run_cmd(" && ".join(parts), f"{slug}_bootstrap", ctx.proc, timeout_s=35.0)
    if rc != 0:
        _fail_gate(ctx, f"{slug}_bootstrap", f"{slug} failed to bootstrap gui/0 LaunchAgent {label} for {app_name}:\n{out[-600:]}")
    return plist_path, log_path


def _bootout_aqua_launch_agent(ctx: PipelineContext, slug: str, label: str) -> None:
    plist_path = posixpath.join(GUEST_VAR_TMP, f"{label}.plist")
    cmd = f"(/bin/launchctl bootout gui/0/{label} >/dev/null 2>&1 || true) && /bin/rm -f {plist_path}"
    ctx.serial.run_cmd(cmd, f"{slug}_bootout", ctx.proc, timeout_s=25.0)


def _pick_window_focus_xy(before_png: Path, app_png: Path, fallback: tuple[int, int] = (220, 220)) -> tuple[int, int]:
    if not before_png.is_file() or not app_png.is_file():
        return fallback
    with Image.open(before_png) as im0, Image.open(app_png) as im1:
        rgb0, rgb1 = im0.convert("RGB"), im1.convert("RGB")
        if rgb0.size == rgb1.size and rgb1.height > 100 and rgb1.width > 100:
            px0, px1 = rgb0.load(), rgb1.load()
            pts = [
                (x, y)
                for y in range(64, rgb1.height - 36, 4)
                for x in range(24, rgb1.width - 24, 4)
                if max(abs(a - b) for a, b in zip(px0[x, y], px1[x, y])) >= 16
            ]
            if len(pts) >= 40:
                xs, ys = sorted(p[0] for p in pts), sorted(p[1] for p in pts)
                min_body_y = ys[len(ys) // 20] + 40
                body_pts = [p for p in pts if p[1] >= min_body_y] or pts
                bxs, bys = sorted(p[0] for p in body_pts), sorted(p[1] for p in body_pts)
                mx, my = bxs[len(bxs) // 2], bys[len(bys) // 2]
                bx, by = min(body_pts, key=lambda p: (p[0] - mx) ** 2 + (p[1] - my) ** 2)
                return (int(bx), int(by))
    bbox = compute_window_diff_bbox(before_png, app_png)
    if not bbox or (bbox[2] - bbox[0]) < 80 or (bbox[3] - bbox[1]) < 60:
        return fallback
    x0, y0, x1, y1 = bbox
    return (int((x0 + x1) // 2), int(max(y0 + 56, min(y1 - 36, (y0 + y1) // 2))))


def _capture_gop_cursor_gate(
    ctx: PipelineContext, slug: str, tag: str, pre_xy: tuple[int, int], dest_xy: tuple[int, int], extra_args: tuple[str, ...] = (),
) -> tuple[Path, Path, dict[str, Any]]:
    out_png, after_png, out_json = ctx.stage_out / f"{slug}_gop.png", ctx.stage_out / f"{slug}_after_cursor.png", ctx.stage_out / f"{slug}_gop.json"
    qmp_move_and_click(ctx.qmp_sock, pre_xy[0], pre_xy[1], click=False)
    time.sleep(1.1 if ctx.is_tcg else 0.45)
    rc, rep = run_fb_verifier(
        ctx.qmp_sock,
        [
            "--pmemsave-gop", *extra_args, "--cursor-diff",
            "--cursor-abs-x", str(dest_xy[0]), "--cursor-abs-y", str(dest_xy[1]),
            "--cursor-settle-ms", str(ctx.cursor_settle_ms), "--assert-gui-window", "--assert-cursor-move",
            "--out-png", str(out_png), "--out-after-png", str(after_png),
        ],
        out_json, ctx.env, ctx.logger, tag, ctx.repo_root,
    )
    if rc != 0 or not rep.get("passed"):
        _fail_gate(ctx, f"{slug}_gop_gate", f"{slug} GOP/cursor gate failed: {rep.get('failures')}")
    return out_png, out_json, rep


def _wait_window_settled(
    ctx: PipelineContext, slug: str, min_changed_px: int, base_png: Path, base_sha: str, app_pid: int,
    max_polls: int = 56, nudge_hotkey: tuple[str, tuple[str, ...]] | None = None,
) -> tuple[bool, int]:
    poll_png, prev_png, poll_json = ctx.stage_out / f"{slug}_poll_gop.png", ctx.stage_out / f"{slug}_prev_gop.png", ctx.stage_out / f"{slug}_poll.json"
    settle_slice_s = 2.6 if ctx.is_tcg else 0.9
    seen, settled, settle_polls, delta_px, prev_sha = False, False, 0, 0, ""
    for p_idx in range(1, max_polls + 1):
        ctx.check_alive(f"{slug}_window_poll")
        time.sleep(settle_slice_s if seen else ctx.poll_slice_s)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"{slug}-poll-{p_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        cur_sha = an.get("rgb_sha256", "")
        if an.get("classification") == "gui_window" and cur_sha and cur_sha != base_sha and poll_png.is_file():
            cur_d = delta_px if (seen and cur_sha == prev_sha) else int(compare_png_frames(base_png, poll_png).get("changed_pixels", 0))
            if cur_d >= min_changed_px:
                delta_px = cur_d
                if not seen:
                    seen, prev_sha = True, cur_sha
                    shutil.copy2(poll_png, prev_png)
                    continue
                settle_polls += 1
                inter_d = 0 if cur_sha == prev_sha else int(compare_png_frames(prev_png, poll_png).get("changed_pixels", 0))
                prev_sha = cur_sha
                shutil.copy2(poll_png, prev_png)
                if inter_d <= 220 or settle_polls >= 2:
                    settled = True
                    break
        if not seen and p_idx in (10, 22, 36):
            if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{slug}_alive_{p_idx}", ctx.proc, timeout_s=25.0)[0] != 0:
                _fail_gate(ctx, f"{slug}_early_exit", f"{slug} process (pid={app_pid}) exited before rendering window")
            if p_idx == 10 and nudge_hotkey is not None:
                key_qcode, mods = nudge_hotkey
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, key_qcode, modifiers=mods, hold_ms=90, inter_delay_ms=80)
    return (seen and settled), delta_px


def _quit_app_and_verify_springboard(
    ctx: PipelineContext, slug: str, app_name: str, app_pid: int, sb_pid: int,
    app_png: Path, app_sha: str, focus_xy: tuple[int, int] = (220, 220),
    confirm_enter_on_retry: bool = False, agent_label: str | None = None,
) -> tuple[str, int, Path, str]:
    click_lead_s, click_hold_s = (0.28, 0.11) if ctx.is_tcg else (0.15, 0.09)
    sched_holder: list[str] = []

    def wait_exit(budget_s: float, tag: str, max_probes: int = 0) -> bool:
        t_end, probe = time.monotonic() + budget_s, 0
        cmd = f'if kill -0 {app_pid} 2>/dev/null; then echo "APP_EXIT=0"; else echo "APP_EXIT=1"; /usr/sbin/sysctl kern.rxnu_sched_dump; fi'
        while time.monotonic() < t_end and (max_probes <= 0 or probe < max_probes):
            ctx.check_alive(f"{slug}_wait_exit")
            time.sleep((2.0 if probe == 0 else 3.0) if ctx.is_tcg else (0.5 if probe == 0 else 0.85))
            probe += 1
            _, out = ctx.serial.run_cmd(cmd, f"{tag}_{probe}", ctx.proc, timeout_s=30.0)
            if parse_tag_int(out, "APP_EXIT") == 1:
                sched_holder[:] = [out]
                return True
        return False

    qmp_move_and_click(ctx.qmp_sock, focus_xy[0], focus_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.3 if ctx.is_tcg else 0.4)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
    if confirm_enter_on_retry:
        exited = wait_exit(3.5 if ctx.is_tcg else 1.2, f"{slug}_q1a", max_probes=1)
        if not exited:
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
            exited = wait_exit(18.0 if ctx.is_tcg else 5.5, f"{slug}_q1b")
    else:
        exited = wait_exit(20.0 if ctx.is_tcg else 6.0, f"{slug}_q1")
    quit_method = "cmd_q"

    if not exited:
        alt_xy = (max(60, focus_xy[0] - 40), max(80, focus_xy[1] - 24)) if focus_xy != (180, 200) else (320, 260)
        qmp_move_and_click(ctx.qmp_sock, alt_xy[0], alt_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.2 if ctx.is_tcg else 0.35)
        with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
            qmp_key_event(qmp, "meta_l", False)
            qmp_send_key_chord(qmp, "q", modifiers=("meta_l",), hold_ms=100, inter_delay_ms=80)
        if confirm_enter_on_retry:
            if wait_exit(3.5 if ctx.is_tcg else 1.2, f"{slug}_q2a", max_probes=1):
                exited, quit_method = True, "cmd_q_retry"
            else:
                with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                    qmp_send_key_chord(qmp, "ret", hold_ms=85, inter_delay_ms=80)
                if wait_exit(16.0 if ctx.is_tcg else 5.0, f"{slug}_q2b"):
                    exited, quit_method = True, "cmd_q_confirm_enter"
        elif wait_exit(18.0 if ctx.is_tcg else 5.0, f"{slug}_q2"):
            exited, quit_method = True, "cmd_q_retry"

    booted_out = False
    if not exited:
        ctx.logger.info(f"[{slug}] Sending launchctl bootout / kill -TERM {app_pid} fallback for {app_name}...")
        ctx.allowed_sigterm_pids.add(app_pid)
        if agent_label is not None:
            _bootout_aqua_launch_agent(ctx, slug, agent_label)
            booted_out = True
        ctx.serial.run_cmd(f"kill -TERM {app_pid} 2>/dev/null || true", f"{slug}_sigterm", ctx.proc, timeout_s=25.0)
        if wait_exit(16.0 if ctx.is_tcg else 5.0, f"{slug}_q3"):
            exited, quit_method = True, "bootout_sigterm_fallback"
    if not exited:
        _fail_gate(ctx, f"{slug}_exit_timeout", f"{app_name} (pid={app_pid}) failed to exit after Cmd+Q and SIGTERM")

    if agent_label is not None and not booted_out:
        _bootout_aqua_launch_agent(ctx, slug, agent_label)

    sched_out = sched_holder[0] if sched_holder else ctx.serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", f"{slug}_sched", ctx.proc, timeout_s=30.0)[1]
    check_tahoe_sched_exits(sched_out, ctx.allowed_sigterm_pids)
    exit_code = parse_sched_exit_code(sched_out, app_pid)
    if quit_method != "bootout_sigterm_fallback" and exit_code is not None and exit_code != 0:
        _fail_gate(ctx, f"{slug}_exit_code", f"{app_name} exited with non-zero code={exit_code} after {quit_method}")
    if ctx.serial.run_cmd(f"kill -0 {sb_pid} 2>/dev/null", f"{slug}_sb_alive", ctx.proc, timeout_s=25.0)[0] != 0:
        _fail_gate(ctx, f"{slug}_sb_dead", f"Recovery Springboard (pid={sb_pid}) died after quitting {app_name}")

    post_png, post_json, post_sha = ctx.stage_out / f"{slug}_restored_gop.png", ctx.stage_out / f"{slug}_restored.json", app_sha
    for r_idx in range(1, 28):
        ctx.check_alive(f"{slug}_restore_poll")
        time.sleep((1.8 if r_idx == 1 else ctx.poll_slice_s) if ctx.is_tcg else (0.6 if r_idx == 1 else 1.4))
        _, r_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(post_png)], post_json, ctx.env, ctx.logger, f"{slug}-restore-{r_idx}", ctx.repo_root)
        an_r = r_rep.get("analysis", {})
        cur_sha = an_r.get("rgb_sha256", "")
        if an_r.get("classification") == "gui_window" and cur_sha and cur_sha != app_sha and post_png.is_file():
            if int(an_r.get("unique_colors", 0)) >= 1400 and int(compare_png_frames(app_png, post_png).get("changed_pixels", 0)) >= 8000:
                post_sha = cur_sha
                break
    return quit_method, (exit_code if exit_code is not None else 0), (post_png if post_png.is_file() else app_png), post_sha


def _run_aqua_bootstrap_utility_stage(
    ctx: PipelineContext, slug: str, app_name: str, pid_key: str, agent_label: str,
    program_args: tuple[str, ...], pgrep_cmd: str, min_changed_px: int, sb_pid: int,
    s2_png: Path, base_png: Path, base_sha: str, compare_against_s2: bool,
    pre_cmd: str = "", nudge_hotkey: tuple[str, tuple[str, ...]] | None = None,
    post_settle_hook: Callable[[int], dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], Path, str]:
    plist_path, _ = _bootstrap_aqua_launch_agent(ctx, slug, app_name, agent_label, program_args, pre_cmd=pre_cmd)
    app_pid = _poll_pgrep_pid(ctx, pgrep_cmd, f"{slug}_pid", 45.0 if ctx.is_tcg else 14.0)
    if app_pid is None:
        _fail_gate(ctx, f"{slug}_pid_missing", f"{slug} failed: {app_name} PID never appeared after launchctl bootstrap gui/0 {plist_path}")
    ref_png = s2_png if compare_against_s2 else base_png
    if not _wait_window_settled(ctx, slug, min_changed_px, ref_png, base_sha, app_pid, nudge_hotkey=nudge_hotkey)[0]:
        _fail_gate(ctx, f"{slug}_render", f"{slug} failed: {app_name} window never settled with changed_pixels >= {min_changed_px}")
    extra_fields = post_settle_hook(app_pid) if post_settle_hook is not None else {}
    if ctx.serial.run_cmd(f"kill -0 {app_pid} 2>/dev/null", f"{slug}_alive_gate", ctx.proc, timeout_s=25.0)[0] != 0:
        _fail_gate(ctx, f"{slug}_dead", f"{slug} failed: {app_name} (pid={app_pid}) exited before GOP gate")

    st_png, st_json, st_rep = _capture_gop_cursor_gate(ctx, slug, f"{slug}-gate", (500, 320), (680, 420))
    s2_delta = int(compare_png_frames(s2_png, st_png).get("changed_pixels", 0))
    prev_delta = int(compare_png_frames(base_png, st_png).get("changed_pixels", 0))
    eff_delta = s2_delta if compare_against_s2 else max(prev_delta, s2_delta)
    if eff_delta < min_changed_px:
        _fail_gate(ctx, f"{slug}_diff", f"{slug} {app_name} changed_pixels={eff_delta} < {min_changed_px}")
    st_sha = st_rep["analysis"]["rgb_sha256"]
    focus_xy = _pick_window_focus_xy(ref_png, st_png)
    quit_method, exit_code, post_png, post_sha = _quit_app_and_verify_springboard(
        ctx, slug, app_name, app_pid, sb_pid, st_png, st_sha, focus_xy=focus_xy, agent_label=agent_label,
    )
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        pid_key: app_pid, "springboard_pid": sb_pid, "launch_agent_label": agent_label,
        "launch_method": f"launchctl_bootstrap_gui0:{agent_label}", **extra_fields,
        "changed_pixels_vs_stage2": s2_delta, "changed_pixels_vs_prev_stage": prev_delta,
        "quit_method": quit_method, "exit_code": exit_code, "rgb_sha256": st_sha,
        "cursor_changed_pixels": st_rep["cursor_diff"]["changed_pixels"], "png": st_png.name, "report": st_json.name,
    }, post_png, post_sha


def run_stage1_language_chooser(ctx: PipelineContext) -> tuple[dict[str, Any], Path, str]:
    spawn_budget = min(ctx.check_alive("stage1_spawn"), 320.0 if ctx.is_tcg else 90.0)
    ctx.logger.info(f"[Stage 1] Waiting uncontended (up to {spawn_budget:.1f}s) for Language Chooser.app spawn...")
    spawn_hit = ctx.serial.wait_for_any(
        ["Language Chooser.app/Contents/MacOS/Language Chooser", "launchprogresswindow"],
        timeout_s=spawn_budget, proc=ctx.proc,
    )
    if spawn_hit is None and _poll_pgrep_pid(ctx, '/usr/bin/pgrep -f "[L]anguage Chooser"', "s1_lc_probe", 25.0 if ctx.is_tcg else 8.0) is None:
        _fail_gate(ctx, "stage1_spawn_timeout", "Stage 1 failed: RecoveryOS Agent never spawned Language Chooser.app")

    ctx.logger.info("[Stage 1] Polling AppleGOPFramebuffer@0 for Language Chooser.app gui_window...")
    s1_poll_png, s1_poll_json, s1_ready = ctx.stage_out / "stage1_poll_gop.png", ctx.stage_out / "stage1_poll_gop.json", False
    for poll_idx in range(1, 76):
        ctx.check_alive("stage1_render_poll")
        time.sleep(ctx.poll_slice_s)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s1_poll_png)], s1_poll_json, ctx.env, ctx.logger, f"stage1-poll-{poll_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        if an.get("classification") == "gui_window" and float(an.get("non_black_pct", 0.0)) / 100.0 >= 0.35:
            s1_ready = True
            break
    if not s1_ready:
        _fail_gate(ctx, "stage1_render_timeout", "Stage 1 failed: Language Chooser.app never rendered gui_window with non_black_ratio >= 0.35")

    s1_png, s1_json, s1_rep = _capture_gop_cursor_gate(ctx, "stage1_language_chooser", "stage1-gate", (520, 340), (720, 440), ("--min-gui-nonblack-pct", "35.0"))
    nb_ratio = round(float(s1_rep.get("analysis", {}).get("non_black_pct", 0.0)) / 100.0, 4)
    if nb_ratio < 0.35:
        _fail_gate(ctx, "stage1_nonblack_ratio", f"Stage 1 non_black_ratio={nb_ratio} < 0.35")

    ver_cmd = 'echo "__PV__"; /usr/bin/sw_vers -productVersion; echo "__BV__"; /usr/bin/sw_vers -buildVersion; echo "__UN__"; /usr/bin/uname -r; echo "__VER_END__"'
    rc_v, out_v = ctx.serial.run_cmd(ver_cmd, "s1_sw_vers", ctx.proc, timeout_s=35.0)
    pv = extract_marked_section(out_v, "__PV__", "__BV__").strip().splitlines()
    bv = extract_marked_section(out_v, "__BV__", "__UN__").strip().splitlines()
    un = extract_marked_section(out_v, "__UN__", "__VER_END__").strip().splitlines()
    prod_ver, build_ver, darwin_rel = (pv[0].strip() if pv else ""), (bv[0].strip() if bv else ""), (un[0].strip() if un else "")
    if rc_v != 0 or prod_ver != EXPECTED_PRODUCT_VERSION or build_ver != EXPECTED_BUILD_VERSION or darwin_rel != EXPECTED_DARWIN_RELEASE:
        _fail_gate(ctx, "stage1_version_mismatch", f"Stage 1 OS version mismatch: got {prod_ver!r}/{build_ver!r}/{darwin_rel!r}")

    s1_sha = s1_rep["analysis"]["rgb_sha256"]
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "product_version": prod_ver, "build_version": build_ver, "darwin_release": darwin_rel,
        "non_black_ratio": nb_ratio, "rgb_sha256": s1_sha, "unique_colors": s1_rep["analysis"]["unique_colors"],
        "cursor_changed_pixels": s1_rep["cursor_diff"]["changed_pixels"], "png": s1_png.name, "report": s1_json.name,
    }, s1_png, s1_sha


def run_stage2_recovery_springboard(ctx: PipelineContext, s1_png: Path, s1_sha: str) -> tuple[dict[str, Any], Path, str, int, int]:
    ctx.logger.info("[Stage 2] Clicking Language Chooser default row (640, 344) + sending Return (ret)...")
    qmp_move_and_click(ctx.qmp_sock, 640, 344, click=True)
    time.sleep(2.2 if ctx.is_tcg else 0.55)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "ret", hold_ms=150, inter_delay_ms=60)

    s2_poll_png, s2_poll_json, s2_ready = ctx.stage_out / "stage2_poll_gop.png", ctx.stage_out / "stage2_poll_gop.json", False
    for sb_poll in range(1, 60):
        ctx.check_alive("stage2_transition_poll")
        time.sleep(ctx.poll_slice_s)
        _, poll_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s2_poll_png)], s2_poll_json, ctx.env, ctx.logger, f"stage2-poll-{sb_poll}", ctx.repo_root)
        an2 = poll_rep.get("analysis", {})
        sha2 = an2.get("rgb_sha256", "")
        if sha2 and sha2 != s1_sha and s2_poll_png.is_file() and an2.get("classification") == "gui_window" and int(an2.get("unique_colors", 0)) >= 1800:
            if _poll_pgrep_pid(ctx, '/usr/bin/pgrep -f "[R]ecovery Springboard"', "s2_sb_probe", 8.0 if ctx.is_tcg else 3.0) is not None:
                s2_ready = True
                break
        if sb_poll in (16, 30) and not s2_ready and sha2 == s1_sha and an2.get("classification") == "gui_window":
            ry = 344 if sb_poll == 16 else 380
            ctx.logger.info(f"[Stage 2] Language Chooser still visible; re-clicking (640, {ry}) + retrying Return...")
            qmp_move_and_click(ctx.qmp_sock, 640, ry, click=True)
            time.sleep(2.0 if ctx.is_tcg else 0.5)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "ret", hold_ms=160, inter_delay_ms=60)
    if not s2_ready:
        _fail_gate(ctx, "stage2_springboard_timeout", f"Stage 2 failed: {SPRINGBOARD_MACHO} did not spawn and render in gui/0 Aqua")

    s2_png, s2_json, s2_rep = _capture_gop_cursor_gate(ctx, "stage2_recovery_springboard", "stage2-gate", (480, 320), (600, 380))
    s1_to_s2 = int(compare_png_frames(s1_png, s2_png).get("changed_pixels", 0))
    s2_sha = s2_rep["analysis"]["rgb_sha256"]
    batch_cmd = (
        'echo "__S2_WS__"; /usr/bin/pgrep -x WindowServer; echo "S2_WS_RC=$?"; '
        'echo "__S2_SB__"; /usr/bin/pgrep -f "[R]ecovery Springboard"; echo "S2_SB_RC=$?"; '
        'echo "__S2_SCHED__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__S2_END__"'
    )
    _, s2_out = ctx.serial.run_cmd(batch_cmd, "s2_batch_audit", ctx.proc, timeout_s=45.0)
    ws_sec, sb_sec = extract_marked_section(s2_out, "__S2_WS__", "__S2_SB__"), extract_marked_section(s2_out, "__S2_SB__", "__S2_SCHED__")
    check_tahoe_sched_exits(extract_marked_section(s2_out, "__S2_SCHED__", "__S2_END__"), ctx.allowed_sigterm_pids)
    ws_pid, sb_pid = parse_first_pid(ws_sec), parse_first_pid(sb_sec)
    if parse_tag_int(ws_sec, "S2_WS_RC") != 0 or ws_pid is None or parse_tag_int(sb_sec, "S2_SB_RC") != 0 or sb_pid is None:
        _fail_gate(ctx, "stage2_pids", f"Stage 2 missing WindowServer ({ws_pid}) or Recovery Springboard ({sb_pid}) PID")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "windowserver_pid": ws_pid, "springboard_pid": sb_pid, "changed_pixels_vs_stage1": s1_to_s2,
        "rgb_sha256": s2_sha, "unique_colors": s2_rep["analysis"]["unique_colors"],
        "cursor_changed_pixels": s2_rep["cursor_diff"]["changed_pixels"], "png": s2_png.name, "report": s2_json.name,
    }, s2_png, s2_sha, ws_pid, sb_pid


def run_stage3_textedit(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str) -> tuple[dict[str, Any], Path, str]:
    pre_doc_cmd = (
        f"printf 'RXNU macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Aqua TextEdit v1.20 Verification\\n' > {GUEST_TEXTEDIT_DOC} && "
        f"/bin/chmod 0644 {GUEST_TEXTEDIT_DOC}"
    )
    ctx.logger.info(f"[Stage 3] Pre-creating {GUEST_TEXTEDIT_DOC} and bootstrapping TextEdit.app in gui/0 ({TEXTEDIT_AGENT_LABEL})...")
    return _run_aqua_bootstrap_utility_stage(
        ctx, "stage3_textedit", "TextEdit.app", "textedit_pid", TEXTEDIT_AGENT_LABEL,
        (TEXTEDIT_MACHO, "-ApplePersistenceIgnoreState", "YES", "-NSShowAppCentricOpenPanelInsteadOfUntitledFile", "NO", "-RichText", "NO", GUEST_TEXTEDIT_DOC),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/TextEdit"', 12000, sb_pid, s2_png, base_png, base_sha, True,
        pre_cmd=pre_doc_cmd,
        post_settle_hook=lambda _pid: {"document_path": GUEST_TEXTEDIT_DOC},
    )


def run_stage4_activity_monitor(ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str) -> tuple[dict[str, Any], Path, str]:
    ctx.logger.info(f"[Stage 4] Bootstrapping Activity Monitor.app in gui/0 ({ACTIVITY_MONITOR_AGENT_LABEL})...")

    def dwell_hook(am_pid: int) -> dict[str, Any]:
        rc_sm, out_sm = ctx.serial.run_cmd(
            f'echo "__AM__"; kill -0 {am_pid} 2>/dev/null; echo "AM_RC=$?"; echo "__SM__"; /usr/bin/pgrep -x sysmond; echo "SM_RC=$?"; echo "__END__"',
            "s4_pre_dwell_check", ctx.proc, timeout_s=30.0,
        )
        am_sec, sm_sec = extract_marked_section(out_sm, "__AM__", "__SM__"), extract_marked_section(out_sm, "__SM__", "__END__")
        sysmond_pid = parse_first_pid(sm_sec)
        if rc_sm != 0 or parse_tag_int(am_sec, "AM_RC") != 0 or parse_tag_int(sm_sec, "SM_RC") != 0 or sysmond_pid is None:
            _fail_gate(ctx, "stage4_sysmond_check", f"Stage 4 Activity Monitor ({am_pid}) or sysmond ({sysmond_pid}) not alive before dwell")
        ctx.logger.info("[Stage 4] Dwelling 5.0s across live libsysmon refresh ticks...")
        dwell_t0 = time.monotonic()
        while (rem := 5.0 - (time.monotonic() - dwell_t0)) > 0:
            ctx.check_alive("stage4_activity_monitor_dwell")
            time.sleep(min(1.0, rem))
        if ctx.serial.run_cmd(f"kill -0 {am_pid} 2>/dev/null && kill -0 {sysmond_pid} 2>/dev/null", "s4_post_dwell_alive", ctx.proc, timeout_s=25.0)[0] != 0:
            _fail_gate(ctx, "stage4_post_dwell_dead", f"Stage 4 Activity Monitor (pid={am_pid}) or sysmond (pid={sysmond_pid}) died during 5.0s dwell")
        return {"sysmond_pid": sysmond_pid, "dwell_sec": round(time.monotonic() - dwell_t0, 2)}

    return _run_aqua_bootstrap_utility_stage(
        ctx, "stage4_activity_monitor", "Activity Monitor.app", "activity_monitor_pid", ACTIVITY_MONITOR_AGENT_LABEL,
        (ACTIVITY_MONITOR_MACHO, "-ApplePersistenceIgnoreState", "YES"),
        '/usr/bin/pgrep -f "[C]ontents/MacOS/Activity Monitor"', 16000, sb_pid, s2_png, base_png, base_sha, False,
        nudge_hotkey=("1", ("meta_l",)),
        post_settle_hook=dwell_hook,
    )


def _parse_zsh_sentinel(output: str) -> tuple[str, str] | None:
    for raw_ln in output.splitlines():
        ln = raw_ln.strip()
        if ln.startswith(EXPECTED_PROOF_PREFIX) and ln.endswith(f":{TAHOE_PROOF_TOKEN}"):
            zsh_ver = ln[len(EXPECTED_PROOF_PREFIX) : -len(f":{TAHOE_PROOF_TOKEN}")]
            if zsh_ver.startswith(EXPECTED_ZSH_MAJOR_MINOR):
                return ln, zsh_ver
    return None


def run_stage5_terminal(ctx: PipelineContext, ws_pid: int, sb_pid: int, base_png: Path, base_sha: str) -> dict[str, Any]:
    term_plist = posixpath.join(GUEST_VAR_TMP, f"{TERMINAL_AGENT_LABEL}.plist")
    prep_cmd = (
        f"(/bin/launchctl bootout gui/0/{TERMINAL_AGENT_LABEL} >/dev/null 2>&1 || true) && "
        f"/bin/rm -f {GUEST_PROOF_PATH} {GUEST_PROOF_SCRIPT} {term_plist} && "
        f"printf '%s\\n' '#!/bin/zsh' "
        f"'PV=\"$(/usr/bin/sw_vers -productVersion)\"' "
        f"'BV=\"$(/usr/bin/sw_vers -buildVersion)\"' "
        f"'DR=\"$(/usr/bin/uname -r)\"' "
        f"'ZV=\"${{ZSH_VERSION:-unknown}}\"' "
        f"'LINE=\"${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:{TAHOE_PROOF_TOKEN}\"' "
        f"'/usr/bin/sw_vers' "
        f"'printf \"Darwin=%s ZSH_VERSION=%s\\n%s\\n\" \"$DR\" \"$ZV\" \"$LINE\"' "
        f"'printf \"%s\\n\" \"$LINE\" > {GUEST_PROOF_PATH}' "
        f"> {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT} && /usr/sbin/sysctl kern.hid_input_summary"
    )
    rc_prep, prep_out = ctx.serial.run_cmd(prep_cmd, "s5_term_prep", ctx.proc, timeout_s=30.0)
    if rc_prep != 0:
        raise HarnessRuntimeError("Stage 5 failed to prepare /bin/zsh verification script in GUEST_VAR_TMP")
    hid_before = parse_hid_event_count(prep_out)

    click_lead_s, click_hold_s = (0.28, 0.11) if ctx.is_tcg else (0.15, 0.09)
    sf_x, sf_y = SPRINGBOARD_FOCUS_XY
    mb_ux, mb_uy = TAHOE_MENUBAR_UTILITIES_XY
    mb_tx, mb_ty = TAHOE_MENUBAR_TERMINAL_XY
    pg_term = '/usr/bin/pgrep -f "[C]ontents/MacOS/Terminal"'

    term_pid: int | None = None
    launch_method = ""
    used_bootstrap_agent = False

    ctx.logger.info(f"[Stage 5] Focusing Recovery Springboard ({sf_x}, {sf_y}) + triggering Cmd+Shift+T...")
    qmp_move_and_click(ctx.qmp_sock, sf_x, sf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.3 if ctx.is_tcg else 0.5)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_key_event(qmp, "shift", False)
        qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
    term_pid = _poll_pgrep_pid(ctx, pg_term, "s5_hotkey_pid", 12.0 if ctx.is_tcg else 5.0)
    if term_pid is not None:
        launch_method = "springboard_hotkey_cmd_shift_t"

    if term_pid is None:
        ctx.logger.info(f"[Stage 5] Clicking Menu Bar Utilities ({mb_ux}, {mb_uy}) -> Terminal ({mb_tx}, {mb_ty})...")
        qmp_move_and_click(ctx.qmp_sock, sf_x, sf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(0.8 if ctx.is_tcg else 0.3)
        qmp_move_and_click(ctx.qmp_sock, mb_ux, mb_uy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.9 if ctx.is_tcg else 0.6)
        qmp_move_and_click(ctx.qmp_sock, mb_tx, mb_ty, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        term_pid = _poll_pgrep_pid(ctx, pg_term, "s5_menu_pid", 12.0 if ctx.is_tcg else 5.0)
        if term_pid is not None:
            launch_method = "menubar_utilities_terminal"

    if term_pid is None:
        ctx.logger.info(f"[Stage 5] Fallback: bootstrapping Terminal.app in gui/0 ({TERMINAL_AGENT_LABEL}) + Cmd+N...")
        _bootstrap_aqua_launch_agent(
            ctx, "stage5_terminal", "Terminal.app", TERMINAL_AGENT_LABEL,
            (TERMINAL_MACHO, "-StartupAction", "1", "-ApplePersistenceIgnoreState", "YES"),
        )
        used_bootstrap_agent = True
        launch_method = f"launchctl_bootstrap_gui0_cmd_n:{TERMINAL_AGENT_LABEL}"
        term_pid = _poll_pgrep_pid(ctx, pg_term, "s5_bootstrap_pid", 42.0 if ctx.is_tcg else 14.0)
        if term_pid is None:
            _fail_gate(ctx, "stage5_term_pid", "Stage 5 failed: Terminal.app PID never appeared")
        time.sleep(5.5 if ctx.is_tcg else 2.2)
        if ctx.serial.run_cmd(f"/usr/bin/pgrep -P {term_pid}", "s5_pre_cmd_n", ctx.proc, timeout_s=20.0)[0] != 0:
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_key_event(qmp, "meta_l", False)
                qmp_send_key_chord(qmp, "n", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    pre_png, pre_json = ctx.stage_out / "stage5_terminal_pre_input_gop.png", ctx.stage_out / "stage5_terminal_pre_input.json"
    win_ok, pty_ok, delta_px = False, False, 0
    pty_probe_cmd = f"([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ] || [ -e /dev/ttys002 ]) && /usr/bin/pgrep -P {term_pid}"
    for t_poll in range(1, 56):
        ctx.check_alive("stage5_term_poll")
        time.sleep(2.6 if (ctx.is_tcg and win_ok) else ctx.poll_slice_s)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(pre_png)], pre_json, ctx.env, ctx.logger, f"stage5-poll-{t_poll}", ctx.repo_root)
        an = rep.get("analysis", {})
        cur_sha = an.get("rgb_sha256", "")
        if an.get("classification") == "gui_window" and cur_sha and cur_sha != base_sha and pre_png.is_file():
            cur_d = int(compare_png_frames(base_png, pre_png).get("changed_pixels", 0))
            if cur_d >= 12000:
                win_ok, delta_px = True, cur_d
        if not pty_ok and (win_ok or t_poll >= 3):
            if ctx.serial.run_cmd(pty_probe_cmd, f"s5_pty_{t_poll}", ctx.proc, timeout_s=25.0)[0] == 0:
                pty_ok = True
        if win_ok and pty_ok:
            break
        if not pty_ok and t_poll in (6, 14):
            ctx.logger.info(f"[Stage 5] PTY not open yet at poll {t_poll}; sending Cmd+N (meta_l-n)...")
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_key_event(qmp, "meta_l", False)
                qmp_send_key_chord(qmp, "n", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
    if not win_ok:
        _fail_gate(ctx, "stage5_term_window", f"Stage 5 failed: Terminal.app TTView window never rendered (changed_pixels={delta_px} < 12000)")
    if not pty_ok:
        _fail_gate(ctx, "stage5_term_pty", "Stage 5 failed: Terminal.app /dev/ttys000 login/zsh PTY never materialized")

    time.sleep(2.5 if ctx.is_tcg else 1.0)
    tcx, tcy = _pick_window_focus_xy(base_png, pre_png, fallback=TERMINAL_TTVIEW_CENTER)
    typed_cmd = f"/bin/zsh {GUEST_PROOF_SCRIPT}\r"
    ctx.logger.info(f"[Stage 5] Focusing Terminal TTView ({tcx}, {tcy}) and typing /bin/zsh verification command ({len(typed_cmd)} chars)...")
    qmp_move_and_click(ctx.qmp_sock, tcx, tcy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(2.0 if ctx.is_tcg else 0.65)
    with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
        sent_ev = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=ctx.key_delay_ms)
        time.sleep(0.9 if ctx.is_tcg else 0.3)
        sent_ev += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 75 if ctx.is_tcg else 25))

    verified_line, zsh_version = "", ""
    for p_idx in range(1, 22):
        ctx.check_alive("stage5_proof_poll")
        time.sleep(5.0 if ctx.is_tcg else 1.4)
        rc_pf, out_pf = ctx.serial.run_cmd(f"[ -s {GUEST_PROOF_PATH} ] && /bin/cat {GUEST_PROOF_PATH}", f"s5_proof_{p_idx}", ctx.proc, timeout_s=25.0)
        if rc_pf == 0 and (parsed := _parse_zsh_sentinel(out_pf)) is not None:
            verified_line, zsh_version = parsed
            break
        if p_idx == 10:
            rx_x, rx_y = max(60, tcx - 48), max(84, tcy - 24)
            ctx.logger.info(f"[Stage 5] Re-focusing Terminal TTView ({rx_x}, {rx_y}) and re-typing /bin/zsh command...")
            qmp_move_and_click(ctx.qmp_sock, rx_x, rx_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(2.0 if ctx.is_tcg else 0.6)
            with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
                sent_ev += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 85 if ctx.is_tcg else 25))
    if not verified_line:
        _fail_gate(
            ctx, "stage5_proof_timeout",
            f"Stage 5 failed: {GUEST_PROOF_PATH} never contained valid {EXPECTED_PROOF_PREFIX}<{EXPECTED_ZSH_MAJOR_MINOR}*>:*{TAHOE_PROOF_TOKEN} sentinel",
        )

    time.sleep(2.0 if ctx.is_tcg else 0.8)
    s5_png, s5_json, s5_rep = _capture_gop_cursor_gate(ctx, "stage5_terminal_zsh", "stage5-gop-gate", (220, 240), (360, 320))
    s5_both_png, s5_both_json = ctx.stage_out / "stage5_terminal_zsh_both.png", ctx.stage_out / "stage5_terminal_zsh_both.json"
    s5_b_rc, s5_b_rep = run_fb_verifier(
        ctx.qmp_sock, ["--device", "both", "--assert-gui-window", "--out-png", str(s5_both_png)],
        s5_both_json, ctx.env, ctx.logger, "stage5-both-gate", ctx.repo_root,
    )
    if s5_b_rc != 0 or not s5_b_rep.get("passed"):
        _fail_gate(ctx, "stage5_both_gate", f"Stage 5 dual-head (--device both) gate failed: {s5_b_rep.get('failures')}")

    s5_sha = s5_rep["analysis"]["rgb_sha256"]
    quit_method, exit_code, _, _ = _quit_app_and_verify_springboard(
        ctx, "stage5_terminal_zsh", "Terminal.app", term_pid, sb_pid, s5_png, s5_sha,
        focus_xy=(tcx, tcy), confirm_enter_on_retry=True,
        agent_label=TERMINAL_AGENT_LABEL if used_bootstrap_agent else None,
    )
    _, hid_out = ctx.serial.run_cmd(
        f"kill -0 {ws_pid} 2>/dev/null && kill -0 {sb_pid} 2>/dev/null && /usr/sbin/sysctl kern.hid_input_summary",
        "s5_hid_post", ctx.proc, timeout_s=30.0,
    )
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "terminal_pid": term_pid, "springboard_pid": sb_pid, "windowserver_pid": ws_pid,
        "launch_method": launch_method, "zsh_version": zsh_version,
        "changed_pixels_vs_prev_stage": delta_px, "sent_ev_key_transitions": sent_ev,
        "hid_events_delta": parse_hid_event_count(hid_out) - hid_before,
        "proof_verified": verified_line, "quit_method": quit_method, "exit_code": exit_code,
        "rgb_sha256": s5_sha, "png": s5_png.name, "report": s5_json.name, "dual_head_report": s5_both_json.name,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    env_rep = os.environ.get("RXNU_GUI_REPORT_DIR") or os.environ.get("RXNU_GUI_ARTIFACT_DIR")
    env_ovmf, env_smp, env_to = os.environ.get("OVMF_CODE"), os.environ.get("RXNU_GUI_SMP"), os.environ.get("QEMU_TIMEOUT")
    p = argparse.ArgumentParser(
        description="Automated 1..5-Stage macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Graphical Desktop Verifier.",
    )
    p.add_argument("--basesystem", "--basesystem-img", dest="basesystem", type=Path, default=resolve_default_basesystem(), help="Path to BaseSystem_26.7.3_rxnu.img (searches target/, ../macos26_base/, ../macos15_base/)")
    p.add_argument("--report-dir", "--artifact-dir", dest="report_dir", type=Path, default=Path(env_rep) if env_rep else None, help="Directory to export stage PNGs, JSON reports, sched_dump.txt, logs & summary.json")
    p.add_argument("--skip-build", action="store_true", default=os.environ.get("RXNU_SKIP_BUILD") == "1", help="Skip cargo build and reuse existing UEFI/rkext/kernel artifacts under target/")
    p.add_argument("--stages", choices=("5", "4", "3", "2", "1"), default="5", help="Number of graphical Tahoe stages to execute sequentially (default: 5)")
    p.add_argument("--memory", default=os.environ.get("RXNU_GUI_MEM", "3072M"), help="Guest RAM size (default: 3072M)")
    p.add_argument("--smp", type=int, default=int(env_smp) if env_smp else None, help="Guest vCPU count (default: 4 on kvm/hvf, 2 on tcg)")
    p.add_argument("--accel", choices=("auto", "kvm", "tcg"), default=os.environ.get("RXNU_ACCEL", "auto"), help="QEMU accelerator mode (default: auto)")
    p.add_argument("--ovmf-code", type=Path, default=Path(env_ovmf) if env_ovmf else None, help="UEFI OVMF_CODE.fd path")
    p.add_argument("--qemu-bin", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64"), help="qemu-system-x86_64 binary")
    p.add_argument("--no-cs-verify", action="store_true", default=os.environ.get("RXNU_NO_CS_VERIFY") == "1", help="Enable fast-dev code-signature SHA-256 bypass sentinel")
    p.add_argument("--keep-workdir", action="store_true", help="Retain temporary rx26_ host workspace directory after exit")
    p.add_argument("--timeout-sec", type=int, default=int(env_to) if env_to else None, help="Outer wall-clock timeout in seconds")
    p.add_argument("--cursor-settle-ms", type=int, default=None, help="Pointer settle window in ms for --cursor-diff")
    p.add_argument("--key-delay-ms", type=int, default=None, help="Inter-keystroke delay in ms for VirtIO-Keyboard typing")
    return p


def _shutdown_qemu_and_export(
    proc: subprocess.Popen[str] | None, serial: SerialConsoleClient, qmp_sock: Path,
    stage_out: Path, workdir: Path, report_dir: Path | None, keep_workdir: bool, summary: dict[str, Any],
) -> None:
    (stage_out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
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
    qmp_sock, serial_sock = workdir / "qmp.sock", workdir / "serial.sock"
    serial = SerialConsoleClient(serial_sock, stage_out / "serial.log", logger, watchdog)
    proc: subprocess.Popen[str] | None = None
    allowed_sigterm_pids: set[int] = set()
    stages_n = int(args.stages)
    summary: dict[str, Any] = {"os": "macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0)", "passed": False, "requested_stages": stages_n, "stages": {}}
    try:
        mem_mb, env = parse_memory_mib(args.memory), build_toolchain_env()
        accel_mode, accel_args, virtio_iommu = resolve_accel(args.accel, args.qemu_bin)
        is_tcg = accel_mode == "tcg"
        smp = max(1, int(args.smp) if args.smp is not None else (2 if is_tcg else 4))
        default_to = (1000 + 460 * stages_n) if is_tcg else (240 + 120 * stages_n)
        timeout_sec = args.timeout_sec if args.timeout_sec is not None else default_to
        cursor_settle_ms = args.cursor_settle_ms if args.cursor_settle_ms is not None else (3000 if is_tcg else 1200)
        key_delay_ms = args.key_delay_ms if args.key_delay_ms is not None else (65 if is_tcg else 25)
        poll_slice_s = 6.5 if is_tcg else 2.2
        serial.min_cmd_timeout_s = 110.0 if is_tcg else 20.0

        ovmf, basesystem_img = resolve_ovmf(args.ovmf_code), args.basesystem.resolve()
        esp_dir, tools_img = ensure_kernel_and_gui_esp(env, args.skip_build, basesystem_img, workdir, logger, args.no_cs_verify)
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
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=ser0,path={serial_sock},server=on,wait=off", "-serial", "chardev:ser0",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-display", "none", "-no-reboot",
        ]
        summary["config"] = {
            "basesystem": str(basesystem_img), "stages": stages_n, "accel": accel_mode,
            "smp": smp, "memory_mb": mem_mb, "timeout_sec": timeout_sec,
            "cursor_settle_ms": cursor_settle_ms, "key_delay_ms": key_delay_ms,
        }
        logger.info(f"Booting QEMU macOS 26.7.3 Tahoe GUI [stages={stages_n}, accel={accel_mode}, smp={smp}, mem={mem_mb}M, timeout={timeout_sec}s]...")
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
        )

        s1_rec, cur_png, cur_sha = run_stage1_language_chooser(ctx)
        summary["stages"]["stage1_language_chooser"] = s1_rec
        if stages_n >= 2:
            s2_rec, s2_png, s2_sha, ws_pid, sb_pid = run_stage2_recovery_springboard(ctx, cur_png, cur_sha)
            summary["stages"]["stage2_recovery_springboard"] = s2_rec
            cur_png, cur_sha = s2_png, s2_sha
            if stages_n >= 3:
                s3_rec, cur_png, cur_sha = run_stage3_textedit(ctx, sb_pid, s2_png, cur_png, cur_sha)
                summary["stages"]["stage3_textedit"] = s3_rec
            if stages_n >= 4:
                s4_rec, cur_png, cur_sha = run_stage4_activity_monitor(ctx, sb_pid, s2_png, cur_png, cur_sha)
                summary["stages"]["stage4_activity_monitor"] = s4_rec
            if stages_n >= 5:
                summary["stages"]["stage5_terminal"] = run_stage5_terminal(ctx, ws_pid, sb_pid, cur_png, cur_sha)

        _, sched_final = serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", "final_sched_dump", proc, timeout_s=60.0)
        check_tahoe_sched_exits(sched_final, allowed_sigterm_pids)
        (stage_out / "sched_dump.txt").write_text(sched_final, encoding="utf-8")
        summary["sched_dump_file"], summary["passed"], summary["crash_count"] = "sched_dump.txt", True, 0
        summary["total_elapsed_sec"] = round(time.monotonic() - boot_t0, 2)
        logger.info(f"ALL {stages_n} MACOS 26.7.3 TAHOE GUI STAGES PASSED in {summary['total_elapsed_sec']:.1f}s (crashes=0)!")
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
