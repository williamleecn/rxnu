#!/usr/bin/env python3
"""Automated 1..10-Stage macOS 26.7.3 Tahoe (`25G342`, Darwin `25.6.0`) Graphical Desktop & Profiling Verifier.

Supports `--stages 1..10` (default `10`), while `--stages 5` preserves exact Phase LII 5-stage behavior:
  - 10-Stage Tahoe Suite (`--stages 10` default, or `1..4`, `6..9` prefix):
      1. `Language Chooser.app` (`26.7.3` / `25G342` / `25.6.0`)
      2. `Recovery Springboard.app` (`WindowServer` + 4-row Tahoe panel)
      3. `Recovery Log` (`Cmd+L` / `(298, 12)` `Window` menu + `Cmd+W` / red traffic-light close)
      4. `Disk Utility.app` + `/usr/sbin/diskutil list` `RC=0` (`Cmd+Q` `0`)
      5. `Web Browser.app` (`WebKit` multi-process local HTML rendering + `Cmd+Q` `0`)
      6. `Startup Disk.app` (`Cmd+Q` `0`)
      7. `Startup Security Utility.app` (`Cmd+Q` `0`)
      8. `TextEdit.app` `v1.20` (`rxnu_tahoe_26.txt` + `Cmd+Q` `0`)
      9. `Activity Monitor.app` `v10.14` + `sysmond` v2 (`5.0s` `libsysmon` dwell + `Cmd+Q` `0`)
     10. `Terminal.app` `v2.15` + `/bin/zsh` `5.9` + Loopback TCP/HTTP `200 OK` (`nc -l` + `curl`)
         + Darwin 25 Native Profiling CLI proof (`vm_stat`, `lsmp`, `vmmap`, `top -l 1`, `otool`,
         `nm`, `dyld_info`, `hyperfine`) + `--device both`.
  - Exact Phase LII 5-Stage Compatibility (`--stages 5`):
      `stage1_language_chooser` -> `stage2_recovery_springboard` -> `stage3_textedit`
      -> `stage4_activity_monitor` -> `stage5_terminal`.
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

from macos26_gui_stages import (  # noqa: E402
    EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE, EXPECTED_PRODUCT_VERSION, GUEST_HTTP_RESP,
    GUEST_PROFILE_OUT, GUEST_PROFILE_SNIPPETS, GUEST_PROOF_PATH, GUEST_PROOF_SCRIPT, GUEST_TEXTEDIT_DOC,
    LOOPBACK_HTTP_TOKEN, RECOVERY_LOG_CLOSE_FALLBACK_XY, RECOVERY_LOG_VIEW_XY, SPRINGBOARD_MACHO,
    SPRINGBOARD_TITLEBAR_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY, TAHOE_MENUBAR_WINDOW_XY, TAHOE_PROOF_TOKEN,
    GateAssertionError, HarnessRuntimeError, PipelineContext, _fail_gate, capture_gop_cursor_gate,
    check_tahoe_sched_exits, run_stage4_disk_utility, run_stage5_web_browser, run_stage6_startup_disk,
    run_stage7_startup_security, run_stage_activity_monitor, run_stage_terminal, run_stage_textedit,
    sh_quote_lines, wait_pid_in_guest,
)
from recoveryos_gui_actions import (  # noqa: E402
    compare_png_frames, extract_marked_section, locate_window_close_traffic_light, parse_first_pid,
    parse_tag_int, qmp_key_event, qmp_move_and_click, qmp_send_key_chord, run_fb_verifier,
)
from verify_graphical_recoveryos import (  # noqa: E402
    CrashWatchdog, Logger, SerialConsoleClient, build_toolchain_env, ensure_kernel_and_esp, resolve_accel, resolve_ovmf,
)
from verify_qemu_framebuffer import (  # noqa: E402
    EXIT_ASSERTION_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR, QmpError, QmpSession as QmpClient,
)

DEFAULT_TAHOE_STAGES = "10"
VALID_STAGE_CHOICES: tuple[str, ...] = ("10", "9", "8", "7", "6", "5", "4", "3", "2", "1")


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
        pack_cmd = [sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui"]
        if no_cs_verify:
            pack_cmd.append("--no-cs-verify")
        subprocess.run([*pack_cmd, "--out", str(tools_img)], cwd=str(REPO_ROOT), env=env, check=True, timeout=90)
        for sub in ("EFI/BOOT", "EFI/RXNU"):
            (esp_dir / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
        shutil.copy2(chosen_k, esp_dir / "EFI/RXNU/KERNEL.ELF")
        shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    boot_args = "dyld_flags=0x00000008 profile=gui" + (" rxnu_no_cs_verify=1" if no_cs_verify else "")
    (esp_dir / "EFI/RXNU/NVRAM.BIN").write_bytes(pack_rxnv_nvram_blob(boot_args))
    return esp_dir, tools_img


def _build_stage10_zsh_script_cmd(full_profiling: bool) -> str:
    if not full_profiling:
        legacy_lines = (
            "#!/bin/zsh",
            'export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"',
            'PV="$(/usr/bin/sw_vers -productVersion)"; BV="$(/usr/bin/sw_vers -buildVersion)"',
            'DR="$(/usr/bin/uname -r)"; ZV="${ZSH_VERSION:-unknown}"',
            f'LINE="${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:{TAHOE_PROOF_TOKEN}"',
            "/usr/bin/sw_vers",
            'printf "Darwin=%s ZSH_VERSION=%s\\n%s\\n" "$DR" "$ZV" "$LINE"',
            f'printf "%s\\n" "$LINE" > {GUEST_PROOF_PATH}.tmp && /bin/mv {GUEST_PROOF_PATH}.tmp {GUEST_PROOF_PATH}',
        )
        return f"printf '%s\\n' {sh_quote_lines(legacy_lines)} > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    cur_tmp = f"{GUEST_PROFILE_SNIPPETS}.one"
    full_lines = (
        "#!/bin/zsh",
        "trap - CHLD 2>/dev/null || true",
        'export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"',
        'PV="$(/usr/bin/sw_vers -productVersion)"; BV="$(/usr/bin/sw_vers -buildVersion)"; DR="$(/usr/bin/uname -r)"; ZV="${ZSH_VERSION:-unknown}"',
        '/usr/bin/pkill -f "127.0.0.1 18080" 2>/dev/null || true',
        f'/usr/bin/nc -l 127.0.0.1 18080 < {GUEST_HTTP_RESP} >/dev/null 2>&1 &',
        'NP=$!; HB=""',
        'for _i in 1 2 3 4 5; do /bin/sleep 0.25; HB=$(/usr/bin/curl -fsS --max-time 8 http://127.0.0.1:18080/ 2>/dev/null) && [ -n "$HB" ] && break; done',
        'wait "$NP" 2>/dev/null || true',
        f": > {GUEST_PROFILE_OUT}; : > {GUEST_PROFILE_SNIPPETS}; OK=0",
        f'run_p() {{ local k="$1"; shift; "$@" > {cur_tmp} 2>&1; local rc=$?; echo "=== ${{k}} (rc=${{rc}}) ===" >> {GUEST_PROFILE_SNIPPETS}; /usr/bin/head -n 12 {cur_tmp} >> {GUEST_PROFILE_SNIPPETS}; echo "${{k}}=${{rc}}" >> {GUEST_PROFILE_OUT}; [ "$rc" -eq 0 ] && OK=$((OK+1)); }}',
        "run_p vm_stat /usr/bin/vm_stat",
        "run_p lsmp /usr/bin/lsmp -p 1",
        "run_p vmmap /usr/bin/vmmap -summary 1",
        "run_p top /usr/bin/top -l 1 -n 5 -s 0",
        "run_p otool /usr/bin/otool -hv /bin/zsh",
        "run_p nm /usr/bin/nm -g /usr/libexec/sysmond",
        "run_p dyld_info /usr/bin/dyld_info -platform /bin/zsh",
        "run_p hyperfine /usr/local/bin/hyperfine --warmup 0 --runs 1 '/bin/echo ok'",
        f"/bin/rm -f {cur_tmp}",
        f'PT="PROFILING_${{OK}}_OF_8_OK"; LINE="${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:${{HB:-HTTP_ERR}}:${{PT}}:{TAHOE_PROOF_TOKEN}"',
        'printf "Darwin=%s ZSH=%s HTTP=%s %s\\n%s\\n" "$DR" "$ZV" "$HB" "$PT" "$LINE"',
        f'printf "%s\\n" "$LINE" > {GUEST_PROOF_PATH}.tmp && /bin/mv {GUEST_PROOF_PATH}.tmp {GUEST_PROOF_PATH}',
    )
    return (
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_HTTP_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_HTTP_TOKEN}' > {GUEST_HTTP_RESP} && "
        f"printf '%s\\n' {sh_quote_lines(full_lines)} > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    )


def run_stage1_language_chooser(ctx: PipelineContext) -> tuple[dict[str, Any], Path, str]:
    spawn_budget = min(ctx.check_alive("stage1_spawn"), 320.0 if ctx.is_tcg else 90.0)
    ctx.logger.info(f"[Stage 1] Waiting uncontended (up to {spawn_budget:.1f}s) for Language Chooser.app spawn...")
    hit = ctx.serial.wait_for_any(["Language Chooser.app/Contents/MacOS/Language Chooser", "launchprogresswindow"], timeout_s=spawn_budget, proc=ctx.proc)
    if hit is None and wait_pid_in_guest(ctx, '/usr/bin/pgrep -f "[L]anguage Chooser"', "s1_lc_probe", 15) is None:
        _fail_gate(ctx, "stage1_spawn_timeout", "Stage 1 failed: RecoveryOS Agent never spawned Language Chooser.app")

    s1_poll_png, s1_poll_json, s1_ready = ctx.stage_out / "stage1_poll_gop.png", ctx.stage_out / "stage1_poll_gop.json", False
    for poll_idx in range(1, 110):
        ctx.check_alive("stage1_render_poll")
        time.sleep(1.8 if poll_idx == 1 else ctx.poll_slice_s)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s1_poll_png)], s1_poll_json, ctx.env, ctx.logger, f"stage1-poll-{poll_idx}", ctx.repo_root)
        an = rep.get("analysis", {})
        if an.get("classification") == "gui_window" and float(an.get("non_black_pct", 0.0)) / 100.0 >= 0.35:
            s1_ready = True
            break
    if not s1_ready:
        _fail_gate(ctx, "stage1_render_timeout", "Stage 1 failed: Language Chooser.app never rendered non_black_ratio >= 0.35")

    s1_png, s1_json, s1_rep = capture_gop_cursor_gate(ctx, "stage1_language_chooser", "stage1-gate", (520, 340), (720, 440), ("--min-gui-nonblack-pct", "35.0"))
    nb_pct = round(float(s1_rep["analysis"]["non_black_pct"]), 4)
    nb_ratio = round(nb_pct / 100.0, 4)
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
        "non_black_pct": nb_pct, "non_black_ratio": nb_ratio, "rgb_sha256": s1_sha,
        "unique_colors": s1_rep["analysis"]["unique_colors"], "exit_code": 0,
        "cursor_changed_pixels": s1_rep["cursor_diff"]["changed_pixels"], "png": s1_png.name, "report": s1_json.name,
    }, s1_png, s1_sha


def run_stage2_recovery_springboard(ctx: PipelineContext, s1_png: Path, s1_sha: str, full_profiling: bool) -> tuple[dict[str, Any], Path, str, int, int]:
    ctx.logger.info("[Stage 2] Clicking Language Chooser default row (640, 344) + sending Return...")
    qmp_move_and_click(ctx.qmp_sock, 640, 344, click=True)
    time.sleep(1.8 if ctx.is_tcg else 0.5)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_send_key_chord(qmp, "ret", hold_ms=150, inter_delay_ms=60)

    s2_poll_png, s2_poll_json, s2_ready = ctx.stage_out / "stage2_poll_gop.png", ctx.stage_out / "stage2_poll_gop.json", False
    for sb_poll in range(1, 90):
        ctx.check_alive("stage2_transition_poll")
        time.sleep(1.8 if sb_poll == 1 else ctx.poll_slice_s)
        _, poll_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(s2_poll_png)], s2_poll_json, ctx.env, ctx.logger, f"stage2-poll-{sb_poll}", ctx.repo_root)
        an2 = poll_rep.get("analysis", {})
        sha2 = an2.get("rgb_sha256", "")
        if sha2 and sha2 != s1_sha and s2_poll_png.is_file() and an2.get("classification") == "gui_window" and int(an2.get("unique_colors", 0)) >= 1800:
            s2_ready = True
            break
        if sb_poll in (24, 46) and sha2 == s1_sha and an2.get("classification") == "gui_window":
            qmp_move_and_click(ctx.qmp_sock, 640, 344 if sb_poll == 24 else 380, click=True)
            time.sleep(1.6 if ctx.is_tcg else 0.5)
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_send_key_chord(qmp, "ret", hold_ms=160, inter_delay_ms=60)
    if not s2_ready:
        _fail_gate(ctx, "stage2_springboard_timeout", f"Stage 2 failed: {SPRINGBOARD_MACHO} did not render in gui/0 Aqua")

    s2_png, s2_json, s2_rep = capture_gop_cursor_gate(ctx, "stage2_recovery_springboard", "stage2-gate", (480, 320), (600, 380))
    s2_sha = s2_rep["analysis"]["rgb_sha256"]
    fixture_cmd = (
        f"/bin/rm -f {GUEST_PROOF_PATH} {GUEST_PROOF_PATH}.tmp {GUEST_PROFILE_OUT} {GUEST_PROFILE_SNIPPETS} && "
        f"printf 'RXNU macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Aqua TextEdit v1.20 Verification\\n' > {GUEST_TEXTEDIT_DOC} && "
        f"/bin/chmod 0644 {GUEST_TEXTEDIT_DOC} && {_build_stage10_zsh_script_cmd(full_profiling)}"
    )
    batch_cmd = (
        f"{fixture_cmd}; "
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
        "windowserver_pid": ws_pid, "springboard_pid": sb_pid,
        "changed_pixels_vs_stage1": int(compare_png_frames(s1_png, s2_png).get("changed_pixels", 0)),
        "non_black_pct": round(float(s2_rep["analysis"]["non_black_pct"]), 4),
        "rgb_sha256": s2_sha, "unique_colors": s2_rep["analysis"]["unique_colors"], "exit_code": 0,
        "cursor_changed_pixels": s2_rep["cursor_diff"]["changed_pixels"], "png": s2_png.name, "report": s2_json.name,
    }, s2_png, s2_sha, ws_pid, sb_pid


def run_stage3_tahoe_recovery_log(ctx: PipelineContext, sb_pid: int, pre_png: Path, pre_sha: str) -> tuple[dict[str, Any], Path, str]:
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    poll_s, settle_s = (2.6, 1.6) if ctx.is_tcg else (0.85, 0.65)
    (tf_x, tf_y), (mw_x, mw_y), (ml_x, ml_y) = SPRINGBOARD_TITLEBAR_XY, TAHOE_MENUBAR_WINDOW_XY, TAHOE_MENUBAR_RECOVERY_LOG_XY
    ctx.logger.info(f"[Stage 3] Focusing Springboard ({tf_x}, {tf_y}) + injecting Cmd+L...")
    qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.9 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_send_key_chord(qmp, "l", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    poll_png, prev_png, poll_json = ctx.stage_out / "stage3_log_poll.png", ctx.stage_out / "stage3_log_prev.png", ctx.stage_out / "stage3_log_poll.json"
    open_method, seen, settled, settle_polls, open_delta, prev_sha = "hotkey_cmd_l", False, False, 0, 0, ""
    for o_poll in range(1, 20):
        ctx.check_alive("stage3_recovery_log_open_poll")
        time.sleep(settle_s if seen else poll_s)
        _, o_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(poll_png)], poll_json, ctx.env, ctx.logger, f"stage3-log-open-{o_poll}", ctx.repo_root)
        an_o = o_rep.get("analysis", {})
        cur_sha = an_o.get("rgb_sha256", "")
        if an_o.get("classification") == "gui_window" and cur_sha and cur_sha != pre_sha and poll_png.is_file():
            if seen and cur_sha == prev_sha:
                settled = True
                break
            cur_d = int(compare_png_frames(pre_png, poll_png).get("changed_pixels", 0))
            if cur_d >= 16000:
                open_delta = cur_d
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
        if not seen and o_poll in (4, 10):
            ctx.logger.info(f"[Stage 3] Fallback to Tahoe Window menu ({mw_x}, {mw_y}) -> ({ml_x}, {ml_y})...")
            qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(0.65 if ctx.is_tcg else 0.25)
            qmp_move_and_click(ctx.qmp_sock, mw_x, mw_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.5 if ctx.is_tcg else 0.5)
            qmp_move_and_click(ctx.qmp_sock, ml_x, ml_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            open_method = "menubar_window_recovery_log"
    if not (seen and settled):
        _fail_gate(ctx, "stage3_recovery_log_open", f"Stage 3 Recovery Log never settled (delta={open_delta})")

    log_png, log_json, log_rep = capture_gop_cursor_gate(ctx, "stage3_recovery_log", "stage3-recovery-log-gate", (280, 660), (460, 660))
    open_changed = int(compare_png_frames(pre_png, log_png).get("changed_pixels", 0))
    if not (16000 <= open_changed <= 620000):
        _fail_gate(ctx, "stage3_recovery_log_bounds", f"Stage 3 dual-window open_changed_pixels={open_changed} out of [16000, 620000]")
    red_xy = locate_window_close_traffic_light(pre_png, log_png, fallback=RECOVERY_LOG_CLOSE_FALLBACK_XY)

    qmp_move_and_click(ctx.qmp_sock, RECOVERY_LOG_VIEW_XY[0], RECOVERY_LOG_VIEW_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.9 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_send_key_chord(qmp, "w", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)

    close_png, close_json = ctx.stage_out / "stage3_recovery_log_closed_gop.png", ctx.stage_out / "stage3_recovery_log_closed.json"
    close_method, close_changed, residual_px, close_sha = "hotkey_cmd_w", 0, 999999, ""
    for c_poll in range(1, 14):
        ctx.check_alive("stage3_recovery_log_close_poll")
        time.sleep(poll_s)
        _, c_rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(close_png)], close_json, ctx.env, ctx.logger, f"stage3-log-close-{c_poll}", ctx.repo_root)
        an_c = c_rep.get("analysis", {})
        if an_c.get("classification") == "gui_window" and close_png.is_file():
            close_sha = an_c.get("rgb_sha256", "")
            close_changed = int(compare_png_frames(log_png, close_png).get("changed_pixels", 0))
            residual_px = int(compare_png_frames(pre_png, close_png).get("changed_pixels", 0))
            if close_changed >= 14000 and residual_px <= 4500:
                break
            if close_changed >= 14000 and residual_px > 4500:
                qmp_move_and_click(ctx.qmp_sock, tf_x, tf_y, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if c_poll in (3, 7) and close_changed < 14000:
            # Safety invariant: never open File menu (Choose Language...); click red close button directly.
            qmp_move_and_click(ctx.qmp_sock, red_xy[0], red_xy[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            close_method = "traffic_light_close_button"
    if close_changed < 14000 or residual_px > 4500:
        _fail_gate(ctx, "stage3_recovery_log_close", f"Stage 3 close failed: close_changed={close_changed}, residual={residual_px}")
    if ctx.serial.run_cmd(f"kill -0 {sb_pid} 2>/dev/null", "s3_log_sb_alive", ctx.proc, timeout_s=25.0)[0] != 0:
        _fail_gate(ctx, "stage3_recovery_log_sb_dead", f"Recovery Springboard (pid={sb_pid}) died after closing Recovery Log")
    return {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2), "springboard_pid": sb_pid,
        "open_method": open_method, "close_method": close_method, "open_changed_pixels": open_changed,
        "close_changed_pixels": close_changed, "residual_pixels": residual_px, "red_close_xy": list(red_xy),
        "non_black_pct": round(float(log_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": log_rep["analysis"]["unique_colors"], "exit_code": 0,
        "rgb_sha256": log_rep["analysis"]["rgb_sha256"], "restored_springboard_rgb_sha256": close_sha,
        "cursor_changed_pixels": log_rep["cursor_diff"]["changed_pixels"], "png": log_png.name, "report": log_json.name,
    }, close_png, close_sha


def build_arg_parser() -> argparse.ArgumentParser:
    env_rep = os.environ.get("RXNU_GUI_REPORT_DIR") or os.environ.get("RXNU_GUI_ARTIFACT_DIR")
    env_ovmf, env_smp, env_to = os.environ.get("OVMF_CODE"), os.environ.get("RXNU_GUI_SMP"), os.environ.get("QEMU_TIMEOUT")
    p = argparse.ArgumentParser(
        description="Automated 1..10-Stage macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Graphical Desktop & Profiling Verifier.",
    )
    p.add_argument("--basesystem", "--basesystem-img", dest="basesystem", type=Path, default=resolve_default_basesystem(), help="Path to BaseSystem_26.7.3_rxnu.img")
    p.add_argument("--kernel", type=Path, default=None, help="Explicit rxnu-kernel ELF path override")
    p.add_argument("--report-dir", "--artifact-dir", dest="report_dir", type=Path, default=Path(env_rep) if env_rep else None, help="Directory to export stage PNGs, JSON reports, sched_dump.txt, logs & summary.json")
    p.add_argument("--skip-build", action="store_true", default=os.environ.get("RXNU_SKIP_BUILD") == "1", help="Skip cargo build and reuse existing UEFI/rkext/kernel artifacts")
    p.add_argument("--stages", choices=VALID_STAGE_CHOICES, default=DEFAULT_TAHOE_STAGES, help="Tahoe GUI stages to execute (1..10, default: 10; --stages 5 preserves exact Phase LII 5-stage pipeline)")
    p.add_argument("--utility-launch-mode", choices=("auto", "springboard-ui", "aqua-bootstrap"), default="auto", help="Launch mode for Stages 4..7 RecoveryOS utilities (default: auto)")
    p.add_argument("--memory", default=os.environ.get("RXNU_GUI_MEM", "3072M"), help="Guest RAM size (default: 3072M)")
    p.add_argument("--smp", type=int, default=int(env_smp) if env_smp else None, help="Guest vCPU count (default: 4 on kvm/hvf, 2 on tcg)")
    p.add_argument("--accel", choices=("auto", "hvf", "kvm", "tcg"), default=os.environ.get("RXNU_ACCEL", "auto"), help="QEMU accelerator mode (default: auto)")
    p.add_argument("--ovmf-code", type=Path, default=Path(env_ovmf) if env_ovmf else None, help="UEFI OVMF_CODE.fd path")
    p.add_argument("--qemu-bin", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64"), help="qemu-system-x86_64 binary")
    p.add_argument("--no-cs-verify", action="store_true", default=os.environ.get("RXNU_NO_CS_VERIFY") == "1", help="Enable fast-dev code-signature SHA-256 bypass sentinel")
    p.add_argument("--keep-workdir", action="store_true", help="Retain temporary rx26_ host workspace directory after exit")
    p.add_argument("--timeout-sec", type=int, default=int(env_to) if env_to else None, help="Outer wall-clock timeout in seconds (default on tcg: max(1400, 800 + 220 * stages))")
    p.add_argument("--cursor-settle-ms", type=int, default=None, help="Pointer settle window in ms for --cursor-diff (default: 1600 on tcg, 900 on kvm/hvf)")
    p.add_argument("--key-delay-ms", type=int, default=None, help="Inter-keystroke delay in ms for VirtIO-Keyboard typing (default: 55 on tcg, 25 on kvm/hvf)")
    return p


def _shutdown_qemu_and_export(
    proc: subprocess.Popen[str] | None, serial: SerialConsoleClient, qmp_sock: Path,
    stage_out: Path, workdir: Path, report_dir: Path | None, keep_workdir: bool, summary: dict[str, Any],
) -> None:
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


def _execute_tahoe_stages(ctx: PipelineContext, stages_n: int, launch_mode: str, summary: dict[str, Any]) -> None:
    legacy_phase52 = stages_n == 5
    full_profiling = not legacy_phase52
    s1_rec, cur_png, cur_sha = run_stage1_language_chooser(ctx)
    summary["stages"]["stage1_language_chooser"] = s1_rec
    if stages_n < 2:
        return
    s2_rec, s2_png, s2_sha, ws_pid, sb_pid = run_stage2_recovery_springboard(ctx, cur_png, cur_sha, full_profiling=full_profiling)
    summary["stages"]["stage2_recovery_springboard"] = s2_rec
    cur_png, cur_sha = s2_png, s2_sha

    if legacy_phase52:
        s3_rec, cur_png, cur_sha = run_stage_textedit(ctx, "stage3_textedit", sb_pid, s2_png, cur_png, cur_sha)
        summary["stages"]["stage3_textedit"] = s3_rec
        s4_rec, cur_png, cur_sha = run_stage_activity_monitor(ctx, "stage4_activity_monitor", sb_pid, s2_png, cur_png, cur_sha)
        summary["stages"]["stage4_activity_monitor"] = s4_rec
        summary["stages"]["stage5_terminal"] = run_stage_terminal(ctx, "stage5_terminal", ws_pid, sb_pid, cur_png, cur_sha, full_profiling=False)
        return

    ordered_runners = (
        (3, "stage3_recovery_log", lambda c_png, c_sha: run_stage3_tahoe_recovery_log(ctx, sb_pid, c_png, c_sha)),
        (4, "stage4_disk_utility", lambda c_png, c_sha: run_stage4_disk_utility(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (5, "stage5_web_browser", lambda c_png, c_sha: run_stage5_web_browser(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (6, "stage6_startup_disk", lambda c_png, c_sha: run_stage6_startup_disk(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (7, "stage7_startup_security", lambda c_png, c_sha: run_stage7_startup_security(ctx, sb_pid, s2_png, c_png, c_sha, launch_mode)),
        (8, "stage8_textedit", lambda c_png, c_sha: run_stage_textedit(ctx, "stage8_textedit", sb_pid, s2_png, c_png, c_sha)),
        (9, "stage9_activity_monitor", lambda c_png, c_sha: run_stage_activity_monitor(ctx, "stage9_activity_monitor", sb_pid, s2_png, c_png, c_sha)),
    )
    for idx, key, fn in ordered_runners:
        if stages_n >= idx:
            rec, cur_png, cur_sha = fn(cur_png, cur_sha)
            summary["stages"][key] = rec
            if "webkit_pids" in rec:
                summary["webkit_pids"] = rec["webkit_pids"]
    if stages_n >= 10:
        t_rec = run_stage_terminal(ctx, "stage10_terminal", ws_pid, sb_pid, cur_png, cur_sha, full_profiling=True)
        summary["stages"]["stage10_terminal"] = t_rec
        summary["loopback_http_verified"] = t_rec.get("loopback_http_verified", False)
        summary["profiling_cli_results"] = t_rec.get("profiling_cli_results", {})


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
    summary: dict[str, Any] = {
        "os": "macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0)", "passed": False,
        "requested_stages": stages_n, "pipeline_profile": "phase52_legacy5" if stages_n == 5 else "phase53_tahoe10", "stages": {},
    }
    try:
        mem_mb, env = parse_memory_mib(args.memory), build_toolchain_env()
        accel_mode, accel_args, virtio_iommu = resolve_accel(args.accel, args.qemu_bin)
        is_tcg = accel_mode == "tcg"
        smp = max(1, int(args.smp) if args.smp is not None else (2 if is_tcg else 4))
        default_to = max(1400, 800 + 220 * stages_n) if is_tcg else (240 + 80 * stages_n)
        timeout_sec = args.timeout_sec if args.timeout_sec is not None else default_to
        cursor_settle_ms = args.cursor_settle_ms if args.cursor_settle_ms is not None else (1600 if is_tcg else 900)
        key_delay_ms = args.key_delay_ms if args.key_delay_ms is not None else (55 if is_tcg else 25)
        poll_slice_s = 3.0 if is_tcg else 1.2
        serial.min_cmd_timeout_s = 110.0 if is_tcg else 20.0

        ovmf, basesystem_img = resolve_ovmf(args.ovmf_code), args.basesystem.resolve()
        esp_dir, tools_img = ensure_kernel_and_gui_esp(
            env, args.skip_build, basesystem_img, workdir, logger, args.no_cs_verify, args.kernel,
        )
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
            "basesystem": str(basesystem_img), "stages": stages_n, "accel": accel_mode, "smp": smp,
            "memory_mb": mem_mb, "timeout_sec": timeout_sec, "poll_slice_sec": poll_slice_s,
            "cursor_settle_ms": cursor_settle_ms, "key_delay_ms": key_delay_ms, "utility_launch_mode": args.utility_launch_mode,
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
        _execute_tahoe_stages(ctx, stages_n, args.utility_launch_mode, summary)

        _, sched_final = serial.run_cmd("/usr/sbin/sysctl kern.rxnu_sched_dump", "final_sched_dump", proc, timeout_s=60.0)
        check_tahoe_sched_exits(sched_final, allowed_sigterm_pids)
        (stage_out / "sched_dump.txt").write_text(sched_final, encoding="utf-8")
        summary["sched_dump_file"], summary["passed"] = "sched_dump.txt", True
        summary["crash_count"], summary["crash_reports_count"] = 0, 0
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
