#!/usr/bin/env python3
"""Modular Terminal.app, Lossless Base64 Readout, Dual-Head VirtIO-GPU & 60-CLI Verifier for macOS 26.7.3 Tahoe (`25G342`).

Extracted from `macos26_gui_stages.py` and expanded for Phase LXI (`M304`, `< 450` lines):
  - `read_guest_file_lossless_b64` & `_extract_cli_snippet_block`: Host-ACK'd `1536`-byte Base64 + `/sbin/sha256 -q` UART readout.
  - `run_stage_terminal`: Launches `Terminal.app`, types `/bin/zsh GUEST_PROOF_SCRIPT`, verifies `60/54/48/42/35/25/20/14/8/0`
    Darwin 25 + unified `BaseSystem_26.7.3_rxnu.img` CLIs, IPv4 & IPv6 loopback HTTP, `GOMAXPROCS=2` preemption,
    APFS RAM-disk `df`/mount, Phase LIX `#43..#48`, Phase LX `#49..#54`, and Phase LXI `#55..#60` Darwin 25 workloads
    (`/bin/rm -rf` + IPv6 `PROC_PIDFDSOCKETINFO`, `GNU Make`/`ar`/`ranlib`/`strip`/`nm`, `tmux`, `Python 3.15`,
    `rafind2`/`radiff2`/`shasum`, Diamond Jubilee audit), `kern.virtio_gpu_summary`, dual-head `--device both`, and `Cmd+Q` `0`.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import base64, hashlib, re, shutil, time  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import macos26_gui_workloads as _workloads  # noqa: E402
from macos26_harness_core import (  # noqa: E402
    TERMINAL_TTVIEW_CENTER, PipelineContext, _fail_gate, compare_png_frames,
    extract_marked_section, parse_hid_event_count, parse_tag_int,
    qmp_key_event, qmp_move_and_click, qmp_send_ascii_string, qmp_send_key_chord, run_fb_verifier,
)
from macos26_gui_p59_workloads import P59_DARWIN25_CLI_SENTINELS  # noqa: E402
from macos26_gui_p60_workloads import P60_DARWIN25_CLI_SENTINELS  # noqa: E402
from macos26_gui_p61_workloads import P61_DARWIN25_CLI_SENTINELS  # noqa: E402
from macos26_gui_workloads import (  # noqa: E402,F401
    DD_OD_AWK_B64_PROG, EXPECTED_PROOF_PREFIX, EXPECTED_ZSH_MAJOR_MINOR,
    GO_BUILD_MACHO_CMD, GUEST_GO_BUILD_BIN, GUEST_PROFILE_OUT, GUEST_PROFILE_SNIPPETS,
    GUEST_PROOF_PATH, GUEST_PROOF_SCRIPT, LOOPBACK_HTTP_TOKEN, TAHOE_PROOF_TOKEN,
    build_terminal_zsh_script_cmd, resolve_cli_specs, sh_quote_word,
)
from macos26_gui_apps import (  # noqa: E402
    SPRINGBOARD_FOCUS_XY, TAHOE_MENUBAR_TERMINAL_XY, TAHOE_MENUBAR_UTILITIES_XY, TERMINAL_MACHO,
    bootstrap_aqua_and_wait_pid, capture_gop_cursor_gate, detect_springboard_panel_dy,
    parse_top_idle_pct, pick_window_focus_xy, quit_app_and_verify_springboard, wait_pid_in_guest,
)
from verify_qemu_framebuffer import QmpSession as QmpClient  # noqa: E402

B64_CHUNK_BYTES = 1536
B64_MAX_SNIPPET_CHUNKS = 180

P58_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("aa_archive_verified", "RXNU_TAHOE_AA_OK"),
    ("ditto_bom_verified", "RXNU_TAHOE_DITTO_PKZIP_OK"),
    ("malloc_history_verified", "RXNU_TAHOE_MALLOC_HISTORY_OK"),
    ("df_mount_ps_verified", "RXNU_TAHOE_DF_MOUNT_PS_OK"),
    ("xar_bsdtar_verified", "RXNU_TAHOE_XAR_BSDTAR_OK"),
    ("security_hdiutil_plist_verified", "RXNU_TAHOE_SEC_HDI_PB_OK:LVIII:42"),
    ("sandbox_exec_uptime_verified", "RXNU_TAHOE_SBX_UPTIME_OK"),
)

__all__ = [
    "B64_CHUNK_BYTES",
    "B64_MAX_SNIPPET_CHUNKS",
    "P58_DARWIN25_CLI_SENTINELS",
    "P59_DARWIN25_CLI_SENTINELS",
    "P60_DARWIN25_CLI_SENTINELS",
    "P61_DARWIN25_CLI_SENTINELS",
    "_extract_cli_snippet_block",
    "_parse_terminal_proof",
    "build_terminal_zsh_script_cmd",
    "parse_hid_event_count",
    "parse_vgpu_summary_counters",
    "read_guest_file_lossless_b64",
    "run_stage_terminal",
]


def _extract_cli_snippet_block(snippets: str, key: str) -> str:
    prefix, collecting, out_lines = f"=== {key} (", False, []
    for raw_ln in snippets.splitlines():
        if raw_ln.startswith("=== "):
            if collecting:
                break
            collecting = raw_ln.startswith(prefix)
            continue
        if collecting:
            out_lines.append(raw_ln)
    return "\n".join(out_lines)


def parse_vgpu_summary_counters(vgpu_line: str) -> tuple[int, int]:
    m_df = re.search(r"\bdirty_flushes=(\d+)", vgpu_line)
    m_sb = re.search(r"\bsaved_bytes=(\d+)", vgpu_line)
    return (int(m_df.group(1)) if m_df else 0), (int(m_sb.group(1)) if m_sb else 0)


def read_guest_file_lossless_b64(
    ctx: PipelineContext, guest_path: str, label: str,
    chunk_bytes: int = B64_CHUNK_BYTES, max_chunks: int = B64_MAX_SNIPPET_CHUNKS,
) -> tuple[str, str, int, int]:
    """Host-ACK'd `1536`-byte Base64 chunked + `/sbin/sha256 -q` verified UART readout (scales losslessly without truncation)."""
    q_path = sh_quote_word(guest_path)
    meta_cmd = (
        f"[ -f {q_path} ] && SZ=$(/usr/bin/wc -c < {q_path} | /usr/bin/tr -d ' \\t\\r\\n') && "
        f'SH=$(/sbin/sha256 -q {q_path} | /usr/bin/tr -d " \\t\\r\\n") && echo "B64_TOTAL_BYTES=$SZ" && echo "B64_EXPECTED_SHA256=$SH"'
    )
    rc_m, out_m = ctx.serial.run_cmd(meta_cmd, f"{label}_meta", ctx.proc, timeout_s=30.0)
    total_bytes = parse_tag_int(out_m, "B64_TOTAL_BYTES")
    m_sha = re.search(r"B64_EXPECTED_SHA256=([0-9a-fA-F]{64})", out_m)
    if rc_m != 0 or total_bytes is None or not m_sha:
        _fail_gate(ctx, f"{label}_meta", f"Failed to query byte size / SHA-256 for {guest_path}:\n{out_m[-600:]}")
    expected_sha = m_sha.group(1).lower()
    if total_bytes == 0:
        return "", expected_sha, 0, 0
    eff_chunk = chunk_bytes
    if max_chunks > 0 and (total_bytes + eff_chunk - 1) // eff_chunk > max_chunks:
        eff_chunk = max(eff_chunk, ((total_bytes + max_chunks - 1) // max_chunks + 2) // 3 * 3)
    num_chunks, assembled = (total_bytes + eff_chunk - 1) // eff_chunk, bytearray()
    for idx in range(num_chunks):
        ctx.check_alive(f"{label}_chunk_{idx}")
        offset, exp_len = idx * eff_chunk, min(eff_chunk, total_bytes - idx * eff_chunk)
        py_expr = (
            "import base64,sys; f=open(sys.argv[1],'rb'); f.seek(int(sys.argv[2])); d=f.read(int(sys.argv[3])); f.close(); "
            f"print('B64_DATA_{idx}=' + base64.b64encode(d).decode('ascii') + ':B64_END_{idx}')"
        )
        chunk_cmd = (
            f"if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B -c {sh_quote_word(py_expr)} {q_path} {offset} {eff_chunk}; "
            f"else printf 'B64_DATA_{idx}=' && /bin/dd if={q_path} bs={eff_chunk} skip={idx} count=1 2>/dev/null | "
            f"/usr/bin/od -An -v -tu1 | /usr/bin/awk {sh_quote_word(DD_OD_AWK_B64_PROG)} && printf ':B64_END_{idx}\\n'; fi"
        )
        decoded_chunk: bytes | None = None
        for attempt in range(1, 4):
            rc_c, out_c = ctx.serial.run_cmd(chunk_cmd, f"{label}_c{idx}a{attempt}", ctx.proc, timeout_s=35.0)
            if rc_c == 0 and (m_b64 := re.search(rf"B64_DATA_{idx}=([A-Za-z0-9+/=]*):B64_END_{idx}", out_c)):
                try:
                    cand = base64.b64decode(m_b64.group(1), validate=True)
                    if len(cand) == exp_len:
                        decoded_chunk = cand
                        break
                except ValueError:
                    pass
        if decoded_chunk is None:
            _fail_gate(ctx, f"{label}_chunk_{idx}", f"Base64 chunk {idx}/{num_chunks} readout failed for {guest_path}")
        assembled.extend(decoded_chunk)
    actual_sha = hashlib.sha256(assembled).hexdigest().lower()
    if len(assembled) != total_bytes or actual_sha != expected_sha:
        _fail_gate(
            ctx, f"{label}_sha256",
            f"SHA-256 mismatch on {guest_path}: got {actual_sha} ({len(assembled)}B), expected {expected_sha} ({total_bytes}B)",
        )
    return assembled.decode("utf-8", errors="replace"), actual_sha, total_bytes, num_chunks


def _parse_terminal_proof(output: str, cli_count: int) -> tuple[str, str] | None:
    if cli_count <= 0:
        suffixes: tuple[str, ...] = (f":{TAHOE_PROOF_TOKEN}",)
    else:
        eff_n = len(resolve_cli_specs(cli_count))
        ipv6_tok = str(getattr(_workloads, "LOOPBACK_IPV6_TOKEN", "RXNU_TAHOE_IPV6_HTTP_OK"))
        prof_tok = f"PROFILING_{eff_n}_OF_{eff_n}_OK"
        suffixes = (
            f":{LOOPBACK_HTTP_TOKEN}:{prof_tok}:{TAHOE_PROOF_TOKEN}",
            f":{LOOPBACK_HTTP_TOKEN}:{ipv6_tok}:{prof_tok}:{TAHOE_PROOF_TOKEN}",
            f":{LOOPBACK_HTTP_TOKEN}:{prof_tok}:{ipv6_tok}:{TAHOE_PROOF_TOKEN}",
        )
    for raw_ln in output.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith(EXPECTED_PROOF_PREFIX):
            continue
        for req_suffix in suffixes:
            if ln.endswith(req_suffix):
                zsh_ver = ln[len(EXPECTED_PROOF_PREFIX) : -len(req_suffix)]
                if zsh_ver.startswith(EXPECTED_ZSH_MAJOR_MINOR):
                    return ln, zsh_ver
    return None


def run_stage_terminal(
    ctx: PipelineContext, slug: str, ws_pid: int, sb_pid: int, base_png: Path, base_sha: str, cli_count: int,
) -> dict[str, Any]:
    term_label = "org.rxnu.tahoe.terminal"
    expected_keys = tuple(k for k, _ in resolve_cli_specs(cli_count))
    if len(expected_keys) >= 42 and not ctx.no_devtools_disk:
        _workloads.ensure_msl_bridge_over_serial(
            ctx.serial, ctx.proc, _workloads.build_ensure_tahoe_sdk_cmd(),
            _workloads.TAHOE_CLANG_COMMON_FLAGS, f"{slug}_msl_bridge",
        )
    if len(expected_keys) >= 35 and not ctx.no_devtools_disk:
        ctx.serial.run_cmd(
            f"if [ -x /usr/local/bin/go ]; then ({GO_BUILD_MACHO_CMD}) >/dev/null 2>&1 || true; /bin/rm -f {GUEST_GO_BUILD_BIN}; fi",
            f"{slug}_gocache_warm", ctx.proc, timeout_s=480.0,
        )
        time.sleep(1.2 if ctx.is_tcg else 0.4)
    _, hid_pre = ctx.serial.run_cmd(
        f'(/usr/bin/pkill -f "127.0.0.1 18080" 2>/dev/null || true); '
        f'(/usr/bin/pkill -f "::1 1808" 2>/dev/null || true); '
        f'/bin/rm -f {GUEST_PROOF_PATH} {GUEST_PROOF_PATH}.tmp && /usr/sbin/sysctl kern.hid_input_summary',
        f"{slug}_prep", ctx.proc, timeout_s=25.0,
    )
    hid_before = parse_hid_event_count(hid_pre)
    click_lead_s, click_hold_s = (0.24, 0.10) if ctx.is_tcg else (0.14, 0.08)
    dy, pg_term = detect_springboard_panel_dy(base_png), '/usr/bin/pgrep -f "[C]ontents/MacOS/Terminal"'
    term_pid, launch_method, used_agent = None, "", False

    qmp_move_and_click(ctx.qmp_sock, SPRINGBOARD_FOCUS_XY[0], SPRINGBOARD_FOCUS_XY[1] + dy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(0.8 if ctx.is_tcg else 0.35)
    with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
        qmp_key_event(qmp, "meta_l", False)
        qmp_key_event(qmp, "shift", False)
        qmp_send_key_chord(qmp, "t", modifiers=("meta_l", "shift"), hold_ms=90, inter_delay_ms=80)
    if (term_pid := wait_pid_in_guest(ctx, pg_term, f"{slug}_hk_pid", 11 if ctx.is_tcg else 5, step_s=0.55)) is not None:
        launch_method = "springboard_hotkey_cmd_shift_t"
    else:
        qmp_move_and_click(ctx.qmp_sock, TAHOE_MENUBAR_UTILITIES_XY[0], TAHOE_MENUBAR_UTILITIES_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        time.sleep(1.2 if ctx.is_tcg else 0.5)
        qmp_move_and_click(ctx.qmp_sock, TAHOE_MENUBAR_TERMINAL_XY[0], TAHOE_MENUBAR_TERMINAL_XY[1], click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
        if (term_pid := wait_pid_in_guest(ctx, pg_term, f"{slug}_mb_pid", 11 if ctx.is_tcg else 5, step_s=0.55)) is not None:
            launch_method = "menubar_utilities_terminal"
        else:
            term_pid = bootstrap_aqua_and_wait_pid(
                ctx, slug, "Terminal.app", term_label,
                (TERMINAL_MACHO, "-StartupAction", "1", "-ApplePersistenceIgnoreState", "YES"), pg_term,
            )
            used_agent, launch_method = True, f"launchctl_bootstrap_gui0_cmd_n:{term_label}"

    pre_png, pre_json = ctx.stage_out / f"{slug}_pre_input_gop.png", ctx.stage_out / f"{slug}_pre_input.json"
    win_ok, pty_ok, delta_px = False, False, 0
    pty_cmd = f"([ -e /dev/ttys000 ] || [ -e /dev/ttys001 ] || [ -e /dev/ttys002 ]) && /usr/bin/pgrep -P {term_pid}"
    for t_poll in range(1, 72):
        ctx.check_alive(f"{slug}_term_poll")
        time.sleep((1.0 if win_ok else ctx.poll_slice_s) if ctx.is_tcg else 0.7)
        _, rep = run_fb_verifier(ctx.qmp_sock, ["--pmemsave-gop", "--out-png", str(pre_png)], pre_json, ctx.env, ctx.logger, f"{slug}-poll-{t_poll}", ctx.repo_root)
        an = rep.get("analysis", {})
        if an.get("classification") == "gui_window" and an.get("rgb_sha256", "") not in ("", base_sha) and pre_png.is_file():
            cur_d = int(compare_png_frames(base_png, pre_png).get("changed_pixels", 0))
            if cur_d >= 12000:
                win_ok, delta_px = True, cur_d
        if not pty_ok and (win_ok or t_poll >= 5) and ctx.serial.run_cmd(pty_cmd, f"{slug}_pty_{t_poll}", ctx.proc, timeout_s=25.0)[0] == 0:
            pty_ok = True
        if win_ok and pty_ok:
            break
        if not pty_ok and t_poll in ((10, 18) if used_agent else (28, 42)):
            with QmpClient(ctx.qmp_sock, timeout_sec=10.0) as qmp:
                qmp_key_event(qmp, "meta_l", False)
                qmp_send_key_chord(qmp, "n", modifiers=("meta_l",), hold_ms=90, inter_delay_ms=80)
    if not (win_ok and pty_ok):
        _fail_gate(ctx, f"{slug}_term_ready", f"Terminal.app ready gate failed (win_ok={win_ok}, pty_ok={pty_ok}, delta={delta_px})")

    time.sleep(1.1 if ctx.is_tcg else 0.55)
    tcx, tcy = pick_window_focus_xy(base_png, pre_png, fallback=TERMINAL_TTVIEW_CENTER)
    typed_cmd = f"/bin/zsh {GUEST_PROOF_SCRIPT}\r"
    qmp_move_and_click(ctx.qmp_sock, tcx, tcy, click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
    time.sleep(1.0 if ctx.is_tcg else 0.45)
    with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
        sent_ev = qmp_send_ascii_string(qmp, "\r", inter_delay_ms=ctx.key_delay_ms)
        time.sleep(0.5 if ctx.is_tcg else 0.25)
        sent_ev += qmp_send_ascii_string(qmp, typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 55 if ctx.is_tcg else 25))

    verified_line, zsh_version, cli_results, cli_snippets = "", "", {}, ""
    snippets_sha256, snippets_bytes, snippets_chunks = "", 0, 0
    poll_cmd = (
        f'(for _i in 1 2 3 4 5; do if [ -s {GUEST_PROOF_PATH} ]; then echo "__PF__"; /bin/cat {GUEST_PROOF_PATH}; '
        f'echo "__CLI__"; (/bin/cat {GUEST_PROFILE_OUT} 2>/dev/null || true); echo "__END__"; exit 0; fi; /bin/sleep 0.9; done; exit 1)'
    )
    max_proof_polls = 320 if len(expected_keys) >= 60 else (280 if len(expected_keys) >= 54 else (240 if len(expected_keys) >= 48 else 200))
    for p_idx in range(1, max_proof_polls):
        ctx.check_alive(f"{slug}_proof_poll")
        rc_pf, out_pf = ctx.serial.run_cmd(poll_cmd, f"{slug}_proof_{p_idx}", ctx.proc, timeout_s=45.0)
        if rc_pf == 0:
            pf_sec = extract_marked_section(out_pf, "__PF__", "__CLI__")
            for kv_ln in extract_marked_section(out_pf, "__CLI__", "__END__").splitlines():
                if "=" in kv_ln:
                    k, v = kv_ln.strip().split("=", 1)
                    if k in expected_keys and v.lstrip("-").isdigit():
                        cli_results[k] = int(v)
            if expected_keys:
                cli_snippets, snippets_sha256, snippets_bytes, snippets_chunks = read_guest_file_lossless_b64(
                    ctx, GUEST_PROFILE_SNIPPETS, f"{slug}_b64_snip",
                    chunk_bytes=B64_CHUNK_BYTES, max_chunks=B64_MAX_SNIPPET_CHUNKS,
                )
            if (parsed := _parse_terminal_proof(pf_sec, len(expected_keys))) is not None:
                verified_line, zsh_version = parsed
                break
            _fail_gate(
                ctx, f"{slug}_proof_content",
                f"{slug} proof file written with unexpected content: {pf_sec.strip()!r} cli={cli_results}\n{cli_snippets[-1400:]}",
            )
        if p_idx == 8 and ctx.serial.run_cmd('/usr/bin/pgrep -f "[r]x26_p.zsh"', f"{slug}_script_alive", ctx.proc, timeout_s=20.0)[0] != 0:
            qmp_move_and_click(ctx.qmp_sock, max(60, tcx - 48), max(84, tcy - 24), click=True, move_lead_s=click_lead_s, hold_s=click_hold_s)
            time.sleep(1.1 if ctx.is_tcg else 0.45)
            with QmpClient(ctx.qmp_sock, timeout_sec=20.0) as qmp:
                sent_ev += qmp_send_ascii_string(qmp, "\r" + typed_cmd, inter_delay_ms=max(ctx.key_delay_ms, 70 if ctx.is_tcg else 25))
    if not verified_line:
        _fail_gate(ctx, f"{slug}_proof_timeout", f"{slug} failed: {GUEST_PROOF_PATH} missing valid Darwin 25 zsh/HTTP/profiling sentinel")
    if expected_keys and any(cli_results.get(k) != 0 for k in expected_keys):
        _fail_gate(ctx, f"{slug}_profiling_cli", f"{slug} Darwin 25 profiling CLI non-zero results: {cli_results}")

    gate_slug = f"{slug}_zsh"
    st_png, st_json, st_rep = capture_gop_cursor_gate(ctx, gate_slug, f"{slug}-gop-gate", (220, 240), (360, 320))
    _, vgpu_sum_out = ctx.serial.run_cmd("/usr/sbin/sysctl kern.virtio_gpu_summary", f"{slug}_vgpu_flush", ctx.proc, timeout_s=25.0)
    both_png, both_json = ctx.stage_out / f"{gate_slug}_both.png", ctx.stage_out / f"{gate_slug}_both.json"
    b_rc, b_rep = run_fb_verifier(
        ctx.qmp_sock, ["--device", "both", "--assert-gui-window", "--out-png", str(both_png)],
        both_json, ctx.env, ctx.logger, f"{slug}-both-gate", ctx.repo_root,
    )
    parity = b_rep.get("dual_head_parity") or {}
    vgpu_uc = int(b_rep.get("heads", {}).get("vgpu0", {}).get("analysis", {}).get("unique_colors", 0))
    if b_rc != 0 or not b_rep.get("passed") or parity.get("comparable") is not True or vgpu_uc < 250:
        _fail_gate(
            ctx, f"{slug}_both_gate",
            f"{slug} dual-head (--device both) parity gate failed (passed={b_rep.get('passed')}, comparable={parity.get('comparable')}, vgpu0_colors={vgpu_uc}, failures={b_rep.get('failures')})",
        )
    vgpu_cand, vgpu_dest = ctx.stage_out / f"{gate_slug}_both_vgpu0.png", ctx.stage_out / "virtio_gpu.png"
    if vgpu_cand.is_file():
        shutil.copy2(vgpu_cand, vgpu_dest)
    elif both_png.is_file():
        shutil.copy2(both_png, vgpu_dest)

    st_sha = st_rep["analysis"]["rgb_sha256"]
    quit_method, exit_code, _, _ = quit_app_and_verify_springboard(
        ctx, gate_slug, "Terminal.app", term_pid, sb_pid, st_png, st_sha, focus_xy=(tcx, tcy),
        confirm_enter_on_retry=True, agent_label=term_label if used_agent else None, require_clean_cmd_q=True,
    )
    _, hid_out = ctx.serial.run_cmd(
        f"kill -0 {ws_pid} 2>/dev/null && kill -0 {sb_pid} 2>/dev/null && /usr/sbin/sysctl kern.hid_input_summary",
        f"{slug}_hid_post", ctx.proc, timeout_s=30.0,
    )
    vgpu_line = next((ln.strip() for ln in vgpu_sum_out.splitlines() if "kern.virtio_gpu_summary:" in ln), "")
    vgpu_dirty_flushes, vgpu_saved_bytes = parse_vgpu_summary_counters(vgpu_line)
    rec: dict[str, Any] = {
        "passed": True, "elapsed_sec": round(time.monotonic() - ctx.boot_t0, 2),
        "terminal_pid": term_pid, "springboard_pid": sb_pid, "windowserver_pid": ws_pid,
        "springboard_panel_dy": dy, "launch_method": launch_method, "zsh_version": zsh_version,
        "changed_pixels_vs_prev_stage": delta_px, "non_black_pct": round(float(st_rep["analysis"]["non_black_pct"]), 4),
        "unique_colors": st_rep["analysis"]["unique_colors"], "virtio_gpu_unique_colors": vgpu_uc,
        "virtio_gpu_summary": vgpu_line, "virtio_gpu_dirty_flushes": vgpu_dirty_flushes,
        "virtio_gpu_saved_bytes": vgpu_saved_bytes, "dual_head_parity": parity,
        "sent_ev_key_transitions": sent_ev, "hid_events_delta": parse_hid_event_count(hid_out) - hid_before,
        "proof_verified": verified_line, "quit_method": quit_method, "exit_code": exit_code,
        "rgb_sha256": st_sha, "png": st_png.name, "virtio_gpu_png": "virtio_gpu.png",
        "report": st_json.name, "dual_head_report": both_json.name,
    }
    if expected_keys:
        rec["loopback_http_verified"], rec["loopback_http_token"] = True, LOOPBACK_HTTP_TOKEN
        rec["profiling_cli_results"], rec["profiling_cli_snippets"] = cli_results, cli_snippets
        rec["snippets_sha256"], rec["snippets_bytes"], rec["snippets_b64_chunks"] = snippets_sha256, snippets_bytes, snippets_chunks
        rec["cli_tools_verified"], rec["profiling_8_verified"] = len(expected_keys), True
        if "vmmap" in expected_keys:
            vmmap_blk = _extract_cli_snippet_block(cli_snippets, "vmmap")
            load_addr = m_la.group(1) if (m_la := re.search(r"Load Address:\s*(0x[0-9a-fA-F]+)", vmmap_blk)) else ""
            rec["vmmap_pid1_load_address"] = load_addr
            rec["cssymbolicator_clean"] = (
                ("Failed to create CSSymbolicatorRef" not in vmmap_blk) and bool(load_addr) and (load_addr.lower() != "0x1000")
            )
            if len(expected_keys) >= 25 and not rec["cssymbolicator_clean"]:
                _fail_gate(ctx, f"{slug}_cssym", f"{slug} CSSymbolicatorRef failed or fallback Load Address ({load_addr!r})")
        if "top" in expected_keys:
            top_idle = parse_top_idle_pct(_extract_cli_snippet_block(cli_snippets, "top"))
            rec["top_idle_pct"] = top_idle
            if len(expected_keys) >= 25 and (top_idle is None or top_idle < 75.0):
                _fail_gate(ctx, f"{slug}_top_idle", f"{slug} top CPU idle {top_idle}% < 75.0% threshold")
        if len(expected_keys) >= 14:
            rec["profiling_14_verified"] = True
        if len(expected_keys) >= 20:
            rec["profiling_20_verified"] = True
            clang_blk = _extract_cli_snippet_block(cli_snippets, "clang_macho_git_go")
            rec["devtools_clang_macho_verified"] = all(t in clang_blk for t in ("RXNU_TAHOE_CLANG_MACHO_OK", "minos 26.0", "sdk 26.7"))
        if len(expected_keys) >= 25:
            rec["profiling_25_verified"] = True
            rec["devtools_clangxx_cpp20_verified"] = "RXNU_TAHOE_CXX20_STL_OK" in cli_snippets
            rec["devtools_python312_go123_verified"] = "RXNU_TAHOE_PY312_OK" in cli_snippets
            if not ctx.no_devtools_disk and not (rec["devtools_clangxx_cpp20_verified"] and rec["devtools_python312_go123_verified"]):
                _fail_gate(ctx, f"{slug}_devtools_p56", f"{slug} missing C++20 STL or Python 3 sentinel in snippets")
        if len(expected_keys) >= 35:
            rec["profiling_35_verified"] = True
            go_blk = _extract_cli_snippet_block(cli_snippets, "go_build_macho")
            apfs_blk = _extract_cli_snippet_block(cli_snippets, "hdik_writable_apfs")
            rec["gobuild_verified"] = "RXNU_TAHOE_GOBUILD_OK" in go_blk
            if not ctx.no_devtools_disk:
                rec["gomaxprocs2_preempt_verified"] = "gomaxprocs=2" in go_blk
            rec["cpp20_threads_verified"] = "RXNU_TAHOE_CPP20_THREADS_OK" in _extract_cli_snippet_block(cli_snippets, "clangxx_cpp20_threads")
            rec["sqlite_wal_asyncio_verified"] = "RXNU_TAHOE_PY312_WAL_ASYNCIO_OK" in _extract_cli_snippet_block(cli_snippets, "python312_wal_asyncio")
            rec["writable_apfs_verified"] = "RXNU_TAHOE_WRITABLE_APFS_OK" in apfs_blk
            rec["apfs_mount_df_verified"] = "rx26_apfs_mnt" in apfs_blk
            req_35 = (
                ("sqlite_wal_asyncio_verified", "writable_apfs_verified", "apfs_mount_df_verified")
                if ctx.no_devtools_disk
                else (
                    "devtools_clang_macho_verified", "gobuild_verified", "gomaxprocs2_preempt_verified",
                    "cpp20_threads_verified", "sqlite_wal_asyncio_verified",
                    "writable_apfs_verified", "apfs_mount_df_verified",
                )
            )
            if missing := [k for k in req_35 if not rec.get(k)]:
                _fail_gate(ctx, f"{slug}_p57_workloads", f"{slug} failed required Darwin 25 / Tahoe SDK workload assertions: {missing}")
        if len(expected_keys) >= 42:
            ipv6_tok = str(getattr(_workloads, "LOOPBACK_IPV6_TOKEN", "RXNU_TAHOE_IPV6_HTTP_OK"))
            rec["profiling_42_verified"] = True
            rec["ipv6_loopback_http_token"] = ipv6_tok
            rec["ipv6_loopback_http_verified"] = (ipv6_tok in cli_snippets) or (ipv6_tok in verified_line)
            for ver_key, sentinel in P58_DARWIN25_CLI_SENTINELS:
                rec[ver_key] = sentinel in cli_snippets
            req_42 = ("ipv6_loopback_http_verified", *(k for k, _ in P58_DARWIN25_CLI_SENTINELS))
            if missing_42 := [k for k in req_42 if not rec.get(k)]:
                _fail_gate(ctx, f"{slug}_p58_workloads", f"{slug} failed Phase LVIII Darwin 25 / IPv6 workload assertions: {missing_42}")
        if len(expected_keys) >= 48:
            rec["profiling_48_verified"] = True
            for cli_key, (ver_key, sentinel) in zip(expected_keys[42:48], P59_DARWIN25_CLI_SENTINELS):
                blk = _extract_cli_snippet_block(cli_snippets, cli_key)
                rec[ver_key] = (sentinel in blk) if f"=== {cli_key} (" in cli_snippets else (sentinel in cli_snippets)
            if missing_48 := [k for k, _ in P59_DARWIN25_CLI_SENTINELS if not rec.get(k)]:
                _fail_gate(ctx, f"{slug}_p59_workloads", f"{slug} failed Phase LIX Darwin 25 48-CLI workload assertions: {missing_48}")
        if len(expected_keys) >= 54:
            rec["profiling_54_verified"] = True
            for cli_key, (ver_key, sentinel) in zip(expected_keys[48:54], P60_DARWIN25_CLI_SENTINELS):
                blk = _extract_cli_snippet_block(cli_snippets, cli_key)
                rec[ver_key] = (sentinel in blk) if f"=== {cli_key} (" in cli_snippets else (sentinel in cli_snippets)
            if missing_54 := [k for k, _ in P60_DARWIN25_CLI_SENTINELS if not rec.get(k)]:
                _fail_gate(ctx, f"{slug}_p60_workloads", f"{slug} failed Phase LX Darwin 25 54-CLI workload assertions: {missing_54}")
        if len(expected_keys) >= 60:
            rec["profiling_60_verified"] = True
            for cli_key, (ver_key, sentinel) in zip(expected_keys[54:60], P61_DARWIN25_CLI_SENTINELS):
                blk = _extract_cli_snippet_block(cli_snippets, cli_key)
                rec[ver_key] = (sentinel in blk) if f"=== {cli_key} (" in cli_snippets else (sentinel in cli_snippets)
            if missing_60 := [k for k, _ in P61_DARWIN25_CLI_SENTINELS if not rec.get(k)]:
                _fail_gate(ctx, f"{slug}_p61_workloads", f"{slug} failed Phase LXI Darwin 25 60-CLI workload assertions: {missing_60}")
    return rec
