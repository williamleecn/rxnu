#!/usr/bin/env python3
"""Terminal.app Base64 Readout & Proof Parsing Helpers (`Phase LXV` / `M325`).

Extracted from `macos26_gui_terminal.py` for `< 400`-line modularity.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import base64, hashlib, re  # noqa: E401,E402
from pathlib import Path  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import macos26_gui_workloads as _workloads  # noqa: E402
from macos26_harness_core import PipelineContext, _fail_gate, parse_tag_int  # noqa: E402
from macos26_gui_workloads import (  # noqa: E402
    DD_OD_AWK_B64_PROG, EXPECTED_PROOF_PREFIX, EXPECTED_ZSH_MAJOR_MINOR,
    LOOPBACK_HTTP_TOKEN, TAHOE_PROOF_TOKEN, resolve_cli_specs, sh_quote_word,
)

B64_CHUNK_BYTES = 1536
B64_MAX_SNIPPET_CHUNKS = 240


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
    """Host-ACK'd `1536`-byte Base64 chunked + `/sbin/sha256 -q` verified UART readout."""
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


__all__ = [
    "B64_CHUNK_BYTES",
    "B64_MAX_SNIPPET_CHUNKS",
    "_extract_cli_snippet_block",
    "_parse_terminal_proof",
    "parse_vgpu_summary_counters",
    "read_guest_file_lossless_b64",
]
