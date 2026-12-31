#!/usr/bin/env python3
"""RXNU desktop boot-time CPU profiler.

Cold-boots the macOS 26.7.3 desktop VM (or attaches to the running one with
--attach) and prints a timeline of:
  * host QEMU CPU% (exact delta of cumulative CPU time / wall time),
  * guest on-CPU processes (sampled from kern.rxnu_sched_dump Running/Runnable threads),
  * desktop milestones (SSH ready, Menubar+Dock+Finder onscreen),
until host CPU stays below --settle-pct for --settle-n consecutive samples.

At the end it prints a per-process CPU-seconds ranking for the whole window,
which answers "who burned the CPU during boot and for how long".

Usage:
  python3 scripts/desktop_bootprof.py [--gui] [--attach] [--interval 3]
         [--max-secs 180] [--top 6] [--settle-pct 25] [--settle-n 3] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import desktop_dev as dd  # noqa: E402


def parse_cpu_time(s: str) -> float:
    """Parses ps TIME (`M:SS.cc`, `H:MM:SS` or `D-HH:MM:SS`) into seconds."""
    s = s.strip()
    days = 0
    if "-" in s:
        d, s = s.split("-", 1)
        days = int(d)
    parts = [float(p) for p in s.split(":")]
    total = 0.0
    for p in parts:
        total = total * 60 + p
    return days * 86400 + total


def host_cpu_seconds(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True)
    return parse_cpu_time(out)


SAMPLER_NOISE = {"sysctl", "sshd-session", "sshd-auth", "awk", "zsh", "sh", "sleep", "ps", "bash"}
ONCPU_CMD = (
    "for i in 1 2 3 4 5 6; do sysctl -n kern.rxnu_sched_dump | "
    "awk -F'\\t' '$6 ~ /^(Running|Runnable)/ {print $5}'; sleep 0.4; done"
)


def guest_oncpu_samples() -> tuple[dict[str, int], int]:
    """Samples the kernel scheduler table 6x (~0.4s apart) and counts on-CPU/runnable threads per process.

    Guest `ps` TIME is not real CPU accounting on RXNU, so this sampler is the reliable way to
    see which processes are actually burning vCPUs.
    """
    try:
        r = dd.ssh_run(ONCPU_CMD, timeout=15)
    except Exception:
        return {}, 0
    counts: dict[str, int] = {}
    for line in r.stdout.splitlines():
        name = line.strip().rsplit("/", 1)[-1]
        if name and name not in SAMPLER_NOISE:
            counts[name] = counts.get(name, 0) + 1
    return counts, 6


def desktop_ready() -> bool:
    try:
        r = dd.ssh_run("/usr/local/bin/rxnu-diag 2>/dev/null", timeout=15)
    except Exception:
        return False
    out = r.stdout
    return "title='Menubar'" in out and "owner='Dock'" in out and "owner='Finder'" in out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gui", action="store_true", help="Boot with Cocoa display (default headless)")
    ap.add_argument("--attach", action="store_true", help="Profile the already-running VM (no reboot)")
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--max-secs", type=float, default=180.0)
    ap.add_argument("--top", type=int, default=6)
    ap.add_argument("--settle-pct", type=float, default=25.0)
    ap.add_argument("--settle-n", type=int, default=3)
    ap.add_argument("--json", type=Path, default=None, help="Write raw timeline JSON here")
    args = ap.parse_args()

    t0 = time.monotonic()
    if not args.attach:
        ns = argparse.Namespace(gui=args.gui, mem=6144, keep_overlay=False, restart=True,
                                wait_ready=False, timeout=120.0, strict=False, boot_args=None)
        if dd.cmd_boot(ns) != 0:
            return 1
    qpid = dd.qemu_pid()
    if qpid is None:
        print("QEMU not running", file=sys.stderr)
        return 1

    def ts() -> str:
        return f"T+{time.monotonic() - t0:6.1f}s"

    t_ssh = t_gui = None
    prev_host = host_cpu_seconds(qpid)
    prev_wall = time.monotonic()
    totals: dict[str, float] = {}
    timeline: list[dict] = []
    settled = 0

    while time.monotonic() - t0 < args.max_secs:
        time.sleep(args.interval)
        now = time.monotonic()
        cur_host = host_cpu_seconds(qpid)
        host_pct = 100.0 * (cur_host - prev_host) / max(now - prev_wall, 1e-3)
        prev_host, prev_wall = cur_host, now

        counts, nsamp = guest_oncpu_samples()
        guest_up = nsamp > 0
        if guest_up and t_ssh is None:
            t_ssh = now - t0
            print(f"[{ts()}] *** SSH ready ***")
        tops = sorted(((c / nsamp, n) for n, c in counts.items()), reverse=True) if guest_up else []
        for avg, n in tops:
            totals[n] = totals.get(n, 0.0) + avg
        if guest_up and t_gui is None and desktop_ready():
            t_gui = time.monotonic() - t0
            print(f"[{ts()}] *** Desktop ready (Menubar + Dock + Finder) ***")
        top_s = "  ".join(f"{n}={avg:.2f}" for avg, n in tops[: args.top])
        print(f"[{ts()}] host={host_pct:6.1f}%  oncpu: {top_s}", flush=True)
        timeline.append({"t": round(now - t0, 2), "host_pct": round(host_pct, 1),
                         "oncpu": [{"name": n, "avg_threads": round(a, 2)} for a, n in tops[:12]]})

        if t_gui is not None and host_pct < args.settle_pct:
            settled += 1
            if settled >= args.settle_n:
                break
        else:
            settled = 0

    t_end = time.monotonic() - t0
    print("\n=== Summary ===")
    print(f"SSH ready     : {t_ssh:.1f}s" if t_ssh else "SSH ready     : n/a")
    print(f"Desktop ready : {t_gui:.1f}s" if t_gui else "Desktop ready : n/a")
    hi = [e for e in timeline if e["host_pct"] >= args.settle_pct]
    print(f"Host CPU >= {args.settle_pct:.0f}% until : T+{hi[-1]['t']:.1f}s" if hi else "Host CPU never high")
    print(f"Window        : {t_end:.1f}s")
    print("Top guest on-CPU processes over the window (sum of avg running threads per sample):")
    for name, sec in sorted(totals.items(), key=lambda kv: -kv[1])[:15]:
        print(f"  {sec:7.2f}  {name}")
    if args.json:
        args.json.write_text(json.dumps({"ssh": t_ssh, "gui": t_gui, "timeline": timeline,
                                         "totals": totals}, indent=1))
        print(f"JSON -> {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
