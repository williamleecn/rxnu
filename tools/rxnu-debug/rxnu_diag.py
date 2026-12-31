#!/usr/local/bin/python3
"""rxnu-diag: One-command RXNU macOS 26.7.3 desktop & scheduler health report."""

import os
import re
import subprocess
import sys


def run_cmd(cmd, timeout=5):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception as e:
        return f"<err: {e}>"


def main():
    show_all = "--all-windows" in sys.argv
    show_sched = "--sched" in sys.argv

    # 1. System summary
    mem = run_cmd(["sysctl", "-n", "hw.memsize"]).split()[0] if run_cmd(["sysctl", "-n", "hw.memsize"]) else "0"
    ntasks = run_cmd(["sysctl", "-n", "kern.num_tasks"]).split()[0] if run_cmd(["sysctl", "-n", "kern.num_tasks"]) else "?"
    nthr = run_cmd(["sysctl", "-n", "kern.num_threads"]).split()[0] if run_cmd(["sysctl", "-n", "kern.num_threads"]) else "?"
    mem_mb = int(mem) // (1024 * 1024) if mem.isdigit() else 0
    print(f"=== RXNU System Health ===  RAM={mem_mb} MiB  tasks={ntasks}  threads={nthr}")

    # 2. Front app via lsappinfo
    front = run_cmd(["launchctl", "asuser", "501", "/usr/bin/lsappinfo", "front"])
    print(f"Front ASN: {front}")

    # 3. GUI windows & responsiveness via rxnu-gui-probe
    probe_bin = "/usr/local/bin/rxnu-gui-probe"
    if os.path.exists(probe_bin):
        cmd = ["launchctl", "asuser", "501", probe_bin]
        if show_all:
            cmd.append("--all-windows")
        print(run_cmd(cmd, timeout=8))

    # 4. Scheduler dump summary (TSV: PID, TID, WQ_ROLE, RIP, COMM, STATE)
    sched = run_cmd(["sysctl", "-n", "kern.rxnu_sched_dump"])
    lines = sched.splitlines()
    state_counts = {}
    interesting = []
    for ln in lines[1:]:
        parts = ln.split("\t")
        if len(parts) < 6:
            continue
        raw_st = parts[5].strip()
        st = re.split(r"[\(\{]", raw_st, maxsplit=1)[0]
        state_counts[st] = state_counts.get(st, 0) + 1
        if st in ("Running", "Ready", "BlockedPsynch", "BlockedWorkloopSync", "Suspended", "BlockedUlock") or show_sched:
            if show_sched or st not in ("BlockedUlock",):
                interesting.append(f"pid={parts[0]} tid={parts[1]} comm={os.path.basename(parts[4])} {raw_st}")
    print("\n=== Scheduler Summary ===")
    print("  States:", " ".join(f"{k}={v}" for k, v in sorted(state_counts.items())))
    if interesting:
        print("  Notable threads:")
        for ln in interesting[:25]:
            print("   ", ln)

    # 5. Recent exits
    exits = run_cmd(["sysctl", "-n", "kern.rxnu_sched_exit_summary"])
    if exits:
        print("\n=== Recent Process Exits ===")
        for ln in exits.splitlines()[-15:]:
            print(" ", ln)

    # 6. Recent launchd / rxnu_exc log lines
    for log_path in ("/tmp/rxnu_exc.log", "/var/log/launchd.log"):
        if os.path.exists(log_path):
            try:
                with open(log_path, "r", errors="replace") as f:
                    tail = f.readlines()[-12:]
                if tail:
                    print(f"\n=== Tail {log_path} ===")
                    for ln in tail:
                        print(" ", ln.rstrip())
            except Exception:
                pass


if __name__ == "__main__":
    main()
