#!/usr/bin/env python3
"""RXNU macOS 26.7.3 Boot-to-Desktop Program, File & dyld_shared_cache Audit CLI.

Captures kernel-recorded boot audit datasets (`kern.rxnu_boot_audit_*` armed from PID 1
via `rxnu_boot_audit=1`) and performs dedicated `dyld_shared_cache` analysis by mapping
4 KiB faulted/read page bitmaps back through `dyld_shared_cache_x86_64h.map` to exact
embedded dylibs and subcaches.

Usage:
  # Cold boot, exercise desktop + all apps + dev tools, dump & analyze:
  python3 scripts/desktop_audit.py capture --out /Volumes/DATA1/rxnu_desktop_26/audit_out --exercise-all

  # Dump & analyze from an already-running VM booted with --boot-audit:
  python3 scripts/desktop_audit.py capture --attach --out /Volumes/DATA1/rxnu_desktop_26/audit_out

  # Re-run offline analysis & report generation on an existing capture dir:
  python3 scripts/desktop_audit.py analyze --dir /Volumes/DATA1/rxnu_desktop_26/audit_out
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import shlex
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import desktop_dev as dd  # noqa: E402

DEFAULT_DSC_MAP = Path(
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.map"
)

GUEST_SYSCTL_SCRIPT = r"""
import ctypes, sys
libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
name = sys.argv[1].encode()
sz = ctypes.c_size_t(0)
if libc.sysctlbyname(name, None, ctypes.byref(sz), None, 0) != 0:
    sys.exit(1)
buf = ctypes.create_string_buffer(sz.value + 64)
if libc.sysctlbyname(name, buf, ctypes.byref(sz), None, 0) != 0:
    sys.exit(2)
sys.stdout.buffer.write(buf.raw[:sz.value].rstrip(b'\x00'))
"""


def fetch_guest_sysctl(name: str, timeout: int = 30) -> str:
    """Reads an arbitrarily large string sysctl from the guest without 64 KiB truncation."""
    cmd = f"/usr/local/bin/python3 -c {shlex.quote(GUEST_SYSCTL_SCRIPT)} {shlex.quote(name)}"
    r = dd.ssh_run(cmd, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"sysctlbyname({name}) failed rc={r.returncode}: {r.stderr.strip()}")
    return r.stdout


def run_exercise_workload() -> None:
    """Exercises desktop shell, Control Center, System Settings, App Store, all installed apps, and dev CLIs."""
    print("[audit] Waiting 5s for post-login desktop daemons to settle...")
    time.sleep(5.0)

    # 1. Control Center popover
    print("[audit] Exercising Control Center...")
    dd.do_click(1105, 14)
    time.sleep(2.0)
    dd.do_click(900, 300)
    time.sleep(1.0)

    # 2. Dock Apps launcher
    print("[audit] Exercising Dock Apps launcher...")
    dd.do_click(368, 758)
    time.sleep(3.0)
    dd.cmd_key(argparse.Namespace(qcode="esc", mods=""))
    time.sleep(1.0)

    # 3. System Settings + several sidebar panes
    print("[audit] Exercising System Settings & panes...")
    dd.ssh_run('launchctl asuser 501 /usr/bin/open "/System/Applications/System Settings.app"', timeout=20)
    time.sleep(4.5)
    # Click several sidebar items (General, Accessibility, Appearance, Menu Bar, Desktop & Dock, Displays, Wallpaper)
    for y in (368, 412, 444, 476, 508, 540, 604):
        dd.do_click(375, y)
        time.sleep(1.2)
    dd.ssh_run("pkill -x 'System Settings' 2>/dev/null || true", timeout=10)
    time.sleep(0.8)

    # 4. App Store (load storefront + click Continue/Retry if needed)
    print("[audit] Exercising App Store...")
    dd.ssh_run('launchctl asuser 501 /usr/bin/open "/System/Applications/App Store.app"', timeout=20)
    time.sleep(8.0)
    # Click Retry spot just in case transient cold-boot connect error occurred, then Continue
    dd.do_click(752, 435)
    time.sleep(4.0)
    dd.do_click(795, 624)
    time.sleep(4.0)
    dd.ssh_run("pkill -x 'App Store' 2>/dev/null || true", timeout=10)
    time.sleep(0.8)

    # 5. Finder menus + new window
    print("[audit] Exercising Finder window & menus...")
    dd.do_click(900, 300)
    time.sleep(0.8)
    dd.do_click(118, 12)  # File
    time.sleep(0.8)
    dd.do_click(168, 12)  # Edit
    time.sleep(0.8)
    dd.do_click(900, 300)
    time.sleep(0.5)

    # 6. All installed System Applications & Utilities
    gui_apps = [
        ("/System/Applications/TextEdit.app", "TextEdit", 2.5),
        ("/System/Applications/Calculator.app", "Calculator", 2.5),
        ("/System/Applications/Preview.app", "Preview", 2.5),
        ("/System/Applications/Clock.app", "Clock", 2.5),
        ("/System/Applications/Stickies.app", "Stickies", 2.0),
        ("/System/Applications/Font Book.app", "Font Book", 3.0),
        ("/System/Applications/Utilities/Terminal.app", "Terminal", 3.0),
        ("/System/Applications/Utilities/Activity Monitor.app", "Activity Monitor", 3.5),
        ("/System/Applications/Utilities/Disk Utility.app", "Disk Utility", 3.5),
        ("/System/Applications/Utilities/Console.app", "Console", 3.0),
        ("/System/Applications/Utilities/System Information.app", "System Information", 3.0),
        ("/System/Applications/Safari.app", "Safari", 4.5),
    ]
    for app_path, proc_name, wait_s in gui_apps:
        print(f"[audit] Launching {proc_name}...")
        dd.ssh_run(f'launchctl asuser 501 /usr/bin/open "{app_path}"', timeout=20)
        time.sleep(wait_s)
        # Keep memory headroom clean while preserving all audit records in kernel
        dd.ssh_run(f'pkill -x "{proc_name}" 2>/dev/null || true', timeout=10)
        time.sleep(0.5)

    # 7. Core UNIX, system diagnostic & developer toolchain CLIs
    print("[audit] Exercising core UNIX, debug & dev CLIs...")
    cli_script = r"""
set +e
/bin/ls -la / /System/Applications /usr/local/bin >/dev/null 2>&1
/bin/ps aux >/dev/null 2>&1
/usr/bin/top -l 1 >/dev/null 2>&1
/usr/bin/vm_stat >/dev/null 2>&1
/usr/bin/sw_vers >/dev/null 2>&1
/usr/bin/uname -a >/dev/null 2>&1
/usr/sbin/sysctl -a >/dev/null 2>&1
/usr/sbin/scutil --dns >/dev/null 2>&1
/sbin/ifconfig >/dev/null 2>&1
/usr/sbin/netstat -rn >/dev/null 2>&1
/usr/bin/lsof -n -p $$ >/dev/null 2>&1
/usr/bin/sqlite3 :memory: "select sqlite_version();" >/dev/null 2>&1
/usr/bin/plutil -lint /System/Library/CoreServices/SystemVersion.plist >/dev/null 2>&1
/usr/bin/defaults read NSGlobalDomain >/dev/null 2>&1
/usr/bin/curl -skI --max-time 5 https://bag.itunes.apple.com/bag.xml >/dev/null 2>&1
/usr/bin/otool -L /bin/ls >/dev/null 2>&1
/usr/bin/nm -g /usr/lib/libSystem.B.dylib >/dev/null 2>&1
/usr/bin/codesign -dv /bin/ls >/dev/null 2>&1
/usr/bin/tar --version >/dev/null 2>&1
/usr/bin/gzip --version >/dev/null 2>&1
/usr/bin/unzip -v >/dev/null 2>&1
/usr/bin/ssh -V >/dev/null 2>&1
/usr/bin/awk 'BEGIN{print 1}' >/dev/null 2>&1
/usr/bin/sed 's/a/b/' <<< a >/dev/null 2>&1
/usr/bin/grep -q a <<< a >/dev/null 2>&1
/usr/bin/find /System/Library/LaunchDaemons -maxdepth 1 >/dev/null 2>&1
/bin/bash -c 'echo ok' >/dev/null 2>&1
/bin/zsh -c 'echo ok' >/dev/null 2>&1
/usr/local/bin/rxnu-diag >/dev/null 2>&1
/usr/local/bin/rxnu-bt $(pgrep -x Finder | head -n 1) >/dev/null 2>&1
/usr/local/bin/git --version >/dev/null 2>&1
/usr/local/bin/python3 -c 'import ssl, sqlite3, json, ctypes, urllib.request' >/dev/null 2>&1
/usr/local/bin/go version >/dev/null 2>&1
/usr/local/bin/clang --version >/dev/null 2>&1
/usr/local/bin/frida-ps >/dev/null 2>&1
"""
    dd.ssh_run(cli_script, timeout=90)
    print("[audit] Workload exercise complete.")


def parse_dsc_map_file(map_path: Path) -> list[dict[str, Any]]:
    """Parses Apple `dyld_shared_cache_x86_64h.map` into dylib segment records."""
    dylibs: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    seg_re = re.compile(r"^\s+(\S+)\s+0x([0-9a-fA-F]+)\s+->\s+0x([0-9a-fA-F]+)")
    with map_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("/"):
                cur = {"path": line.strip(), "segments": []}
                dylibs.append(cur)
            elif cur is not None:
                m = seg_re.match(line)
                if m:
                    name, s_hex, e_hex = m.group(1), m.group(2), m.group(3)
                    cur["segments"].append(
                        {"name": name, "va_start": int(s_hex, 16), "va_end": int(e_hex, 16)}
                    )
    return dylibs


def parse_kernel_audit_dir(audit_dir: Path) -> dict[str, Any]:
    """Parses raw kernel audit TSV dumps from `audit_dir`."""
    exec_unique = []
    exec_log = []
    for line in (audit_dir / "execs.tsv").read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if p[0] == "U" and len(p) >= 7:
            exec_unique.append({
                "first_ts_us": int(p[1]),
                "count": int(p[2]),
                "first_pid": int(p[3]),
                "first_ppid": int(p[4]),
                "raw_path": p[5],
                "resolved_path": p[6],
            })
        elif p[0] == "E" and len(p) >= 6:
            exec_log.append({
                "ts_us": int(p[1]),
                "pid": int(p[2]),
                "ppid": int(p[3]),
                "raw_path": p[4],
                "resolved_path": p[5],
            })

    files = []
    for line in (audit_dir / "files.tsv").read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if len(p) >= 6:
            files.append({
                "vol": p[0],
                "flags": p[1],
                "size": int(p[2]),
                "hits": int(p[3]),
                "first_ts_us": int(p[4]),
                "path": p[5],
            })

    dsc_files = []
    dsc_segments = []
    for line in (audit_dir / "dsc_map.tsv").read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if p[0] == "F" and len(p) >= 8:
            dsc_files.append({
                "idx": int(p[1]),
                "file_len": int(p[2]),
                "num_pages": int(p[3]),
                "fault_pages": int(p[4]),
                "read_pages": int(p[5]),
                "union_pages": int(p[6]),
                "path": p[7],
            })
        elif p[0] == "S" and len(p) >= 12:
            dsc_segments.append({
                "idx": int(p[1]),
                "unslid_va": int(p[2], 16),
                "slid_va": int(p[3], 16),
                "region_slide": int(p[4], 16),
                "size": int(p[5], 16),
                "file_off": int(p[6], 16),
                "init_prot": int(p[7]),
                "max_prot": int(p[8]),
                "is_slid": bool(int(p[9])),
                "used_pages": int(p[10]),
                "total_pages": int(p[11]),
            })

    dsc_ranges: dict[int, dict[str, list[tuple[int, int]]]] = defaultdict(
        lambda: {"fault": [], "read": []}
    )
    for line in (audit_dir / "dsc_ranges.tsv").read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if len(p) >= 6:
            idx = int(p[0])
            kind = p[1]
            start_p = int(p[2])
            cnt = int(p[3])
            if kind in ("fault", "read"):
                dsc_ranges[idx][kind].append((start_p, start_p + cnt))

    return {
        "exec_unique": exec_unique,
        "exec_log": exec_log,
        "files": files,
        "dsc_files": dsc_files,
        "dsc_segments": dsc_segments,
        "dsc_ranges": dsc_ranges,
    }


def count_overlap_pages(intervals: list[tuple[int, int]], start_p: int, end_p: int) -> int:
    """Counts pages in [start_p, end_p) covered by sorted non-overlapping [a, b) intervals."""
    if not intervals or end_p <= start_p:
        return 0
    pos = bisect.bisect_left(intervals, (start_p, 0))
    if pos > 0 and intervals[pos - 1][1] > start_p:
        pos -= 1
    total = 0
    n = len(intervals)
    while pos < n:
        a, b = intervals[pos]
        if a >= end_p:
            break
        lo = max(a, start_p)
        hi = min(b, end_p)
        if hi > lo:
            total += hi - lo
        pos += 1
    return total


def has_page(intervals: list[tuple[int, int]], page: int) -> bool:
    return count_overlap_pages(intervals, page, page + 1) > 0


def analyze_dsc(parsed: dict[str, Any], map_path: Path) -> dict[str, Any]:
    """Maps kernel 4 KiB DSC fault bitmaps back to individual dylibs via `.map`."""
    dsc_files = parsed["dsc_files"]
    dsc_segments = parsed["dsc_segments"]
    dsc_ranges = parsed["dsc_ranges"]

    # Sort segments by unslid_va for O(log N) lookup
    seg_by_va = sorted(dsc_segments, key=lambda s: s["unslid_va"])
    seg_starts = [s["unslid_va"] for s in seg_by_va]

    def va_to_file_range(va_start: int, va_end: int) -> tuple[int, int, int] | None:
        pos = bisect.bisect_right(seg_starts, va_start) - 1
        if pos < 0:
            return None
        s = seg_by_va[pos]
        if va_start >= s["unslid_va"] and va_start < s["unslid_va"] + s["size"]:
            clamped_end = min(va_end, s["unslid_va"] + s["size"])
            off0 = s["file_off"] + (va_start - s["unslid_va"])
            off1 = s["file_off"] + (clamped_end - s["unslid_va"])
            return s["idx"], off0, off1
        return None

    # Pre-sort intervals
    fault_iv: dict[int, list[tuple[int, int]]] = {}
    read_iv: dict[int, list[tuple[int, int]]] = {}
    for df in dsc_files:
        idx = df["idx"]
        fault_iv[idx] = sorted(dsc_ranges[idx]["fault"])
        read_iv[idx] = sorted(dsc_ranges[idx]["read"])

    dylib_reports = []
    if map_path.is_file() and seg_by_va:
        dylibs = parse_dsc_map_file(map_path)
        for d in dylibs:
            subcaches = set()
            total_pages = 0
            fault_pages = 0
            text_pages = 0
            text_fault = 0
            data_pages = 0
            data_fault = 0
            header_faulted = False
            seg_file_spans = []
            for seg in d["segments"]:
                if seg["name"] == "__LINKEDIT":
                    continue
                mapped = va_to_file_range(seg["va_start"], seg["va_end"])
                if mapped is None:
                    continue
                sc_idx, off0, off1 = mapped
                p0 = off0 // 4096
                p1 = (off1 + 4095) // 4096
                pcnt = max(0, p1 - p0)
                f_cnt = count_overlap_pages(fault_iv.get(sc_idx, []), p0, p1)
                subcaches.add(sc_idx)
                total_pages += pcnt
                fault_pages += f_cnt
                seg_file_spans.append({
                    "seg": seg["name"],
                    "subcache": sc_idx,
                    "off_start": off0,
                    "off_end": off1,
                    "p_start": p0,
                    "p_end": p1,
                    "fault_pages": f_cnt,
                })
                if seg["name"] == "__TEXT":
                    text_pages += pcnt
                    text_fault += f_cnt
                    if has_page(fault_iv.get(sc_idx, []), p0):
                        header_faulted = True
                elif seg["name"].startswith("__DATA"):
                    data_pages += pcnt
                    data_fault += f_cnt

            if fault_pages == 0:
                status = "UNTOUCHED"
            elif header_faulted or data_fault > 0 or text_fault > 32:
                status = "LOADED"
            else:
                status = "ADJACENT_SPILLOVER"

            dylib_reports.append({
                "path": d["path"],
                "status": status,
                "subcaches": sorted(subcaches),
                "total_pages": total_pages,
                "fault_pages": fault_pages,
                "text_pages": text_pages,
                "text_fault": text_fault,
                "data_pages": data_pages,
                "data_fault": data_fault,
                "header_faulted": header_faulted,
                "spans": seg_file_spans,
            })

    # Per-subcache rollups
    subcache_summary = []
    for df in dsc_files:
        idx = df["idx"]
        sc_dylibs = [r for r in dylib_reports if idx in r["subcaches"]]
        loaded = [r for r in sc_dylibs if r["status"] == "LOADED"]
        spill = [r for r in sc_dylibs if r["status"] == "ADJACENT_SPILLOVER"]
        untouched = [r for r in sc_dylibs if r["status"] == "UNTOUCHED"]
        untouched_pages = sum(
            sp["p_end"] - sp["p_start"]
            for r in untouched
            for sp in r["spans"]
            if sp["subcache"] == idx
        )
        subcache_summary.append({
            **df,
            "total_mib": round(df["file_len"] / 1048576, 2),
            "fault_mib": round(df["fault_pages"] * 4096 / 1048576, 2),
            "read_mib": round(df["read_pages"] * 4096 / 1048576, 2),
            "union_mib": round(df["union_pages"] * 4096 / 1048576, 2),
            "used_pct": round(100.0 * df["union_pages"] / max(df["num_pages"], 1), 2),
            "dylibs_total": len(sc_dylibs),
            "dylibs_loaded": len(loaded),
            "dylibs_spillover": len(spill),
            "dylibs_untouched": len(untouched),
            "untouched_dylib_mib": round(untouched_pages * 4096 / 1048576, 2),
        })

    loaded_all = [r for r in dylib_reports if r["status"] == "LOADED"]
    spill_all = [r for r in dylib_reports if r["status"] == "ADJACENT_SPILLOVER"]
    untouched_all = [r for r in dylib_reports if r["status"] == "UNTOUCHED"]

    return {
        "map_path": str(map_path),
        "subcaches": subcache_summary,
        "totals": {
            "total_mib": round(sum(s["total_mib"] for s in subcache_summary), 2),
            "fault_mib": round(sum(s["fault_mib"] for s in subcache_summary), 2),
            "read_mib": round(sum(s["read_mib"] for s in subcache_summary), 2),
            "union_mib": round(sum(s["union_mib"] for s in subcache_summary), 2),
            "dylibs_total": len(dylib_reports),
            "dylibs_loaded": len(loaded_all),
            "dylibs_spillover": len(spill_all),
            "dylibs_untouched": len(untouched_all),
            "loaded_dylib_full_mib": round(sum(r["total_pages"] for r in loaded_all) * 4096 / 1048576, 2),
            "untouched_dylib_mib": round(sum(r["total_pages"] for r in untouched_all) * 4096 / 1048576, 2),
        },
        "dylibs": dylib_reports,
    }


def classify_sys_bucket(path: str) -> str:
    """Groups a System volume path into its major bundle/subsystem bucket."""
    parts = [p for p in path.split("/") if p]
    if len(parts) >= 4 and parts[0] == "System" and parts[1] == "Library":
        cat = parts[2]
        if cat in (
            "PrivateFrameworks", "Frameworks", "CoreServices", "Fonts",
            "OnBoardingBundles", "Video", "Audio", "CoreImage", "Filesystems",
            "PreferencePanes", "Input Methods", "UserNotifications",
            "UserEventPlugins", "Spotlight", "SystemProfiler",
        ):
            return f"/System/Library/{cat}/{parts[3]}"
        if cat == "ExtensionKit" and len(parts) >= 5 and parts[3] == "Extensions":
            return f"/System/Library/ExtensionKit/Extensions/{parts[4]}"
        return f"/System/Library/{cat}"
    if len(parts) >= 3 and parts[0] == "System" and parts[1] == "Applications":
        if parts[2] == "Utilities" and len(parts) >= 4:
            return f"/System/Applications/Utilities/{parts[3]}"
        return f"/System/Applications/{parts[2]}"
    if len(parts) >= 3 and parts[0] == "usr" and parts[1] in ("bin", "sbin", "libexec", "lib", "share"):
        return f"/usr/{parts[1]}/{parts[2]}"
    if len(parts) >= 2 and parts[0] in ("bin", "sbin"):
        return f"/{parts[0]}/{parts[1]}"
    return "/" + "/".join(parts[:3])


def generate_reports(audit_dir: Path, map_path: Path) -> dict[str, Any]:
    parsed = parse_kernel_audit_dir(audit_dir)
    dsc_analysis = analyze_dsc(parsed, map_path)

    by_vol: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in parsed["files"]:
        by_vol[f["vol"]].append(f)

    sys_files = [f for f in parsed["files"] if "sys" in f["vol"] and "dsc" not in f["vol"]]
    sys_buckets: dict[str, dict[str, Any]] = {}
    for f in sys_files:
        b = classify_sys_bucket(f["path"])
        ent = sys_buckets.setdefault(b, {"count": 0, "bytes": 0, "execs": 0})
        ent["count"] += 1
        ent["bytes"] += f["size"]
        if "X" in f["flags"]:
            ent["execs"] += 1

    top_sys_buckets = sorted(
        ({"bucket": k, **v} for k, v in sys_buckets.items()),
        key=lambda x: -x["bytes"],
    )

    report = {
        "unique_execs_count": len(parsed["exec_unique"]),
        "exec_log_count": len(parsed["exec_log"]),
        "unique_files_count": len(parsed["files"]),
        "files_by_vol": {k: len(v) for k, v in sorted(by_vol.items())},
        "sys_touched_bytes": sum(f["size"] for f in sys_files),
        "exec_unique": sorted(parsed["exec_unique"], key=lambda x: x["first_ts_us"]),
        "top_sys_buckets": top_sys_buckets[:100],
        "dsc": {
            "map_path": dsc_analysis["map_path"],
            "totals": dsc_analysis["totals"],
            "subcaches": dsc_analysis["subcaches"],
            "loaded_dylibs": [
                {k: v for k, v in r.items() if k != "spans"}
                for r in dsc_analysis["dylibs"]
                if r["status"] == "LOADED"
            ],
            "spillover_dylibs_count": sum(
                1 for r in dsc_analysis["dylibs"] if r["status"] == "ADJACENT_SPILLOVER"
            ),
            "untouched_dylibs_count": sum(
                1 for r in dsc_analysis["dylibs"] if r["status"] == "UNTOUCHED"
            ),
        },
    }

    (audit_dir / "audit_report.json").write_text(json.dumps(report, indent=2))
    # Save full dylib span map for the slimmer (separate file to keep audit_report.json compact)
    (audit_dir / "dsc_dylib_spans.json").write_text(json.dumps(dsc_analysis["dylibs"]))

    # Render concise Markdown report
    t = dsc_analysis["totals"]
    lines = [
        "# RXNU macOS 26.7.3 Boot-to-Desktop Audit Report",
        "",
        "## 1. Overview",
        f"- **Unique executed programs**: `{len(parsed['exec_unique'])}` (total exec events logged: `{len(parsed['exec_log'])}`)",
        f"- **Unique accessed files/dirs/symlinks**: `{len(parsed['files'])}`",
        f"- **Files by volume**: `{json.dumps(report['files_by_vol'])}`",
        f"- **Touched System-volume non-DSC logical bytes**: `{report['sys_touched_bytes'] / 1048576:.1f} MiB` ({len(sys_files)} paths)",
        "",
        "## 2. `dyld_shared_cache` Dedicated Analysis",
        f"- **Total DSC mapped size**: `{t['total_mib']:.1f} MiB` across `{len(dsc_analysis['subcaches'])}` subcache file(s)",
        f"- **Actually paged-in (`#PF`)**: `{t['fault_mib']:.1f} MiB` | **Direct header/slide reads**: `{t['read_mib']:.1f} MiB` | **Union used**: `{t['union_mib']:.1f} MiB` ({100.0 * t['union_mib'] / max(t['total_mib'], 1e-6):.1f}%)",
        f"- **Embedded dylibs (from `.map`)**: `{t['dylibs_loaded']}` LOADED (`{t['loaded_dylib_full_mib']:.1f} MiB` full size) / `{t['dylibs_spillover']}` adjacent read-ahead / `{t['dylibs_untouched']}` UNTOUCHED (`{t['untouched_dylib_mib']:.1f} MiB` untouched `__TEXT`/`__DATA`)",
        "",
        "| Subcache | File | Total MiB | Fault MiB | Read MiB | Union MiB | Used % | Loaded / Total Dylibs | Untouched Dylib MiB |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in dsc_analysis["subcaches"]:
        base = Path(s["path"]).name
        lines.append(
            f"| `{s['idx']}` | `{base}` | {s['total_mib']:.1f} | {s['fault_mib']:.1f} | "
            f"{s['read_mib']:.1f} | {s['union_mib']:.1f} | {s['used_pct']:.1f}% | "
            f"{s['dylibs_loaded']}/{s['dylibs_total']} | {s['untouched_dylib_mib']:.1f} |"
        )

    lines.extend([
        "",
        "### Top 30 Loaded DSC Dylibs (by faulted KiB)",
        "| Dylib | Subcache | Fault KiB | Total KiB | `__TEXT` Fault KiB | `__DATA*` Fault KiB |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ])
    top_dylibs = sorted(
        (r for r in dsc_analysis["dylibs"] if r["status"] == "LOADED"),
        key=lambda r: -r["fault_pages"],
    )[:30]
    for r in top_dylibs:
        lines.append(
            f"| `{r['path']}` | `{r['subcaches']}` | {r['fault_pages']*4} | {r['total_pages']*4} | "
            f"{r['text_fault']*4} | {r['data_fault']*4} |"
        )

    lines.extend([
        "",
        "## 3. Executed Programs (chronological, first 80)",
        "| First (s) | Count | First PID | Resolved Path |",
        "| ---: | ---: | ---: | :--- |",
    ])
    for e in report["exec_unique"][:80]:
        lines.append(
            f"| {e['first_ts_us']/1e6:.2f} | {e['count']} | {e['first_pid']} | `{e['resolved_path']}` |"
        )
    if len(report["exec_unique"]) > 80:
        lines.append(f"\n*(...and {len(report['exec_unique']) - 80} more in `execs.tsv`)*")

    lines.extend([
        "",
        "## 4. Top 40 Touched System-Volume Buckets (non-DSC)",
        "| Bucket | Touched Paths | Touched MiB | Execs |",
        "| :--- | ---: | ---: | ---: |",
    ])
    for b in top_sys_buckets[:40]:
        lines.append(
            f"| `{b['bucket']}` | {b['count']} | {b['bytes']/1048576:.2f} | {b['execs']} |"
        )

    md_path = audit_dir / "audit_report.md"
    md_path.write_text("\n".join(lines) + "\n")
    print(f"[audit] Report written -> {md_path}")
    print(
        f"[audit] Summary: {len(parsed['exec_unique'])} unique execs, {len(parsed['files'])} unique files "
        f"(sys non-DSC: {len(sys_files)} paths / {report['sys_touched_bytes']/1048576:.1f} MiB), "
        f"DSC union={t['union_mib']:.1f}/{t['total_mib']:.1f} MiB "
        f"({t['dylibs_loaded']}/{t['dylibs_total']} dylibs loaded, {t['untouched_dylib_mib']:.1f} MiB untouched dylibs)"
    )
    return report


def cmd_capture(args: argparse.Namespace) -> int:
    out_dir: Path = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not args.attach:
        ns = argparse.Namespace(
            gui=args.gui,
            headless=not args.gui,
            mem=args.mem,
            smp=args.smp,
            vga="std",
            keep_overlay=False,
            restart=True,
            wait_ready=True,
            timeout=120.0,
            strict=False,
            boot_args="",
            boot_audit=True,
            base_img=args.base_img,
        )
        if dd.cmd_boot(ns) != 0:
            return 1

    if args.exercise_all:
        run_exercise_workload()

    print("[audit] Pulling kernel audit tables via sysctlbyname...")
    dumps = {
        "summary.txt": "kern.rxnu_boot_audit_summary",
        "execs.tsv": "kern.rxnu_boot_audit_execs",
        "files.tsv": "kern.rxnu_boot_audit_files",
        "dsc_map.tsv": "kern.rxnu_boot_audit_dsc_map",
        "dsc_ranges.tsv": "kern.rxnu_boot_audit_dsc_ranges",
    }
    for fname, key in dumps.items():
        txt = fetch_guest_sysctl(key, timeout=45)
        (out_dir / fname).write_text(txt)
        print(f"  saved {fname} ({len(txt):,} bytes)")

    generate_reports(out_dir, args.dsc_map)
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    generate_reports(args.dir.resolve(), args.dsc_map)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="subcmd", required=True)

    pc = sub.add_parser("capture", help="Boot/attach, optionally exercise apps, pull kernel audit & analyze")
    pc.add_argument("--out", type=Path, required=True, help="Output directory for audit dumps & reports")
    pc.add_argument("--attach", action="store_true", help="Attach to already-running VM (no reboot)")
    pc.add_argument("--gui", action="store_true", help="Boot with Cocoa GUI window")
    pc.add_argument("--mem", type=int, default=6144)
    pc.add_argument("--smp", type=int, default=8)
    pc.add_argument("--base-img", type=Path, default=None, help="Override base raw image path")
    pc.add_argument("--exercise-all", action="store_true", help="Launch desktop features, all apps & dev CLIs before dumping")
    pc.add_argument("--dsc-map", type=Path, default=DEFAULT_DSC_MAP, help="Path to dyld_shared_cache_x86_64h.map")
    pc.set_defaults(func=cmd_capture)

    pa = sub.add_parser("analyze", help="Offline analysis of an already-captured audit directory")
    pa.add_argument("--dir", type=Path, required=True, help="Directory containing execs.tsv/files.tsv/dsc_*.tsv")
    pa.add_argument("--dsc-map", type=Path, default=DEFAULT_DSC_MAP, help="Path to dyld_shared_cache_x86_64h.map")
    pa.set_defaults(func=cmd_analyze)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
