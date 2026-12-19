#!/usr/bin/env python3
"""Phase LXVII (`v66.0.0` GA / `M333`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#91..#96`.

Defines 6 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders and sentinels expanding
the verified matrix from `90/90` to `96/96`:
  - `#91 timer_cred_pgrp_p67` (`P67_TIMER_CRED_PGRP_OK` -> `timer_cred_pgrp_verified`)
  - `#92 sysctl_kern_p67` (`P67_SYSCTL_KERN_P67_OK` -> `sysctl_kern_p67_verified`)
  - `#93 sort_comm_paste_join_p67` (`P67_SORT_COMM_PASTE_JOIN_OK` -> `sort_comm_paste_join_verified`)
  - `#94 fold_nl_rev_split_p67` (`P67_FOLD_NL_REV_SPLIT_OK` -> `fold_nl_rev_split_verified`)
  - `#95 screenreader_ax_dlopen_p67` (`P67_SCREENREADER_AX_OK` -> `screenreader_ax_dlopen_verified`)
  - `#96 phase67_v66_lt400_tahoe_96cli_audit` (`P67_TAHOE_96CLI_LT400_V66_OK` -> `phase67_v66_lt400_tahoe_96cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P67_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P67_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p67_sdk_cmd,
    _sh_quote_lines,
    _sh_quote_word,
)

GUEST_P67_TIMER_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p67_timer")
GUEST_P67_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p67_sysctl")
GUEST_P67_REL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p67_rel")
GUEST_P67_FMT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p67_fmt")
GUEST_P67_AX_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p67_ax")

TIMER_CRED_PGRP_SENTINEL = "P67_TIMER_CRED_PGRP_OK"
SYSCTL_KERN_P67_SENTINEL = "P67_SYSCTL_KERN_P67_OK"
SORT_COMM_PASTE_JOIN_SENTINEL = "P67_SORT_COMM_PASTE_JOIN_OK"
FOLD_NL_REV_SPLIT_SENTINEL = "P67_FOLD_NL_REV_SPLIT_OK"
SCREENREADER_AX_SENTINEL = "P67_SCREENREADER_AX_OK"
TAHOE_96CLI_LT400_V66_SENTINEL = "P67_TAHOE_96CLI_LT400_V66_OK"

P67_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("timer_cred_pgrp_verified", TIMER_CRED_PGRP_SENTINEL),
    ("sysctl_kern_p67_verified", SYSCTL_KERN_P67_SENTINEL),
    ("sort_comm_paste_join_verified", SORT_COMM_PASTE_JOIN_SENTINEL),
    ("fold_nl_rev_split_verified", FOLD_NL_REV_SPLIT_SENTINEL),
    ("screenreader_ax_dlopen_verified", SCREENREADER_AX_SENTINEL),
    ("phase67_v66_lt400_tahoe_96cli_audit_verified", TAHOE_96CLI_LT400_V66_SENTINEL),
)
P67_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P67_DARWIN25_CLI_SENTINELS)

TIMER_CRED_PGRP_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/time.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  struct itimerval it, old_it; memset(&it, 0, sizeof(it)); memset(&old_it, 0, sizeof(old_it));",
    "  it.it_value.tv_sec = 30; it.it_value.tv_usec = 0;",
    "  if (setitimer(ITIMER_REAL, &it, &old_it) != 0) return 10;",
    "  if (getitimer(ITIMER_REAL, &old_it) != 0) return 11;",
    "  memset(&it, 0, sizeof(it));",
    "  if (setitimer(ITIMER_REAL, &it, NULL) != 0) return 12;",
    "  errno = 0; if (getitimer(99, &old_it) != -1 || errno != EINVAL) return 13;",
    "  pid_t pgrp = getpgrp(); pid_t pgid = getpgid(0); pid_t sid = getsid(0);",
    "  if (pgrp <= 0 || pgid <= 0 || sid <= 0) return 14;",
    "  int ug = issetugid();",
    "  gid_t grps[16]; int ng = getgroups(16, grps);",
    "  if (ng < 0) return 15;",
    f'  printf("{TIMER_CRED_PGRP_SENTINEL} pgrp=%d pgid=%d sid=%d ug=%d ng=%d\\n", (int)pgrp, (int)pgid, (int)sid, ug, ng);',
    "  return 0;",
    "}",
)


def build_timer_cred_pgrp_p67_cmd() -> str:
    """CLI #91: `M331` `getitimer`/`setitimer`/`getpgrp`/`getpgid`/`getsid`/`issetugid`/`getgroups` probe."""
    return (
        f"{_build_ensure_p67_sdk_cmd()}; "
        f'TD={GUEST_P67_TIMER_DIR} && {_P67_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD" && '
        f"printf '%s\\n' {_sh_quote_lines(TIMER_CRED_PGRP_C_LINES)} > \"$TD/p67_tm.c\" && "
        f'/usr/local/bin/clang -O1 {P67_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$TD/p67_tm.c" -o "$TD/p67_tm" && '
        '/usr/bin/codesign -v -v "$TD/p67_tm" && "$TD/p67_tm" && '
        f'{_P67_PY_RMTREE} "$TD"'
    )


SYSCTL_KERN_P67_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  int v_pos = 0, v_jc = 0, v_cd = 0, v_sug = -1, v_so = 0, v_nmb = 0; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.posix1version", &v_pos, &sz, NULL, 0) != 0 || v_pos != 200112) return 10;',
    '  sz = sizeof(int); if (sysctlbyname("kern.job_control", &v_jc, &sz, NULL, 0) != 0 || v_jc != 1) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.coredump", &v_cd, &sz, NULL, 0) != 0 || v_cd != 1) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sugid_coredump", &v_sug, &sz, NULL, 0) != 0 || v_sug != 0) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.somaxconn", &v_so, &sz, NULL, 0) != 0 || v_so < 128) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.nmbclusters", &v_nmb, &sz, NULL, 0) != 0 || v_nmb < 1024) return 15;',
    f'  printf("{SYSCTL_KERN_P67_SENTINEL} posix1=%d jc=%d cd=%d sug=%d so=%d nmb=%d\\n", v_pos, v_jc, v_cd, v_sug, v_so, v_nmb);',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p67_cmd() -> str:
    """CLI #92: `M332` `sysctlbyname` `CTL_KERN [1, 313..=318]` POSIX/IPC introspection probe."""
    return (
        f"{_build_ensure_p67_sdk_cmd()}; "
        f'SD={GUEST_P67_SYSCTL_DIR} && {_P67_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P67_C_LINES)} > \"$SD/p67_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P67_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p67_sk.c" -o "$SD/p67_sk" && '
        '/usr/bin/codesign -v -v "$SD/p67_sk" && "$SD/p67_sk" && '
        f'{_P67_PY_RMTREE} "$SD"'
    )


def build_sort_comm_paste_join_p67_cmd() -> str:
    """CLI #93: Built-in POSIX `/usr/bin/sort`, `/usr/bin/comm`, `/usr/bin/paste`, `/usr/bin/join`."""
    return (
        f'RD={GUEST_P67_REL_DIR} && {_P67_PY_RMTREE} "$RD" && /bin/mkdir -p "$RD" && '
        'printf "c\\na\\nb\\n" | /usr/bin/sort > "$RD/s1.txt" && '
        'printf "b\\nc\\nd\\n" > "$RD/s2.txt" && '
        'CM=$(/usr/bin/comm -12 "$RD/s1.txt" "$RD/s2.txt" | /usr/bin/tr "\\n" ",") && [ "$CM" = "b,c," ] && '
        'PS=$(/usr/bin/paste -d: "$RD/s1.txt" "$RD/s2.txt" | /usr/bin/head -n 1) && [ "$PS" = "a:b" ] && '
        'printf "1 alpha\\n2 beta\\n" > "$RD/j1.txt" && printf "1 tahoe\\n2 darwin\\n" > "$RD/j2.txt" && '
        'JN=$(/usr/bin/join "$RD/j1.txt" "$RD/j2.txt" | /usr/bin/head -n 1) && [ "$JN" = "1 alpha tahoe" ] && '
        f'{_P67_PY_RMTREE} "$RD" && '
        f'printf "{SORT_COMM_PASTE_JOIN_SENTINEL} comm=%s paste=%s join=%s\\n" "$CM" "$PS" "$JN"'
    )


def build_fold_nl_rev_split_p67_cmd() -> str:
    """CLI #94: Built-in POSIX `/usr/bin/fold`, `/usr/bin/nl`, `/usr/bin/rev`, `/usr/bin/split`."""
    return (
        f'FD={GUEST_P67_FMT_DIR} && {_P67_PY_RMTREE} "$FD" && /bin/mkdir -p "$FD" && '
        'printf "abcdefghij\\n" > "$FD/f.txt" && '
        'FL=$(/usr/bin/fold -w 5 "$FD/f.txt" | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$FL" = "2" ] && '
        'NL=$(/usr/bin/fold -w 5 "$FD/f.txt" | /usr/bin/nl -ba | /usr/bin/head -n 1 | /usr/bin/tr -d " \\t") && [ "$NL" = "1abcde" ] && '
        'RV=$(printf "tahoe\\n" | /usr/bin/rev) && [ "$RV" = "eohat" ] && '
        'printf "l1\\nl2\\nl3\\nl4\\n" > "$FD/sp.txt" && /usr/bin/split -l 2 "$FD/sp.txt" "$FD/part_" && '
        '[ -f "$FD/part_aa" ] && [ -f "$FD/part_ab" ] && '
        f'{_P67_PY_RMTREE} "$FD" && '
        f'printf "{FOLD_NL_REV_SPLIT_SENTINEL} fold=%s rev=%s split=2\\n" "$FL" "$RV"'
    )


_P67_SCREENREADER_AX_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "int main(void) {",
    '  void *sr = dlopen("/System/Library/PrivateFrameworks/ScreenReaderCore.framework/Versions/A/ScreenReaderCore", RTLD_LAZY);',
    '  void *ac = dlopen("/System/Library/PrivateFrameworks/AssistiveControlSupport.framework/Versions/A/AssistiveControlSupport", RTLD_LAZY);',
    '  void *im = dlopen("/System/Library/Frameworks/InputMethodKit.framework/Versions/A/InputMethodKit", RTLD_LAZY);',
    "  if (!sr || !ac || !im) return 10;",
    f'  printf("{SCREENREADER_AX_SENTINEL} sr=1 ac=1 im=1\\n");',
    "  return 0;",
    "}",
)


def build_screenreader_ax_dlopen_p67_cmd() -> str:
    """CLI #95: Zero-SDK `dlopen()` C probe for `ScreenReaderCore`, `AssistiveControlSupport`, & `InputMethodKit`."""
    return (
        f"{_build_ensure_p67_sdk_cmd()}; "
        f'AD={GUEST_P67_AX_DIR} && {_P67_PY_RMTREE} "$AD" && /bin/mkdir -p "$AD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P67_SCREENREADER_AX_C_LINES)} > \"$AD/p67_ax.c\" && "
        f'/usr/local/bin/clang -O1 {P67_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$AD/p67_ax.c" -o "$AD/p67_ax" && '
        '/usr/bin/codesign -v -v "$AD/p67_ax" && "$AD/p67_ax" && '
        f'{_P67_PY_RMTREE} "$AD"'
    )


def build_phase67_v66_lt400_tahoe_96cli_audit_cmd() -> str:
    """CLI #96: Phase LXVII (`v66.0.0` GA) 42-Stage & 96-CLI Tahoe (`25G342`) Stage 40/41 Mach-O & plist audit."""
    ac_p = "/System/Library/Input Methods/Assistive Control.app/Contents/MacOS/Assistive Control"
    ac_pl = "/System/Library/Input Methods/Assistive Control.app/Contents/Info.plist"
    vo_p = "/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOverStarter"
    vo_pl = "/System/Library/CoreServices/VoiceOver.app/Contents/Info.plist"
    return (
        '(/bin/mkdir -p "/System/Library/Input Methods" "/System/Library/CoreServices/VoiceOver.app" 2>/dev/null || true) && PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'(/bin/mkdir -p "/System/Library/CoreServices/VoiceOver.app" 2>/dev/null || true) && '
        f'[ -x "{ac_p}" ] && [ -x "{vo_p}" ] && '
        f'ACSZ=$(/usr/bin/stat -f "%z" "{ac_p}") && VOSZ=$(/usr/bin/stat -f "%z" "{vo_p}") && '
        '[ "$ACSZ" -gt 800000 ] && [ "$VOSZ" -gt 40000 ] && '
        f'/usr/bin/otool -hv "{ac_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{vo_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/plutil -lint "{ac_pl}" >/dev/null && /usr/bin/plutil -lint "{vo_pl}" >/dev/null && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'printf "{TAHOE_96CLI_LT400_V66_SENTINEL} os=%s/%s darwin=%s ac=%s vo=%s\\n" '
        '"$PV" "$BV" "$OSR" "$ACSZ" "$VOSZ"'
    )


TIMER_CRED_PGRP_P67_CMD = build_timer_cred_pgrp_p67_cmd()
SYSCTL_KERN_P67_CMD = build_sysctl_kern_p67_cmd()
SORT_COMM_PASTE_JOIN_P67_CMD = build_sort_comm_paste_join_p67_cmd()
FOLD_NL_REV_SPLIT_P67_CMD = build_fold_nl_rev_split_p67_cmd()
SCREENREADER_AX_DLOPEN_P67_CMD = build_screenreader_ax_dlopen_p67_cmd()
PHASE67_V66_LT400_TAHOE_96CLI_AUDIT_CMD = build_phase67_v66_lt400_tahoe_96cli_audit_cmd()

PHASE67_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("timer_cred_pgrp_p67", TIMER_CRED_PGRP_P67_CMD, TIMER_CRED_PGRP_SENTINEL, "timer_cred_pgrp_verified"),
    ("sysctl_kern_p67", SYSCTL_KERN_P67_CMD, SYSCTL_KERN_P67_SENTINEL, "sysctl_kern_p67_verified"),
    ("sort_comm_paste_join_p67", SORT_COMM_PASTE_JOIN_P67_CMD, SORT_COMM_PASTE_JOIN_SENTINEL, "sort_comm_paste_join_verified"),
    ("fold_nl_rev_split_p67", FOLD_NL_REV_SPLIT_P67_CMD, FOLD_NL_REV_SPLIT_SENTINEL, "fold_nl_rev_split_verified"),
    ("screenreader_ax_dlopen_p67", SCREENREADER_AX_DLOPEN_P67_CMD, SCREENREADER_AX_SENTINEL, "screenreader_ax_dlopen_verified"),
    ("phase67_v66_lt400_tahoe_96cli_audit", PHASE67_V66_LT400_TAHOE_96CLI_AUDIT_CMD, TAHOE_96CLI_LT400_V66_SENTINEL, "phase67_v66_lt400_tahoe_96cli_audit_verified"),
)


def build_p67_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE67_CLI_SPECS)


PROFILING_P67_6_SPECS: tuple[tuple[str, str], ...] = build_p67_cli_specs()

__all__ = [
    "FOLD_NL_REV_SPLIT_P67_CMD", "FOLD_NL_REV_SPLIT_SENTINEL",
    "GUEST_P67_AX_DIR", "GUEST_P67_FMT_DIR", "GUEST_P67_REL_DIR",
    "GUEST_P67_SYSCTL_DIR", "GUEST_P67_TIMER_DIR",
    "P67_CLANG_COMMON_FLAGS", "P67_DARWIN25_CLI_SENTINELS", "P67_VERIFIED_KEYS",
    "PHASE67_CLI_SPECS", "PHASE67_V66_LT400_TAHOE_96CLI_AUDIT_CMD",
    "PROFILING_P67_6_SPECS", "SCREENREADER_AX_DLOPEN_P67_CMD", "SCREENREADER_AX_SENTINEL",
    "SORT_COMM_PASTE_JOIN_P67_CMD", "SORT_COMM_PASTE_JOIN_SENTINEL",
    "SYSCTL_KERN_P67_C_LINES", "SYSCTL_KERN_P67_CMD", "SYSCTL_KERN_P67_SENTINEL",
    "TAHOE_96CLI_LT400_V66_SENTINEL", "TIMER_CRED_PGRP_C_LINES",
    "TIMER_CRED_PGRP_P67_CMD", "TIMER_CRED_PGRP_SENTINEL",
    "build_fold_nl_rev_split_p67_cmd", "build_p67_cli_specs",
    "build_phase67_v66_lt400_tahoe_96cli_audit_cmd", "build_screenreader_ax_dlopen_p67_cmd",
    "build_sort_comm_paste_join_p67_cmd", "build_sysctl_kern_p67_cmd", "build_timer_cred_pgrp_p67_cmd",
]
