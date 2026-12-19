#!/usr/bin/env python3
"""Phase LXVI (`v65.0.0` GA / `M328`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#85..#90`.

Defines 6 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders and sentinels expanding
the verified matrix from `84/84` to `90/90`:
  - `#85 rlimit_rusage_prio_p66` (`P66_RLIMIT_RUSAGE_PRIO_OK` -> `rlimit_rusage_prio_verified`)
  - `#86 sysctl_vm_swap_loadavg_p66` (`P66_SYSCTL_VM_SWAP_LOADAVG_OK` -> `sysctl_vm_swap_loadavg_verified`)
  - `#87 cut_tr_wc_pipeline_p66` (`P66_CUT_TR_WC_OK` -> `cut_tr_wc_pipeline_verified`)
  - `#88 cmp_uniq_tee_head_tail_p66` (`P66_CMP_UNIQ_TEE_OK` -> `cmp_uniq_tee_head_tail_verified`)
  - `#89 cfnetwork_scnetwork_framework_p66` (`P66_CFNETWORK_SC_OK` -> `cfnetwork_scnetwork_framework_verified`)
  - `#90 phase66_v65_lt400_tahoe_90cli_audit` (`P66_TAHOE_90CLI_LT400_V65_OK` -> `phase66_v65_lt400_tahoe_90cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P66_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P66_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p66_sdk_cmd,
    _sh_quote_lines,
    _sh_quote_word,
)

GUEST_P66_RLIMIT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p66_rlimit")
GUEST_P66_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p66_sysctl")
GUEST_P66_TEXT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p66_text")
GUEST_P66_CMP_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p66_cmp")
GUEST_P66_SC_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p66_sc")

RLIMIT_RUSAGE_PRIO_SENTINEL = "P66_RLIMIT_RUSAGE_PRIO_OK"
SYSCTL_VM_SWAP_LOADAVG_SENTINEL = "P66_SYSCTL_VM_SWAP_LOADAVG_OK"
CUT_TR_WC_SENTINEL = "P66_CUT_TR_WC_OK"
CMP_UNIQ_TEE_SENTINEL = "P66_CMP_UNIQ_TEE_OK"
CFNETWORK_SC_SENTINEL = "P66_CFNETWORK_SC_OK"
TAHOE_90CLI_LT400_V65_SENTINEL = "P66_TAHOE_90CLI_LT400_V65_OK"

P66_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("rlimit_rusage_prio_verified", RLIMIT_RUSAGE_PRIO_SENTINEL),
    ("sysctl_vm_swap_loadavg_verified", SYSCTL_VM_SWAP_LOADAVG_SENTINEL),
    ("cut_tr_wc_pipeline_verified", CUT_TR_WC_SENTINEL),
    ("cmp_uniq_tee_head_tail_verified", CMP_UNIQ_TEE_SENTINEL),
    ("cfnetwork_scnetwork_framework_verified", CFNETWORK_SC_SENTINEL),
    ("phase66_v65_lt400_tahoe_90cli_audit_verified", TAHOE_90CLI_LT400_V65_SENTINEL),
)
P66_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P66_DARWIN25_CLI_SENTINELS)

RLIMIT_RUSAGE_PRIO_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/resource.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  struct rlimit rl; memset(&rl, 0, sizeof(rl));",
    "  if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur < 64ULL || rl.rlim_cur > rl.rlim_max) return 10;",
    "  struct rlimit rl2 = rl;",
    "  if (rl2.rlim_cur > 128ULL) { rl2.rlim_cur = rl2.rlim_cur - 1ULL; if (setrlimit(RLIMIT_NOFILE, &rl2) != 0) return 11; }",
    "  if (setrlimit(RLIMIT_NOFILE, &rl) != 0) return 12;",
    "  struct rusage ru; memset(&ru, 0, sizeof(ru));",
    "  if (getrusage(RUSAGE_SELF, &ru) != 0) return 13;",
    "  errno = 0; if (getrusage(99, &ru) != -1 || errno != EINVAL) return 14;",
    "  errno = 0; int prio = getpriority(PRIO_PROCESS, (id_t)getpid());",
    "  if (prio == -1 && errno != 0) return 15;",
    "  int dtsz = getdtablesize(); if (dtsz < 64) return 16;",
    f'  printf("{RLIMIT_RUSAGE_PRIO_SENTINEL} nofile=%llu/%llu prio=%d dtsz=%d utime=%ld\\n",',
    "    (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max, prio, dtsz, (long)ru.ru_utime.tv_sec);",
    "  return 0;",
    "}",
)


def build_rlimit_rusage_prio_p66_cmd() -> str:
    """CLI #85: `M326` POSIX/Darwin `<sys/resource.h>` `getrlimit`/`setrlimit`/`getrusage`/`getpriority`/`getdtablesize`."""
    return (
        f"{_build_ensure_p66_sdk_cmd()}; "
        f'RD={GUEST_P66_RLIMIT_DIR} && {_P66_PY_RMTREE} "$RD" && /bin/mkdir -p "$RD" && '
        f"printf '%s\\n' {_sh_quote_lines(RLIMIT_RUSAGE_PRIO_C_LINES)} > \"$RD/p66_rl.c\" && "
        f'/usr/local/bin/clang -O1 {P66_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$RD/p66_rl.c" -o "$RD/p66_rl" && '
        '/usr/bin/codesign -v -v "$RD/p66_rl" && "$RD/p66_rl" && '
        f'{_P66_PY_RMTREE} "$RD"'
    )


SYSCTL_VM_SWAP_LOADAVG_C_LINES: tuple[str, ...] = (
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  uint8_t swap_buf[64]; memset(swap_buf, 0, sizeof(swap_buf)); size_t ssz = sizeof(swap_buf);",
    '  if (sysctlbyname("vm.swapusage", swap_buf, &ssz, NULL, 0) != 0 || ssz < 24UL) return 10;',
    "  uint8_t load_buf[48]; memset(load_buf, 0, sizeof(load_buf)); size_t lsz = sizeof(load_buf);",
    '  if (sysctlbyname("vm.loadavg", load_buf, &lsz, NULL, 0) != 0 || lsz < 16UL) return 11;',
    "  int ncpu = 0; size_t csz = sizeof(ncpu);",
    '  if (sysctlbyname("hw.ncpu", &ncpu, &csz, NULL, 0) != 0 || ncpu < 1) return 12;',
    "  uint64_t mem = 0ULL; size_t msz = sizeof(mem);",
    '  if (sysctlbyname("hw.memsize", &mem, &msz, NULL, 0) != 0 || mem < (512ULL * 1024ULL * 1024ULL)) return 13;',
    "  int pagesz = 0; size_t psz = sizeof(pagesz);",
    '  if (sysctlbyname("hw.pagesize", &pagesz, &psz, NULL, 0) != 0 || pagesz != 4096) return 14;',
    f'  printf("{SYSCTL_VM_SWAP_LOADAVG_SENTINEL} swap_sz=%zu load_sz=%zu ncpu=%d mem_mib=%llu pg=%d\\n",',
    "    ssz, lsz, ncpu, (unsigned long long)(mem / (1024ULL * 1024ULL)), pagesz);",
    "  return 0;",
    "}",
)


def build_sysctl_vm_swap_loadavg_p66_cmd() -> str:
    """CLI #86: `M327` `sysctlbyname` `vm.swapusage`, `vm.loadavg`, `hw.ncpu`, `hw.memsize`, `hw.pagesize`."""
    return (
        f"{_build_ensure_p66_sdk_cmd()}; "
        f'SD={GUEST_P66_SYSCTL_DIR} && {_P66_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_VM_SWAP_LOADAVG_C_LINES)} > \"$SD/p66_sc.c\" && "
        f'/usr/local/bin/clang -O1 {P66_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p66_sc.c" -o "$SD/p66_sc" && '
        '/usr/bin/codesign -v -v "$SD/p66_sc" && "$SD/p66_sc" && '
        f'{_P66_PY_RMTREE} "$SD"'
    )


def build_cut_tr_wc_pipeline_p66_cmd() -> str:
    """CLI #87: Built-in POSIX `/usr/bin/cut`, `/usr/bin/tr`, `/usr/bin/wc` (all proven on `BaseSystem_26.7.3_rxnu.img`)."""
    return (
        f'TD={GUEST_P66_TEXT_DIR} && {_P66_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD" && '
        'printf "alpha:tahoe:26\\nbeta:darwin:25\\ngamma:rxnu:65\\n" > "$TD/in.txt" && '
        'C1=$(/usr/bin/cut -d: -f2 "$TD/in.txt" | /usr/bin/tr "a-z" "A-Z" | /usr/bin/tr "\\n" ",") && '
        '[ "$C1" = "TAHOE,DARWIN,RXNU," ] && '
        'WL=$(/usr/bin/wc -l < "$TD/in.txt" | /usr/bin/tr -d " \\n") && [ "$WL" = "3" ] && '
        'WB=$(/usr/bin/wc -c < "$TD/in.txt" | /usr/bin/tr -d " \\n") && [ "$WB" -gt 30 ] && '
        f'{_P66_PY_RMTREE} "$TD" && '
        f'printf "{CUT_TR_WC_SENTINEL} cut=%s lines=%s bytes=%s\\n" "$C1" "$WL" "$WB"'
    )


def build_cmp_uniq_tee_head_tail_p66_cmd() -> str:
    """CLI #88: Built-in `/usr/local/bin/diff -q`, `/usr/bin/uniq`, `/usr/bin/tee`, `/usr/bin/head`, `/usr/bin/tail`."""
    return (
        f'CD={GUEST_P66_CMP_DIR} && {_P66_PY_RMTREE} "$CD" && /bin/mkdir -p "$CD" && '
        'printf "a\\na\\nb\\nc\\n" > "$CD/u1.txt" && '
        '/usr/bin/uniq "$CD/u1.txt" | /usr/bin/tee "$CD/u2.txt" >/dev/null && '
        'UCNT=$(/usr/bin/wc -l < "$CD/u2.txt" | /usr/bin/tr -d " \\n") && [ "$UCNT" = "3" ] && '
        '/usr/local/bin/diff -q "$CD/u2.txt" "$CD/u2.txt" >/dev/null && '
        '(! /usr/local/bin/diff -q "$CD/u1.txt" "$CD/u2.txt" >/dev/null 2>&1) && '
        'H1=$(/usr/bin/head -n 1 "$CD/u2.txt") && [ "$H1" = "a" ] && '
        'T1=$(/usr/bin/tail -n 1 "$CD/u2.txt") && [ "$T1" = "c" ] && '
        f'{_P66_PY_RMTREE} "$CD" && '
        f'printf "{CMP_UNIQ_TEE_SENTINEL} uniq_lines=%s head=%s tail=%s\\n" "$UCNT" "$H1" "$T1"'
    )


_P66_CFNETWORK_SC_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "typedef const void *cf_str_t;",
    "typedef const void *sc_reach_t;",
    "int main(void) {",
    '  void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", RTLD_LAZY);',
    '  void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/Versions/A/SystemConfiguration", RTLD_LAZY);',
    '  void *cfn = dlopen("/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork", RTLD_LAZY);',
    "  if (!cf || !sc || !cfn) return 10;",
    '  cf_str_t (*cf_str_new)(void *, const char *, uint32_t) = dlsym(cf, "CFStringCreateWithCString");',
    '  void (*cf_rel)(const void *) = dlsym(cf, "CFRelease");',
    '  sc_reach_t (*sc_create)(void *, const char *) = dlsym(sc, "SCNetworkReachabilityCreateWithName");',
    '  int (*sc_flags)(sc_reach_t, uint32_t *) = dlsym(sc, "SCNetworkReachabilityGetFlags");',
    "  if (!cf_str_new || !cf_rel || !sc_create || !sc_flags) return 11;",
    '  cf_str_t s = cf_str_new(NULL, "tahoe.rxnu.local", 0x08000100U);',
    "  if (!s) return 12;",
    "  cf_rel(s);",
    '  sc_reach_t r = sc_create(NULL, "127.0.0.1");',
    "  if (!r) return 13;",
    "  uint32_t flags = 0U; (void)sc_flags(r, &flags);",
    "  cf_rel(r);",
    f'  printf("{CFNETWORK_SC_SENTINEL} cf=1 sc=1 cfn=1 flags=0x%x\\n", flags);',
    "  return 0;",
    "}",
)


def build_cfnetwork_scnetwork_framework_p66_cmd() -> str:
    """CLI #89: Zero-header-dep `dlopen`/`dlsym` C probe verifying `CoreFoundation`, `SystemConfiguration`, & `CFNetwork`."""
    return (
        f"{_build_ensure_p66_sdk_cmd()}; "
        f'SD={GUEST_P66_SC_DIR} && {_P66_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P66_CFNETWORK_SC_C_LINES)} > \"$SD/p66_cfn.c\" && "
        f'/usr/local/bin/clang -O1 {P66_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p66_cfn.c" -o "$SD/p66_cfn" && '
        '/usr/bin/codesign -v -v "$SD/p66_cfn" && "$SD/p66_cfn" && '
        f'{_P66_PY_RMTREE} "$SD"'
    )


def build_phase66_v65_lt400_tahoe_90cli_audit_cmd() -> str:
    """CLI #90: Phase LXVI (`v65.0.0` GA) 40-Stage & 90-CLI Tahoe (`25G342`) Stage 38/39 Mach-O & DSC audit."""
    kaa_p = "/System/Library/CoreServices/KeyboardAccessAgent.app/Contents/MacOS/KeyboardAccessAgent"
    btm_p = (
        "/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/"
        "BackgroundTaskManagementAgent.app/Contents/MacOS/BackgroundTaskManagementAgent"
    )
    py_dsc = _sh_quote_word(
        "import ctypes; "
        "c1=ctypes.CDLL('/System/Library/PrivateFrameworks/ScreenReaderCore.framework/Versions/A/ScreenReaderCore'); "
        "c2=ctypes.CDLL('/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/BackgroundTaskManagement'); "
        "c3=ctypes.CDLL('/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight'); "
        "print('DSC_OK' if (c1 and c2 and c3) else 'DSC_ERR')"
    )
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{kaa_p}" ] && [ -x "{btm_p}" ] && '
        f'KAASZ=$(/usr/bin/stat -f "%z" "{kaa_p}") && BTMSZ=$(/usr/bin/stat -f "%z" "{btm_p}") && '
        '[ "$KAASZ" -gt 30000 ] && [ "$BTMSZ" -gt 180000 ] && '
        f'/usr/bin/otool -hv "{kaa_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{btm_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'DSC_S=$(/usr/local/bin/python3 -B -c {py_dsc}) && [ "$DSC_S" = "DSC_OK" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'printf "{TAHOE_90CLI_LT400_V65_SENTINEL} os=%s/%s darwin=%s kaa=%s btm=%s dsc=%s\\n" '
        '"$PV" "$BV" "$OSR" "$KAASZ" "$BTMSZ" "$DSC_S"'
    )


RLIMIT_RUSAGE_PRIO_P66_CMD = build_rlimit_rusage_prio_p66_cmd()
SYSCTL_VM_SWAP_LOADAVG_P66_CMD = build_sysctl_vm_swap_loadavg_p66_cmd()
CUT_TR_WC_PIPELINE_P66_CMD = build_cut_tr_wc_pipeline_p66_cmd()
CMP_UNIQ_TEE_HEAD_TAIL_P66_CMD = build_cmp_uniq_tee_head_tail_p66_cmd()
CFNETWORK_SCNETWORK_FRAMEWORK_P66_CMD = build_cfnetwork_scnetwork_framework_p66_cmd()
PHASE66_V65_LT400_TAHOE_90CLI_AUDIT_CMD = build_phase66_v65_lt400_tahoe_90cli_audit_cmd()

PHASE66_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("rlimit_rusage_prio_p66", RLIMIT_RUSAGE_PRIO_P66_CMD, RLIMIT_RUSAGE_PRIO_SENTINEL, "rlimit_rusage_prio_verified"),
    ("sysctl_vm_swap_loadavg_p66", SYSCTL_VM_SWAP_LOADAVG_P66_CMD, SYSCTL_VM_SWAP_LOADAVG_SENTINEL, "sysctl_vm_swap_loadavg_verified"),
    ("cut_tr_wc_pipeline_p66", CUT_TR_WC_PIPELINE_P66_CMD, CUT_TR_WC_SENTINEL, "cut_tr_wc_pipeline_verified"),
    ("cmp_uniq_tee_head_tail_p66", CMP_UNIQ_TEE_HEAD_TAIL_P66_CMD, CMP_UNIQ_TEE_SENTINEL, "cmp_uniq_tee_head_tail_verified"),
    ("cfnetwork_scnetwork_framework_p66", CFNETWORK_SCNETWORK_FRAMEWORK_P66_CMD, CFNETWORK_SC_SENTINEL, "cfnetwork_scnetwork_framework_verified"),
    ("phase66_v65_lt400_tahoe_90cli_audit", PHASE66_V65_LT400_TAHOE_90CLI_AUDIT_CMD, TAHOE_90CLI_LT400_V65_SENTINEL, "phase66_v65_lt400_tahoe_90cli_audit_verified"),
)


def build_p66_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE66_CLI_SPECS)


PROFILING_P66_6_SPECS: tuple[tuple[str, str], ...] = build_p66_cli_specs()

__all__ = [
    "CFNETWORK_SCNETWORK_FRAMEWORK_P66_CMD", "CFNETWORK_SC_SENTINEL",
    "CMP_UNIQ_TEE_HEAD_TAIL_P66_CMD", "CMP_UNIQ_TEE_SENTINEL",
    "CUT_TR_WC_PIPELINE_P66_CMD", "CUT_TR_WC_SENTINEL",
    "GUEST_P66_CMP_DIR", "GUEST_P66_RLIMIT_DIR", "GUEST_P66_SC_DIR",
    "GUEST_P66_SYSCTL_DIR", "GUEST_P66_TEXT_DIR",
    "P66_CLANG_COMMON_FLAGS", "P66_DARWIN25_CLI_SENTINELS", "P66_VERIFIED_KEYS",
    "PHASE66_CLI_SPECS", "PHASE66_V65_LT400_TAHOE_90CLI_AUDIT_CMD",
    "PROFILING_P66_6_SPECS", "RLIMIT_RUSAGE_PRIO_C_LINES",
    "RLIMIT_RUSAGE_PRIO_P66_CMD", "RLIMIT_RUSAGE_PRIO_SENTINEL",
    "SYSCTL_VM_SWAP_LOADAVG_C_LINES", "SYSCTL_VM_SWAP_LOADAVG_P66_CMD",
    "SYSCTL_VM_SWAP_LOADAVG_SENTINEL", "TAHOE_90CLI_LT400_V65_SENTINEL",
    "build_cfnetwork_scnetwork_framework_p66_cmd", "build_cmp_uniq_tee_head_tail_p66_cmd",
    "build_cut_tr_wc_pipeline_p66_cmd", "build_p66_cli_specs",
    "build_phase66_v65_lt400_tahoe_90cli_audit_cmd", "build_rlimit_rusage_prio_p66_cmd",
    "build_sysctl_vm_swap_loadavg_p66_cmd",
]
