#!/usr/bin/env python3
"""Phase LXVIII (`v67.0.0` GA / `M338`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#97..#102`.

Defines 6 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders and sentinels expanding
the verified matrix from `96/96` to the historic **`102/102`** landmark (celebrating Centennial CLI `#100`):
  - `#97 mem_fs_sock_p68` (`P68_MEM_FS_SOCK_OK` -> `mem_fs_sock_p68_verified`)
  - `#98 sysctl_kern_p68` (`P68_SYSCTL_KERN_P68_OK` -> `sysctl_kern_p68_verified`)
  - `#99 expand_unexpand_fmt_pr_p68` (`P68_EXPAND_UNEXPAND_FMT_PR_OK` -> `expand_unexpand_fmt_pr_verified`)
  - `#100 col_colrm_column_lam_rs_p68` (`P68_CENTENNIAL_CLI100_OK` -> `centennial_cli100_verified`)
  - `#101 im_inputmethod_dlopen_p68` (`P68_IM_INPUTMETHOD_OK` -> `im_inputmethod_dlopen_verified`)
  - `#102 phase68_v67_lt400_tahoe_102cli_audit` (`P68_TAHOE_102CLI_LT400_V67_OK` -> `phase68_v67_lt400_tahoe_102cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P68_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P68_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p68_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P68_MFS_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p68_mfs")
GUEST_P68_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p68_sysctl")
GUEST_P68_FMT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p68_fmt")
GUEST_P68_TBL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p68_tbl")
GUEST_P68_IM_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p68_im")

MEM_FS_SOCK_SENTINEL = "P68_MEM_FS_SOCK_OK"
SYSCTL_KERN_P68_SENTINEL = "P68_SYSCTL_KERN_P68_OK"
EXPAND_UNEXPAND_FMT_PR_SENTINEL = "P68_EXPAND_UNEXPAND_FMT_PR_OK"
CENTENNIAL_CLI100_SENTINEL = "P68_CENTENNIAL_CLI100_OK"
IM_INPUTMETHOD_SENTINEL = "P68_IM_INPUTMETHOD_OK"
TAHOE_102CLI_LT400_V67_SENTINEL = "P68_TAHOE_102CLI_LT400_V67_OK"

P68_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("mem_fs_sock_p68_verified", MEM_FS_SOCK_SENTINEL),
    ("sysctl_kern_p68_verified", SYSCTL_KERN_P68_SENTINEL),
    ("expand_unexpand_fmt_pr_verified", EXPAND_UNEXPAND_FMT_PR_SENTINEL),
    ("centennial_cli100_verified", CENTENNIAL_CLI100_SENTINEL),
    ("im_inputmethod_dlopen_verified", IM_INPUTMETHOD_SENTINEL),
    ("phase68_v67_lt400_tahoe_102cli_audit_verified", TAHOE_102CLI_LT400_V67_SENTINEL),
)
P68_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P68_DARWIN25_CLI_SENTINELS)

MEM_FS_SOCK_P68_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/mman.h>",
    "#include <sys/socket.h>",
    "#include <sys/stat.h>",
    "#include <sys/time.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  void *pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);",
    "  if (pg == MAP_FAILED) return 10;",
    "  if (mprotect(pg, 4096, PROT_READ) != 0) return 11;",
    "  if (mprotect(pg, 4096, PROT_READ | PROT_WRITE) != 0) return 12;",
    "  if (madvise(pg, 4096, MADV_NORMAL) != 0) return 13;",
    "  char vec[4] = {0}; if (mincore(pg, 4096, vec) != 0) return 14;",
    "  errno = 0; if (mprotect((void *)((uintptr_t)pg + 1), 4096, PROT_READ) != -1 || errno != EINVAL) return 15;",
    "  (void)munmap(pg, 4096);",
    "  mode_t old_m = umask(0022); mode_t cur_m = umask(old_m); if ((cur_m & 0777) != 0022) return 16;",
    "  struct timeval tv; memset(&tv, 0, sizeof(tv));",
    "  if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec <= 0 || tv.tv_usec < 0 || tv.tv_usec >= 1000000) return 17;",
    f'  const char *tp = "{GUEST_P68_MFS_DIR}/t.dat";',
    "  int fd = open(tp, O_CREAT | O_RDWR | O_TRUNC, 0644); if (fd < 0) return 18;",
    "  if (ftruncate(fd, 128) != 0) return 19;",
    "  errno = 0; if (ftruncate(fd, -1) != -1 || errno != EINVAL) return 20;",
    "  close(fd); if (truncate(tp, 64) != 0) return 21;",
    "  int sv[2] = {-1, -1}; if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 22;",
    '  if (write(sv[0], "p68!", 4) != 4) return 23;',
    '  char rb[5] = {0}; if (read(sv[1], rb, 4) != 4 || strcmp(rb, "p68!") != 0) return 24;',
    "  struct sockaddr sa; socklen_t sl = sizeof(sa); memset(&sa, 0, sizeof(sa));",
    "  if (getpeername(sv[0], &sa, &sl) != 0) return 25;",
    "  close(sv[0]); close(sv[1]);",
    f'  printf("{MEM_FS_SOCK_SENTINEL} umask=%04o sec=%ld sp=%s\\n", (unsigned)(cur_m & 0777), (long)tv.tv_sec, rb);',
    "  return 0;",
    "}",
)


def build_mem_fs_sock_p68_cmd() -> str:
    """CLI #97: `M336` `mprotect`/`madvise`/`mincore`/`umask`/`gettimeofday`/`truncate`/`socketpair` probe."""
    return (
        f"{_build_ensure_p68_sdk_cmd()}; "
        f'MD={GUEST_P68_MFS_DIR} && {_P68_PY_RMTREE} "$MD" && /bin/mkdir -p "$MD" && '
        f"printf '%s\\n' {_sh_quote_lines(MEM_FS_SOCK_P68_C_LINES)} > \"$MD/p68_mfs.c\" && "
        f'/usr/local/bin/clang -O1 {P68_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$MD/p68_mfs.c" -o "$MD/p68_mfs" && '
        '/usr/bin/codesign -v -v "$MD/p68_mfs" && "$MD/p68_mfs" && '
        f'{_P68_PY_RMTREE} "$MD"'
    )


SYSCTL_KERN_P68_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  int vn = 0, nf = 0, mt = 0, cr = 0, pm = 0, tc = -1; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.num_vnodes", &vn, &sz, NULL, 0) != 0 || vn < 4096) return 10;',
    '  sz = sizeof(int); if (sysctlbyname("kern.num_files", &nf, &sz, NULL, 0) != 0 || nf < 256) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.maxthreads", &mt, &sz, NULL, 0) != 0 || mt < 2048) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("kern.console_ring_size", &cr, &sz, NULL, 0) != 0 || cr < 65536) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.tty.ptmx_max", &pm, &sz, NULL, 0) != 0 || pm < 511) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.timer.coalescing_enabled", &tc, &sz, NULL, 0) != 0 || tc != 1) return 15;',
    f'  printf("{SYSCTL_KERN_P68_SENTINEL} vn=%d nf=%d mt=%d cr=%d pm=%d tc=%d\\n", vn, nf, mt, cr, pm, tc);',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p68_cmd() -> str:
    """CLI #98: `M337` `sysctlbyname` `CTL_KERN [1, 319..=324]` runtime/IPC/scheduler introspection probe."""
    return (
        f"{_build_ensure_p68_sdk_cmd()}; "
        f'SD={GUEST_P68_SYSCTL_DIR} && {_P68_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P68_C_LINES)} > \"$SD/p68_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P68_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p68_sk.c" -o "$SD/p68_sk" && '
        '/usr/bin/codesign -v -v "$SD/p68_sk" && "$SD/p68_sk" && '
        f'{_P68_PY_RMTREE} "$SD"'
    )


def build_expand_unexpand_fmt_pr_p68_cmd() -> str:
    """CLI #99: Built-in POSIX `/usr/bin/expand`, `/usr/bin/unexpand`, `/usr/bin/fmt`, `/usr/bin/pr`."""
    return (
        f'FD={GUEST_P68_FMT_DIR} && {_P68_PY_RMTREE} "$FD" && /bin/mkdir -p "$FD" && '
        'EX=$(printf "a\\tb\\n" | /usr/bin/expand -t 4) && [ "$EX" = "a   b" ] && '
        'UX=$(printf "    z\\n" | /usr/bin/unexpand -t 4 | /usr/bin/wc -c | /usr/bin/tr -d " \\n") && [ "$UX" = "3" ] && '
        'FM=$(printf "one two three four\\n" | /usr/bin/fmt -w 8 | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$FM" -ge 2 ] && '
        'printf "l1\\nl2\\n" > "$FD/p.txt" && PR=$(/usr/bin/pr -t -n "$FD/p.txt" | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$PR" = "2" ] && '
        f'{_P68_PY_RMTREE} "$FD" && '
        f'printf "{EXPAND_UNEXPAND_FMT_PR_SENTINEL} ux=%s fm=%s pr=%s\\n" "$UX" "$FM" "$PR"'
    )


def build_col_colrm_column_lam_rs_p68_cmd() -> str:
    """CLI #100 (CENTENNIAL LANDMARK): `/usr/bin/col`, `colrm`, `column`, `lam`, `rs`."""
    return (
        f'TD={GUEST_P68_TBL_DIR} && {_P68_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD" && '
        'CL=$(printf "a_\\bX\\n" | /usr/bin/col -b) && [ "$CL" = "aX" ] && '
        'CR=$(printf "abcdef\\n" | /usr/bin/colrm 2 4) && [ "$CR" = "aef" ] && '
        'printf "k1 v1\\nk2 v2\\n" > "$TD/c.txt" && CM=$(/usr/bin/column -t "$TD/c.txt" | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$CM" = "2" ] && '
        'printf "a\\nb\\n" > "$TD/l1.txt" && printf "1\\n2\\n" > "$TD/l2.txt" && '
        'LM=$(/usr/bin/lam "$TD/l1.txt" -s ":" "$TD/l2.txt" | /usr/bin/head -n 1) && [ "$LM" = "a:1" ] && '
        'RS=$(printf "1 2 3 4\\n" | /usr/bin/rs 2 2 | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$RS" = "2" ] && '
        f'{_P68_PY_RMTREE} "$TD" && '
        f'printf "{CENTENNIAL_CLI100_SENTINEL} cr=%s lm=%s rs=%s\\n" "$CR" "$LM" "$RS"'
    )


_P68_IM_DLOPEN_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "int main(void) {",
    '  void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", RTLD_LAZY);',
    '  void *fn = dlopen("/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", RTLD_LAZY);',
    '  void *im = dlopen("/System/Library/Frameworks/InputMethodKit.framework/Versions/A/InputMethodKit", RTLD_LAZY);',
    "  if (!ak || !fn || !im) return 10;",
    f'  printf("{IM_INPUTMETHOD_SENTINEL} ak=1 fn=1 im=1\\n");',
    "  return 0;",
    "}",
)


def build_im_inputmethod_dlopen_p68_cmd() -> str:
    """CLI #101: Zero-SDK `dlopen()` C probe for `AppKit`, `Foundation`, & `InputMethodKit`."""
    return (
        f"{_build_ensure_p68_sdk_cmd()}; "
        f'ID={GUEST_P68_IM_DIR} && {_P68_PY_RMTREE} "$ID" && /bin/mkdir -p "$ID" && '
        f"printf '%s\\n' {_sh_quote_lines(_P68_IM_DLOPEN_C_LINES)} > \"$ID/p68_im.c\" && "
        f'/usr/local/bin/clang -O1 {P68_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$ID/p68_im.c" -o "$ID/p68_im" && '
        '/usr/bin/codesign -v -v "$ID/p68_im" && "$ID/p68_im" && '
        f'{_P68_PY_RMTREE} "$ID"'
    )


def build_phase68_v67_lt400_tahoe_102cli_audit_cmd() -> str:
    """CLI #102: Phase LXVIII (`v67.0.0` GA) 44-Stage & 102-CLI Tahoe (`25G342`) Stage 42/43 audit."""
    jp_p = "/System/Library/Input Methods/JapaneseIM-RomajiTyping.app/Contents/MacOS/JapaneseIM-RomajiTyping"
    jp_pl = "/System/Library/Input Methods/JapaneseIM-RomajiTyping.app/Contents/Info.plist"
    kr_p = "/System/Library/Input Methods/KoreanIM.app/Contents/MacOS/KoreanIM"
    kr_pl = "/System/Library/Input Methods/KoreanIM.app/Contents/Info.plist"
    return (
        '(/bin/mkdir -p "/System/Library/Input Methods" 2>/dev/null || true) && '
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{jp_p}" ] && [ -x "{kr_p}" ] && '
        f'JPSZ=$(/usr/bin/stat -f "%z" "{jp_p}") && KRSZ=$(/usr/bin/stat -f "%z" "{kr_p}") && '
        '[ "$JPSZ" -gt 30000 ] && [ "$KRSZ" -gt 30000 ] && '
        f'/usr/bin/otool -hv "{jp_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{kr_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/plutil -lint "{jp_pl}" >/dev/null && /usr/bin/plutil -lint "{kr_pl}" >/dev/null && '
        f'[ "$(/usr/bin/basename "{jp_p}")" = "JapaneseIM-RomajiTyping" ] && '
        '[ "$(/usr/bin/dirname /usr/bin/jot)" = "/usr/bin" ] && '
        '(/usr/bin/printenv PATH >/dev/null) && '
        '[ "$(/usr/bin/jot 3 | /usr/bin/wc -l | /usr/bin/tr -d " \\n")" = "3" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{TAHOE_102CLI_LT400_V67_SENTINEL} os=%s/%s darwin=%s jp=%s kr=%s\\n" '
        '"$PV" "$BV" "$OSR" "$JPSZ" "$KRSZ")'
    )


MEM_FS_SOCK_P68_CMD = build_mem_fs_sock_p68_cmd()
SYSCTL_KERN_P68_CMD = build_sysctl_kern_p68_cmd()
EXPAND_UNEXPAND_FMT_PR_P68_CMD = build_expand_unexpand_fmt_pr_p68_cmd()
COL_COLRM_COLUMN_LAM_RS_P68_CMD = build_col_colrm_column_lam_rs_p68_cmd()
IM_INPUTMETHOD_DLOPEN_P68_CMD = build_im_inputmethod_dlopen_p68_cmd()
PHASE68_V67_LT400_TAHOE_102CLI_AUDIT_CMD = build_phase68_v67_lt400_tahoe_102cli_audit_cmd()

PHASE68_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("mem_fs_sock_p68", MEM_FS_SOCK_P68_CMD, MEM_FS_SOCK_SENTINEL, "mem_fs_sock_p68_verified"),
    ("sysctl_kern_p68", SYSCTL_KERN_P68_CMD, SYSCTL_KERN_P68_SENTINEL, "sysctl_kern_p68_verified"),
    ("expand_unexpand_fmt_pr_p68", EXPAND_UNEXPAND_FMT_PR_P68_CMD, EXPAND_UNEXPAND_FMT_PR_SENTINEL, "expand_unexpand_fmt_pr_verified"),
    ("col_colrm_column_lam_rs_p68", COL_COLRM_COLUMN_LAM_RS_P68_CMD, CENTENNIAL_CLI100_SENTINEL, "centennial_cli100_verified"),
    ("im_inputmethod_dlopen_p68", IM_INPUTMETHOD_DLOPEN_P68_CMD, IM_INPUTMETHOD_SENTINEL, "im_inputmethod_dlopen_verified"),
    ("phase68_v67_lt400_tahoe_102cli_audit", PHASE68_V67_LT400_TAHOE_102CLI_AUDIT_CMD, TAHOE_102CLI_LT400_V67_SENTINEL, "phase68_v67_lt400_tahoe_102cli_audit_verified"),
)


def build_p68_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE68_CLI_SPECS)


PROFILING_P68_6_SPECS: tuple[tuple[str, str], ...] = build_p68_cli_specs()

__all__ = [
    "CENTENNIAL_CLI100_SENTINEL", "COL_COLRM_COLUMN_LAM_RS_P68_CMD",
    "EXPAND_UNEXPAND_FMT_PR_P68_CMD", "EXPAND_UNEXPAND_FMT_PR_SENTINEL",
    "GUEST_P68_FMT_DIR", "GUEST_P68_IM_DIR", "GUEST_P68_MFS_DIR",
    "GUEST_P68_SYSCTL_DIR", "GUEST_P68_TBL_DIR",
    "IM_INPUTMETHOD_DLOPEN_P68_CMD", "IM_INPUTMETHOD_SENTINEL",
    "MEM_FS_SOCK_P68_C_LINES", "MEM_FS_SOCK_P68_CMD", "MEM_FS_SOCK_SENTINEL",
    "P68_CLANG_COMMON_FLAGS", "P68_DARWIN25_CLI_SENTINELS", "P68_VERIFIED_KEYS",
    "PHASE68_CLI_SPECS", "PHASE68_V67_LT400_TAHOE_102CLI_AUDIT_CMD",
    "PROFILING_P68_6_SPECS", "SYSCTL_KERN_P68_C_LINES", "SYSCTL_KERN_P68_CMD",
    "SYSCTL_KERN_P68_SENTINEL", "TAHOE_102CLI_LT400_V67_SENTINEL",
    "build_col_colrm_column_lam_rs_p68_cmd", "build_expand_unexpand_fmt_pr_p68_cmd",
    "build_im_inputmethod_dlopen_p68_cmd", "build_mem_fs_sock_p68_cmd",
    "build_p68_cli_specs", "build_phase68_v67_lt400_tahoe_102cli_audit_cmd",
    "build_sysctl_kern_p68_cmd",
]
