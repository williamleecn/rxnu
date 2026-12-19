#!/usr/bin/env python3
"""Phase LXIX (`v68.0.0` GA / `M343`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#103..#108`.

Defines 6 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders and sentinels expanding
the verified matrix from `102/102` to **`108/108`**:
  - `#103 fs_link_flock_pipe_p69` (`P69_FS_LINK_FLOCK_PIPE_OK` -> `fs_link_flock_pipe_verified`)
  - `#104 sysctl_kern_p69` (`P69_SYSCTL_KERN_P69_OK` -> `sysctl_kern_p69_verified`)
  - `#105 uuencode_uudecode_vis_unvis_p69` (`P69_UU_VIS_PIPELINE_OK` -> `uuencode_uudecode_vis_unvis_verified`)
  - `#106 csplit_look_getopt_mkfifo_p69` (`P69_CSPLIT_LOOK_MKFIFO_OK` -> `csplit_look_getopt_mkfifo_verified`)
  - `#107 cjk_inputmethod_dlopen_p69` (`P69_CJK_IM_DLOPEN_OK` -> `cjk_inputmethod_dlopen_verified`)
  - `#108 phase69_v68_lt400_tahoe_108cli_audit` (`P69_TAHOE_108CLI_LT400_V68_OK` -> `phase69_v68_lt400_tahoe_108cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P69_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P69_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p69_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P69_FS_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p69_fs")
GUEST_P69_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p69_sysctl")
GUEST_P69_UU_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p69_uu")
GUEST_P69_TXT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p69_txt")
GUEST_P69_IM_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p69_im")

FS_LINK_FLOCK_PIPE_SENTINEL = "P69_FS_LINK_FLOCK_PIPE_OK"
SYSCTL_KERN_P69_SENTINEL = "P69_SYSCTL_KERN_P69_OK"
UU_VIS_PIPELINE_SENTINEL = "P69_UU_VIS_PIPELINE_OK"
CSPLIT_LOOK_MKFIFO_SENTINEL = "P69_CSPLIT_LOOK_MKFIFO_OK"
CJK_IM_DLOPEN_SENTINEL = "P69_CJK_IM_DLOPEN_OK"
TAHOE_108CLI_LT400_V68_SENTINEL = "P69_TAHOE_108CLI_LT400_V68_OK"

P69_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("fs_link_flock_pipe_verified", FS_LINK_FLOCK_PIPE_SENTINEL),
    ("sysctl_kern_p69_verified", SYSCTL_KERN_P69_SENTINEL),
    ("uuencode_uudecode_vis_unvis_verified", UU_VIS_PIPELINE_SENTINEL),
    ("csplit_look_getopt_mkfifo_verified", CSPLIT_LOOK_MKFIFO_SENTINEL),
    ("cjk_inputmethod_dlopen_verified", CJK_IM_DLOPEN_SENTINEL),
    ("phase69_v68_lt400_tahoe_108cli_audit_verified", TAHOE_108CLI_LT400_V68_SENTINEL),
)
P69_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P69_DARWIN25_CLI_SENTINELS)

FS_LINK_FLOCK_PIPE_P69_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/file.h>",
    "#include <sys/stat.h>",
    "#include <unistd.h>",
    "int main(void) {",
    f'  const char *orig = "{GUEST_P69_FS_DIR}/orig.txt";',
    f'  const char *hard = "{GUEST_P69_FS_DIR}/hard.txt";',
    f'  const char *sym = "{GUEST_P69_FS_DIR}/sym.txt";',
    f'  const char *fifo = "{GUEST_P69_FS_DIR}/p69.fifo";',
    "  int fd = open(orig, O_CREAT | O_RDWR | O_TRUNC, 0644); if (fd < 0) return 10;",
    "  int d1 = dup(fd); if (d1 < 0) return 11;",
    "  int d2 = dup2(fd, d1 + 1); if (d2 < 0) return 12;",
    '  if (write(d2, "p69fs", 5) != 5) return 13;',
    "  if (flock(fd, LOCK_EX | LOCK_NB) != 0) return 14;",
    "  if (fsync(fd) != 0) return 15;",
    "  if (flock(fd, LOCK_UN) != 0) return 16;",
    "  close(d2); close(d1); close(fd);",
    "  if (link(orig, hard) != 0) return 17;",
    "  if (symlink(orig, sym) != 0) return 18;",
    "  char rbuf[256]; memset(rbuf, 0, sizeof(rbuf));",
    "  ssize_t rl = readlink(sym, rbuf, sizeof(rbuf) - 1);",
    "  if (rl <= 0 || strcmp(rbuf, orig) != 0) return 19;",
    "  if (unlink(sym) != 0 || unlink(hard) != 0) return 20;",
    "  if (mkfifo(fifo, 0644) != 0) return 21;",
    "  struct stat st; if (stat(fifo, &st) != 0 || !S_ISFIFO(st.st_mode)) return 22;",
    "  if (unlink(fifo) != 0 || unlink(orig) != 0) return 23;",
    f'  printf("{FS_LINK_FLOCK_PIPE_SENTINEL} rl=%ld fifo=1\\n", (long)rl);',
    "  return 0;",
    "}",
)


def build_fs_link_flock_pipe_p69_cmd() -> str:
    """CLI #103: `dup`/`dup2`, `flock`, `fsync`, `symlink`/`readlink`, `link`/`unlink`, `mkfifo` C probe."""
    return (
        f"{_build_ensure_p69_sdk_cmd()}; "
        f'FD={GUEST_P69_FS_DIR} && {_P69_PY_RMTREE} "$FD" && /bin/mkdir -p "$FD" && '
        f"printf '%s\\n' {_sh_quote_lines(FS_LINK_FLOCK_PIPE_P69_C_LINES)} > \"$FD/p69_fs.c\" && "
        f'/usr/local/bin/clang -O1 {P69_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$FD/p69_fs.c" -o "$FD/p69_fs" && '
        '/usr/bin/codesign -v -v "$FD/p69_fs" && "$FD/p69_fs" && '
        f'{_P69_PY_RMTREE} "$FD"'
    )


SYSCTL_KERN_P69_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  int ms = 0, os = 0, pk = 0, mp = 0, sm = 0, ls = -1; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.ipc.maxsockets", &ms, &sz, NULL, 0) != 0 || ms <= 0) return 10;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.numopensockets", &os, &sz, NULL, 0) != 0 || os < 0) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.pipekva", &pk, &sz, NULL, 0) != 0 || pk < 0) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.maxpipekva", &mp, &sz, NULL, 0) != 0 || mp <= 0) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.shmmax_pages", &sm, &sz, NULL, 0) != 0 || sm <= 0) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.logsigexit", &ls, &sz, NULL, 0) != 0 || ls < 0) return 15;',
    f'  printf("{SYSCTL_KERN_P69_SENTINEL} ms=%d os=%d pk=%d mp=%d sm=%d ls=%d\\n", ms, os, pk, mp, sm, ls);',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p69_cmd() -> str:
    """CLI #104: `sysctlbyname` probe for IPC, pipe, SysV SHM, and signal-exit kernel knobs."""
    return (
        f"{_build_ensure_p69_sdk_cmd()}; "
        f'SD={GUEST_P69_SYSCTL_DIR} && {_P69_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P69_C_LINES)} > \"$SD/p69_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P69_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p69_sk.c" -o "$SD/p69_sk" && '
        '/usr/bin/codesign -v -v "$SD/p69_sk" && "$SD/p69_sk" && '
        f'{_P69_PY_RMTREE} "$SD"'
    )


def build_uuencode_uudecode_vis_unvis_p69_cmd() -> str:
    """CLI #105: Built-in `/usr/bin/uuencode`, `/usr/bin/uudecode`, `/usr/bin/vis`, `/usr/bin/unvis` round-trip."""
    return (
        f'UD={GUEST_P69_UU_DIR} && {_P69_PY_RMTREE} "$UD" && /bin/mkdir -p "$UD" && '
        'printf "rxnu-p69-uu\\tline\\n" > "$UD/in.txt" && '
        '/usr/bin/uuencode "$UD/in.txt" out.txt > "$UD/in.uu" && '
        '(cd "$UD" && /usr/bin/uudecode in.uu) && '
        '/usr/local/bin/diff -q >/dev/null "$UD/in.txt" "$UD/out.txt" && '
        'VV=$(printf "a\\tb\\n" | /usr/bin/vis -t) && '
        'UV=$(printf "%s\\n" "$VV" | /usr/bin/unvis) && '
        '[ "$UV" = "$(printf "a\\tb")" ] && '
        f'{_P69_PY_RMTREE} "$UD" && '
        f'printf "{UU_VIS_PIPELINE_SENTINEL} uu=1 vis=1\\n"'
    )


def build_csplit_look_getopt_mkfifo_p69_cmd() -> str:
    """CLI #106: Built-in `/usr/bin/csplit`, `/usr/bin/look`, `/usr/bin/getopt`, `/usr/bin/mkfifo`."""
    return (
        f'TD={GUEST_P69_TXT_DIR} && {_P69_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD" && '
        'printf "a1\\nSPLIT\\nb2\\n" > "$TD/s.txt" && '
        '(cd "$TD" && /usr/bin/csplit -s -f part s.txt /SPLIT/ >/dev/null) && '
        '[ -s "$TD/part00" ] && [ -s "$TD/part01" ] && '
        'printf "alpha\\nbeta\\ngamma\\n" > "$TD/w.txt" && '
        'LK=$(/usr/bin/look bet "$TD/w.txt") && [ "$LK" = "beta" ] && '
        'GO=$(/usr/bin/getopt ab: -a -b ok --) && echo "$GO" | /usr/bin/grep -q "ok" && '
        '/usr/bin/mkfifo "$TD/p.fifo" && [ -p "$TD/p.fifo" ] && '
        f'{_P69_PY_RMTREE} "$TD" && '
        f'printf "{CSPLIT_LOOK_MKFIFO_SENTINEL} lk=%s fifo=1\\n" "$LK"'
    )


_P69_CJK_IM_DLOPEN_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "int main(void) {",
    '  void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", RTLD_LAZY);',
    '  void *fn = dlopen("/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", RTLD_LAZY);',
    '  void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", RTLD_LAZY);',
    '  void *im = dlopen("/System/Library/Frameworks/InputMethodKit.framework/Versions/A/InputMethodKit", RTLD_LAZY);',
    "  if (!cf || !fn || !ak || !im) return 10;",
    f'  printf("{CJK_IM_DLOPEN_SENTINEL} cf=1 fn=1 ak=1 im=1\\n");',
    "  return 0;",
    "}",
)


def build_cjk_inputmethod_dlopen_p69_cmd() -> str:
    """CLI #107: Zero-SDK-header `dlopen()` C probe for `CoreFoundation`, `Foundation`, `AppKit`, `InputMethodKit`."""
    return (
        f"{_build_ensure_p69_sdk_cmd()}; "
        f'ID={GUEST_P69_IM_DIR} && {_P69_PY_RMTREE} "$ID" && /bin/mkdir -p "$ID" && '
        f"printf '%s\\n' {_sh_quote_lines(_P69_CJK_IM_DLOPEN_C_LINES)} > \"$ID/p69_im.c\" && "
        f'/usr/local/bin/clang -O1 {P69_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$ID/p69_im.c" -o "$ID/p69_im" && '
        '/usr/bin/codesign -v -v "$ID/p69_im" && "$ID/p69_im" && '
        f'{_P69_PY_RMTREE} "$ID"'
    )


def build_phase69_v68_lt400_tahoe_108cli_audit_cmd() -> str:
    """CLI #108: Phase LXIX (`v68.0.0` GA) 46-Stage & 108-CLI Tahoe (`25G342`) Stage 44/45 audit."""
    sc_p = "/System/Library/Input Methods/SCIM.app/Contents/MacOS/SCIM"
    sc_pl = "/System/Library/Input Methods/SCIM.app/Contents/Info.plist"
    tc_p = "/System/Library/Input Methods/TCIM.app/Contents/MacOS/TCIM"
    tc_pl = "/System/Library/Input Methods/TCIM.app/Contents/Info.plist"
    return (
        '(/bin/mkdir -p "/System/Library/Input Methods" 2>/dev/null || true) && '
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{sc_p}" ] && [ -x "{tc_p}" ] && '
        f'SCSZ=$(/usr/bin/stat -f "%z" "{sc_p}") && TCSZ=$(/usr/bin/stat -f "%z" "{tc_p}") && '
        '[ "$SCSZ" -gt 30000 ] && [ "$TCSZ" -gt 30000 ] && '
        f'/usr/bin/otool -hv "{sc_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{tc_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/plutil -lint "{sc_pl}" >/dev/null && /usr/bin/plutil -lint "{tc_pl}" >/dev/null && '
        f'[ "$(/usr/bin/basename "{sc_p}")" = "SCIM" ] && '
        f'[ "$(/usr/bin/basename "{tc_p}")" = "TCIM" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{TAHOE_108CLI_LT400_V68_SENTINEL} os=%s/%s darwin=%s scim=%s tcim=%s\\n" '
        '"$PV" "$BV" "$OSR" "$SCSZ" "$TCSZ")'
    )


FS_LINK_FLOCK_PIPE_P69_CMD = build_fs_link_flock_pipe_p69_cmd()
SYSCTL_KERN_P69_CMD = build_sysctl_kern_p69_cmd()
UUENCODE_UUDECODE_VIS_UNVIS_P69_CMD = build_uuencode_uudecode_vis_unvis_p69_cmd()
CSPLIT_LOOK_GETOPT_MKFIFO_P69_CMD = build_csplit_look_getopt_mkfifo_p69_cmd()
CJK_INPUTMETHOD_DLOPEN_P69_CMD = build_cjk_inputmethod_dlopen_p69_cmd()
PHASE69_V68_LT400_TAHOE_108CLI_AUDIT_CMD = build_phase69_v68_lt400_tahoe_108cli_audit_cmd()

PHASE69_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("fs_link_flock_pipe_p69", FS_LINK_FLOCK_PIPE_P69_CMD, FS_LINK_FLOCK_PIPE_SENTINEL, "fs_link_flock_pipe_verified"),
    ("sysctl_kern_p69", SYSCTL_KERN_P69_CMD, SYSCTL_KERN_P69_SENTINEL, "sysctl_kern_p69_verified"),
    ("uuencode_uudecode_vis_unvis_p69", UUENCODE_UUDECODE_VIS_UNVIS_P69_CMD, UU_VIS_PIPELINE_SENTINEL, "uuencode_uudecode_vis_unvis_verified"),
    ("csplit_look_getopt_mkfifo_p69", CSPLIT_LOOK_GETOPT_MKFIFO_P69_CMD, CSPLIT_LOOK_MKFIFO_SENTINEL, "csplit_look_getopt_mkfifo_verified"),
    ("cjk_inputmethod_dlopen_p69", CJK_INPUTMETHOD_DLOPEN_P69_CMD, CJK_IM_DLOPEN_SENTINEL, "cjk_inputmethod_dlopen_verified"),
    ("phase69_v68_lt400_tahoe_108cli_audit", PHASE69_V68_LT400_TAHOE_108CLI_AUDIT_CMD, TAHOE_108CLI_LT400_V68_SENTINEL, "phase69_v68_lt400_tahoe_108cli_audit_verified"),
)


def build_p69_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE69_CLI_SPECS)


PROFILING_P69_6_SPECS: tuple[tuple[str, str], ...] = build_p69_cli_specs()

__all__ = [
    "CJK_IM_DLOPEN_SENTINEL", "CJK_INPUTMETHOD_DLOPEN_P69_CMD",
    "CSPLIT_LOOK_GETOPT_MKFIFO_P69_CMD", "CSPLIT_LOOK_MKFIFO_SENTINEL",
    "FS_LINK_FLOCK_PIPE_P69_C_LINES", "FS_LINK_FLOCK_PIPE_P69_CMD", "FS_LINK_FLOCK_PIPE_SENTINEL",
    "GUEST_P69_FS_DIR", "GUEST_P69_IM_DIR", "GUEST_P69_SYSCTL_DIR", "GUEST_P69_TXT_DIR", "GUEST_P69_UU_DIR",
    "P69_CLANG_COMMON_FLAGS", "P69_DARWIN25_CLI_SENTINELS", "P69_VERIFIED_KEYS",
    "PHASE69_CLI_SPECS", "PHASE69_V68_LT400_TAHOE_108CLI_AUDIT_CMD",
    "PROFILING_P69_6_SPECS", "SYSCTL_KERN_P69_C_LINES", "SYSCTL_KERN_P69_CMD",
    "SYSCTL_KERN_P69_SENTINEL", "TAHOE_108CLI_LT400_V68_SENTINEL",
    "UU_VIS_PIPELINE_SENTINEL", "UUENCODE_UUDECODE_VIS_UNVIS_P69_CMD",
    "build_cjk_inputmethod_dlopen_p69_cmd", "build_csplit_look_getopt_mkfifo_p69_cmd",
    "build_fs_link_flock_pipe_p69_cmd", "build_p69_cli_specs",
    "build_phase69_v68_lt400_tahoe_108cli_audit_cmd", "build_sysctl_kern_p69_cmd",
    "build_uuencode_uudecode_vis_unvis_p69_cmd",
]
