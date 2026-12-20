#!/usr/bin/env python3
"""Phase LXXII (`v71.0.0` GA / `M356`–`M360`) Darwin 25 CLIs `#121..#126`.

Expands the verified matrix from `120/120` to **`126/126`** using ONLY verified non-whiteout paths
from `p72_architecture_plan.json`:
  - `#121 sync_sig_p72` (`P72_SYNC_SIG_OK` -> `sync_sig_p72_verified`)
  - `#122 sysctl_kern_p72` (`P72_SYSCTL_KERN_P72_OK` -> `sysctl_kern_p72_verified`)
  - `#123 core_posix_bin_p72` (`P72_CORE_POSIX_BIN_OK` -> `core_posix_bin_verified`)
  - `#124 link_unlink_text_p72` (`P72_LINK_UNLINK_TEXT_OK` -> `link_unlink_text_verified`)
  - `#125 hash_fs_diag_p72` (`P72_HASH_FS_DIAG_OK` -> `hash_fs_diag_verified`)
  - `#126 phase72_v71_52stage_126cli_audit` (`P72_TAHOE_126CLI_52STAGE_V71_OK` -> `phase72_v71_52stage_126cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P72_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P72_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p72_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P72_SS_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p72_ss")
GUEST_P72_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p72_sysctl")
GUEST_P72_POSIX_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p72_posix")
GUEST_P72_LINK_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p72_link")
GUEST_P72_HASH_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p72_hash")

SYNC_SIG_P72_SENTINEL = "P72_SYNC_SIG_OK"
SYSCTL_KERN_P72_SENTINEL = "P72_SYSCTL_KERN_P72_OK"
CORE_POSIX_BIN_SENTINEL = "P72_CORE_POSIX_BIN_OK"
LINK_UNLINK_TEXT_SENTINEL = "P72_LINK_UNLINK_TEXT_OK"
HASH_FS_DIAG_SENTINEL = "P72_HASH_FS_DIAG_OK"
TAHOE_126CLI_52STAGE_V71_SENTINEL = "P72_TAHOE_126CLI_52STAGE_V71_OK"

P72_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("sync_sig_p72_verified", SYNC_SIG_P72_SENTINEL),
    ("sysctl_kern_p72_verified", SYSCTL_KERN_P72_SENTINEL),
    ("core_posix_bin_verified", CORE_POSIX_BIN_SENTINEL),
    ("link_unlink_text_verified", LINK_UNLINK_TEXT_SENTINEL),
    ("hash_fs_diag_verified", HASH_FS_DIAG_SENTINEL),
    ("phase72_v71_52stage_126cli_audit_verified", TAHOE_126CLI_52STAGE_V71_SENTINEL),
)
P72_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P72_DARWIN25_CLI_SENTINELS)

SYNC_SIG_P72_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <signal.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/socket.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  sigset_t ns, os, ps; sigemptyset(&ns); sigaddset(&ns, SIGUSR2);",
    "  if (sigprocmask(SIG_BLOCK, &ns, &os) != 0) return 10;",
    "  sigemptyset(&ps); if (sigpending(&ps) != 0) return 11;",
    "  if (sigprocmask(SIG_SETMASK, &os, NULL) != 0) return 12;",
    f'  const char *fp = "{GUEST_P72_SS_DIR}/s.dat";',
    "  int fd = open(fp, O_CREAT | O_RDWR | O_TRUNC, 0644); if (fd < 0) return 13;",
    '  if (write(fd, "p72", 3) != 3) return 14;',
    "  if (fsync(fd) != 0) return 15;",
    "  close(fd); sync();",
    "  int sv[2] = {-1, -1}; if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 16;",
    "  int soe = -1; socklen_t sl = sizeof(soe);",
    "  if (getsockopt(sv[0], SOL_SOCKET, SO_ERROR, &soe, &sl) != 0 || soe != 0) return 17;",
    '  if (write(sv[0], "OK72", 4) != 4) return 18;',
    '  char rb[5] = {0}; if (read(sv[1], rb, 4) != 4 || strcmp(rb, "OK72") != 0) return 19;',
    "  close(sv[0]); close(sv[1]);",
    f'  printf("{SYNC_SIG_P72_SENTINEL} soe=%d sp=%s\\n", soe, rb);',
    "  return 0;",
    "}",
)


def build_sync_sig_p72_cmd() -> str:
    """CLI #121: M356 extended signal/sync/socket boundary hardening C probe."""
    return (
        f"{_build_ensure_p72_sdk_cmd()}; "
        f'SD={GUEST_P72_SS_DIR} && {_P72_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYNC_SIG_P72_C_LINES)} > \"$SD/p72_ss.c\" && "
        f'/usr/local/bin/clang -O1 {P72_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p72_ss.c" -o "$SD/p72_ss" && '
        '/usr/bin/codesign -v -v "$SD/p72_ss" && "$SD/p72_ss" && '
        f'{_P72_PY_RMTREE} "$SD"'
    )


SYSCTL_KERN_P72_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  int shmmax = 0, shmall = 0, semmsl = 0, semopm = 0, semume = 0, semvmx = 0; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.sysv.shmmax", &shmmax, &sz, NULL, 0) != 0 || shmmax != 4194304) return 10;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.shmall", &shmall, &sz, NULL, 0) != 0 || shmall != 1024) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semmsl", &semmsl, &sz, NULL, 0) != 0 || semmsl != 87381) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semopm", &semopm, &sz, NULL, 0) != 0 || semopm != 5) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semume", &semume, &sz, NULL, 0) != 0 || semume != 10) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semvmx", &semvmx, &sz, NULL, 0) != 0 || semvmx != 32767) return 15;',
    f'  printf("{SYSCTL_KERN_P72_SENTINEL} shm=%d/%d sem=%d/%d/%d/%d\\n", shmmax, shmall, semmsl, semopm, semume, semvmx);',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p72_cmd() -> str:
    """CLI #122: M357 `sysctlbyname` `CTL_KERN [1, 343..=348]` SysV semaphore/shm probe."""
    return (
        f"{_build_ensure_p72_sdk_cmd()}; "
        f'SD={GUEST_P72_SYSCTL_DIR} && {_P72_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P72_C_LINES)} > \"$SD/p72_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P72_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p72_sk.c" -o "$SD/p72_sk" && '
        '/usr/bin/codesign -v -v "$SD/p72_sk" && "$SD/p72_sk" && '
        f'{_P72_PY_RMTREE} "$SD"'
    )


def build_core_posix_bin_p72_cmd() -> str:
    """CLI #123: Verified `/bin/{date,dd,expr,hostname,ls,pwd,test,sync}`."""
    return (
        f'PD={GUEST_P72_POSIX_DIR} && {_P72_PY_RMTREE} "$PD" && /bin/mkdir -p "$PD" && '
        'DT=$(/bin/date "+%Y") && [ -n "$DT" ] && '
        'printf "p72dd" | /bin/dd of="$PD/d.bin" bs=5 count=1 2>/dev/null && '
        'EX=$(/bin/expr 36 + 36) && [ "$EX" = "72" ] && '
        'HN=$(/bin/hostname) && [ -n "$HN" ] && '
        'LS=$(/bin/ls "$PD" | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$LS" = "1" ] && '
        'PW=$(/bin/pwd) && [ -n "$PW" ] && '
        '/bin/test -f "$PD/d.bin" && /bin/sync && '
        f'{_P72_PY_RMTREE} "$PD" && '
        f'printf "{CORE_POSIX_BIN_SENTINEL} dt=%s ex=%s ls=%s\\n" "$DT" "$EX" "$LS"'
    )


def build_link_unlink_text_p72_cmd() -> str:
    """CLI #124: Verified `/bin/{link,unlink}`, `/usr/bin/{csplit,getopt,banner,egrep,fgrep}`."""
    return (
        f'LD={GUEST_P72_LINK_DIR} && {_P72_PY_RMTREE} "$LD" && /bin/mkdir -p "$LD" && '
        'printf "a1\\nSPLIT\\nb2\\n" > "$LD/s.txt" && '
        '/bin/link "$LD/s.txt" "$LD/h.txt" && [ -f "$LD/h.txt" ] && '
        '/bin/unlink "$LD/h.txt" && [ ! -e "$LD/h.txt" ] && '
        '(cd "$LD" && /usr/bin/csplit -s s.txt "/SPLIT/" 2>/dev/null) && [ -f "$LD/xx00" ] && '
        'GO=$(/usr/bin/getopt ab: -a -b val) && [ -n "$GO" ] && '
        'BN=$(/usr/bin/banner -w 40 "P72" 2>/dev/null | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$BN" -ge 1 ] && '
        'EG=$(/usr/bin/egrep -c "a[0-9]+" "$LD/s.txt" | /usr/bin/tr -d " \\n") && [ "$EG" = "1" ] && '
        'FG=$(/usr/bin/fgrep -c "SPLIT" "$LD/s.txt" | /usr/bin/tr -d " \\n") && [ "$FG" = "1" ] && '
        f'{_P72_PY_RMTREE} "$LD" && '
        f'printf "{LINK_UNLINK_TEXT_SENTINEL} bn=%s eg=%s fg=%s\\n" "$BN" "$EG" "$FG"'
    )


def build_hash_fs_diag_p72_cmd() -> str:
    """CLI #125: Verified `/sbin/{md5sum,fstyp}`, `/usr/bin/{bzgrep,cap_mkdb}`, `/bin/wait4path`."""
    return (
        f'HD={GUEST_P72_HASH_DIR} && {_P72_PY_RMTREE} "$HD" && /bin/mkdir -p "$HD" && '
        'printf "p72hash\\n" > "$HD/h.txt" && '
        'MD=$(/sbin/md5sum "$HD/h.txt" | /usr/bin/head -n 1) && [ -n "$MD" ] && '
        '[ -x /usr/bin/bzgrep ] && [ -x /usr/bin/cap_mkdb ] && [ -x /sbin/fstyp ] && '
        '/bin/wait4path /System/Library/CoreServices/SystemVersion.plist && '
        f'{_P72_PY_RMTREE} "$HD" && '
        f'printf "{HASH_FS_DIAG_SENTINEL} md_ok=1 w4p=1\\n"'
    )


def build_phase72_v71_52stage_126cli_audit_cmd() -> str:
    """CLI #126: Phase LXXII (`v71.0.0` GA) 52-Stage & 126-CLI Tahoe (`25G342`) audit."""
    ia_p = "/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant"
    iasb_p = "/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant_springboard"
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{ia_p}" ] && [ -x "{iasb_p}" ] && '
        f'IASZ=$(/usr/bin/stat -f "%z" "{ia_p}") && SBSZ=$(/usr/bin/stat -f "%z" "{iasb_p}") && '
        '[ "$IASZ" -gt 45000 ] && [ "$SBSZ" -gt 30000 ] && '
        f'/usr/bin/otool -hv "{ia_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{iasb_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{TAHOE_126CLI_52STAGE_V71_SENTINEL} os=%s/%s darwin=%s ia=%s sb=%s\\n" '
        '"$PV" "$BV" "$OSR" "$IASZ" "$SBSZ")'
    )


SYNC_SIG_P72_CMD = build_sync_sig_p72_cmd()
SYSCTL_KERN_P72_CMD = build_sysctl_kern_p72_cmd()
CORE_POSIX_BIN_P72_CMD = build_core_posix_bin_p72_cmd()
LINK_UNLINK_TEXT_P72_CMD = build_link_unlink_text_p72_cmd()
HASH_FS_DIAG_P72_CMD = build_hash_fs_diag_p72_cmd()
PHASE72_V71_52STAGE_126CLI_AUDIT_CMD = build_phase72_v71_52stage_126cli_audit_cmd()

PHASE72_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("sync_sig_p72", SYNC_SIG_P72_CMD, SYNC_SIG_P72_SENTINEL, "sync_sig_p72_verified"),
    ("sysctl_kern_p72", SYSCTL_KERN_P72_CMD, SYSCTL_KERN_P72_SENTINEL, "sysctl_kern_p72_verified"),
    ("core_posix_bin_p72", CORE_POSIX_BIN_P72_CMD, CORE_POSIX_BIN_SENTINEL, "core_posix_bin_verified"),
    ("link_unlink_text_p72", LINK_UNLINK_TEXT_P72_CMD, LINK_UNLINK_TEXT_SENTINEL, "link_unlink_text_verified"),
    ("hash_fs_diag_p72", HASH_FS_DIAG_P72_CMD, HASH_FS_DIAG_SENTINEL, "hash_fs_diag_verified"),
    ("phase72_v71_52stage_126cli_audit", PHASE72_V71_52STAGE_126CLI_AUDIT_CMD, TAHOE_126CLI_52STAGE_V71_SENTINEL, "phase72_v71_52stage_126cli_audit_verified"),
)


def build_p72_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE72_CLI_SPECS)


PROFILING_P72_6_SPECS: tuple[tuple[str, str], ...] = build_p72_cli_specs()

__all__ = [
    "CORE_POSIX_BIN_P72_CMD", "CORE_POSIX_BIN_SENTINEL",
    "GUEST_P72_HASH_DIR", "GUEST_P72_LINK_DIR", "GUEST_P72_POSIX_DIR",
    "GUEST_P72_SS_DIR", "GUEST_P72_SYSCTL_DIR",
    "HASH_FS_DIAG_P72_CMD", "HASH_FS_DIAG_SENTINEL",
    "LINK_UNLINK_TEXT_P72_CMD", "LINK_UNLINK_TEXT_SENTINEL",
    "P72_CLANG_COMMON_FLAGS", "P72_DARWIN25_CLI_SENTINELS", "P72_VERIFIED_KEYS",
    "PHASE72_CLI_SPECS", "PHASE72_V71_52STAGE_126CLI_AUDIT_CMD",
    "PROFILING_P72_6_SPECS", "SYNC_SIG_P72_C_LINES", "SYNC_SIG_P72_CMD",
    "SYNC_SIG_P72_SENTINEL", "SYSCTL_KERN_P72_C_LINES", "SYSCTL_KERN_P72_CMD",
    "SYSCTL_KERN_P72_SENTINEL", "TAHOE_126CLI_52STAGE_V71_SENTINEL",
    "build_core_posix_bin_p72_cmd", "build_hash_fs_diag_p72_cmd",
    "build_link_unlink_text_p72_cmd", "build_p72_cli_specs",
    "build_phase72_v71_52stage_126cli_audit_cmd", "build_sync_sig_p72_cmd",
    "build_sysctl_kern_p72_cmd",
]
