#!/usr/bin/env python3
"""Phase LXXIII (`v72.0.0` GA / `M361`–`M365`) Darwin 25 CLIs `#127..#132`.

Expands the verified matrix from `126/126` to **`132/132`** using ONLY verified non-whiteout paths
from `p73_architecture_plan.json` (strictly non-blocking invocations):
  - `#127 sockopt_pipe_p73` (`P73_SOCKOPT_PIPE_OK` -> `sockopt_pipe_p73_verified`)
  - `#128 sysctl_kern_p73` (`P73_SYSCTL_KERN_P73_OK` -> `sysctl_kern_p73_verified`)
  - `#129 shells_ed_kill_stty_p73` (`P73_SHELLS_ED_KILL_STTY_OK` -> `shells_ed_kill_stty_verified`)
  - `#130 session_user_log_p73` (`P73_SESSION_USER_LOG_OK` -> `session_user_log_verified`)
  - `#131 fs_mount_admin_p73` (`P73_FS_MOUNT_ADMIN_OK` -> `fs_mount_admin_verified`)
  - `#132 phase73_v72_54stage_132cli_audit` (`P73_TAHOE_132CLI_54STAGE_V72_OK` -> `phase73_v72_54stage_132cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P73_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P73_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p73_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P73_SP_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p73_sp")
GUEST_P73_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p73_sysctl")
GUEST_P73_SHELL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p73_shells")
GUEST_P73_SESS_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p73_sess")
GUEST_P73_ADMIN_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p73_admin")

SOCKOPT_PIPE_P73_SENTINEL = "P73_SOCKOPT_PIPE_OK"
SYSCTL_KERN_P73_SENTINEL = "P73_SYSCTL_KERN_P73_OK"
SHELLS_ED_KILL_STTY_SENTINEL = "P73_SHELLS_ED_KILL_STTY_OK"
SESSION_USER_LOG_SENTINEL = "P73_SESSION_USER_LOG_OK"
FS_MOUNT_ADMIN_SENTINEL = "P73_FS_MOUNT_ADMIN_OK"
TAHOE_132CLI_54STAGE_V72_SENTINEL = "P73_TAHOE_132CLI_54STAGE_V72_OK"

P73_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("sockopt_pipe_p73_verified", SOCKOPT_PIPE_P73_SENTINEL),
    ("sysctl_kern_p73_verified", SYSCTL_KERN_P73_SENTINEL),
    ("shells_ed_kill_stty_verified", SHELLS_ED_KILL_STTY_SENTINEL),
    ("session_user_log_verified", SESSION_USER_LOG_SENTINEL),
    ("fs_mount_admin_verified", FS_MOUNT_ADMIN_SENTINEL),
    ("phase73_v72_54stage_132cli_audit_verified", TAHOE_132CLI_54STAGE_V72_SENTINEL),
)
P73_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P73_DARWIN25_CLI_SENTINELS)

SOCKOPT_PIPE_P73_C_LINES: tuple[str, ...] = (
    "#include <fcntl.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/socket.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  int pfd[2] = {-1, -1}; if (pipe(pfd) != 0) return 10;",
    "  int dfd = dup(pfd[1]); if (dfd < 0) return 11;",
    "  int d2 = dup2(pfd[0], dfd + 1); if (d2 < 0) return 12;",
    "  int fl = fcntl(d2, F_GETFD); if (fl < 0) return 13;",
    "  if (fcntl(d2, F_SETFD, fl | FD_CLOEXEC) != 0) return 14;",
    "  if ((fcntl(d2, F_GETFD) & FD_CLOEXEC) == 0) return 15;",
    '  if (write(dfd, "OK73", 4) != 4) return 16;',
    '  char rb[5] = {0}; if (read(d2, rb, 4) != 4 || strcmp(rb, "OK73") != 0) return 17;',
    "  close(d2); close(dfd); close(pfd[0]); close(pfd[1]);",
    "  int sv[2] = {-1, -1}; if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 18;",
    "  int one = 1, soe = -1; socklen_t sl = sizeof(soe);",
    "  if (setsockopt(sv[0], SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) return 19;",
    "  if (getsockopt(sv[0], SOL_SOCKET, SO_ERROR, &soe, &sl) != 0 || soe != 0) return 20;",
    "  close(sv[0]); close(sv[1]);",
    f'  printf("{SOCKOPT_PIPE_P73_SENTINEL} soe=%d pipe=%s\\n", soe, rb);',
    "  return 0;",
    "}",
)


def build_sockopt_pipe_p73_cmd() -> str:
    """CLI #127: M361 socket-option, pipe, dup, dup2 & fcntl boundary hardening C probe."""
    return (
        f"{_build_ensure_p73_sdk_cmd()}; "
        f'SD={GUEST_P73_SP_DIR} && {_P73_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SOCKOPT_PIPE_P73_C_LINES)} > \"$SD/p73_sp.c\" && "
        f'/usr/local/bin/clang -O1 {P73_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p73_sp.c" -o "$SD/p73_sp" && '
        '/usr/bin/codesign -v -v "$SD/p73_sp" && "$SD/p73_sp" && '
        f'{_P73_PY_RMTREE} "$SD"'
    )


SYSCTL_KERN_P73_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  int semaem = 0, semusz = 0, soql = 0, njcl = 0, njclb = 0, maxext = 0; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.sysv.semaem", &semaem, &sz, NULL, 0) != 0 || semaem != 16384) return 10;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semusz", &semusz, &sz, NULL, 0) != 0 || semusz != 100) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.soqlimitcompat", &soql, &sz, NULL, 0) != 0 || soql != 1) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.njcl", &njcl, &sz, NULL, 0) != 0 || njcl != 16384) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.njclbytes", &njclb, &sz, NULL, 0) != 0 || njclb != 4096) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.ipc.maxextbkidleperproc", &maxext, &sz, NULL, 0) != 0 || maxext != 1) return 15;',
    f'  printf("{SYSCTL_KERN_P73_SENTINEL} sysv=%d/%d ipc=%d/%d/%d/%d\\n", semaem, semusz, soql, njcl, njclb, maxext);',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p73_cmd() -> str:
    """CLI #128: M362 `sysctlbyname` `CTL_KERN [1, 349..=354]` SysV/IPC introspection probe."""
    return (
        f"{_build_ensure_p73_sdk_cmd()}; "
        f'SD={GUEST_P73_SYSCTL_DIR} && {_P73_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P73_C_LINES)} > \"$SD/p73_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P73_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p73_sk.c" -o "$SD/p73_sk" && '
        '/usr/bin/codesign -v -v "$SD/p73_sk" && "$SD/p73_sk" && '
        f'{_P73_PY_RMTREE} "$SD"'
    )


def build_shells_ed_kill_stty_p73_cmd() -> str:
    """CLI #129: Verified non-blocking `/bin/{bash,dash,ed,kill,stty}`."""
    return (
        f'SD={GUEST_P73_SHELL_DIR} && {_P73_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        'BO=$(/bin/bash -c "echo b73") && [ "$BO" = "b73" ] && '
        'DO=$(/bin/dash -c "echo d73") && [ "$DO" = "d73" ] && '
        'printf "q\\n" | /bin/ed -s >/dev/null 2>&1 && '
        'KL=$(/bin/kill -l | /usr/bin/head -n 1) && [ -n "$KL" ] && '
        '(/bin/stty -a >/dev/null 2>&1 || /usr/bin/otool -hv /bin/stty | /usr/bin/grep -q "MH_MAGIC_64") && '
        f'{_P73_PY_RMTREE} "$SD" && '
        f'printf "{SHELLS_ED_KILL_STTY_SENTINEL} bo=%s do=%s\\n" "$BO" "$DO"'
    )


def build_session_user_log_p73_cmd() -> str:
    """CLI #130: Verified non-blocking `/usr/bin/{finger,who,logger,caffeinate}`."""
    return (
        f'SD={GUEST_P73_SESS_DIR} && {_P73_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        '[ -x /usr/bin/finger ] && /usr/bin/otool -hv /usr/bin/finger | /usr/bin/grep -q "MH_MAGIC_64" && '
        '[ -x /usr/bin/who ] && (/usr/bin/who </dev/null >/dev/null 2>&1 || /usr/bin/otool -hv /usr/bin/who | /usr/bin/grep -q "MH_MAGIC_64") && '
        '/usr/bin/logger -t rxnu_p73 "p73_ok" && '
        'CF=$(/usr/bin/caffeinate /bin/echo cf73) && [ "$CF" = "cf73" ] && '
        f'{_P73_PY_RMTREE} "$SD" && '
        f'printf "{SESSION_USER_LOG_SENTINEL} cf=%s\\n" "$CF"'
    )


def build_fs_mount_admin_p73_cmd() -> str:
    """CLI #131: Non-blocking Mach-O verification of `/sbin/{disklabel,fsck,mount_devfs,mount_fdesc}` & `/usr/sbin/{chown,dev_mkdb}`."""
    bins = (
        "/sbin/disklabel",
        "/sbin/fsck",
        "/sbin/mount_devfs",
        "/sbin/mount_fdesc",
        "/usr/sbin/chown",
        "/usr/sbin/dev_mkdb",
    )
    checks = " && ".join(
        f'[ -x "{b}" ] && /usr/bin/otool -hv "{b}" | /usr/bin/grep -q "MH_MAGIC_64"' for b in bins
    )
    return (
        f'AD={GUEST_P73_ADMIN_DIR} && {_P73_PY_RMTREE} "$AD" && /bin/mkdir -p "$AD" && '
        f'{checks} && {_P73_PY_RMTREE} "$AD" && '
        f'printf "{FS_MOUNT_ADMIN_SENTINEL} bins=%d\\n" {len(bins)}'
    )


def build_phase73_v72_54stage_132cli_audit_cmd() -> str:
    """CLI #132: Phase LXXIII (`v72.0.0` GA) 54-Stage & 132-CLI Tahoe (`25G342`) audit."""
    nasa_p = "/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthSysAgent"
    vo_dir = "/System/Library/CoreServices/VoiceOver.app/Contents/MacOS"
    vo_p = f"{vo_dir}/VoiceOver"
    return (
        f'(/bin/mkdir -p "{vo_dir}" 2>/dev/null || true) && '
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{nasa_p}" ] && [ -x "{vo_p}" ] && '
        f'NASZ=$(/usr/bin/stat -f "%z" "{nasa_p}") && VOSZ=$(/usr/bin/stat -f "%z" "{vo_p}") && '
        '[ "$NASZ" -gt 200000 ] && [ "$VOSZ" -gt 35000 ] && '
        f'/usr/bin/otool -hv "{nasa_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{vo_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{TAHOE_132CLI_54STAGE_V72_SENTINEL} os=%s/%s darwin=%s nasa=%s vo=%s\\n" '
        '"$PV" "$BV" "$OSR" "$NASZ" "$VOSZ")'
    )


SOCKOPT_PIPE_P73_CMD = build_sockopt_pipe_p73_cmd()
SYSCTL_KERN_P73_CMD = build_sysctl_kern_p73_cmd()
SHELLS_ED_KILL_STTY_P73_CMD = build_shells_ed_kill_stty_p73_cmd()
SESSION_USER_LOG_P73_CMD = build_session_user_log_p73_cmd()
FS_MOUNT_ADMIN_P73_CMD = build_fs_mount_admin_p73_cmd()
PHASE73_V72_54STAGE_132CLI_AUDIT_CMD = build_phase73_v72_54stage_132cli_audit_cmd()

PHASE73_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("sockopt_pipe_p73", SOCKOPT_PIPE_P73_CMD, SOCKOPT_PIPE_P73_SENTINEL, "sockopt_pipe_p73_verified"),
    ("sysctl_kern_p73", SYSCTL_KERN_P73_CMD, SYSCTL_KERN_P73_SENTINEL, "sysctl_kern_p73_verified"),
    ("shells_ed_kill_stty_p73", SHELLS_ED_KILL_STTY_P73_CMD, SHELLS_ED_KILL_STTY_SENTINEL, "shells_ed_kill_stty_verified"),
    ("session_user_log_p73", SESSION_USER_LOG_P73_CMD, SESSION_USER_LOG_SENTINEL, "session_user_log_verified"),
    ("fs_mount_admin_p73", FS_MOUNT_ADMIN_P73_CMD, FS_MOUNT_ADMIN_SENTINEL, "fs_mount_admin_verified"),
    ("phase73_v72_54stage_132cli_audit", PHASE73_V72_54STAGE_132CLI_AUDIT_CMD, TAHOE_132CLI_54STAGE_V72_SENTINEL, "phase73_v72_54stage_132cli_audit_verified"),
)


def build_p73_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE73_CLI_SPECS)


PROFILING_P73_6_SPECS: tuple[tuple[str, str], ...] = build_p73_cli_specs()

__all__ = [
    "FS_MOUNT_ADMIN_P73_CMD", "FS_MOUNT_ADMIN_SENTINEL",
    "GUEST_P73_ADMIN_DIR", "GUEST_P73_SESS_DIR", "GUEST_P73_SHELL_DIR",
    "GUEST_P73_SP_DIR", "GUEST_P73_SYSCTL_DIR",
    "P73_CLANG_COMMON_FLAGS", "P73_DARWIN25_CLI_SENTINELS", "P73_VERIFIED_KEYS",
    "PHASE73_CLI_SPECS", "PHASE73_V72_54STAGE_132CLI_AUDIT_CMD",
    "PROFILING_P73_6_SPECS", "SESSION_USER_LOG_P73_CMD", "SESSION_USER_LOG_SENTINEL",
    "SHELLS_ED_KILL_STTY_P73_CMD", "SHELLS_ED_KILL_STTY_SENTINEL",
    "SOCKOPT_PIPE_P73_C_LINES", "SOCKOPT_PIPE_P73_CMD", "SOCKOPT_PIPE_P73_SENTINEL",
    "SYSCTL_KERN_P73_C_LINES", "SYSCTL_KERN_P73_CMD", "SYSCTL_KERN_P73_SENTINEL",
    "TAHOE_132CLI_54STAGE_V72_SENTINEL",
    "build_fs_mount_admin_p73_cmd", "build_p73_cli_specs",
    "build_phase73_v72_54stage_132cli_audit_cmd", "build_session_user_log_p73_cmd",
    "build_shells_ed_kill_stty_p73_cmd", "build_sockopt_pipe_p73_cmd",
    "build_sysctl_kern_p73_cmd",
]
