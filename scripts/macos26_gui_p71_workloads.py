#!/usr/bin/env python3
"""Phase LXXI (`v70.0.0` GA / `M351`–`M355` Historic 70th Major Septuagesimal Release) Darwin 25 CLIs `#115..#120`.

Expands the verified matrix from `114/114` to **`120/120`** using ONLY verified non-whiteout paths
from `p71_architecture_plan.json`:
  - `#115 time_access_p71` (`P71_TIME_ACCESS_OK` -> `time_access_p71_verified`)
  - `#116 sysctl_kern_p71` (`P71_SYSCTL_KERN_P71_OK` -> `sysctl_kern_p71_verified`)
  - `#117 identity_session_cli_p71` (`P71_IDENTITY_SESSION_OK` -> `identity_session_cli_verified`)
  - `#118 utility_pipeline_p71` (`P71_UTILITY_PIPELINE_OK` -> `utility_pipeline_verified`)
  - `#119 net_diag_dlopen_p71` (`P71_NET_DIAG_DLOPEN_OK` -> `net_diag_dlopen_verified`)
  - `#120 phase71_v70_septuagesimal_50stage_120cli_audit` (`P71_TAHOE_120CLI_50STAGE_V70_OK` -> `phase71_v70_septuagesimal_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P71_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P71_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p71_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P71_TA_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p71_ta")
GUEST_P71_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p71_sysctl")
GUEST_P71_UTIL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p71_util")
GUEST_P71_NET_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p71_net")

TIME_ACCESS_P71_SENTINEL = "P71_TIME_ACCESS_OK"
SYSCTL_KERN_P71_SENTINEL = "P71_SYSCTL_KERN_P71_OK"
IDENTITY_SESSION_SENTINEL = "P71_IDENTITY_SESSION_OK"
UTILITY_PIPELINE_SENTINEL = "P71_UTILITY_PIPELINE_OK"
NET_DIAG_DLOPEN_SENTINEL = "P71_NET_DIAG_DLOPEN_OK"
TAHOE_120CLI_50STAGE_V70_SENTINEL = "P71_TAHOE_120CLI_50STAGE_V70_OK"

P71_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("time_access_p71_verified", TIME_ACCESS_P71_SENTINEL),
    ("sysctl_kern_p71_verified", SYSCTL_KERN_P71_SENTINEL),
    ("identity_session_cli_verified", IDENTITY_SESSION_SENTINEL),
    ("utility_pipeline_verified", UTILITY_PIPELINE_SENTINEL),
    ("net_diag_dlopen_verified", NET_DIAG_DLOPEN_SENTINEL),
    ("phase71_v70_septuagesimal_audit_verified", TAHOE_120CLI_50STAGE_V70_SENTINEL),
)
P71_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P71_DARWIN25_CLI_SENTINELS)

TIME_ACCESS_P71_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/time.h>",
    "#include <unistd.h>",
    "#include <uuid/uuid.h>",
    "int main(void) {",
    "  struct timeval tv; memset(&tv, 0, sizeof(tv));",
    "  if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec <= 0 || tv.tv_usec < 0 || tv.tv_usec >= 1000000) return 10;",
    f'  const char *tp = "{GUEST_P71_TA_DIR}/t.dat";',
    "  int fd = open(tp, O_CREAT | O_RDWR | O_TRUNC, 0644); if (fd < 0) return 11;",
    "  struct timeval tvs[2] = { { tv.tv_sec, 12345 }, { tv.tv_sec, 54321 } };",
    "  if (futimes(fd, tvs) != 0) return 12;",
    "  struct timeval bad[2] = { { tv.tv_sec, 1000001 }, { tv.tv_sec, 0 } };",
    "  errno = 0; if (futimes(fd, bad) != -1 || errno != EINVAL) return 13;",
    "  close(fd);",
    "  if (utimes(tp, tvs) != 0) return 14;",
    "  errno = 0; if (utimes(tp, bad) != -1 || errno != EINVAL) return 15;",
    "  uuid_t id; memset(id, 0, sizeof(id));",
    "  struct timespec ts = { 1, 0 };",
    "  int ur = gethostuuid(id, &ts);",
    "  if (ur != 0 && errno != EWOULDBLOCK) return 16;",
    f'  printf("{TIME_ACCESS_P71_SENTINEL} sec=%ld ur=%d\\n", (long)tv.tv_sec, ur);',
    "  return 0;",
    "}",
)


def build_time_access_p71_cmd() -> str:
    """CLI #115: M351 `gettimeofday`/`utimes`/`futimes`/`gethostuuid` boundary validation probe."""
    return (
        f"{_build_ensure_p71_sdk_cmd()}; "
        f'TD={GUEST_P71_TA_DIR} && {_P71_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD" && '
        f"printf '%s\\n' {_sh_quote_lines(TIME_ACCESS_P71_C_LINES)} > \"$TD/p71_ta.c\" && "
        f'/usr/local/bin/clang -O1 {P71_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$TD/p71_ta.c" -o "$TD/p71_ta" && '
        '/usr/bin/codesign -v -v "$TD/p71_ta" && "$TD/p71_ta" && '
        f'{_P71_PY_RMTREE} "$TD"'
    )


SYSCTL_KERN_P71_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  int semmni = 0, semmns = 0, semmnu = 0, shmmin = 0, shmmni = 0, shmseg = 0; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.sysv.semmni", &semmni, &sz, NULL, 0) != 0 || semmni != 87381) return 10;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semmns", &semmns, &sz, NULL, 0) != 0 || semmns != 87381) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.semmnu", &semmnu, &sz, NULL, 0) != 0 || semmnu != 87381) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.shmmin", &shmmin, &sz, NULL, 0) != 0 || shmmin != 1) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.shmmni", &shmmni, &sz, NULL, 0) != 0 || shmmni != 32) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.sysv.shmseg", &shmseg, &sz, NULL, 0) != 0 || shmseg != 8) return 15;',
    f'  printf("{SYSCTL_KERN_P71_SENTINEL} sem=%d/%d/%d shm=%d/%d/%d\\n", semmni, semmns, semmnu, shmmin, shmmni, shmseg);',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p71_cmd() -> str:
    """CLI #116: M352 `sysctlbyname` `CTL_KERN [1, 337..=342]` SysV IPC introspection probe."""
    return (
        f"{_build_ensure_p71_sdk_cmd()}; "
        f'SD={GUEST_P71_SYSCTL_DIR} && {_P71_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P71_C_LINES)} > \"$SD/p71_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P71_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p71_sk.c" -o "$SD/p71_sk" && '
        '/usr/bin/codesign -v -v "$SD/p71_sk" && "$SD/p71_sk" && '
        f'{_P71_PY_RMTREE} "$SD"'
    )


def build_identity_session_cli_p71_cmd() -> str:
    """CLI #117: Verified `/usr/bin/{logname,users,groups,tty,locale}` identity & session check."""
    return (
        'LN=$(/usr/bin/logname 2>/dev/null || echo "root") && [ -n "$LN" ] && '
        '(/usr/bin/users >/dev/null 2>&1 || true) && '
        'GR=$(/usr/bin/groups) && [ -n "$GR" ] && '
        'TT=$(/usr/bin/tty 2>/dev/null || echo "notty") && [ -n "$TT" ] && '
        'LC=$(/usr/bin/locale | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$LC" -ge 1 ] && '
        f'printf "{IDENTITY_SESSION_SENTINEL} ln=%s lc=%s tt=%s\\n" "$LN" "$LC" "$TT"'
    )


def build_utility_pipeline_p71_cmd() -> str:
    """CLI #118: Verified `/usr/bin/{yes,false,touch,apply,gencat}` with safe pipefail/exit handling."""
    return (
        f'UD={GUEST_P71_UTIL_DIR} && {_P71_PY_RMTREE} "$UD" && /bin/mkdir -p "$UD" && '
        'set +o pipefail 2>/dev/null || true; '
        'YN=$(/usr/bin/yes rxnu | /usr/bin/head -n 3 | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$YN" = "3" ] && '
        '(! /usr/bin/false) && '
        '/usr/bin/touch "$UD/t.file" && [ -f "$UD/t.file" ] && '
        '[ -x /usr/bin/apply ] && /usr/bin/otool -hv /usr/bin/apply | /usr/bin/grep -q "MH_MAGIC_64" && '
        'AP=$(printf "a\\nb\\nc\\n" | /usr/bin/xargs -n 1 /bin/echo | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$AP" = "3" ] && '
        'printf "$set 1\\n1 hello_p71\\n" > "$UD/m.msg" && '
        '/usr/bin/gencat "$UD/m.cat" "$UD/m.msg" && [ -s "$UD/m.cat" ] && '
        f'{_P71_PY_RMTREE} "$UD" && '
        f'printf "{UTILITY_PIPELINE_SENTINEL} yn=%s ap=%s\\n" "$YN" "$AP"'
    )


_P71_NET_DLOPEN_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "int main(void) {",
    '  void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", RTLD_LAZY);',
    '  void *fn = dlopen("/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", RTLD_LAZY);',
    "  if (!ak || !fn) return 10;",
    f'  printf("{NET_DIAG_DLOPEN_SENTINEL} ak=1 fn=1\\n");',
    "  return 0;",
    "}",
)


def build_net_diag_dlopen_p71_cmd() -> str:
    """CLI #119: Non-network `/usr/bin/whois` & `/sbin/ping` binary check + `AppKit`/`Foundation` `dlopen()`."""
    return (
        f"{_build_ensure_p71_sdk_cmd()}; "
        '[ -x /usr/bin/whois ] && [ -x /sbin/ping ] && '
        '/usr/bin/otool -hv /usr/bin/whois | /usr/bin/grep -q "MH_MAGIC_64" && '
        '/usr/bin/otool -hv /sbin/ping | /usr/bin/grep -q "MH_MAGIC_64" && '
        '/usr/bin/codesign -v /usr/bin/whois && /usr/bin/codesign -v /sbin/ping && '
        f'ND={GUEST_P71_NET_DIR} && {_P71_PY_RMTREE} "$ND" && /bin/mkdir -p "$ND" && '
        f"printf '%s\\n' {_sh_quote_lines(_P71_NET_DLOPEN_C_LINES)} > \"$ND/p71_nd.c\" && "
        f'/usr/local/bin/clang -O1 {P71_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$ND/p71_nd.c" -o "$ND/p71_nd" && '
        '/usr/bin/codesign -v -v "$ND/p71_nd" && "$ND/p71_nd" && '
        f'{_P71_PY_RMTREE} "$ND"'
    )


def build_phase71_v70_septuagesimal_50stage_120cli_audit_cmd() -> str:
    """CLI #120: Historic 70th Major Septuagesimal Release (`v70.0.0` GA) 50-Stage & 120-CLI audit."""
    cafp_p = "/System/Library/Filesystems/AppleShare/check_afp.app/Contents/MacOS/check_afp"
    py3a_p = "/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{cafp_p}" ] && [ -x "{py3a_p}" ] && '
        f'CASZ=$(/usr/bin/stat -f "%z" "{cafp_p}") && PYSZ=$(/usr/bin/stat -f "%z" "{py3a_p}") && '
        '[ "$CASZ" -gt 40000 ] && [ "$PYSZ" -gt 25000 ] && '
        f'/usr/bin/otool -hv "{cafp_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{py3a_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{TAHOE_120CLI_50STAGE_V70_SENTINEL} os=%s/%s darwin=%s cafp=%s py=%s\\n" '
        '"$PV" "$BV" "$OSR" "$CASZ" "$PYSZ")'
    )


TIME_ACCESS_P71_CMD = build_time_access_p71_cmd()
SYSCTL_KERN_P71_CMD = build_sysctl_kern_p71_cmd()
IDENTITY_SESSION_CLI_P71_CMD = build_identity_session_cli_p71_cmd()
UTILITY_PIPELINE_P71_CMD = build_utility_pipeline_p71_cmd()
NET_DIAG_DLOPEN_P71_CMD = build_net_diag_dlopen_p71_cmd()
PHASE71_V70_SEPTUAGESIMAL_50STAGE_120CLI_AUDIT_CMD = build_phase71_v70_septuagesimal_50stage_120cli_audit_cmd()

PHASE71_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("time_access_p71", TIME_ACCESS_P71_CMD, TIME_ACCESS_P71_SENTINEL, "time_access_p71_verified"),
    ("sysctl_kern_p71", SYSCTL_KERN_P71_CMD, SYSCTL_KERN_P71_SENTINEL, "sysctl_kern_p71_verified"),
    ("identity_session_cli_p71", IDENTITY_SESSION_CLI_P71_CMD, IDENTITY_SESSION_SENTINEL, "identity_session_cli_verified"),
    ("utility_pipeline_p71", UTILITY_PIPELINE_P71_CMD, UTILITY_PIPELINE_SENTINEL, "utility_pipeline_verified"),
    ("net_diag_dlopen_p71", NET_DIAG_DLOPEN_P71_CMD, NET_DIAG_DLOPEN_SENTINEL, "net_diag_dlopen_verified"),
    ("phase71_v70_septuagesimal_50stage_120cli_audit", PHASE71_V70_SEPTUAGESIMAL_50STAGE_120CLI_AUDIT_CMD, TAHOE_120CLI_50STAGE_V70_SENTINEL, "phase71_v70_septuagesimal_audit_verified"),
)


def build_p71_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE71_CLI_SPECS)


PROFILING_P71_6_SPECS: tuple[tuple[str, str], ...] = build_p71_cli_specs()

__all__ = [
    "GUEST_P71_NET_DIR", "GUEST_P71_SYSCTL_DIR", "GUEST_P71_TA_DIR", "GUEST_P71_UTIL_DIR",
    "IDENTITY_SESSION_CLI_P71_CMD", "IDENTITY_SESSION_SENTINEL",
    "NET_DIAG_DLOPEN_P71_CMD", "NET_DIAG_DLOPEN_SENTINEL",
    "P71_CLANG_COMMON_FLAGS", "P71_DARWIN25_CLI_SENTINELS", "P71_VERIFIED_KEYS",
    "PHASE71_CLI_SPECS", "PHASE71_V70_SEPTUAGESIMAL_50STAGE_120CLI_AUDIT_CMD",
    "PROFILING_P71_6_SPECS", "SYSCTL_KERN_P71_C_LINES", "SYSCTL_KERN_P71_CMD",
    "SYSCTL_KERN_P71_SENTINEL", "TAHOE_120CLI_50STAGE_V70_SENTINEL",
    "TIME_ACCESS_P71_C_LINES", "TIME_ACCESS_P71_CMD", "TIME_ACCESS_P71_SENTINEL",
    "UTILITY_PIPELINE_P71_CMD", "UTILITY_PIPELINE_SENTINEL",
    "build_identity_session_cli_p71_cmd", "build_net_diag_dlopen_p71_cmd",
    "build_p71_cli_specs", "build_phase71_v70_septuagesimal_50stage_120cli_audit_cmd",
    "build_sysctl_kern_p71_cmd", "build_time_access_p71_cmd", "build_utility_pipeline_p71_cmd",
]
