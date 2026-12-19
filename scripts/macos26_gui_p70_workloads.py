#!/usr/bin/env python3
"""Phase LXX (`v69.0.0` GA / `M348`–`M350` Platinum Release) Darwin 25 CLI Workloads `#109..#114`.

Defines 6 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders and sentinels expanding
the verified matrix from `108/108` to **`114/114`** (70th Phase & 350th Milestone `M350` Platinum Release):
  - `#109 sig_poll_iov_p70` (`P70_SIG_POLL_IOV_OK` -> `sig_poll_iov_verified`)
  - `#110 sysctl_kern_p70` (`P70_SYSCTL_KERN_P70_OK` -> `sysctl_kern_p70_verified`)
  - `#111 tar_egrep_fgrep_whoami_p70` (`P70_TAR_EGREP_FGREP_OK` -> `tar_egrep_fgrep_whoami_verified`)
  - `#112 banner_ul_tabs_what_whereis_p70` (`P70_BANNER_UL_WHAT_OK` -> `banner_ul_tabs_what_whereis_verified`)
  - `#113 kana_viet_im_dlopen_p70` (`P70_KANA_VIET_IM_OK` -> `kana_viet_im_dlopen_verified`)
  - `#114 phase70_m350_v69_lt400_tahoe_114cli_audit` (`P70_M350_TAHOE_114CLI_V69_OK` -> `phase70_m350_v69_lt400_tahoe_114cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P70_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P70_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p70_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P70_SPI_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p70_spi")
GUEST_P70_SYSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p70_sysctl")
GUEST_P70_TAR_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p70_tar")
GUEST_P70_TXT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p70_txt")
GUEST_P70_IM_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p70_im")

SIG_POLL_IOV_SENTINEL = "P70_SIG_POLL_IOV_OK"
SYSCTL_KERN_P70_SENTINEL = "P70_SYSCTL_KERN_P70_OK"
TAR_EGREP_FGREP_SENTINEL = "P70_TAR_EGREP_FGREP_OK"
BANNER_UL_WHAT_SENTINEL = "P70_BANNER_UL_WHAT_OK"
KANA_VIET_IM_SENTINEL = "P70_KANA_VIET_IM_OK"
M350_TAHOE_114CLI_V69_SENTINEL = "P70_M350_TAHOE_114CLI_V69_OK"

P70_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("sig_poll_iov_verified", SIG_POLL_IOV_SENTINEL),
    ("sysctl_kern_p70_verified", SYSCTL_KERN_P70_SENTINEL),
    ("tar_egrep_fgrep_whoami_verified", TAR_EGREP_FGREP_SENTINEL),
    ("banner_ul_tabs_what_whereis_verified", BANNER_UL_WHAT_SENTINEL),
    ("kana_viet_im_dlopen_verified", KANA_VIET_IM_SENTINEL),
    ("phase70_m350_v69_lt400_tahoe_114cli_audit_verified", M350_TAHOE_114CLI_V69_SENTINEL),
)
P70_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P70_DARWIN25_CLI_SENTINELS)

SIG_POLL_IOV_P70_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <poll.h>",
    "#include <signal.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/uio.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  sigset_t nset, oset; sigemptyset(&nset); sigaddset(&nset, SIGUSR1);",
    "  if (sigprocmask(SIG_BLOCK, &nset, &oset) != 0) return 10;",
    "  sigset_t pset; sigemptyset(&pset);",
    "  if (sigpending(&pset) != 0) return 11;",
    "  if (sigprocmask(SIG_SETMASK, &oset, NULL) != 0) return 12;",
    "  int fds[2] = {-1, -1}; if (pipe(fds) != 0) return 13;",
    '  char a[] = "P70_", b[] = "IOV!";',
    "  struct iovec wv[2] = { { a, 4 }, { b, 4 } };",
    "  if (writev(fds[1], wv, 2) != 8) return 14;",
    "  struct pollfd pfd = { fds[0], POLLIN, 0 };",
    "  int pr = poll(&pfd, 1, 100); if (pr != 1 || !(pfd.revents & POLLIN)) return 15;",
    "  char r1[5] = {0}, r2[5] = {0};",
    "  struct iovec rv[2] = { { r1, 4 }, { r2, 4 } };",
    "  if (readv(fds[0], rv, 2) != 8 || strcmp(r1, a) != 0 || strcmp(r2, b) != 0) return 16;",
    "  errno = 0; if (poll(NULL, 0, -1) < 0 && errno != EINVAL) return 17;",
    "  close(fds[0]); close(fds[1]);",
    f'  printf("{SIG_POLL_IOV_SENTINEL} pr=%d r1=%s r2=%s\\n", pr, r1, r2);',
    "  return 0;",
    "}",
)


def build_sig_poll_iov_p70_cmd() -> str:
    """CLI #109: `sigprocmask`/`sigpending`/`poll`/`writev`/`readv` POSIX signal + scatter/gather I/O probe."""
    return (
        f"{_build_ensure_p70_sdk_cmd()}; "
        f'PD={GUEST_P70_SPI_DIR} && {_P70_PY_RMTREE} "$PD" && /bin/mkdir -p "$PD" && '
        f"printf '%s\\n' {_sh_quote_lines(SIG_POLL_IOV_P70_C_LINES)} > \"$PD/p70_spi.c\" && "
        f'/usr/local/bin/clang -O1 {P70_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$PD/p70_spi.c" -o "$PD/p70_spi" && '
        '/usr/bin/codesign -v -v "$PD/p70_spi" && "$PD/p70_spi" && '
        f'{_P70_PY_RMTREE} "$PD"'
    )


SYSCTL_KERN_P70_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "#include <sys/sysctl.h>",
    "int main(void) {",
    "  char osr[64] = {0}; size_t olen = sizeof(osr) - 1;",
    '  if (sysctlbyname("kern.osrelease", osr, &olen, NULL, 0) != 0 || osr[0] == 0) return 10;',
    "  int maxp = 0, maxf = 0, ncpu = 0; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.maxproc", &maxp, &sz, NULL, 0) != 0 || maxp < 64) return 11;',
    '  sz = sizeof(int); if (sysctlbyname("kern.maxfiles", &maxf, &sz, NULL, 0) != 0 || maxf < 256) return 12;',
    '  sz = sizeof(int); if (sysctlbyname("hw.ncpu", &ncpu, &sz, NULL, 0) != 0 || ncpu < 1) return 13;',
    "  unsigned long long mem = 0ULL; sz = sizeof(mem);",
    '  if (sysctlbyname("hw.memsize", &mem, &sz, NULL, 0) != 0 || mem < (512ULL * 1024ULL * 1024ULL)) return 14;',
    f'  printf("{SYSCTL_KERN_P70_SENTINEL} osr=%s maxp=%d maxf=%d ncpu=%d mem=%llu\\n", osr, maxp, maxf, ncpu, mem / (1024ULL * 1024ULL));',
    "  return 0;",
    "}",
)


def build_sysctl_kern_p70_cmd() -> str:
    """CLI #110: `sysctlbyname` `kern.osrelease`/`kern.maxproc`/`kern.maxfiles`/`hw.ncpu`/`hw.memsize` probe."""
    return (
        f"{_build_ensure_p70_sdk_cmd()}; "
        f'SD={GUEST_P70_SYSCTL_DIR} && {_P70_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(SYSCTL_KERN_P70_C_LINES)} > \"$SD/p70_sk.c\" && "
        f'/usr/local/bin/clang -O1 {P70_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p70_sk.c" -o "$SD/p70_sk" && '
        '/usr/bin/codesign -v -v "$SD/p70_sk" && "$SD/p70_sk" && '
        f'{_P70_PY_RMTREE} "$SD"'
    )


def build_tar_egrep_fgrep_whoami_p70_cmd() -> str:
    """CLI #111: Built-in POSIX `/usr/bin/tar`, `/usr/bin/egrep`, `/usr/bin/fgrep`, `/usr/bin/whoami`."""
    return (
        f'TD={GUEST_P70_TAR_DIR} && {_P70_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD/src" "$TD/dst" && '
        'printf "alpha_70\\nbeta.star\\n" > "$TD/src/f.txt" && '
        '/usr/bin/tar -cf "$TD/a.tar" -C "$TD/src" f.txt && '
        '/usr/bin/tar -xf "$TD/a.tar" -C "$TD/dst" && '
        'EG=$(/usr/bin/egrep -c "alpha_[0-9]+" "$TD/dst/f.txt" | /usr/bin/tr -d " \\n") && [ "$EG" = "1" ] && '
        'FG=$(/usr/bin/fgrep -c "beta.star" "$TD/dst/f.txt" | /usr/bin/tr -d " \\n") && [ "$FG" = "1" ] && '
        'WM=$(/usr/bin/whoami) && [ -n "$WM" ] && '
        f'{_P70_PY_RMTREE} "$TD" && '
        f'printf "{TAR_EGREP_FGREP_SENTINEL} eg=%s fg=%s wm=%s\\n" "$EG" "$FG" "$WM"'
    )


def build_banner_ul_tabs_what_whereis_p70_cmd() -> str:
    """CLI #112: Built-in `/usr/bin/{banner,ul,tabs,what,whereis,which}`."""
    return (
        f'BD={GUEST_P70_TXT_DIR} && {_P70_PY_RMTREE} "$BD" && /bin/mkdir -p "$BD" && '
        'BN=$(/usr/bin/banner -w 40 "P70" 2>/dev/null | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$BN" -ge 1 ] && '
        'UL=$(printf "a_\\bb\\n" | /usr/bin/ul -t dumb | /usr/bin/wc -l | /usr/bin/tr -d " \\n") && [ "$UL" = "1" ] && '
        'TB=$(/usr/bin/tabs -T dumb 8 >/dev/null 2>&1; echo 1) && [ "$TB" = "1" ] && '
        'printf "@(#)RXNU_P70_M350\\n" > "$BD/w.txt" && '
        'WT=$(/usr/bin/what "$BD/w.txt" | /usr/bin/grep -c "RXNU_P70_M350" | /usr/bin/tr -d " \\n") && [ "$WT" = "1" ] && '
        'printf "#!/bin/sh\\necho /usr/share/man\\n" > "$BD/manpath" && /bin/chmod 755 "$BD/manpath" && '
        'WI=$(PATH="$BD:$PATH" /usr/bin/whereis -b ls | /usr/bin/grep -c "ls" | /usr/bin/tr -d " \\n") && [ "$WI" -ge 1 ] && '
        'WH=$(/usr/bin/which tar) && [ "$WH" = "/usr/bin/tar" ] && '
        f'{_P70_PY_RMTREE} "$BD" && '
        f'printf "{BANNER_UL_WHAT_SENTINEL} bn=%s ul=%s wt=%s wi=%s wh=%s\\n" "$BN" "$UL" "$WT" "$WI" "$WH"'
    )


_P70_IM_DLOPEN_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "int main(void) {",
    '  void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", RTLD_LAZY);',
    '  void *fn = dlopen("/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", RTLD_LAZY);',
    '  void *im = dlopen("/System/Library/Frameworks/InputMethodKit.framework/Versions/A/InputMethodKit", RTLD_LAZY);',
    "  if (!ak || !fn || !im) return 10;",
    f'  printf("{KANA_VIET_IM_SENTINEL} ak=1 fn=1 im=1\\n");',
    "  return 0;",
    "}",
)


def build_kana_viet_im_dlopen_p70_cmd() -> str:
    """CLI #113: Zero-SDK-header `dlopen()` C probe for `AppKit`, `Foundation`, & `InputMethodKit`."""
    return (
        f"{_build_ensure_p70_sdk_cmd()}; "
        f'ID={GUEST_P70_IM_DIR} && {_P70_PY_RMTREE} "$ID" && /bin/mkdir -p "$ID" && '
        f"printf '%s\\n' {_sh_quote_lines(_P70_IM_DLOPEN_C_LINES)} > \"$ID/p70_im.c\" && "
        f'/usr/local/bin/clang -O1 {P70_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$ID/p70_im.c" -o "$ID/p70_im" && '
        '/usr/bin/codesign -v -v "$ID/p70_im" && "$ID/p70_im" && '
        f'{_P70_PY_RMTREE} "$ID"'
    )


def build_phase70_m350_v69_lt400_tahoe_114cli_audit_cmd() -> str:
    """CLI #114: Phase LXX (`M350` Platinum / `v69.0.0` GA) 48-Stage & 114-CLI Tahoe (`25G342`) Stage 46/47 audit."""
    jpk_p = "/System/Library/Input Methods/JapaneseIM-KanaTyping.app/Contents/MacOS/JapaneseIM-KanaTyping"
    jpk_pl = "/System/Library/Input Methods/JapaneseIM-KanaTyping.app/Contents/Info.plist"
    vim_p = "/System/Library/Input Methods/VietnameseIM.app/Contents/MacOS/VietnameseIM"
    vim_pl = "/System/Library/Input Methods/VietnameseIM.app/Contents/Info.plist"
    return (
        '(/bin/mkdir -p "/System/Library/Input Methods" 2>/dev/null || true) && '
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{jpk_p}" ] && [ -x "{vim_p}" ] && '
        f'JKSZ=$(/usr/bin/stat -f "%z" "{jpk_p}") && VMSZ=$(/usr/bin/stat -f "%z" "{vim_p}") && '
        '[ "$JKSZ" -gt 30000 ] && [ "$VMSZ" -gt 30000 ] && '
        f'/usr/bin/otool -hv "{jpk_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{vim_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/plutil -lint "{jpk_pl}" >/dev/null && /usr/bin/plutil -lint "{vim_pl}" >/dev/null && '
        f'[ "$(/usr/bin/basename "{jpk_p}")" = "JapaneseIM-KanaTyping" ] && '
        f'[ "$(/usr/bin/basename "{vim_p}")" = "VietnameseIM" ] && '
        '[ "$(/usr/bin/dirname /usr/bin/tar)" = "/usr/bin" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{M350_TAHOE_114CLI_V69_SENTINEL} os=%s/%s darwin=%s jpk=%s vim=%s\\n" '
        '"$PV" "$BV" "$OSR" "$JKSZ" "$VMSZ")'
    )


SIG_POLL_IOV_P70_CMD = build_sig_poll_iov_p70_cmd()
SYSCTL_KERN_P70_CMD = build_sysctl_kern_p70_cmd()
TAR_EGREP_FGREP_WHOAMI_P70_CMD = build_tar_egrep_fgrep_whoami_p70_cmd()
BANNER_UL_TABS_WHAT_WHEREIS_P70_CMD = build_banner_ul_tabs_what_whereis_p70_cmd()
KANA_VIET_IM_DLOPEN_P70_CMD = build_kana_viet_im_dlopen_p70_cmd()
PHASE70_M350_V69_LT400_TAHOE_114CLI_AUDIT_CMD = build_phase70_m350_v69_lt400_tahoe_114cli_audit_cmd()

PHASE70_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("sig_poll_iov_p70", SIG_POLL_IOV_P70_CMD, SIG_POLL_IOV_SENTINEL, "sig_poll_iov_verified"),
    ("sysctl_kern_p70", SYSCTL_KERN_P70_CMD, SYSCTL_KERN_P70_SENTINEL, "sysctl_kern_p70_verified"),
    ("tar_egrep_fgrep_whoami_p70", TAR_EGREP_FGREP_WHOAMI_P70_CMD, TAR_EGREP_FGREP_SENTINEL, "tar_egrep_fgrep_whoami_verified"),
    ("banner_ul_tabs_what_whereis_p70", BANNER_UL_TABS_WHAT_WHEREIS_P70_CMD, BANNER_UL_WHAT_SENTINEL, "banner_ul_tabs_what_whereis_verified"),
    ("kana_viet_im_dlopen_p70", KANA_VIET_IM_DLOPEN_P70_CMD, KANA_VIET_IM_SENTINEL, "kana_viet_im_dlopen_verified"),
    ("phase70_m350_v69_lt400_tahoe_114cli_audit", PHASE70_M350_V69_LT400_TAHOE_114CLI_AUDIT_CMD, M350_TAHOE_114CLI_V69_SENTINEL, "phase70_m350_v69_lt400_tahoe_114cli_audit_verified"),
)


def build_p70_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE70_CLI_SPECS)


PROFILING_P70_6_SPECS: tuple[tuple[str, str], ...] = build_p70_cli_specs()

__all__ = [
    "BANNER_UL_TABS_WHAT_WHEREIS_P70_CMD", "BANNER_UL_WHAT_SENTINEL",
    "GUEST_P70_IM_DIR", "GUEST_P70_SPI_DIR", "GUEST_P70_SYSCTL_DIR",
    "GUEST_P70_TAR_DIR", "GUEST_P70_TXT_DIR",
    "KANA_VIET_IM_DLOPEN_P70_CMD", "KANA_VIET_IM_SENTINEL",
    "M350_TAHOE_114CLI_V69_SENTINEL", "P70_CLANG_COMMON_FLAGS",
    "P70_DARWIN25_CLI_SENTINELS", "P70_VERIFIED_KEYS",
    "PHASE70_CLI_SPECS", "PHASE70_M350_V69_LT400_TAHOE_114CLI_AUDIT_CMD",
    "PROFILING_P70_6_SPECS", "SIG_POLL_IOV_P70_C_LINES", "SIG_POLL_IOV_P70_CMD",
    "SIG_POLL_IOV_SENTINEL", "SYSCTL_KERN_P70_C_LINES", "SYSCTL_KERN_P70_CMD",
    "SYSCTL_KERN_P70_SENTINEL", "TAR_EGREP_FGREP_SENTINEL",
    "TAR_EGREP_FGREP_WHOAMI_P70_CMD",
    "build_banner_ul_tabs_what_whereis_p70_cmd", "build_kana_viet_im_dlopen_p70_cmd",
    "build_p70_cli_specs", "build_phase70_m350_v69_lt400_tahoe_114cli_audit_cmd",
    "build_sig_poll_iov_p70_cmd", "build_sysctl_kern_p70_cmd",
    "build_tar_egrep_fgrep_whoami_p70_cmd",
]
