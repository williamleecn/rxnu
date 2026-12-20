#!/usr/bin/env python3
"""Phase LXXIV (`v73.0.0` GA / `M368`–`M370`) Darwin 25 CLIs `#133..#138`.

Expands the verified matrix from `132/132` to **`138/138`** using ONLY binaries verified present in
`apfs_slt.txt`, absent from `rxnuovl1_whiteouts.json`, and unused in `p58..p73`:
  - `#133 fd_dup_cloexec_p74` (`RXNU_P74_FD_DUP_OK` -> `fd_dup_cloexec_p74_verified`)
  - `#134 sysctl_kern_p74` (`RXNU_P74_SYSCTL_OK` -> `sysctl_kern_p74_verified`)
  - `#135 zgrep_bzfgrep_compressed_p74` (`RXNU_P74_ZGREP_OK` -> `zgrep_bzfgrep_compressed_verified`)
  - `#136 sha_digest_suite_p74` (`RXNU_P74_SHA_SUITE_OK` -> `sha_digest_suite_verified`)
  - `#137 webdav_ax_dlopen_p74` (`RXNU_P74_WEBDAV_AX_DLOPEN_OK` -> `webdav_ax_dlopen_verified`)
  - `#138 phase74_v73_lt400_tahoe_138cli_audit` (`RXNU_P74_V73_138CLI_OK` -> `phase74_v73_lt400_tahoe_138cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P74_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P74_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p74_sdk_cmd,
    _sh_quote_lines,
)

GUEST_P74_FD_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p74_fd")
GUEST_P74_ZGREP_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p74_zgrep")
GUEST_P74_SHA_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p74_sha")
GUEST_P74_DL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p74_dl")

FD_DUP_CLOEXEC_P74_SENTINEL = "RXNU_P74_FD_DUP_OK"
SYSCTL_KERN_P74_SENTINEL = "RXNU_P74_SYSCTL_OK"
ZGREP_BZFGREP_SENTINEL = "RXNU_P74_ZGREP_OK"
SHA_DIGEST_SUITE_SENTINEL = "RXNU_P74_SHA_SUITE_OK"
WEBDAV_AX_DLOPEN_SENTINEL = "RXNU_P74_WEBDAV_AX_DLOPEN_OK"
TAHOE_138CLI_56STAGE_V73_SENTINEL = "RXNU_P74_V73_138CLI_OK"

P74_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("fd_dup_cloexec_p74_verified", FD_DUP_CLOEXEC_P74_SENTINEL),
    ("sysctl_kern_p74_verified", SYSCTL_KERN_P74_SENTINEL),
    ("zgrep_bzfgrep_compressed_verified", ZGREP_BZFGREP_SENTINEL),
    ("sha_digest_suite_verified", SHA_DIGEST_SUITE_SENTINEL),
    ("webdav_ax_dlopen_verified", WEBDAV_AX_DLOPEN_SENTINEL),
    ("phase74_v73_lt400_tahoe_138cli_audit_verified", TAHOE_138CLI_56STAGE_V73_SENTINEL),
)
P74_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P74_DARWIN25_CLI_SENTINELS)

FD_DUP_CLOEXEC_P74_C_LINES: tuple[str, ...] = (
    "#include <fcntl.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <unistd.h>",
    "int main(void) {",
    "  int dtsz = getdtablesize(); if (dtsz < 64) return 10;",
    "  int pfd[2] = {-1, -1}; if (pipe(pfd) != 0) return 11;",
    "  int t1 = pfd[1] + 5; int t2 = pfd[1] + 6;",
    "  int r1 = fcntl(pfd[1], 135 /* F_DUP2FD */, t1); if (r1 != t1) return 12;",
    "  int f1 = fcntl(t1, F_GETFD); if (f1 < 0) return 13;",
    "  int r2 = fcntl(pfd[0], 136 /* F_DUP2FD_CLOEXEC */, t2); if (r2 != t2) return 14;",
    "  int f2 = fcntl(t2, F_GETFD); if (f2 < 0 || (f2 & FD_CLOEXEC) == 0) return 15;",
    '  if (write(t1, "OK74", 4) != 4) return 16;',
    '  char rb[5] = {0}; if (read(t2, rb, 4) != 4 || strcmp(rb, "OK74") != 0) return 17;',
    "  close(t2); close(t1); close(pfd[0]); close(pfd[1]);",
    f'  printf("{FD_DUP_CLOEXEC_P74_SENTINEL} dtsz=%d f2=%d buf=%s\\n", dtsz, f2, rb);',
    "  return 0;",
    "}",
)


def build_fd_dup_cloexec_p74_cmd() -> str:
    """CLI #133: C probe testing F_DUP2FD (135), F_DUP2FD_CLOEXEC (136) + F_GETFD, and getdtablesize()."""
    return (
        f"{_build_ensure_p74_sdk_cmd()}; "
        f'SD={GUEST_P74_FD_DIR} && {_P74_PY_RMTREE} "$SD" && /bin/mkdir -p "$SD" && '
        f"printf '%s\\n' {_sh_quote_lines(FD_DUP_CLOEXEC_P74_C_LINES)} > \"$SD/p74_fd.c\" && "
        f'/usr/local/bin/clang -O1 {P74_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$SD/p74_fd.c" -o "$SD/p74_fd" && '
        '/usr/bin/codesign -v -v "$SD/p74_fd" && "$SD/p74_fd" && '
        f'{_P74_PY_RMTREE} "$SD"'
    )


def build_sysctl_kern_p74_cmd() -> str:
    """CLI #134: Query all 6 `kern.rxnu_p74_*` sysctl leaves via `/usr/sbin/sysctl`."""
    leaves = (
        "kern.rxnu_p74_fd_dup_cloexec_summary",
        "kern.rxnu_p74_dtablesize_nofile_summary",
        "kern.rxnu_p74_kim_ext_appex_summary",
        "kern.rxnu_p74_vim_ext_appex_summary",
        "kern.rxnu_p74_tahoe_138cli_summary",
        "kern.rxnu_p74_v73_release_readiness",
    )
    return (
        f'OUT=$(/usr/sbin/sysctl {" ".join(leaves)} 2>&1) && '
        'N=$(printf "%s\\n" "$OUT" | /usr/bin/grep -c "^kern\\.rxnu_p74_" | /usr/bin/tr -d " \\n") && '
        '[ "$N" -eq 6 ] && '
        f'printf "{SYSCTL_KERN_P74_SENTINEL} count=%s\\n" "$N"'
    )


def build_zgrep_bzfgrep_compressed_p74_cmd() -> str:
    """CLI #135: Verified unused `/usr/bin/{zgrep,zegrep,zfgrep,bzfgrep,bzegrep}` on gzip/bzip2 payloads."""
    return (
        f'ZD={GUEST_P74_ZGREP_DIR} && {_P74_PY_RMTREE} "$ZD" && /bin/mkdir -p "$ZD" && '
        'printf "alpha_1\\nrxnu_p74_hit\\nomega_9\\n" > "$ZD/raw.txt" && '
        '/usr/local/bin/gzip -c "$ZD/raw.txt" > "$ZD/raw.txt.gz" && '
        '/usr/local/bin/bzip2 -c "$ZD/raw.txt" > "$ZD/raw.txt.bz2" && '
        'ZG=$(PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/zgrep -c "rxnu_p74_hit" "$ZD/raw.txt.gz" | /usr/bin/tr -d " \\n") && [ "$ZG" = "1" ] && '
        'ZE=$(PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/zegrep -c "alpha_[0-9]" "$ZD/raw.txt.gz" | /usr/bin/tr -d " \\n") && [ "$ZE" = "1" ] && '
        'ZF=$(PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/zfgrep -c "omega_9" "$ZD/raw.txt.gz" | /usr/bin/tr -d " \\n") && [ "$ZF" = "1" ] && '
        'BF=$(PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/bzfgrep -c "rxnu_p74_hit" "$ZD/raw.txt.bz2" | /usr/bin/tr -d " \\n") && [ "$BF" = "1" ] && '
        'BE=$(PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/bzegrep -c "omega_[0-9]" "$ZD/raw.txt.bz2" | /usr/bin/tr -d " \\n") && [ "$BE" = "1" ] && '
        f'{_P74_PY_RMTREE} "$ZD" && '
        f'printf "{ZGREP_BZFGREP_SENTINEL} zg=%s ze=%s zf=%s bf=%s be=%s\\n" "$ZG" "$ZE" "$ZF" "$BF" "$BE"'
    )


def build_sha_digest_suite_p74_cmd() -> str:
    """CLI #136: Verified unused `/sbin/{sha1,sha224,sha384,sha512sum}` digest suite."""
    return (
        f'HD={GUEST_P74_SHA_DIR} && {_P74_PY_RMTREE} "$HD" && /bin/mkdir -p "$HD" && '
        'printf "rxnu_tahoe_p74\\n" > "$HD/msg.txt" && '
        'S1=$(/sbin/sha1 -q "$HD/msg.txt" | /usr/bin/tr -d " \\n") && [ "${#S1}" -eq 40 ] && '
        'S2=$(/sbin/sha224 -q "$HD/msg.txt" | /usr/bin/tr -d " \\n") && [ "${#S2}" -eq 56 ] && '
        'S3=$(/sbin/sha384 -q "$HD/msg.txt" | /usr/bin/tr -d " \\n") && [ "${#S3}" -eq 96 ] && '
        'S5=$(/sbin/sha512sum "$HD/msg.txt" | /usr/bin/awk "{print \\$1}" | /usr/bin/tr -d " \\n") && [ "${#S5}" -eq 128 ] && '
        f'{_P74_PY_RMTREE} "$HD" && '
        f'printf "{SHA_DIGEST_SUITE_SENTINEL} lens=%d/%d/%d/%d\\n" "${{#S1}}" "${{#S2}}" "${{#S3}}" "${{#S5}}"'
    )


WEBDAV_AX_DLOPEN_P74_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "int main(void) {",
    '  const char *libs[3] = {'
    '    "/System/Library/PrivateFrameworks/AccessibilitySupport.framework/Versions/A/AccessibilitySupport",'
    '    "/System/Library/PrivateFrameworks/AccessibilitySupport.framework/Versions/A/Frameworks/AccessibilityVisuals.framework/Versions/A/AccessibilityVisuals",'
    '    "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork"'
    "  };",
    "  int ok = 0;",
    "  for (int i = 0; i < 3; ++i) { void *h = dlopen(libs[i], 1); if (!h) return 10 + i; ++ok; }",
    f'  printf("{WEBDAV_AX_DLOPEN_SENTINEL} loaded=%d\\n", ok);',
    "  return 0;",
    "}",
)


def build_webdav_ax_dlopen_p74_cmd() -> str:
    """CLI #137: Zero-SDK-header `dlopen` probe on DSC `AccessibilitySupport`, `AccessibilityVisuals` & `CFNetwork`."""
    return (
        f"{_build_ensure_p74_sdk_cmd()}; "
        f'DD={GUEST_P74_DL_DIR} && {_P74_PY_RMTREE} "$DD" && /bin/mkdir -p "$DD" && '
        f"printf '%s\\n' {_sh_quote_lines(WEBDAV_AX_DLOPEN_P74_C_LINES)} > \"$DD/p74_dl.c\" && "
        f'/usr/local/bin/clang -O1 {P74_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$DD/p74_dl.c" -o "$DD/p74_dl" && '
        '/usr/bin/codesign -v -v "$DD/p74_dl" && "$DD/p74_dl" && '
        f'{_P74_PY_RMTREE} "$DD"'
    )


def build_phase74_v73_lt400_tahoe_138cli_audit_cmd() -> str:
    """CLI #138: Phase LXXIV (`v73.0.0` GA) 56-Stage & 138-CLI Tahoe (`25G342`) audit."""
    kim_p = "/System/Library/Input Methods/KoreanIM.app/Contents/PlugIns/KIM_Extension.appex/Contents/MacOS/KIM_Extension"
    vim_p = "/System/Library/Input Methods/VietnameseIM.app/Contents/PlugIns/VIM_Extension.appex/Contents/MacOS/VIM_Extension"
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'/bin/mkdir -p "$(/usr/bin/dirname "{kim_p}")" "$(/usr/bin/dirname "{vim_p}")" && [ -x "{kim_p}" ] && [ -x "{vim_p}" ] && '
        f'KIMSZ=$(/usr/bin/stat -f "%z" "{kim_p}") && VIMSZ=$(/usr/bin/stat -f "%z" "{vim_p}") && '
        '[ "$KIMSZ" -gt 100000 ] && [ "$VIMSZ" -gt 120000 ] && '
        f'/usr/bin/otool -hv "{kim_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{vim_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'(/usr/bin/printf "{TAHOE_138CLI_56STAGE_V73_SENTINEL} os=%s/%s darwin=%s kim=%s vim=%s\\n" '
        '"$PV" "$BV" "$OSR" "$KIMSZ" "$VIMSZ")'
    )


FD_DUP_CLOEXEC_P74_CMD = build_fd_dup_cloexec_p74_cmd()
SYSCTL_KERN_P74_CMD = build_sysctl_kern_p74_cmd()
ZGREP_BZFGREP_P74_CMD = build_zgrep_bzfgrep_compressed_p74_cmd()
SHA_DIGEST_SUITE_P74_CMD = build_sha_digest_suite_p74_cmd()
WEBDAV_AX_DLOPEN_P74_CMD = build_webdav_ax_dlopen_p74_cmd()
PHASE74_V73_138CLI_AUDIT_CMD = build_phase74_v73_lt400_tahoe_138cli_audit_cmd()

PHASE74_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("fd_dup_cloexec_p74", FD_DUP_CLOEXEC_P74_CMD, FD_DUP_CLOEXEC_P74_SENTINEL, "fd_dup_cloexec_p74_verified"),
    ("sysctl_kern_p74", SYSCTL_KERN_P74_CMD, SYSCTL_KERN_P74_SENTINEL, "sysctl_kern_p74_verified"),
    ("zgrep_bzfgrep_compressed_p74", ZGREP_BZFGREP_P74_CMD, ZGREP_BZFGREP_SENTINEL, "zgrep_bzfgrep_compressed_verified"),
    ("sha_digest_suite_p74", SHA_DIGEST_SUITE_P74_CMD, SHA_DIGEST_SUITE_SENTINEL, "sha_digest_suite_verified"),
    ("webdav_ax_dlopen_p74", WEBDAV_AX_DLOPEN_P74_CMD, WEBDAV_AX_DLOPEN_SENTINEL, "webdav_ax_dlopen_verified"),
    ("phase74_v73_lt400_tahoe_138cli_audit", PHASE74_V73_138CLI_AUDIT_CMD, TAHOE_138CLI_56STAGE_V73_SENTINEL, "phase74_v73_lt400_tahoe_138cli_audit_verified"),
)


def build_p74_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE74_CLI_SPECS)


PROFILING_P74_6_SPECS: tuple[tuple[str, str], ...] = build_p74_cli_specs()

__all__ = [
    "FD_DUP_CLOEXEC_P74_C_LINES", "FD_DUP_CLOEXEC_P74_CMD", "FD_DUP_CLOEXEC_P74_SENTINEL",
    "GUEST_P74_DL_DIR", "GUEST_P74_FD_DIR", "GUEST_P74_SHA_DIR", "GUEST_P74_ZGREP_DIR",
    "P74_CLANG_COMMON_FLAGS", "P74_DARWIN25_CLI_SENTINELS", "P74_VERIFIED_KEYS",
    "PHASE74_CLI_SPECS", "PHASE74_V73_138CLI_AUDIT_CMD", "PROFILING_P74_6_SPECS",
    "SHA_DIGEST_SUITE_P74_CMD", "SHA_DIGEST_SUITE_SENTINEL",
    "SYSCTL_KERN_P74_CMD", "SYSCTL_KERN_P74_SENTINEL", "TAHOE_138CLI_56STAGE_V73_SENTINEL",
    "WEBDAV_AX_DLOPEN_P74_C_LINES", "WEBDAV_AX_DLOPEN_P74_CMD", "WEBDAV_AX_DLOPEN_SENTINEL",
    "ZGREP_BZFGREP_P74_CMD", "ZGREP_BZFGREP_SENTINEL",
    "build_fd_dup_cloexec_p74_cmd", "build_p74_cli_specs",
    "build_phase74_v73_lt400_tahoe_138cli_audit_cmd", "build_sha_digest_suite_p74_cmd",
    "build_sysctl_kern_p74_cmd", "build_webdav_ax_dlopen_p74_cmd", "build_zgrep_bzfgrep_compressed_p74_cmd",
]
