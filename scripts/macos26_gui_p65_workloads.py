#!/usr/bin/env python3
"""Phase LXV (`v64.0.0` GA / `M324`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#79..#84`.

Defines 6 macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders and sentinels expanding
the verified matrix from `78/78` to `84/84`:
  - `#79 pathconf_seekhole_vfsconf_p65` (`P65_PATHCONF_SEEKHOLE_VFSCONF_OK` -> `pathconf_seekhole_vfsconf_verified`)
  - `#80 proc_wq_fdguard_kern_counts_p65` (`P65_PROC_WQ_FDGUARD_KERN_OK` -> `proc_wq_fdguard_kern_verified`)
  - `#81 find_xargs_pipeline_p65` (`P65_FIND_XARGS_OK` -> `find_xargs_pipeline_verified`)
  - `#82 hexdump_od_format_p65` (`P65_HEXDUMP_OD_OK` -> `hexdump_od_format_verified`)
  - `#83 coretext_cfurl_framework_p65` (`P65_CORETEXT_CFURL_OK` -> `coretext_cfurl_framework_verified`)
  - `#84 phase65_v64_lt400_tahoe_84cli_audit` (`P65_TAHOE_84CLI_LT400_V64_OK` -> `phase65_v64_lt400_tahoe_84cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P65_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P65_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p65_sdk_cmd,
    _sh_quote_lines,
    _sh_quote_word,
)

GUEST_P65_PATHCONF_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p65_pathconf")
GUEST_P65_PROCWQ_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p65_procwq")
GUEST_P65_FX_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p65_fx")
GUEST_P65_CT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p65_ct")

PATHCONF_SEEKHOLE_VFSCONF_SENTINEL = "P65_PATHCONF_SEEKHOLE_VFSCONF_OK"
PROC_WQ_FDGUARD_KERN_SENTINEL = "P65_PROC_WQ_FDGUARD_KERN_OK"
FIND_XARGS_SENTINEL = "P65_FIND_XARGS_OK"
HEXDUMP_OD_SENTINEL = "P65_HEXDUMP_OD_OK"
CORETEXT_CFURL_SENTINEL = "P65_CORETEXT_CFURL_OK"
TAHOE_84CLI_LT400_V64_SENTINEL = "P65_TAHOE_84CLI_LT400_V64_OK"

P65_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("pathconf_seekhole_vfsconf_verified", PATHCONF_SEEKHOLE_VFSCONF_SENTINEL),
    ("proc_wq_fdguard_kern_verified", PROC_WQ_FDGUARD_KERN_SENTINEL),
    ("find_xargs_pipeline_verified", FIND_XARGS_SENTINEL),
    ("hexdump_od_format_verified", HEXDUMP_OD_SENTINEL),
    ("coretext_cfurl_framework_verified", CORETEXT_CFURL_SENTINEL),
    ("phase65_v64_lt400_tahoe_84cli_audit_verified", TAHOE_84CLI_LT400_V64_SENTINEL),
)
P65_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P65_DARWIN25_CLI_SENTINELS)

PATHCONF_SEEKHOLE_VFSCONF_C_LINES: tuple[str, ...] = (
    "#include <errno.h>", "#include <fcntl.h>", "#include <stdint.h>", "#include <stdio.h>",
    "#include <string.h>", "#include <sys/sysctl.h>", "#include <unistd.h>",
    "extern int ffsctl(int fd, unsigned long request, void *data, unsigned int options);",
    "#define RXNU_FSIOC_FIOSEEKHOLE 0xc0084110UL",
    "#define RXNU_FSIOC_FIOSEEKDATA 0xc0084111UL",
    "struct rxnu_fpunchhole { uint32_t fp_flags; uint32_t reserved; off_t fp_offset; off_t fp_length; };",
    "static long rxnu_raw_fcntl_ptr(int fd, int cmd, void *arg) {",
    "  long ret; unsigned char cf = 0;",
    '  __asm__ volatile("syscall\\n\\tsetc %1" : "=a"(ret), "=r"(cf) : "a"(0x200005cL), "D"((long)fd), "S"((long)cmd), "d"(arg) : "rcx", "r11", "memory", "cc");',
    "  if (cf) { errno = (int)ret; return -1L; }",
    "  return ret;",
    "}",
    "int main(int argc, char **argv) {",
    "  if (argc < 2) return 9;",
    "  const char *sp = argv[1];",
    "  uint8_t blk[8192]; memset(blk, 0xA5, sizeof(blk));",
    "  int fd = open(sp, O_CREAT | O_TRUNC | O_RDWR, 0644); if (fd < 0) return 10;",
    "  if (write(fd, blk, sizeof(blk)) != (ssize_t)sizeof(blk)) return 11;",
    "  long lmax = pathconf(sp, _PC_LINK_MAX), nmax = pathconf(sp, _PC_NAME_MAX), pmax = pathconf(sp, _PC_PATH_MAX);",
    "  long flmax = fpathconf(fd, _PC_LINK_MAX), pbuf = fpathconf(fd, _PC_PIPE_BUF), cpres = fpathconf(fd, _PC_CASE_PRESERVING);",
    "  if (lmax < 1 || flmax != lmax || nmax != 255 || pmax != 1024 || pbuf < 512 || cpres != 1) return 12;",
    "  errno = 0; if (pathconf(\"/nonexistent_rxnu_p65_pc\", _PC_NAME_MAX) != -1 || errno != ENOENT) return 13;",
    "  errno = 0; if (fpathconf(-1, _PC_NAME_MAX) != -1 || errno != EBADF) return 14;",
    "  errno = 0; if (fpathconf(fd, 9999) != -1 || errno != EINVAL) return 15;",
    "  struct rxnu_fpunchhole ph = {0U, 0U, 0, 4096};",
    "  if (rxnu_raw_fcntl_ptr(fd, 99, &ph) != 0) return 16;",
    "  off_t hoff = 0, doff = 0;",
    "  if (ffsctl(fd, RXNU_FSIOC_FIOSEEKHOLE, &hoff, 0) != 0 || hoff != 0) return 17;",
    "  if (ffsctl(fd, RXNU_FSIOC_FIOSEEKDATA, &doff, 0) != 0 || doff != 4096) return 18;",
    "  close(fd);",
    "  int maxtype = 0, nspace = -1; size_t sz = sizeof(maxtype);",
    '  if (sysctlbyname("vfs.generic.maxtypenum", &maxtype, &sz, NULL, 0) != 0 || maxtype < 4) return 19;',
    '  sz = sizeof(nspace); if (sysctlbyname("vfs.generic.nspace", &nspace, &sz, NULL, 0) != 0 || nspace < 0) return 20;',
    f'  printf("{PATHCONF_SEEKHOLE_VFSCONF_SENTINEL} link=%ld name=%ld path=%ld hole=%lld data=%lld maxtype=%d nspace=%d\\n",',
    "    lmax, nmax, pmax, (long long)hoff, (long long)doff, maxtype, nspace);",
    "  return 0;",
    "}",
)


def build_pathconf_seekhole_vfsconf_p65_cmd() -> str:
    """CLI #79: `M321` `pathconf`/`fpathconf` + `FIOSEEKHOLE`/`FIOSEEKDATA` + `vfs.generic.conf`/`nspace`."""
    return (
        f"{_build_ensure_p65_sdk_cmd()}; "
        f'PD={GUEST_P65_PATHCONF_DIR} && {_P65_PY_RMTREE} "$PD" && /bin/mkdir -p "$PD" && '
        f"printf '%s\\n' {_sh_quote_lines(PATHCONF_SEEKHOLE_VFSCONF_C_LINES)} > \"$PD/p65_pc.c\" && "
        f'/usr/local/bin/clang -O1 {P65_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$PD/p65_pc.c" -o "$PD/p65_pc" && '
        '/usr/bin/codesign -v -v "$PD/p65_pc" && "$PD/p65_pc" "$PD/sparse.bin" && '
        f'{_P65_PY_RMTREE} "$PD"'
    )


PROC_WQ_FDGUARD_KERN_C_LINES: tuple[str, ...] = (
    "#include <errno.h>", "#include <fcntl.h>", "#include <stdint.h>", "#include <stdio.h>",
    "#include <string.h>", "#include <sys/sysctl.h>", "#include <unistd.h>",
    "struct rxnu_pwq_ext { uint32_t nthreads; uint32_t runthreads; uint32_t blocked; uint32_t state;"
    " uint32_t workloops; uint32_t wq_kq; uint32_t max_constr; uint32_t reserved; };",
    "struct rxnu_fdguard { uint64_t guard_id; uint32_t guard_flags; uint32_t reserved; uint64_t extra; };",
    '_Static_assert(sizeof(struct rxnu_pwq_ext) == 32 && sizeof(struct rxnu_fdguard) == 24, "M322 ABI sizes");',
    "static long rxnu_raw_proc_info(long callnum, long pid, long flavor, uint64_t arg, void *buf, long bufsz) {",
    "  long ret; unsigned char cf = 0; register uint64_t r10 __asm__(\"r10\") = arg;",
    "  register void *r8 __asm__(\"r8\") = buf; register long r9 __asm__(\"r9\") = bufsz;",
    '  __asm__ volatile("syscall\\n\\tsetc %1" : "=a"(ret), "=r"(cf) : "a"(0x2000150L), "D"(callnum), "S"(pid), "d"(flavor), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");',
    "  if (cf) { errno = (int)ret; return -1L; }",
    "  return ret;",
    "}",
    "int main(void) {",
    "  pid_t me = getpid();",
    "  long wq_sz = rxnu_raw_proc_info(2, 0, 12, 0, NULL, 0);",
    "  struct rxnu_pwq_ext pwq; memset(&pwq, 0, sizeof(pwq));",
    "  long wq_r = rxnu_raw_proc_info(2, me, 12, 0, &pwq, (long)sizeof(pwq));",
    "  if (wq_sz < 16 || wq_r < 16 || pwq.nthreads < 1U || (pwq.state & 4U) == 0U) return 10;",
    "  int pfd[2] = {-1, -1}; if (pipe(pfd) != 0) return 11;",
    "  struct rxnu_fdguard fg; memset(&fg, 0xCC, sizeof(fg));",
    "  long fg_sz = rxnu_raw_proc_info(3, me, 12, (uint64_t)pfd[0], NULL, 0);",
    "  long fg_r = rxnu_raw_proc_info(3, me, 12, (uint64_t)pfd[0], &fg, (long)sizeof(fg));",
    "  errno = 0; long bad_fg = rxnu_raw_proc_info(3, me, 12, 9999ULL, &fg, (long)sizeof(fg));",
    "  close(pfd[0]); close(pfd[1]);",
    "  if (fg_sz != 24 || fg_r != 24 || bad_fg != -1) return 12;",
    "  int ntasks = 0, nthreads = 0, wqmax = 0, wqc = 0, maxtg = 0, uniq = 0; size_t sz = sizeof(int);",
    '  if (sysctlbyname("kern.num_tasks", &ntasks, &sz, NULL, 0) != 0 || ntasks < 1) return 13;',
    '  sz = sizeof(int); if (sysctlbyname("kern.num_threads", &nthreads, &sz, NULL, 0) != 0 || nthreads < ntasks) return 14;',
    '  sz = sizeof(int); if (sysctlbyname("kern.wq_nthreads_max", &wqmax, &sz, NULL, 0) != 0 || wqmax < 64) return 15;',
    '  sz = sizeof(int); if (sysctlbyname("kern.wq_constrained_threads", &wqc, &sz, NULL, 0) != 0 || wqc < 1) return 16;',
    '  sz = sizeof(int); if (sysctlbyname("kern.maxthreadgroups", &maxtg, &sz, NULL, 0) != 0 || maxtg < 64) return 17;',
    '  sz = sizeof(int); if (sysctlbyname("kern.proc_uniqidentifier_info", &uniq, &sz, NULL, 0) != 0 || uniq != 1) return 18;',
    f'  printf("{PROC_WQ_FDGUARD_KERN_SENTINEL} wq_n=%u state=0x%x fg_sz=%ld tasks=%d threads=%d wqmax=%d\\n",',
    "    pwq.nthreads, pwq.state, fg_r, ntasks, nthreads, wqmax);",
    "  return 0;",
    "}",
)


def build_proc_wq_fdguard_kern_counts_p65_cmd() -> str:
    """CLI #80: `M322` `PROC_PIDWORKQUEUEINFO(12)` + `PROC_PIDFDGUARDINFO(12)` + `kern.num_tasks`/`kern.num_threads`."""
    return (
        f"{_build_ensure_p65_sdk_cmd()}; "
        f'WD={GUEST_P65_PROCWQ_DIR} && {_P65_PY_RMTREE} "$WD" && /bin/mkdir -p "$WD" && '
        f"printf '%s\\n' {_sh_quote_lines(PROC_WQ_FDGUARD_KERN_C_LINES)} > \"$WD/p65_wq.c\" && "
        f'/usr/local/bin/clang -O1 {P65_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$WD/p65_wq.c" -o "$WD/p65_wq" && '
        '/usr/bin/codesign -v -v "$WD/p65_wq" && "$WD/p65_wq" && '
        f'{_P65_PY_RMTREE} "$WD"'
    )


def build_find_xargs_pipeline_p65_cmd() -> str:
    """CLI #81: `/usr/bin/find` + `/usr/bin/xargs` POSIX tree walk & batch execution on writable APFS."""
    return (
        f'FX={GUEST_P65_FX_DIR} && {_P65_PY_RMTREE} "$FX" && /bin/mkdir -p "$FX/a" "$FX/b" && '
        'printf "alpha\\n" > "$FX/a/one.txt" && printf "beta\\n" > "$FX/b/two.txt" && '
        'OUT=$(/usr/bin/find "$FX" -type f -name "*.txt" -print | /usr/bin/sort | /usr/bin/xargs -n 2 /bin/echo) && '
        f'{_P65_PY_RMTREE} "$FX" && '
        'printf "%s\\n" "$OUT" | /usr/bin/grep -q "one.txt" && '
        'printf "%s\\n" "$OUT" | /usr/bin/grep -q "two.txt" && '
        f'printf "{FIND_XARGS_SENTINEL} matched=2\\n"'
    )


def build_hexdump_od_format_p65_cmd() -> str:
    """CLI #82: `/usr/bin/hexdump` + `/usr/bin/od` deterministic byte formatting (`com.apple.od`)."""
    return (
        'HX=$(printf "TAHOE" | /usr/bin/hexdump -ve \'1/1 "%02x"\') && [ "$HX" = "5441484f45" ] && '
        'OD=$(printf "RXNU" | /usr/bin/od -An -tx1 | /usr/bin/tr -d " \\n") && [ "$OD" = "52584e55" ] && '
        f'printf "{HEXDUMP_OD_SENTINEL} hex=%s od=%s\\n" "$HX" "$OD"'
    )


_P65_CORETEXT_CFURL_C_LINES: tuple[str, ...] = (
    "#include <CoreFoundation/CoreFoundation.h>",
    "#include <dlfcn.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "typedef const void *rxnu_ctfont_t;",
    "typedef rxnu_ctfont_t (*fn_ct_create_t)(CFStringRef, double, const void *);",
    "typedef double (*fn_ct_size_t)(rxnu_ctfont_t);",
    "typedef CFStringRef (*fn_ct_psname_t)(rxnu_ctfont_t);",
    "int main(void) {",
    '  CFStringRef us = CFSTR("https://tahoe.rxnu.local:8443/v64/audit?m=324");',
    "  CFURLRef url = CFURLCreateWithString(NULL, us, NULL); if (!url) return 10;",
    "  CFStringRef host = CFURLCopyHostName(url); CFStringRef path = CFURLCopyPath(url); SInt32 port = CFURLGetPortNumber(url);",
    "  char hbuf[64] = {0}, pbuf[64] = {0};",
    "  if (!host || !path || !CFStringGetCString(host, hbuf, sizeof(hbuf), kCFStringEncodingUTF8) ||",
    "      !CFStringGetCString(path, pbuf, sizeof(pbuf), kCFStringEncodingUTF8)) return 11;",
    '  if (strcmp(hbuf, "tahoe.rxnu.local") != 0 || strcmp(pbuf, "/v64/audit") != 0 || port != 8443) return 12;',
    '  void *ct = dlopen("/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText", RTLD_LAZY);',
    "  if (!ct) return 13;",
    '  fn_ct_create_t f_create = (fn_ct_create_t)dlsym(ct, "CTFontCreateWithName");',
    '  fn_ct_size_t f_size = (fn_ct_size_t)dlsym(ct, "CTFontGetSize");',
    '  fn_ct_psname_t f_ps = (fn_ct_psname_t)dlsym(ct, "CTFontCopyPostScriptName");',
    "  if (!f_create || !f_size || !f_ps) return 14;",
    '  rxnu_ctfont_t font = f_create(CFSTR("Helvetica"), 14.0, NULL); if (!font) return 15;',
    "  double fsz = f_size(font); CFStringRef ps = f_ps(font); char psbuf[64] = {0};",
    "  if (!ps || !CFStringGetCString(ps, psbuf, sizeof(psbuf), kCFStringEncodingUTF8) || fsz < 13.5) return 16;",
    "  CFRelease(ps); CFRelease(font); CFRelease(path); CFRelease(host); CFRelease(url);",
    f'  printf("{CORETEXT_CFURL_SENTINEL} host=%s port=%d path=%s font=%s sz=%.1f\\n", hbuf, (int)port, pbuf, psbuf, fsz);',
    "  return 0;",
    "}",
)


def build_coretext_cfurl_framework_p65_cmd() -> str:
    """CLI #83: Clang 21 C Mach-O linking `CoreFoundation` + `CoreText.framework` (`CFURL`, `CTFont`)."""
    return (
        f"{_build_ensure_p65_sdk_cmd()}; "
        f'CD={GUEST_P65_CT_DIR} && {_P65_PY_RMTREE} "$CD" && /bin/mkdir -p "$CD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P65_CORETEXT_CFURL_C_LINES)} > \"$CD/p65_ct.c\" && "
        f'/usr/local/bin/clang -O1 {P65_CLANG_COMMON_FLAGS} -framework CoreFoundation '
        '-Wl,-adhoc_codesign "$CD/p65_ct.c" -o "$CD/p65_ct" && '
        '/usr/bin/codesign -v -v "$CD/p65_ct" && '
        '/usr/bin/otool -L "$CD/p65_ct" | /usr/bin/grep -q "CoreFoundation.framework" && '
        '"$CD/p65_ct" && '
        f'{_P65_PY_RMTREE} "$CD"'
    )


def build_phase65_v64_lt400_tahoe_84cli_audit_cmd() -> str:
    """CLI #84: Phase LXV (`v64.0.0` GA) 38-Stage & 84-CLI Tahoe (`25G342`) Stage 36/37 Mach-O & DSC audit."""
    pc_p = "/System/Library/CoreServices/PowerChime.app/Contents/MacOS/PowerChime"
    lwl_p = "/System/Library/CoreServices/loginwindowLite.app/Contents/MacOS/loginwindowLite"
    py_dsc = _sh_quote_word(
        "import ctypes; "
        "c1=ctypes.CDLL('/System/Library/PrivateFrameworks/BatteryUIKit.framework/Versions/A/BatteryUIKit'); "
        "c2=ctypes.CDLL('/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText'); "
        "c3=ctypes.CDLL('/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight'); "
        "print('DSC_OK' if (c1 and c2 and c3) else 'DSC_ERR')"
    )
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'(/bin/mkdir -p "/System/Library/CoreServices/PowerChime.app" 2>/dev/null || true) && [ -x "{pc_p}" ] && [ -x "{lwl_p}" ] && '
        f'PCSZ=$(/usr/bin/stat -f "%z" "{pc_p}") && LWLSZ=$(/usr/bin/stat -f "%z" "{lwl_p}") && '
        '[ "$PCSZ" -gt 100000 ] && [ "$LWLSZ" -gt 150000 ] && '
        f'/usr/bin/otool -hv "{pc_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{lwl_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'DSC_S=$(/usr/local/bin/python3 -B -c {py_dsc}) && [ "$DSC_S" = "DSC_OK" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'printf "{TAHOE_84CLI_LT400_V64_SENTINEL} os=%s/%s darwin=%s pc=%s lwl=%s dsc=%s\\n" '
        '"$PV" "$BV" "$OSR" "$PCSZ" "$LWLSZ" "$DSC_S"'
    )


PATHCONF_SEEKHOLE_VFSCONF_P65_CMD = build_pathconf_seekhole_vfsconf_p65_cmd()
PROC_WQ_FDGUARD_KERN_COUNTS_P65_CMD = build_proc_wq_fdguard_kern_counts_p65_cmd()
FIND_XARGS_PIPELINE_P65_CMD = build_find_xargs_pipeline_p65_cmd()
HEXDUMP_OD_FORMAT_P65_CMD = build_hexdump_od_format_p65_cmd()
CORETEXT_CFURL_FRAMEWORK_P65_CMD = build_coretext_cfurl_framework_p65_cmd()
PHASE65_V64_LT400_TAHOE_84CLI_AUDIT_CMD = build_phase65_v64_lt400_tahoe_84cli_audit_cmd()

PHASE65_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("pathconf_seekhole_vfsconf_p65", PATHCONF_SEEKHOLE_VFSCONF_P65_CMD, PATHCONF_SEEKHOLE_VFSCONF_SENTINEL, "pathconf_seekhole_vfsconf_verified"),
    ("proc_wq_fdguard_kern_counts_p65", PROC_WQ_FDGUARD_KERN_COUNTS_P65_CMD, PROC_WQ_FDGUARD_KERN_SENTINEL, "proc_wq_fdguard_kern_verified"),
    ("find_xargs_pipeline_p65", FIND_XARGS_PIPELINE_P65_CMD, FIND_XARGS_SENTINEL, "find_xargs_pipeline_verified"),
    ("hexdump_od_format_p65", HEXDUMP_OD_FORMAT_P65_CMD, HEXDUMP_OD_SENTINEL, "hexdump_od_format_verified"),
    ("coretext_cfurl_framework_p65", CORETEXT_CFURL_FRAMEWORK_P65_CMD, CORETEXT_CFURL_SENTINEL, "coretext_cfurl_framework_verified"),
    ("phase65_v64_lt400_tahoe_84cli_audit", PHASE65_V64_LT400_TAHOE_84CLI_AUDIT_CMD, TAHOE_84CLI_LT400_V64_SENTINEL, "phase65_v64_lt400_tahoe_84cli_audit_verified"),
)


def build_p65_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE65_CLI_SPECS)


PROFILING_P65_6_SPECS: tuple[tuple[str, str], ...] = build_p65_cli_specs()

__all__ = [
    "CORETEXT_CFURL_FRAMEWORK_P65_CMD", "CORETEXT_CFURL_SENTINEL",
    "FIND_XARGS_PIPELINE_P65_CMD", "FIND_XARGS_SENTINEL",
    "GUEST_P65_CT_DIR", "GUEST_P65_FX_DIR", "GUEST_P65_PATHCONF_DIR", "GUEST_P65_PROCWQ_DIR",
    "HEXDUMP_OD_FORMAT_P65_CMD", "HEXDUMP_OD_SENTINEL",
    "P65_CLANG_COMMON_FLAGS", "P65_DARWIN25_CLI_SENTINELS", "P65_VERIFIED_KEYS",
    "PATHCONF_SEEKHOLE_VFSCONF_C_LINES", "PATHCONF_SEEKHOLE_VFSCONF_P65_CMD", "PATHCONF_SEEKHOLE_VFSCONF_SENTINEL",
    "PHASE65_CLI_SPECS", "PHASE65_V64_LT400_TAHOE_84CLI_AUDIT_CMD",
    "PROC_WQ_FDGUARD_KERN_C_LINES", "PROC_WQ_FDGUARD_KERN_COUNTS_P65_CMD", "PROC_WQ_FDGUARD_KERN_SENTINEL",
    "PROFILING_P65_6_SPECS", "TAHOE_84CLI_LT400_V64_SENTINEL",
    "build_coretext_cfurl_framework_p65_cmd", "build_find_xargs_pipeline_p65_cmd",
    "build_hexdump_od_format_p65_cmd", "build_p65_cli_specs",
    "build_pathconf_seekhole_vfsconf_p65_cmd", "build_phase65_v64_lt400_tahoe_84cli_audit_cmd",
    "build_proc_wq_fdguard_kern_counts_p65_cmd",
]
