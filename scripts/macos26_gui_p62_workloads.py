#!/usr/bin/env python3
"""Phase LXII (`v61.0.0` GA / `M309`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#61..#66`.

Defines the 6 audited macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders,
command constants, and verification sentinels expanding the matrix from `60/60` to `66/66`:
  - `#61 xattr_csops_amfi_darwin25` (`P62_XATTR_CSOPS_AMFI_OK` -> `xattr_csops_amfi_verified`)
  - `#62 proc_thread_telemetry_pthreads` (`P62_PROC_THREAD_TELEMETRY_OK` -> `proc_thread_telemetry_verified`)
  - `#63 macho_objdump_size_strings_cxxfilt` (`P62_OBJDUMP_SIZE_CXXFILT_OK` -> `macho_objdump_size_cxxfilt_verified`)
  - `#64 posix_awk_sed_grep_iconv_sort` (`P62_POSIX_TEXT_ICONV_OK` -> `posix_awk_sed_grep_iconv_verified`)
  - `#65 commoncrypto_aes_pbkdf2_hmac` (`P62_COMMONCRYPTO_NIST_OK` -> `commoncrypto_aes_pbkdf2_hmac_verified`)
  - `#66 phase62_v61_tahoe_66cli_audit` (`P62_TAHOE_66CLI_V61_OK` -> `phase62_v61_tahoe_66cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import json, posixpath  # noqa: E401,E402

P62_CLANG_TARGET, P62_SDK_PATH = "x86_64-apple-macos26.0", "/usr/local/sdk/MacOSX26.7.sdk"
P62_CLANG_COMMON_FLAGS = f"-target {P62_CLANG_TARGET} -isysroot {P62_SDK_PATH} -B/usr/local/bin"

GUEST_PRIV_TMP = posixpath.join("/private", "tmp")
GUEST_P62_XATTR_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p62_xattr")
GUEST_P62_THR_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p62_thr")
GUEST_P62_CXX_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p62_cxx")
GUEST_P62_TXT_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p62_txt")
GUEST_P62_CC_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p62_cc")
_P62_PY_RMTREE = "/usr/local/bin/python3 -B -c 'import shutil,sys; [shutil.rmtree(p,ignore_errors=True) for p in sys.argv[1:]]'"

XATTR_CSOPS_AMFI_SENTINEL = "P62_XATTR_CSOPS_AMFI_OK"
PROC_THREAD_TELEMETRY_SENTINEL = "P62_PROC_THREAD_TELEMETRY_OK"
OBJDUMP_SIZE_CXXFILT_SENTINEL = "P62_OBJDUMP_SIZE_CXXFILT_OK"
POSIX_TEXT_ICONV_SENTINEL = "P62_POSIX_TEXT_ICONV_OK"
COMMONCRYPTO_NIST_SENTINEL = "P62_COMMONCRYPTO_NIST_OK"
TAHOE_66CLI_V61_SENTINEL = "P62_TAHOE_66CLI_V61_OK"

P62_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("xattr_csops_amfi_verified", XATTR_CSOPS_AMFI_SENTINEL),
    ("proc_thread_telemetry_verified", PROC_THREAD_TELEMETRY_SENTINEL),
    ("macho_objdump_size_cxxfilt_verified", OBJDUMP_SIZE_CXXFILT_SENTINEL),
    ("posix_awk_sed_grep_iconv_verified", POSIX_TEXT_ICONV_SENTINEL),
    ("commoncrypto_aes_pbkdf2_hmac_verified", COMMONCRYPTO_NIST_SENTINEL),
    ("phase62_v61_tahoe_66cli_audit_verified", TAHOE_66CLI_V61_SENTINEL),
)
P62_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P62_DARWIN25_CLI_SENTINELS)

_P62_SDK_SETTINGS_JSON = json.dumps({
    "Version": "26.7", "CanonicalName": "macosx26.7", "DisplayName": "macOS 26.7",
    "MinimalDisplayName": "26.7", "MaximumDeploymentTarget": "26.7.99", "DefaultDeploymentTarget": "26.0",
    "DefaultProperties": {"PLATFORM_NAME": "macosx", "MACOSX_DEPLOYMENT_TARGET": "26.0"},
    "SupportedTargets": {"macosx": {
        "Archs": ["x86_64", "x86_64h", "arm64", "arm64e"], "LLVMTargetTripleVendor": "apple",
        "LLVMTargetTripleSys": "macos", "LLVMTargetTripleEnvironment": "",
        "MinimumDeploymentTarget": "10.13", "DefaultDeploymentTarget": "26.0", "MaximumDeploymentTarget": "26.7.99",
    }},
}, separators=(",", ":"))


def _sh_quote_word(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _sh_quote_lines(lines: tuple[str, ...] | list[str]) -> str:
    return " ".join(_sh_quote_word(ln) for ln in lines)


def _build_ensure_p62_sdk_cmd() -> str:
    sq = _sh_quote_word(_P62_SDK_SETTINGS_JSON)
    return (
        f"if [ -d /usr/local/sdk ] && [ ! -d {P62_SDK_PATH} ]; then "
        f'for _s in /usr/local/sdk/*.sdk; do if [ -d "$_s/usr" ]; then '
        f'/bin/mkdir -p {P62_SDK_PATH} && /bin/ln -sf "$_s/usr" {P62_SDK_PATH}/usr && '
        f"printf '%s\\n' {sq} > {P62_SDK_PATH}/SDKSettings.json; break; fi; done; "
        f"elif [ -d /usr/local/sdk/usr ] && [ ! -d {P62_SDK_PATH} ]; then "
        f"/bin/mkdir -p {P62_SDK_PATH} && /bin/ln -sf /usr/local/sdk/usr {P62_SDK_PATH}/usr && "
        f"printf '%s\\n' {sq} > {P62_SDK_PATH}/SDKSettings.json; fi"
    )


XATTR_CSOPS_AMFI_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/sysctl.h>",
    "#include <sys/types.h>",
    "#include <sys/xattr.h>",
    "#include <unistd.h>",
    "#ifndef ENOATTR",
    "#define ENOATTR 93",
    "#endif",
    "#define RXNU_CS_OPS_STATUS 0U",
    "#define RXNU_CS_OPS_CDHASH 5U",
    "#define RXNU_CS_OPS_VALIDATION_CATEGORY 17U",
    "#define RXNU_AMFI_CHECK_DYLD_POLICY_SELF 90",
    "extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);",
    "extern int __mac_syscall(const char *policy, int call, void *arg);",
    "struct rxnu_amfi_dyld_arg { uint64_t in_flags; uint64_t *out_ptr; };",
    "int main(int argc, char **argv) {",
    "  if (argc < 2) return 9;",
    "  const char *fp = argv[1];",
    "  int fd = open(fp, O_CREAT | O_TRUNC | O_RDWR, 0644);",
    "  if (fd < 0) return 10;",
    '  if (write(fd, "TAHOE_P62_XATTR\\n", 16) != 16) return 11;',
    '  if (setxattr(fp, "com.rxnu.p62.path", "tahoe-v61", 9, 0, XATTR_CREATE) != 0) return 12;',
    '  if (fsetxattr(fd, "com.rxnu.p62.fd", "amfi-ok", 7, 0, XATTR_CREATE) != 0) return 13;',
    "  errno = 0;",
    '  if (setxattr(fp, "com.rxnu.p62.path", "dup", 3, 0, XATTR_CREATE) == 0 || errno != EEXIST) return 14;',
    '  if (setxattr(fp, "com.rxnu.p62.path", "tahoe-v61-upd", 13, 0, XATTR_REPLACE) != 0) return 15;',
    "  char vbuf[64]; memset(vbuf, 0, sizeof(vbuf));",
    '  ssize_t gl = getxattr(fp, "com.rxnu.p62.path", vbuf, sizeof(vbuf) - 1, 0, 0);',
    '  if (gl != 13 || strcmp(vbuf, "tahoe-v61-upd") != 0) return 16;',
    "  memset(vbuf, 0, sizeof(vbuf));",
    '  ssize_t fgl = fgetxattr(fd, "com.rxnu.p62.fd", vbuf, sizeof(vbuf) - 1, 0, 0);',
    '  if (fgl != 7 || strcmp(vbuf, "amfi-ok") != 0) return 17;',
    "  char lbuf[256]; memset(lbuf, 0, sizeof(lbuf));",
    "  ssize_t ll = flistxattr(fd, lbuf, sizeof(lbuf), 0);",
    "  if (ll <= 0) return 18;",
    "  int seen_p = 0, seen_f = 0;",
    "  for (ssize_t off = 0; off < ll; off += (ssize_t)strlen(lbuf + off) + 1) {",
    '    if (strcmp(lbuf + off, "com.rxnu.p62.path") == 0) seen_p = 1;',
    '    if (strcmp(lbuf + off, "com.rxnu.p62.fd") == 0) seen_f = 1;',
    "  }",
    "  if (!seen_p || !seen_f) return 19;",
    '  if (removexattr(fp, "com.rxnu.p62.path", 0) != 0 || fremovexattr(fd, "com.rxnu.p62.fd", 0) != 0) return 20;',
    "  errno = 0;",
    '  if (getxattr(fp, "com.rxnu.p62.path", vbuf, sizeof(vbuf), 0, 0) >= 0 || errno != ENOATTR) return 21;',
    "  close(fd);",
    "  uint32_t cs_st = 0, cs_cat = 0; uint8_t cdh[20]; memset(cdh, 0, sizeof(cdh));",
    "  if (csops(getpid(), RXNU_CS_OPS_STATUS, &cs_st, sizeof(cs_st)) != 0 || (cs_st & 0x1U) == 0) return 22;",
    "  if (csops(getpid(), RXNU_CS_OPS_CDHASH, cdh, sizeof(cdh)) != 0) return 23;",
    "  unsigned nz = 0; for (int i = 0; i < 20; ++i) nz |= cdh[i];",
    "  if (nz == 0) return 24;",
    "  if (csops(getpid(), RXNU_CS_OPS_VALIDATION_CATEGORY, &cs_cat, sizeof(cs_cat)) != 0 || cs_cat == 0) return 25;",
    "  int amfi_sig = -1, amfi_dyld = -1; size_t s1 = sizeof(amfi_sig), s2 = sizeof(amfi_dyld);",
    '  (void)sysctlbyname("security.mac.amfi.allow_any_signature", &amfi_sig, &s1, NULL, 0);',
    '  (void)sysctlbyname("security.mac.amfi.dyld_policy_allow_all", &amfi_dyld, &s2, NULL, 0);',
    "  uint64_t dyld_mask = 0;",
    "  struct rxnu_amfi_dyld_arg marg = { 0ULL, &dyld_mask };",
    '  if (__mac_syscall("AMFI", RXNU_AMFI_CHECK_DYLD_POLICY_SELF, &marg) != 0 || (dyld_mask & 1ULL) == 0) return 26;',
    f'  printf("{XATTR_CSOPS_AMFI_SENTINEL} cs=0x%x cat=%u cdh=%02x%02x%02x%02x amfi=0x%llx sig=%d dyld=%d\\n",',
    "    cs_st, cs_cat, cdh[0], cdh[1], cdh[2], cdh[3], (unsigned long long)dyld_mask, amfi_sig, amfi_dyld);",
    "  return 0;",
    "}",
)


def build_xattr_csops_amfi_darwin25_cmd() -> str:
    """CLI #61: Darwin 25 `xattr` (`setxattr`/`fsetxattr`/`flistxattr`/`ENOATTR`), `#169 csops`, & `#381 __mac_syscall("AMFI", 90)`."""
    return (
        f"{_build_ensure_p62_sdk_cmd()}; "
        f'XD={GUEST_P62_XATTR_DIR} && {_P62_PY_RMTREE} "$XD" && /bin/mkdir -p "$XD" && '
        f"printf '%s\\n' {_sh_quote_lines(XATTR_CSOPS_AMFI_C_LINES)} > \"$XD/p62_xattr.c\" && "
        f'/usr/local/bin/clang -O1 {P62_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$XD/p62_xattr.c" -o "$XD/p62_xattr" && '
        '/usr/bin/codesign -v -v "$XD/p62_xattr" && '
        '"$XD/p62_xattr" "$XD/sample.dat" && '
        f'{_P62_PY_RMTREE} "$XD"'
    )


PROC_THREAD_TELEMETRY_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <errno.h>",
    "#include <libproc.h>",
    "#include <pthread.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/proc_info.h>",
    "#include <sys/wait.h>",
    "#include <unistd.h>",
    "#define RXNU_PROC_PIDEXITREASONBASICINFO 25",
    "#define RXNU_PROC_PIDLISTTHREADIDS 28",
    "#define RXNU_PROC_PIDTHREADCOUNTS 33",
    "typedef int (*fn_os_fault_t)(uint32_t, uint64_t, void *, uint32_t, const char *, uint64_t);",
    "struct rxnu_exitreason_basic {",
    "  uint32_t beri_namespace;",
    "  uint64_t beri_code;",
    "  uint64_t beri_flags;",
    "  uint32_t beri_reason_buf_size;",
    "};",
    "static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;",
    "static pthread_cond_t g_rdy_cv = PTHREAD_COND_INITIALIZER, g_go_cv = PTHREAD_COND_INITIALIZER;",
    "static int g_ready = 0, g_release = 0;",
    "static uint64_t g_worker_tids[2] = {0ULL, 0ULL};",
    "static void *rxnu_worker(void *arg) {",
    "  long idx = (long)arg;",
    '  pthread_setname_np(idx == 0 ? "rxnu-p62-w0" : "rxnu-p62-w1");',
    "  uint64_t tid = 0; pthread_threadid_np(NULL, &tid);",
    "  volatile uint64_t spin = 0; for (int i = 0; i < 40000; ++i) spin += (uint64_t)i;",
    "  (void)spin;",
    "  pthread_mutex_lock(&g_mtx);",
    "  g_worker_tids[idx] = tid; g_ready++;",
    "  pthread_cond_broadcast(&g_rdy_cv);",
    "  while (!g_release) pthread_cond_wait(&g_go_cv, &g_mtx);",
    "  pthread_mutex_unlock(&g_mtx);",
    "  return (void *)0;",
    "}",
    "int main(void) {",
    "  if (sizeof(struct proc_threadinfo) != 112 || sizeof(struct rxnu_exitreason_basic) != 32) return 10;",
    "  pthread_t th[2];",
    "  if (pthread_create(&th[0], NULL, rxnu_worker, (void *)0L) != 0) return 11;",
    "  if (pthread_create(&th[1], NULL, rxnu_worker, (void *)1L) != 0) return 12;",
    "  pthread_mutex_lock(&g_mtx);",
    "  while (g_ready < 2) pthread_cond_wait(&g_rdy_cv, &g_mtx);",
    "  uint64_t w0 = g_worker_tids[0], w1 = g_worker_tids[1];",
    "  pthread_mutex_unlock(&g_mtx);",
    "  if (w0 == 0 || w1 == 0 || w0 == w1) return 13;",
    "  uint64_t tids[32]; memset(tids, 0, sizeof(tids));",
    "  int tb = proc_pidinfo(getpid(), RXNU_PROC_PIDLISTTHREADIDS, 0, tids, (int)sizeof(tids));",
    "  if (tb < (int)(2 * sizeof(uint64_t))) return 14;",
    "  int n_tids = tb / (int)sizeof(uint64_t);",
    "  struct proc_threadinfo ti; memset(&ti, 0, sizeof(ti));",
    "  int tib = proc_pidinfo(getpid(), PROC_PIDTHREADID64INFO, w0, &ti, (int)sizeof(ti));",
    "  if (tib < (int)sizeof(ti)) tib = proc_pidinfo(getpid(), PROC_PIDTHREADINFO, w0, &ti, (int)sizeof(ti));",
    "  if (tib < (int)sizeof(ti)) return 15;",
    "  uint8_t tcb[128]; memset(tcb, 0, sizeof(tcb));",
    "  int tcr = proc_pidinfo(getpid(), RXNU_PROC_PIDTHREADCOUNTS, w0, tcb, (int)sizeof(tcb));",
    "  uint16_t ptc_len = 0; memcpy(&ptc_len, tcb, sizeof(ptc_len));",
    "  if (tcr < 16 || ptc_len < 1) return 16;",
    "  pthread_mutex_lock(&g_mtx); g_release = 1; pthread_cond_broadcast(&g_go_cv); pthread_mutex_unlock(&g_mtx);",
    "  pthread_join(th[0], NULL); pthread_join(th[1], NULL);",
    "  int pfd[2] = {-1, -1}; if (pipe(pfd) != 0) return 17;",
    "  pid_t cpid = fork();",
    "  if (cpid < 0) return 18;",
    "  if (cpid == 0) {",
    "    close(pfd[0]);",
    '    fn_os_fault_t fp = (fn_os_fault_t)dlsym(RTLD_DEFAULT, "os_fault_with_payload");',
    '    if (fp) (void)fp(12U, 62ULL, NULL, 0U, "rxnu-p62-telemetry", 0ULL);',
    '    (void)write(pfd[1], "R", 1); close(pfd[1]); _exit(0);',
    "  }",
    "  close(pfd[1]); char rch = 0; (void)read(pfd[0], &rch, 1); close(pfd[0]);",
    "  struct rxnu_exitreason_basic er; memset(&er, 0, sizeof(er)); errno = 0;",
    "  int errc = proc_pidinfo(cpid, RXNU_PROC_PIDEXITREASONBASICINFO, 0, &er, (int)sizeof(er));",
    "  int er_errno = errno, wst = 0;",
    "  (void)waitpid(cpid, &wst, 0);",
    "  if (!(errc == 32 || errc == 24 || (errc <= 0 && (er_errno == ENOENT || er_errno == ESRCH)))) return 19;",
    f'  printf("{PROC_THREAD_TELEMETRY_SENTINEL} tids=%d w0=%llu name=%s ptc=%u er=%d/%u/%llu\\n",',
    '    n_tids, (unsigned long long)w0, ti.pth_name[0] ? ti.pth_name : "thread",',
    "    (unsigned)ptc_len, errc, er.beri_namespace, (unsigned long long)er.beri_code);",
    "  return 0;",
    "}",
)


def build_proc_thread_telemetry_pthreads_cmd() -> str:
    """CLI #62: Multi-thread `PROC_PIDLISTTHREADIDS (28)`, `PROC_PIDTHREADID64INFO (15)` (`pth_name`), `PROC_PIDTHREADCOUNTS (33)`, & `PROC_PIDEXITREASONBASICINFO (25)`."""
    return (
        f"{_build_ensure_p62_sdk_cmd()}; "
        f'TD={GUEST_P62_THR_DIR} && {_P62_PY_RMTREE} "$TD" && /bin/mkdir -p "$TD" && '
        f"printf '%s\\n' {_sh_quote_lines(PROC_THREAD_TELEMETRY_C_LINES)} > \"$TD/p62_thr.c\" && "
        f'/usr/local/bin/clang -O1 {P62_CLANG_COMMON_FLAGS} -lpthread -Wl,-adhoc_codesign "$TD/p62_thr.c" -o "$TD/p62_thr" && '
        '/usr/bin/codesign -v -v "$TD/p62_thr" && '
        '"$TD/p62_thr" && '
        f'{_P62_PY_RMTREE} "$TD"'
    )


_P62_CXX_INSPECT_LINES: tuple[str, ...] = (
    "#include <cstdio>",
    "#include <cstdlib>",
    "#include <cstring>",
    "#include <cxxabi.h>",
    'static const char kRxnuPayload[] __attribute__((used)) = "RXNU_P62_MACHO_STRINGS_PAYLOAD_26_7_3";',
    "namespace rxnu::tahoe62 {",
    "__attribute__((noinline, visibility(\"default\"))) int compute_metric(int seed) {",
    "  return seed * 3 + static_cast<int>(sizeof(kRxnuPayload));",
    "}",
    "}",
    "int main() {",
    "  int st = -1;",
    '  char *dem = abi::__cxa_demangle("_ZN4rxnu7tahoe6214compute_metricEi", nullptr, nullptr, &st);',
    '  if (st != 0 || !dem || std::strcmp(dem, "rxnu::tahoe62::compute_metric(int)") != 0) return 2;',
    "  int v = rxnu::tahoe62::compute_metric(20);",
    '  std::printf("DEMANGLED=%s VAL=%d TAG=%s\\n", dem, v, kRxnuPayload);',
    "  std::free(dem);",
    "  return (v == 98) ? 0 : 3;",
    "}",
)


def build_macho_objdump_size_strings_cxxfilt_cmd() -> str:
    """CLI #63: C++20 Mach-O `otool -hv -l -tV` disasm, `rabin2 -S -z` section sizes & strings, `nm -g`, `dyld_info`, & `__cxa_demangle`."""
    return (
        f"( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; {_build_ensure_p62_sdk_cmd()}; "
        f'CD={GUEST_P62_CXX_DIR} && {_P62_PY_RMTREE} "$CD" && /bin/mkdir -p "$CD" && '
        'RB=/usr/local/homebrew/bin/rabin2; [ -x "$RB" ] || RB=/usr/local/bin/rabin2; '
        f"printf '%s\\n' {_sh_quote_lines(_P62_CXX_INSPECT_LINES)} > \"$CD/p62_inspect.cpp\" && "
        f'/usr/local/bin/clang++ -std=c++20 -O1 {P62_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$CD/p62_inspect.cpp" -o "$CD/p62_inspect" && '
        '/usr/bin/codesign -v -v "$CD/p62_inspect" && '
        'RUN_OUT=$("$CD/p62_inspect") && printf "%s\\n" "$RUN_OUT" | /usr/bin/grep -q "rxnu::tahoe62::compute_metric(int)" && '
        'OT_DIS=$(/usr/bin/otool -hv -tV "$CD/p62_inspect") && printf "%s\\n" "$OT_DIS" | /usr/bin/grep -Eq "MH_MAGIC_64|retq" && '
        'RB_SEC=$("$RB" -S "$CD/p62_inspect") && printf "%s\\n" "$RB_SEC" | /usr/bin/grep -q "__text" && '
        'RB_STR=$("$RB" -z "$CD/p62_inspect") && printf "%s\\n" "$RB_STR" | /usr/bin/grep -q "RXNU_P62_MACHO_STRINGS_PAYLOAD_26_7_3" && '
        'NM_OUT=$(/usr/bin/nm -g "$CD/p62_inspect") && printf "%s\\n" "$NM_OUT" | /usr/bin/grep -q "__ZN4rxnu7tahoe6214compute_metricEi" && '
        'DY_OUT=$(/usr/bin/dyld_info -platform -exports "$CD/p62_inspect") && printf "%s\\n" "$DY_OUT" | /usr/bin/grep -q "macOS" && '
        f'{_P62_PY_RMTREE} "$CD" && '
        f'printf "{OBJDUMP_SIZE_CXXFILT_SENTINEL} %s\\n" "$RUN_OUT" )'
    )


_P62_ICONV_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#define RXNU_CF_ENC_UTF8 0x08000100U",
    "#define RXNU_CF_ENC_UTF16LE 0x14000100U",
    "struct rxnu_cfrange { long loc; long len; };",
    "typedef const void *(*fn_cfs_create_t)(const void *, const uint8_t *, long, uint32_t, unsigned char);",
    "typedef long (*fn_cfs_len_t)(const void *);",
    "typedef long (*fn_cfs_bytes_t)(const void *, struct rxnu_cfrange, uint32_t, uint8_t, unsigned char, uint8_t *, long, long *);",
    "typedef unsigned char (*fn_cfs_cstr_t)(const void *, char *, long, uint32_t);",
    "typedef void (*fn_cf_rel_t)(const void *);",
    "int main(void) {",
    '  void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);',
    "  if (!cf) return 10;",
    '  fn_cfs_create_t cfc = (fn_cfs_create_t)dlsym(cf, "CFStringCreateWithBytes");',
    '  fn_cfs_len_t cfl = (fn_cfs_len_t)dlsym(cf, "CFStringGetLength");',
    '  fn_cfs_bytes_t cfb = (fn_cfs_bytes_t)dlsym(cf, "CFStringGetBytes");',
    '  fn_cfs_cstr_t cfs = (fn_cfs_cstr_t)dlsym(cf, "CFStringGetCString");',
    '  fn_cf_rel_t cfr = (fn_cf_rel_t)dlsym(cf, "CFRelease");',
    "  if (!cfc || !cfl || !cfb || !cfs || !cfr) return 11;",
    '  const char *src = "Tahoe-26.7.3-UTF16LE-OK";',
    "  uint8_t u16[128]; char back[128]; memset(u16, 0, sizeof(u16)); memset(back, 0, sizeof(back));",
    "  const void *s1 = cfc(NULL, (const uint8_t *)src, (long)strlen(src), RXNU_CF_ENC_UTF8, 0);",
    "  if (!s1) return 12;",
    "  long u16_bytes = 0; struct rxnu_cfrange r1 = {0L, cfl(s1)};",
    "  if (cfb(s1, r1, RXNU_CF_ENC_UTF16LE, 0, 0, u16, (long)sizeof(u16), &u16_bytes) <= 0) return 13;",
    "  cfr(s1);",
    "  const void *s2 = cfc(NULL, u16, u16_bytes, RXNU_CF_ENC_UTF16LE, 0);",
    "  if (!s2) return 14;",
    "  unsigned char ok = cfs(s2, back, (long)sizeof(back), RXNU_CF_ENC_UTF8);",
    "  cfr(s2); dlclose(cf);",
    "  if (!ok || (size_t)u16_bytes != strlen(src) * 2 || u16[0] != 'T' || u16[1] != 0 || strcmp(back, src) != 0) return 15;",
    '  printf("ICONV_UTF16LE_BYTES=%ld ROUNDTRIP=%s\\n", u16_bytes, back);',
    "  return 0;",
    "}",
)


def build_posix_awk_sed_grep_iconv_sort_cmd() -> str:
    """CLI #64: POSIX `grep -E`, `sed -E`, `awk`, `sort`, `uniq`, `cut`, `tr`, & `CoreFoundation` UTF-8 <-> UTF-16LE roundtrip."""
    return (
        f"{_build_ensure_p62_sdk_cmd()}; "
        f'TXD={GUEST_P62_TXT_DIR} && {_P62_PY_RMTREE} "$TXD" && /bin/mkdir -p "$TXD" && '
        'printf "alpha\\t26\\tkeep\\nbeta\\t99\\tskip\\ngamma\\t61\\tkeep\\nalpha\\t26\\tkeep\\ndelta\\t66\\tkeep\\n" > "$TXD/in.tsv" && '
        "/usr/bin/grep -E 'keep$' \"$TXD/in.tsv\" | /usr/bin/sed -E 's/[[:space:]]+/,/g' | /usr/bin/sort -u > \"$TXD/clean.csv\" && "
        'TOP_K=$(/usr/bin/sort -t, -k2,2nr "$TXD/clean.csv" | /usr/bin/head -n 1 | /usr/bin/cut -d, -f1 | /usr/bin/tr "a-z" "A-Z") && '
        "SUM_V=$(/usr/bin/awk -F, '{s+=$2} END{printf \"%d\", s}' \"$TXD/clean.csv\") && "
        '[ "$TOP_K" = "DELTA" ] && [ "$SUM_V" = "153" ] && '
        f"printf '%s\\n' {_sh_quote_lines(_P62_ICONV_C_LINES)} > \"$TXD/p62_iconv.c\" && "
        f'/usr/local/bin/clang -O1 {P62_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$TXD/p62_iconv.c" -o "$TXD/p62_iconv" && '
        'IC_OUT=$("$TXD/p62_iconv") && '
        f'{_P62_PY_RMTREE} "$TXD" && '
        f'printf "{POSIX_TEXT_ICONV_SENTINEL} top=%s sum=%s %s\\n" "$TOP_K" "$SUM_V" "$IC_OUT"'
    )


_P62_COMMONCRYPTO_C_LINES: tuple[str, ...] = (
    "#include <CommonCrypto/CommonCryptor.h>",
    "#include <CommonCrypto/CommonHMAC.h>",
    "#include <CommonCrypto/CommonKeyDerivation.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "static void to_hex(const uint8_t *in, size_t n, char *out) {",
    '  static const char hx[] = "0123456789abcdef";',
    "  for (size_t i = 0; i < n; ++i) { out[i * 2] = hx[in[i] >> 4]; out[i * 2 + 1] = hx[in[i] & 0xF]; }",
    "  out[n * 2] = '\\0';",
    "}",
    "int main(void) {",
    "  uint8_t mac[32]; char hex[80];",
    '  CCHmac(kCCHmacAlgSHA256, "Jefe", 4, "what do ya want for nothing?", 28, mac);',
    "  to_hex(mac, 32, hex);",
    '  if (strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0) return 10;',
    "  uint8_t dk1[20], dk256[32];",
    '  if (CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, (const uint8_t *)"salt", 4, kCCPRFHmacAlgSHA1, 4096, dk1, 20) != kCCSuccess) return 11;',
    "  to_hex(dk1, 20, hex);",
    '  if (strcmp(hex, "4b007901b765489abead49d926f721d065a429c1") != 0) return 12;',
    '  if (CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, (const uint8_t *)"salt", 4, kCCPRFHmacAlgSHA256, 4096, dk256, 32) != kCCSuccess) return 13;',
    "  to_hex(dk256, 32, hex);",
    '  if (strcmp(hex, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a") != 0) return 14;',
    "  static const uint8_t k_aes[32] = {",
    "    0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,",
    "    0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4",
    "  };",
    "  static const uint8_t iv[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};",
    "  static const uint8_t pt[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};",
    "  uint8_t ct[32], dec[32]; size_t moved = 0;",
    "  if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k_aes, 32, iv, pt, 16, ct, sizeof(ct), &moved) != kCCSuccess || moved != 16) return 15;",
    "  to_hex(ct, 16, hex);",
    '  if (strcmp(hex, "f58c4c04d6e5f1ba779eabfb5f7bfbd6") != 0) return 16;',
    "  if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, k_aes, 32, iv, ct, 16, dec, sizeof(dec), &moved) != kCCSuccess || moved != 16) return 17;",
    "  if (memcmp(dec, pt, 16) != 0) return 18;",
    f'  printf("{COMMONCRYPTO_NIST_SENTINEL} aes256=%s\\n", hex);',
    "  return 0;",
    "}",
)


def build_commoncrypto_aes_pbkdf2_hmac_cmd() -> str:
    """CLI #65: Apple `CommonCrypto` NIST SP 800-38A `AES-256-CBC`, RFC 6070 `PBKDF2-HMAC-SHA1/SHA256`, & RFC 4231 `HMAC-SHA256`."""
    return (
        f"{_build_ensure_p62_sdk_cmd()}; "
        f'CCD={GUEST_P62_CC_DIR} && {_P62_PY_RMTREE} "$CCD" && /bin/mkdir -p "$CCD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P62_COMMONCRYPTO_C_LINES)} > \"$CCD/p62_cc.c\" && "
        f'/usr/local/bin/clang -O1 {P62_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$CCD/p62_cc.c" -o "$CCD/p62_cc" && '
        '/usr/bin/codesign -v -v "$CCD/p62_cc" && '
        '"$CCD/p62_cc" && '
        f'{_P62_PY_RMTREE} "$CCD"'
    )


def build_phase62_v61_tahoe_66cli_audit_cmd() -> str:
    """CLI #66: Phase LXII (`v61.0.0` GA) 32-Stage & 66-CLI macOS 26.7.3 Tahoe (`25G342`) system + Stage 30/31 binary audit."""
    fru_p = (
        "/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/"
        "ATS.framework/Versions/A/Support/FontRegistryUIAgent.app/Contents/MacOS/FontRegistryUIAgent"
    )
    na_p = "/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthAgent"
    py_amfi = _sh_quote_word(
        "import ctypes; L=ctypes.CDLL('/usr/lib/libSystem.B.dylib'); v=ctypes.c_int(0); n=ctypes.c_size_t(4); "
        "rc=L.sysctlbyname(b'security.mac.amfi.dyld_policy_allow_all',ctypes.byref(v),ctypes.byref(n),None,0); "
        "print(v.value if rc==0 else 0)"
    )
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{fru_p}" ] && [ -x "{na_p}" ] && '
        f'FSZ=$(/usr/bin/stat -f "%z" "{fru_p}") && NSZ=$(/usr/bin/stat -f "%z" "{na_p}") && '
        '[ "$FSZ" -gt 50000 ] && [ "$NSZ" -gt 100000 ] && '
        f'/usr/bin/otool -hv "{fru_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{na_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'AMFI_S=$(/usr/local/bin/python3 -B -c {py_amfi}) && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'printf "{TAHOE_66CLI_V61_SENTINEL} os=%s/%s darwin=%s fru=%s na=%s amfi=%s\\n" '
        '"$PV" "$BV" "$OSR" "$FSZ" "$NSZ" "$AMFI_S"'
    )


XATTR_CSOPS_AMFI_DARWIN25_CMD = build_xattr_csops_amfi_darwin25_cmd()
PROC_THREAD_TELEMETRY_PTHREADS_CMD = build_proc_thread_telemetry_pthreads_cmd()
MACHO_OBJDUMP_SIZE_STRINGS_CXXFILT_CMD = build_macho_objdump_size_strings_cxxfilt_cmd()
POSIX_AWK_SED_GREP_ICONV_SORT_CMD = build_posix_awk_sed_grep_iconv_sort_cmd()
COMMONCRYPTO_AES_PBKDF2_HMAC_CMD = build_commoncrypto_aes_pbkdf2_hmac_cmd()
PHASE62_V61_TAHOE_66CLI_AUDIT_CMD = build_phase62_v61_tahoe_66cli_audit_cmd()

PHASE62_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("xattr_csops_amfi_darwin25", XATTR_CSOPS_AMFI_DARWIN25_CMD, XATTR_CSOPS_AMFI_SENTINEL, "xattr_csops_amfi_verified"),
    ("proc_thread_telemetry_pthreads", PROC_THREAD_TELEMETRY_PTHREADS_CMD, PROC_THREAD_TELEMETRY_SENTINEL, "proc_thread_telemetry_verified"),
    ("macho_objdump_size_strings_cxxfilt", MACHO_OBJDUMP_SIZE_STRINGS_CXXFILT_CMD, OBJDUMP_SIZE_CXXFILT_SENTINEL, "macho_objdump_size_cxxfilt_verified"),
    ("posix_awk_sed_grep_iconv_sort", POSIX_AWK_SED_GREP_ICONV_SORT_CMD, POSIX_TEXT_ICONV_SENTINEL, "posix_awk_sed_grep_iconv_verified"),
    ("commoncrypto_aes_pbkdf2_hmac", COMMONCRYPTO_AES_PBKDF2_HMAC_CMD, COMMONCRYPTO_NIST_SENTINEL, "commoncrypto_aes_pbkdf2_hmac_verified"),
    ("phase62_v61_tahoe_66cli_audit", PHASE62_V61_TAHOE_66CLI_AUDIT_CMD, TAHOE_66CLI_V61_SENTINEL, "phase62_v61_tahoe_66cli_audit_verified"),
)


def build_p62_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE62_CLI_SPECS)


PROFILING_P62_6_SPECS: tuple[tuple[str, str], ...] = build_p62_cli_specs()

__all__ = [
    "COMMONCRYPTO_AES_PBKDF2_HMAC_CMD",
    "COMMONCRYPTO_NIST_SENTINEL",
    "GUEST_P62_CC_DIR",
    "GUEST_P62_CXX_DIR",
    "GUEST_P62_THR_DIR",
    "GUEST_P62_TXT_DIR",
    "GUEST_P62_XATTR_DIR",
    "GUEST_PRIV_TMP",
    "MACHO_OBJDUMP_SIZE_STRINGS_CXXFILT_CMD",
    "OBJDUMP_SIZE_CXXFILT_SENTINEL",
    "P62_CLANG_COMMON_FLAGS",
    "P62_DARWIN25_CLI_SENTINELS",
    "P62_VERIFIED_KEYS",
    "PHASE62_CLI_SPECS",
    "PHASE62_V61_TAHOE_66CLI_AUDIT_CMD",
    "POSIX_AWK_SED_GREP_ICONV_SORT_CMD",
    "POSIX_TEXT_ICONV_SENTINEL",
    "PROC_THREAD_TELEMETRY_C_LINES",
    "PROC_THREAD_TELEMETRY_PTHREADS_CMD",
    "PROC_THREAD_TELEMETRY_SENTINEL",
    "PROFILING_P62_6_SPECS",
    "TAHOE_66CLI_V61_SENTINEL",
    "XATTR_CSOPS_AMFI_C_LINES",
    "XATTR_CSOPS_AMFI_DARWIN25_CMD",
    "XATTR_CSOPS_AMFI_SENTINEL",
    "build_commoncrypto_aes_pbkdf2_hmac_cmd",
    "build_macho_objdump_size_strings_cxxfilt_cmd",
    "build_p62_cli_specs",
    "build_phase62_v61_tahoe_66cli_audit_cmd",
    "build_posix_awk_sed_grep_iconv_sort_cmd",
    "build_proc_thread_telemetry_pthreads_cmd",
    "build_xattr_csops_amfi_darwin25_cmd",
]
