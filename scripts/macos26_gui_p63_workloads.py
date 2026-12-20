#!/usr/bin/env python3
"""Phase LXIII (`v62.0.0` GA / `M314`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#67..#72`.

Defines the 6 audited macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders,
command constants, and verification sentinels expanding the matrix from `66/66` to `72/72`:
  - `#67 fcntl_dataprotect_attribution_tag` (`P63_FCNTL_DATAPROTECT_ATTRTAG_OK` -> `fcntl_dataprotect_attrtag_verified`)
  - `#68 proc_ipctable_dyld_coalitions_udata` (`P63_PROC_IPC_DYLD_COAL_UDATA_OK` -> `proc_ipc_dyld_coal_udata_verified`)
  - `#69 accelerate_vdsp_cblas_simd_f64` (`P63_ACCELERATE_VDSP_BLAS_OK` -> `accelerate_vdsp_cblas_verified`)
  - `#70 compression_framework_lzfse_lz4` (`P63_APPLE_COMPRESSION_LZFSE_OK` -> `compression_lzfse_lz4_verified`)
  - `#71 foundation_json_bplist_uuid_url` (`P63_FOUNDATION_JSON_BPLIST_OK` -> `foundation_json_bplist_verified`)
  - `#72 phase63_v62_lt500_tahoe_72cli_audit` (`P63_TAHOE_72CLI_LT500_V62_OK` -> `phase63_v62_tahoe_72cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P63_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P63_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p63_sdk_cmd,
    _sh_quote_lines,
    _sh_quote_word,
)

GUEST_P63_FCNTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p63_fcntl")
GUEST_P63_PROC_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p63_proc")
GUEST_P63_ACCEL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p63_accel")
GUEST_P63_COMP_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p63_comp")
GUEST_P63_FOUND_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p63_found")

FCNTL_DATAPROTECT_ATTRTAG_SENTINEL = "P63_FCNTL_DATAPROTECT_ATTRTAG_OK"
PROC_IPC_DYLD_COAL_UDATA_SENTINEL = "P63_PROC_IPC_DYLD_COAL_UDATA_OK"
ACCELERATE_VDSP_BLAS_SENTINEL = "P63_ACCELERATE_VDSP_BLAS_OK"
APPLE_COMPRESSION_LZFSE_SENTINEL = "P63_APPLE_COMPRESSION_LZFSE_OK"
FOUNDATION_JSON_BPLIST_SENTINEL = "P63_FOUNDATION_JSON_BPLIST_OK"
TAHOE_72CLI_LT500_V62_SENTINEL = "P63_TAHOE_72CLI_LT500_V62_OK"

P63_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("fcntl_dataprotect_attrtag_verified", FCNTL_DATAPROTECT_ATTRTAG_SENTINEL),
    ("proc_ipc_dyld_coal_udata_verified", PROC_IPC_DYLD_COAL_UDATA_SENTINEL),
    ("accelerate_vdsp_cblas_verified", ACCELERATE_VDSP_BLAS_SENTINEL),
    ("compression_lzfse_lz4_verified", APPLE_COMPRESSION_LZFSE_SENTINEL),
    ("foundation_json_bplist_verified", FOUNDATION_JSON_BPLIST_SENTINEL),
    ("phase63_v62_tahoe_72cli_audit_verified", TAHOE_72CLI_LT500_V62_SENTINEL),
)
P63_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P63_DARWIN25_CLI_SENTINELS)

FCNTL_DATAPROTECT_ATTRTAG_C_LINES: tuple[str, ...] = (
    "#include <errno.h>", "#include <fcntl.h>", "#include <stdint.h>", "#include <stdio.h>", "#include <string.h>", "#include <unistd.h>",
    "#define RXNU_F_GETPROTECTIONCLASS 63", "#define RXNU_F_SETPROTECTIONCLASS 64",
    "#define RXNU_F_GETPROTECTIONLEVEL 77", "#define RXNU_F_ATTRIBUTION_TAG 111",
    "#define RXNU_ATTR_CREATE 0x1U", "#define RXNU_ATTR_DELETE 0x2U", "#define RXNU_ATTR_QUERY 0x4U",
    "struct rxnu_fattributiontag { uint32_t ft_flags; uint32_t _pad0; uint64_t ft_hash; char ft_attribution_name[255]; uint8_t _pad1; };",
    '_Static_assert(sizeof(struct rxnu_fattributiontag) == 272, "fattributiontag_t must be 272 bytes on x86_64");',
    "static long rxnu_raw_fcntl_ptr(long sysno, int fd, int cmd, void *arg) {",
    "  long ret; unsigned char cf = 0;",
    '  __asm__ volatile("syscall\\n\\tsetc %1" : "=a"(ret), "=r"(cf) : "a"(sysno), "D"((long)fd), "S"((long)cmd), "d"(arg) : "rcx", "r11", "memory", "cc");',
    "  if (cf) { errno = (int)ret; return -1L; }",
    "  return ret;",
    "}",
    "int main(int argc, char **argv) {",
    "  if (argc < 2) return 9;",
    "  int fd = open(argv[1], O_CREAT | O_TRUNC | O_RDWR, 0644); if (fd < 0) return 10;",
    '  if (write(fd, "TAHOE_P63_DP\\n", 13) != 13) return 11;',
    "  int lvl = fcntl(fd, RXNU_F_GETPROTECTIONLEVEL); if (lvl != 2) return 12;",
    "  int cls0 = fcntl(fd, RXNU_F_GETPROTECTIONCLASS); if (cls0 != 4) return 13;",
    "  for (int c = 1; c <= 6; ++c) {",
    "    if (fcntl(fd, RXNU_F_SETPROTECTIONCLASS, c) != 0) return 14;",
    "    if (fcntl(fd, RXNU_F_GETPROTECTIONCLASS) != c) return 15;",
    "  }",
    "  errno = 0; if (fcntl(fd, RXNU_F_SETPROTECTIONCLASS, 99) != -1 || errno != EINVAL) return 16;",
    "  struct rxnu_fattributiontag tag; memset(&tag, 0, sizeof(tag));",
    '  tag.ft_flags = RXNU_ATTR_CREATE; strncpy(tag.ft_attribution_name, "com.rxnu.tahoe.p63.attr", 254);',
    "  if (rxnu_raw_fcntl_ptr(0x200005cL, fd, RXNU_F_ATTRIBUTION_TAG, &tag) != 0) return 17;",
    "  uint64_t c_hash = tag.ft_hash;",
    "  memset(&tag, 0, sizeof(tag)); tag.ft_flags = RXNU_ATTR_QUERY;",
    "  if (rxnu_raw_fcntl_ptr(0x2000196L, fd, RXNU_F_ATTRIBUTION_TAG, &tag) != 0) return 18;",
    '  if (tag.ft_hash == 0 || (c_hash != 0 && tag.ft_hash != c_hash) || strcmp(tag.ft_attribution_name, "com.rxnu.tahoe.p63.attr") != 0) return 19;',
    "  uint64_t q_hash = tag.ft_hash;",
    '  memset(&tag, 0, sizeof(tag)); tag.ft_flags = RXNU_ATTR_DELETE; strncpy(tag.ft_attribution_name, "com.rxnu.tahoe.p63.attr", 254);',
    "  if (rxnu_raw_fcntl_ptr(0x200005cL, fd, RXNU_F_ATTRIBUTION_TAG, &tag) != 0) return 20;",
    "  memset(&tag, 0, sizeof(tag)); tag.ft_flags = RXNU_ATTR_QUERY;",
    "  if (rxnu_raw_fcntl_ptr(0x2000196L, fd, RXNU_F_ATTRIBUTION_TAG, &tag) != 0 || tag.ft_hash != 0 || tag.ft_attribution_name[0] != '\\0') return 21;",
    "  close(fd);",
    f'  printf("{FCNTL_DATAPROTECT_ATTRTAG_SENTINEL} lvl=%d cls0=%d cls6=6 hash=0x%llx\\n", lvl, cls0, (unsigned long long)q_hash);',
    "  return 0;",
    "}",
)


def build_fcntl_dataprotect_attribution_tag_cmd() -> str:
    """CLI #67: `M311` `fcntl` `F_GETPROTECTIONCLASS(63)` / `F_SETPROTECTIONCLASS(64)` / `F_GETPROTECTIONLEVEL(77)` & `272`-B `F_ATTRIBUTION_TAG(107)`."""
    return (
        f"{_build_ensure_p63_sdk_cmd()}; "
        f'FD={GUEST_P63_FCNTL_DIR} && {_P63_PY_RMTREE} "$FD" && /bin/mkdir -p "$FD" && '
        f"printf '%s\\n' {_sh_quote_lines(FCNTL_DATAPROTECT_ATTRTAG_C_LINES)} > \"$FD/p63_fcntl.c\" && "
        f'/usr/local/bin/clang -O1 {P63_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$FD/p63_fcntl.c" -o "$FD/p63_fcntl" && '
        '/usr/bin/codesign -v -v "$FD/p63_fcntl" && "$FD/p63_fcntl" "$FD/dp.dat" && '
        f'{_P63_PY_RMTREE} "$FD"'
    )


PROC_IPC_DYLD_COAL_UDATA_C_LINES: tuple[str, ...] = (
    "#include <errno.h>", "#include <mach/mach.h>", "#include <stdint.h>", "#include <stdio.h>", "#include <string.h>", "#include <sys/types.h>", "#include <unistd.h>",
    "struct rxnu_ipctableinfo { uint32_t table_size; uint32_t table_free; };",
    "struct rxnu_dyldinfo { uint64_t all_image_info_addr; uint64_t all_image_info_size; int32_t all_image_info_format; int32_t _pad; };",
    "struct rxnu_coalinfo { uint64_t coalition_id; uint32_t coalition_type; uint32_t _pad; uint64_t coalition_tasks; uint64_t reserved[2]; };",
    '_Static_assert(sizeof(struct rxnu_ipctableinfo) == 8 && sizeof(struct rxnu_dyldinfo) == 24 && sizeof(struct rxnu_coalinfo) == 40, "M312 ABI sizes");',
    "static long rxnu_raw_proc_info(long callnum, long pid, long flavor, uint64_t arg, void *buf, long bufsz) {",
    "  long ret; unsigned char cf = 0; register uint64_t r10 __asm__(\"r10\") = arg;",
    "  register void *r8 __asm__(\"r8\") = buf; register long r9 __asm__(\"r9\") = bufsz;",
    '  __asm__ volatile("syscall\\n\\tsetc %1" : "=a"(ret), "=r"(cf) : "a"(0x2000150L), "D"(callnum), "S"(pid), "d"(flavor), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");',
    "  if (cf) { errno = (int)ret; return -1L; }",
    "  return ret;",
    "}",
    "int main(void) {",
    "  pid_t me = getpid(); struct rxnu_ipctableinfo ipc0, ipc1; memset(&ipc0, 0, sizeof(ipc0)); memset(&ipc1, 0, sizeof(ipc1));",
    "  if (rxnu_raw_proc_info(2, me, 32, 0, &ipc0, sizeof(ipc0)) != 8 || ipc0.table_size < 16 || ipc0.table_free >= ipc0.table_size) return 10;",
    "  mach_port_t mp = MACH_PORT_NULL;",
    "  if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mp) != KERN_SUCCESS) return 11;",
    "  if (rxnu_raw_proc_info(2, 0, 32, 0, &ipc1, sizeof(ipc1)) != 8) return 12;",
    "  uint32_t used0 = ipc0.table_size - ipc0.table_free, used1 = ipc1.table_size - ipc1.table_free;",
    "  (void)mach_port_mod_refs(mach_task_self(), mp, MACH_PORT_RIGHT_RECEIVE, -1);",
    "  if (used1 < used0 + 1) return 13;",
    "  struct rxnu_dyldinfo dy; memset(&dy, 0, sizeof(dy));",
    "  if (rxnu_raw_proc_info(2, me, 1027, 0, &dy, sizeof(dy)) != 24 || dy.all_image_info_addr == 0 || dy.all_image_info_size < 32 || dy.all_image_info_format != 2) return 14;",
    "  struct rxnu_coalinfo coals[8]; memset(coals, 0, sizeof(coals));",
    "  long cb = rxnu_raw_proc_info(11, 1, 0, 0, coals, (long)sizeof(coals));",
    "  if (cb < 40 || (cb % 40) != 0 || coals[0].coalition_id < 1 || coals[0].coalition_tasks < 1) return 15;",
    "  uint32_t fghw_reason = 0;",
    "  if (rxnu_raw_proc_info(12, me, 0, 0, &fghw_reason, sizeof(fghw_reason)) != 1 || fghw_reason != 1U) return 16;",
    "  uint64_t u_set = 0x52584E5536324F4BULL, u_get = 0ULL;",
    "  if (rxnu_raw_proc_info(14, 0, 2, 0, &u_set, 8) != 0) return 17;",
    "  if (rxnu_raw_proc_info(14, me, 1, 0, &u_get, 8) != 0 || u_get != u_set) return 18;",
    f'  printf("{PROC_IPC_DYLD_COAL_UDATA_SENTINEL} ipc=%u/%u->%u dyld=0x%llx/%d coals=%ld fghw=%u udata=0x%llx\\n",',
    "    ipc0.table_size, used0, used1, (unsigned long long)dy.all_image_info_addr, dy.all_image_info_format,",
    "    cb / 40L, fghw_reason, (unsigned long long)u_get);",
    "  return 0;",
    "}",
)


def build_proc_ipctable_dyld_coalitions_udata_cmd() -> str:
    """CLI #68: `M312` raw `#336 __proc_info` `PROC_PIDIPCTABLEINFO(16)`, `PROC_PIDDYLDINFO(27)`, `LISTCOALITIONS(10)`, `CANUSEFGHW(11)`, & `UDATA_INFO(13)`."""
    return (
        f"{_build_ensure_p63_sdk_cmd()}; "
        f'PD={GUEST_P63_PROC_DIR} && {_P63_PY_RMTREE} "$PD" && /bin/mkdir -p "$PD" && '
        f"printf '%s\\n' {_sh_quote_lines(PROC_IPC_DYLD_COAL_UDATA_C_LINES)} > \"$PD/p63_proc.c\" && "
        f'/usr/local/bin/clang -O1 {P63_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$PD/p63_proc.c" -o "$PD/p63_proc" && '
        '/usr/bin/codesign -v -v "$PD/p63_proc" && "$PD/p63_proc" && '
        f'{_P63_PY_RMTREE} "$PD"'
    )


_TBD_HDR = ("-" * 3) + " !tapi-tbd"
_P63_ACCELERATE_TBD_LINES: tuple[str, ...] = (
    _TBD_HDR,
    "tbd-version: 4",
    "targets: [ x86_64-macos ]",
    "install-name: '/System/Library/Frameworks/Accelerate.framework/Versions/A/Accelerate'",
    "exports:",
    "  - targets: [ x86_64-macos ]",
    "    symbols: [ _vDSP_dotprD, _vDSP_sveD, _vDSP_mmulD, _cblas_dgemm ]",
    "...",
)
_P63_ACCELERATE_H_LINES: tuple[str, ...] = (
    "#ifndef RXNU_ACCELERATE_H", "#define RXNU_ACCELERATE_H",
    "typedef unsigned long vDSP_Length; typedef long vDSP_Stride;",
    "enum CBLAS_ORDER { CblasRowMajor = 101, CblasColMajor = 102 };",
    "enum CBLAS_TRANSPOSE { CblasNoTrans = 111, CblasTrans = 112, CblasConjTrans = 113 };",
    "void vDSP_dotprD(const double *A, vDSP_Stride IA, const double *B, vDSP_Stride IB, double *C, vDSP_Length N);",
    "void vDSP_sveD(const double *A, vDSP_Stride IA, double *C, vDSP_Length N);",
    "void vDSP_mmulD(const double *A, vDSP_Stride IA, const double *B, vDSP_Stride IB, double *C, vDSP_Stride IC, vDSP_Length M, vDSP_Length N, vDSP_Length P);",
    "void cblas_dgemm(enum CBLAS_ORDER Order, enum CBLAS_TRANSPOSE TransA, enum CBLAS_TRANSPOSE TransB, int M, int N, int K, double alpha, const double *A, int lda, const double *B, int ldb, double beta, double *C, int ldc);",
    "#endif",
)
_P63_ACCELERATE_C_LINES: tuple[str, ...] = (
    "#include <Accelerate/Accelerate.h>", "#include <math.h>", "#include <stdio.h>", "#include <string.h>",
    "int main(void) {",
    "  double a[8] = {1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0};",
    "  double b[8] = {8.0, 7.0, 6.0, 5.0, 4.0, 3.0, 2.0, 1.0};",
    "  double dot = 0.0, sum = 0.0;",
    "  vDSP_dotprD(a, 1, b, 1, &dot, 8);",
    "  vDSP_sveD(a, 1, &sum, 8);",
    "  if (fabs(dot - 120.0) > 1e-11 || fabs(sum - 36.0) > 1e-11) return 10;",
    "  double m1[9] = {1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 10.0};",
    "  double m2[9] = {2.0, 0.0, 1.0, 1.0, 3.0, 2.0, 0.0, 1.0, 4.0};",
    "  double c_vdsp[9], c_blas[9]; memset(c_vdsp, 0, sizeof(c_vdsp)); memset(c_blas, 0, sizeof(c_blas));",
    "  vDSP_mmulD(m1, 1, m2, 1, c_vdsp, 1, 3, 3, 3);",
    "  cblas_dgemm(CblasRowMajor, CblasNoTrans, CblasNoTrans, 3, 3, 3, 1.0, m1, 3, m2, 3, 0.0, c_blas, 3);",
    "  static const double exp_m[9] = {4.0, 9.0, 17.0, 13.0, 21.0, 38.0, 22.0, 34.0, 63.0};",
    "  for (int i = 0; i < 9; ++i) {",
    "    if (fabs(c_vdsp[i] - exp_m[i]) > 1e-11 || fabs(c_blas[i] - exp_m[i]) > 1e-11) return 11 + i;",
    "  }",
    f'  printf("{ACCELERATE_VDSP_BLAS_SENTINEL} dot=%.1f sum=%.1f dgemm_c8=%.1f\\n", dot, sum, c_blas[8]);',
    "  return 0;",
    "}",
)


def build_accelerate_vdsp_cblas_simd_f64_cmd() -> str:
    """CLI #69: Clang 21 C Mach-O linking `-framework Accelerate` (`vDSP_dotprD`, `vDSP_sveD`, `vDSP_mmulD`, & `cblas_dgemm`)."""
    return (
        f"{_build_ensure_p63_sdk_cmd()}; "
        f'AD={GUEST_P63_ACCEL_DIR} && {_P63_PY_RMTREE} "$AD" && /bin/mkdir -p "$AD/Accelerate.framework/Headers" && '
        f"printf '%s\\n' {_sh_quote_lines(_P63_ACCELERATE_TBD_LINES)} > \"$AD/Accelerate.framework/Accelerate.tbd\" && "
        f"printf '%s\\n' {_sh_quote_lines(_P63_ACCELERATE_H_LINES)} > \"$AD/Accelerate.framework/Headers/Accelerate.h\" && "
        f"printf '%s\\n' {_sh_quote_lines(_P63_ACCELERATE_C_LINES)} > \"$AD/p63_accel.c\" && "
        f'/usr/local/bin/clang -O2 {P63_CLANG_COMMON_FLAGS} -F"$AD" -framework Accelerate -Wl,-adhoc_codesign "$AD/p63_accel.c" -o "$AD/p63_accel" && '
        '/usr/bin/codesign -v -v "$AD/p63_accel" && '
        '/usr/bin/otool -L "$AD/p63_accel" | /usr/bin/grep -q "Accelerate.framework/Versions/A/Accelerate" && '
        '"$AD/p63_accel" && '
        f'{_P63_PY_RMTREE} "$AD"'
    )


_P63_COMPRESSION_C_LINES: tuple[str, ...] = (
    "#include <compression.h>", "#include <stdint.h>", "#include <stdio.h>", "#include <stdlib.h>", "#include <string.h>",
    "static int verify_alg(compression_algorithm alg, const uint8_t *src, size_t n, size_t *out_csz) {",
    "  uint8_t *cbuf = (uint8_t *)malloc(n + 1024), *dbuf = (uint8_t *)malloc(n + 64);",
    "  if (!cbuf || !dbuf) return -1;",
    "  size_t csz = compression_encode_buffer(cbuf, n + 1024, src, n, NULL, alg);",
    "  if (csz == 0 || csz >= n) { free(cbuf); free(dbuf); return -2; }",
    "  size_t dsz = compression_decode_buffer(dbuf, n + 64, cbuf, csz, NULL, alg);",
    "  int ok = (dsz == n && memcmp(dbuf, src, n) == 0) ? 0 : -3;",
    "  *out_csz = csz; free(cbuf); free(dbuf); return ok;",
    "}",
    "int main(void) {",
    "  const size_t N = 8192; uint8_t *src = (uint8_t *)malloc(N); if (!src) return 9;",
    '  const char *pat = "RXNU-macOS-Tahoe-26.7.3-25G342-Darwin-25.6.0-Apple-Compression-LZFSE-LZ4-ZLIB|";',
    "  size_t plen = strlen(pat);",
    "  for (size_t i = 0; i < N; ++i) src[i] = (uint8_t)(pat[i % plen] ^ (uint8_t)((i >> 6) & 3U));",
    "  size_t c_lzfse = 0, c_lz4 = 0, c_zlib = 0;",
    "  if (verify_alg(COMPRESSION_LZFSE, src, N, &c_lzfse) != 0) return 10;",
    "  if (verify_alg(COMPRESSION_LZ4, src, N, &c_lz4) != 0) return 11;",
    "  if (verify_alg(COMPRESSION_ZLIB, src, N, &c_zlib) != 0) return 12;",
    "  free(src);",
    f'  printf("{APPLE_COMPRESSION_LZFSE_SENTINEL} raw=%zu lzfse=%zu lz4=%zu zlib=%zu\\n", N, c_lzfse, c_lz4, c_zlib);',
    "  return 0;",
    "}",
)


def build_compression_framework_lzfse_lz4_cmd() -> str:
    """CLI #70: Clang 21 C Mach-O linking `/usr/lib/libcompression.dylib` (`COMPRESSION_LZFSE`, `COMPRESSION_LZ4`, `COMPRESSION_ZLIB`)."""
    return (
        f"{_build_ensure_p63_sdk_cmd()}; "
        f'CPD={GUEST_P63_COMP_DIR} && {_P63_PY_RMTREE} "$CPD" && /bin/mkdir -p "$CPD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P63_COMPRESSION_C_LINES)} > \"$CPD/p63_comp.c\" && "
        f'/usr/local/bin/clang -O2 {P63_CLANG_COMMON_FLAGS} -lcompression -Wl,-adhoc_codesign "$CPD/p63_comp.c" -o "$CPD/p63_comp" && '
        '/usr/bin/codesign -v -v "$CPD/p63_comp" && "$CPD/p63_comp" && '
        f'{_P63_PY_RMTREE} "$CPD"'
    )


_P63_FOUNDATION_OBJC_LINES: tuple[str, ...] = (
    "#import <Foundation/Foundation.h>", "#include <stdio.h>", "#include <string.h>",
    "int main(void) {",
    "  @autoreleasepool {",
    "    NSUUID *u1 = [NSUUID UUID]; NSString *us = [u1 UUIDString];",
    "    if (!us || [us length] != 36) return 10;",
    "    NSUUID *u2 = [[NSUUID alloc] initWithUUIDString:us];",
    "    if (!u2 || ![u1 isEqual:u2]) return 11;",
    '    NSDictionary *payload = @{@"os": @"macOS Tahoe 26.7.3", @"build": @"25G342", @"stages": @34, @"clis": @72, @"uuid": us};',
    "    NSError *err = nil;",
    "    NSData *jdat = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&err];",
    "    if (!jdat || err || [jdat length] < 40) return 12;",
    "    NSDictionary *jback = [NSJSONSerialization JSONObjectWithData:jdat options:0 error:&err];",
    '    if (![jback isKindOfClass:[NSDictionary class]] || ![[jback[@"stages"] description] isEqualToString:@"34"]) return 13;',
    "    NSData *bpl = [NSPropertyListSerialization dataWithPropertyList:payload format:NSPropertyListBinaryFormat_v1_0 options:0 error:&err];",
    '    if (!bpl || err || [bpl length] < 32 || memcmp([bpl bytes], "bplist00", 8) != 0) return 14;',
    "    NSPropertyListFormat fmt = 0;",
    "    NSDictionary *pback = [NSPropertyListSerialization propertyListWithData:bpl options:0 format:&fmt error:&err];",
    '    if (fmt != NSPropertyListBinaryFormat_v1_0 || ![[pback[@"build"] description] isEqualToString:@"25G342"]) return 15;',
    '    NSURLComponents *uc = [NSURLComponents componentsWithString:@"https://sso.rxnu-tahoe.internal:8443/v62/auth?stage=34&clis=72"];',
    '    if (!uc || ![[uc host] isEqualToString:@"sso.rxnu-tahoe.internal"] || [[uc port] intValue] != 8443) return 16;',
    "    NSArray<NSURLQueryItem *> *qi = [uc queryItems];",
    '    if ([qi count] != 2 || ![[qi[0] name] isEqualToString:@"stage"] || ![[qi[1] value] isEqualToString:@"72"]) return 17;',
    f'    printf("{FOUNDATION_JSON_BPLIST_SENTINEL} json=%lu bplist=%lu uuid=%s host=%s\\n",',
    "      (unsigned long)[jdat length], (unsigned long)[bpl length], [us UTF8String], [[uc host] UTF8String]);",
    "  }",
    "  return 0;",
    "}",
)


def build_foundation_json_bplist_uuid_url_cmd() -> str:
    """CLI #71: Clang 21 Objective-C Mach-O linking `-framework CoreFoundation -framework Foundation` (`NSJSONSerialization`, `bplist00`, `NSUUID`, `NSURLComponents`)."""
    return (
        f"{_build_ensure_p63_sdk_cmd()}; "
        f'FND={GUEST_P63_FOUND_DIR} && {_P63_PY_RMTREE} "$FND" && /bin/mkdir -p "$FND" && '
        f"printf '%s\\n' {_sh_quote_lines(_P63_FOUNDATION_OBJC_LINES)} > \"$FND/p63_found.m\" && "
        f'/usr/local/bin/clang -O1 {P63_CLANG_COMMON_FLAGS} -fobjc-arc -framework CoreFoundation -framework Foundation '
        '-Wl,-adhoc_codesign "$FND/p63_found.m" -o "$FND/p63_found" && '
        '/usr/bin/codesign -v -v "$FND/p63_found" && "$FND/p63_found" && '
        f'{_P63_PY_RMTREE} "$FND"'
    )


def build_phase63_v62_lt500_tahoe_72cli_audit_cmd() -> str:
    """CLI #72: Phase LXIII (`v62.0.0` GA) 34-Stage & 72-CLI macOS 26.7.3 Tahoe (`25G342`) Stage 32/33 Mach-O & system audit."""
    ip_p = "/System/Library/CoreServices/Installer Progress.app/Contents/MacOS/Installer Progress"
    sso_p = "/System/Library/PrivateFrameworks/AppSSO.framework/Support/AppSSOAgent.app/Contents/MacOS/AppSSOAgent"
    py_dsc = _sh_quote_word(
        "import ctypes; "
        "c1=ctypes.CDLL('/usr/lib/libcompression.dylib'); "
        "c2=ctypes.CDLL('/System/Library/Frameworks/Accelerate.framework/Versions/A/Accelerate'); "
        "print('DSC_OK' if (c1 and c2) else 'DSC_ERR')"
    )
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'[ -x "{ip_p}" ] && [ -x "{sso_p}" ] && '
        f'IPSZ=$(/usr/bin/stat -f "%z" "{ip_p}") && SSOSZ=$(/usr/bin/stat -f "%z" "{sso_p}") && '
        '[ "$IPSZ" -gt 150000 ] && [ "$SSOSZ" -gt 40000 ] && '
        f'/usr/bin/otool -hv "{ip_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{sso_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'DSC_S=$(/usr/local/bin/python3 -B -c {py_dsc}) && [ "$DSC_S" = "DSC_OK" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'printf "{TAHOE_72CLI_LT500_V62_SENTINEL} os=%s/%s darwin=%s ip=%s sso=%s dsc=%s\\n" '
        '"$PV" "$BV" "$OSR" "$IPSZ" "$SSOSZ" "$DSC_S"'
    )


FCNTL_DATAPROTECT_ATTRIBUTION_TAG_CMD = build_fcntl_dataprotect_attribution_tag_cmd()
PROC_IPCTABLE_DYLD_COALITIONS_UDATA_CMD = build_proc_ipctable_dyld_coalitions_udata_cmd()
ACCELERATE_VDSP_CBLAS_SIMD_F64_CMD = build_accelerate_vdsp_cblas_simd_f64_cmd()
COMPRESSION_FRAMEWORK_LZFSE_LZ4_CMD = build_compression_framework_lzfse_lz4_cmd()
FOUNDATION_JSON_BPLIST_UUID_URL_CMD = build_foundation_json_bplist_uuid_url_cmd()
PHASE63_V62_LT500_TAHOE_72CLI_AUDIT_CMD = build_phase63_v62_lt500_tahoe_72cli_audit_cmd()

PHASE63_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("fcntl_dataprotect_attribution_tag", FCNTL_DATAPROTECT_ATTRIBUTION_TAG_CMD, FCNTL_DATAPROTECT_ATTRTAG_SENTINEL, "fcntl_dataprotect_attrtag_verified"),
    ("proc_ipctable_dyld_coalitions_udata", PROC_IPCTABLE_DYLD_COALITIONS_UDATA_CMD, PROC_IPC_DYLD_COAL_UDATA_SENTINEL, "proc_ipc_dyld_coal_udata_verified"),
    ("accelerate_vdsp_cblas_simd_f64", ACCELERATE_VDSP_CBLAS_SIMD_F64_CMD, ACCELERATE_VDSP_BLAS_SENTINEL, "accelerate_vdsp_cblas_verified"),
    ("compression_framework_lzfse_lz4", COMPRESSION_FRAMEWORK_LZFSE_LZ4_CMD, APPLE_COMPRESSION_LZFSE_SENTINEL, "compression_lzfse_lz4_verified"),
    ("foundation_json_bplist_uuid_url", FOUNDATION_JSON_BPLIST_UUID_URL_CMD, FOUNDATION_JSON_BPLIST_SENTINEL, "foundation_json_bplist_verified"),
    ("phase63_v62_lt500_tahoe_72cli_audit", PHASE63_V62_LT500_TAHOE_72CLI_AUDIT_CMD, TAHOE_72CLI_LT500_V62_SENTINEL, "phase63_v62_tahoe_72cli_audit_verified"),
)


def build_p63_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE63_CLI_SPECS)


PROFILING_P63_6_SPECS: tuple[tuple[str, str], ...] = build_p63_cli_specs()

__all__ = [
    "ACCELERATE_VDSP_BLAS_SENTINEL",
    "ACCELERATE_VDSP_CBLAS_SIMD_F64_CMD",
    "APPLE_COMPRESSION_LZFSE_SENTINEL",
    "COMPRESSION_FRAMEWORK_LZFSE_LZ4_CMD",
    "FCNTL_DATAPROTECT_ATTRIBUTION_TAG_CMD",
    "FCNTL_DATAPROTECT_ATTRTAG_C_LINES",
    "FCNTL_DATAPROTECT_ATTRTAG_SENTINEL",
    "FOUNDATION_JSON_BPLIST_SENTINEL",
    "FOUNDATION_JSON_BPLIST_UUID_URL_CMD",
    "GUEST_P63_ACCEL_DIR",
    "GUEST_P63_COMP_DIR",
    "GUEST_P63_FCNTL_DIR",
    "GUEST_P63_FOUND_DIR",
    "GUEST_P63_PROC_DIR",
    "P63_CLANG_COMMON_FLAGS",
    "P63_DARWIN25_CLI_SENTINELS",
    "P63_VERIFIED_KEYS",
    "PHASE63_CLI_SPECS",
    "PHASE63_V62_LT500_TAHOE_72CLI_AUDIT_CMD",
    "PROC_IPCTABLE_DYLD_COALITIONS_UDATA_CMD",
    "PROC_IPC_DYLD_COAL_UDATA_C_LINES",
    "PROC_IPC_DYLD_COAL_UDATA_SENTINEL",
    "PROFILING_P63_6_SPECS",
    "TAHOE_72CLI_LT500_V62_SENTINEL",
    "build_accelerate_vdsp_cblas_simd_f64_cmd",
    "build_compression_framework_lzfse_lz4_cmd",
    "build_fcntl_dataprotect_attribution_tag_cmd",
    "build_foundation_json_bplist_uuid_url_cmd",
    "build_p63_cli_specs",
    "build_phase63_v62_lt500_tahoe_72cli_audit_cmd",
    "build_proc_ipctable_dyld_coalitions_udata_cmd",
]
