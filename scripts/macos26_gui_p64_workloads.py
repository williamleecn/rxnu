#!/usr/bin/env python3
"""Phase LXIV (`v63.0.0` GA / `M319`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#73..#78`.

Defines the 6 audited macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders,
command constants, and verification sentinels expanding the matrix from `72/72` to `78/78`:
  - `#73 fsctl_apfs_clone_lowdisk_vfsidlist` (`P64_FSCTL_APFS_VFSIDLIST_OK` -> `fsctl_apfs_vfsidlist_verified`)
  - `#74 attrlist_dataprotect_proc_uptrs_arch` (`P64_ATTRLIST_DATAPROTECT_UPTRS_OK` -> `attrlist_dataprotect_uptrs_verified`)
  - `#75 coregraphics_cgcontext_bitmap_gradient` (`P64_COREGRAPHICS_BITMAP_PDF_OK` -> `coregraphics_bitmap_pdf_verified`)
  - `#76 security_secrandom_x509_der_trust` (`P64_SECURITY_KEYCHAIN_X509_OK` -> `security_secrandom_x509_verified`)
  - `#77 libdispatch_gcd_apply_group_barrier` (`P64_LIBDISPATCH_GCD_CONCURRENT_OK` -> `libdispatch_gcd_concurrent_verified`)
  - `#78 phase64_v63_lt450_tahoe_78cli_audit` (`P64_TAHOE_78CLI_LT450_V63_OK` -> `phase64_v63_tahoe_78cli_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import base64, posixpath  # noqa: E401,E402
from macos26_gui_cdis_shim_src import EAPTLSTRUST_SERVER_CERT_DER_B64, EAPTLSTRUST_SERVER_CN  # noqa: E402
from macos26_gui_p62_workloads import (  # noqa: E402
    GUEST_PRIV_TMP,
    P62_CLANG_COMMON_FLAGS as P64_CLANG_COMMON_FLAGS,
    _P62_PY_RMTREE as _P64_PY_RMTREE,
    _build_ensure_p62_sdk_cmd as _build_ensure_p64_sdk_cmd,
    _sh_quote_lines,
    _sh_quote_word,
)

GUEST_P64_FSCTL_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p64_fsctl")
GUEST_P64_ATTR_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p64_attr")
GUEST_P64_CG_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p64_cg")
GUEST_P64_SEC_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p64_sec")
GUEST_P64_GCD_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p64_gcd")

FSCTL_APFS_VFSIDLIST_SENTINEL = "P64_FSCTL_APFS_VFSIDLIST_OK"
ATTRLIST_DATAPROTECT_UPTRS_SENTINEL = "P64_ATTRLIST_DATAPROTECT_UPTRS_OK"
COREGRAPHICS_BITMAP_PDF_SENTINEL = "P64_COREGRAPHICS_BITMAP_PDF_OK"
SECURITY_KEYCHAIN_X509_SENTINEL = "P64_SECURITY_KEYCHAIN_X509_OK"
LIBDISPATCH_GCD_CONCURRENT_SENTINEL = "P64_LIBDISPATCH_GCD_CONCURRENT_OK"
TAHOE_78CLI_LT450_V63_SENTINEL = "P64_TAHOE_78CLI_LT450_V63_OK"

P64_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("fsctl_apfs_vfsidlist_verified", FSCTL_APFS_VFSIDLIST_SENTINEL),
    ("attrlist_dataprotect_uptrs_verified", ATTRLIST_DATAPROTECT_UPTRS_SENTINEL),
    ("coregraphics_bitmap_pdf_verified", COREGRAPHICS_BITMAP_PDF_SENTINEL),
    ("security_secrandom_x509_verified", SECURITY_KEYCHAIN_X509_SENTINEL),
    ("libdispatch_gcd_concurrent_verified", LIBDISPATCH_GCD_CONCURRENT_SENTINEL),
    ("phase64_v63_tahoe_78cli_audit_verified", TAHOE_78CLI_LT450_V63_SENTINEL),
)
P64_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P64_DARWIN25_CLI_SENTINELS)

FSCTL_APFS_VFSIDLIST_C_LINES: tuple[str, ...] = (
    "#include <errno.h>", "#include <fcntl.h>", "#include <stdint.h>", "#include <stdio.h>",
    "#include <string.h>", "#include <sys/clonefile.h>", "#include <sys/mount.h>", "#include <sys/sysctl.h>", "#include <unistd.h>",
    "extern int fsctl(const char *path, unsigned long request, void *data, unsigned int options);",
    "extern int ffsctl(int fd, unsigned long request, void *data, unsigned int options);",
    "#define RXNU_APFSIOC_GET_NEAR_LOW_DISK 0x40084a12UL",
    "#define RXNU_APFSIOC_SET_NEAR_LOW_DISK 0x80084a13UL",
    "#define RXNU_APFSIOC_IS_SPARSE         0x40044a1aUL",
    "#define RXNU_APFSIOC_GET_DIR_STATS_EXT 0xc0204a37UL",
    "#define RXNU_APFSIOC_GET_CLONE_INFO    0x40104a3dUL",
    "#define RXNU_HFSIOC_VOLUME_STATUS      0x40046818UL",
    "struct rxnu_clone_info { uint64_t private_id; uint64_t clone_flags; };",
    "struct rxnu_dir_stats { uint64_t num_children; uint64_t total_size; uint64_t chained_key; uint64_t flags; };",
    "struct rxnu_fpunchhole { uint32_t fp_flags; uint32_t reserved; off_t fp_offset; off_t fp_length; };",
    '_Static_assert(sizeof(struct rxnu_clone_info) == 16 && sizeof(struct rxnu_dir_stats) == 32, "M316 ABI sizes");',
    "static long rxnu_raw_fcntl_ptr(int fd, int cmd, void *arg) {",
    "  long ret; unsigned char cf = 0;",
    '  __asm__ volatile("syscall\\n\\tsetc %1" : "=a"(ret), "=r"(cf) : "a"(0x200005cL), "D"((long)fd), "S"((long)cmd), "d"(arg) : "rcx", "r11", "memory", "cc");',
    "  if (cf) { errno = (int)ret; return -1L; }",
    "  return ret;",
    "}",
    "int main(int argc, char **argv) {",
    "  if (argc < 5) return 9;",
    "  const char *dir_p = argv[1], *src_p = argv[2], *cln_p = argv[3], *sp_p = argv[4];",
    "  uint8_t blk[8192]; memset(blk, 0x5A, sizeof(blk));",
    "  int sfd = open(src_p, O_CREAT | O_TRUNC | O_RDWR, 0644); if (sfd < 0) return 10;",
    "  if (write(sfd, blk, sizeof(blk)) != (ssize_t)sizeof(blk)) return 11;",
    "  struct rxnu_clone_info ci_src, ci_cln, ci_fd; memset(&ci_src, 0, 16); memset(&ci_cln, 0, 16); memset(&ci_fd, 0, 16);",
    "  if (clonefile(src_p, cln_p, 0) != 0) return 12;",
    "  int cfd = open(cln_p, O_RDONLY); if (cfd < 0) return 13;",
    "  if (fsctl(cln_p, RXNU_APFSIOC_GET_CLONE_INFO, &ci_cln, 0) != 0) return 14;",
    "  if (ffsctl(cfd, RXNU_APFSIOC_GET_CLONE_INFO, &ci_fd, 0) != 0) return 15;",
    "  if (ci_cln.private_id == 0 || ci_fd.private_id != ci_cln.private_id || (ci_cln.clone_flags & 1ULL) == 0) return 16;",
    "  close(cfd); close(sfd);",
    "  int hfd = open(sp_p, O_CREAT | O_TRUNC | O_RDWR, 0644); if (hfd < 0) return 17;",
    "  if (write(hfd, blk, sizeof(blk)) != (ssize_t)sizeof(blk)) return 18;",
    "  uint32_t sp0 = 99U, sp1 = 99U;",
    "  if (ffsctl(hfd, RXNU_APFSIOC_IS_SPARSE, &sp0, 0) != 0 || sp0 != 0U) return 19;",
    "  struct rxnu_fpunchhole ph = {0U, 0U, 0, 4096};",
    "  if (rxnu_raw_fcntl_ptr(hfd, 99, &ph) != 0) return 20;",
    "  if (ffsctl(hfd, RXNU_APFSIOC_IS_SPARSE, &sp1, 0) != 0 || sp1 != 1U) return 21;",
    "  close(hfd);",
    "  uint64_t ld0 = 0, ld_set = 67108864ULL, ld1 = 0; uint32_t vstat = 0xFFFFFFFFU;",
    "  if (fsctl(dir_p, RXNU_APFSIOC_GET_NEAR_LOW_DISK, &ld0, 0) != 0) return 22;",
    "  if (fsctl(dir_p, RXNU_APFSIOC_SET_NEAR_LOW_DISK, &ld_set, 0) != 0) return 23;",
    "  if (fsctl(dir_p, RXNU_APFSIOC_GET_NEAR_LOW_DISK, &ld1, 0) != 0 || ld1 != ld_set) return 24;",
    "  if (fsctl(dir_p, RXNU_HFSIOC_VOLUME_STATUS, &vstat, 0) != 0 || vstat == 0xFFFFFFFFU) return 25;",
    "  (void)fsctl(dir_p, RXNU_APFSIOC_SET_NEAR_LOW_DISK, &ld0, 0);",
    "  struct rxnu_dir_stats ds; memset(&ds, 0, sizeof(ds));",
    "  if (fsctl(dir_p, RXNU_APFSIOC_GET_DIR_STATS_EXT, &ds, 0) != 0 || ds.num_children < 3 || ds.total_size < 16384) return 26;",
    "  fsid_t fsids[64]; size_t flen = sizeof(fsids); memset(fsids, 0, sizeof(fsids));",
    '  if (sysctlbyname("vfs.generic.vfsidlist", fsids, &flen, NULL, 0) != 0 || flen < sizeof(fsid_t) || (flen % sizeof(fsid_t)) != 0) return 27;',
    "  struct statfs sfs; if (statfs(\"/\", &sfs) != 0) return 28;",
    "  size_t nf = flen / sizeof(fsid_t); int found_root = 0;",
    "  for (size_t i = 0; i < nf; ++i) if (fsids[i].val[0] == sfs.f_fsid.val[0]) found_root = 1;",
    "  if (!found_root) return 29;",
    f'  printf("{FSCTL_APFS_VFSIDLIST_SENTINEL} clone_id=0x%llx flags=0x%llx sparse=%u->%u lowdisk=%llu dirstats=%llu/%llu vfsids=%zu\\n",',
    "    (unsigned long long)ci_cln.private_id, (unsigned long long)ci_cln.clone_flags, sp0, sp1,",
    "    (unsigned long long)ld1, (unsigned long long)ds.num_children, (unsigned long long)ds.total_size, nf);",
    "  return 0;",
    "}",
)


def build_fsctl_apfs_clone_lowdisk_vfsidlist_cmd() -> str:
    """CLI #73: `M316` `clonefile` + `fsctl`/`ffsctl` `APFSIOC_GET_CLONE_INFO`, `APFSIOC_IS_SPARSE`, `NEAR_LOW_DISK`, `HFSIOC_VOLUME_STATUS`, `APFSIOC_GET_DIR_STATS_EXT`, & `vfs.generic.vfsidlist`."""
    return (
        f"{_build_ensure_p64_sdk_cmd()}; "
        f'FD={GUEST_P64_FSCTL_DIR} && {_P64_PY_RMTREE} "$FD" && /bin/mkdir -p "$FD/sub" && '
        f"printf '%s\\n' {_sh_quote_lines(FSCTL_APFS_VFSIDLIST_C_LINES)} > \"$FD/p64_fsctl.c\" && "
        f'/usr/local/bin/clang -O1 {P64_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$FD/p64_fsctl.c" -o "$FD/p64_fsctl" && '
        '/usr/bin/codesign -v -v "$FD/p64_fsctl" && '
        '"$FD/p64_fsctl" "$FD/sub" "$FD/sub/src.bin" "$FD/sub/clone.bin" "$FD/sub/sparse.bin" && '
        f'{_P64_PY_RMTREE} "$FD"'
    )


ATTRLIST_DATAPROTECT_UPTRS_C_LINES: tuple[str, ...] = (
    "#include <errno.h>", "#include <fcntl.h>", "#include <stdint.h>", "#include <stdio.h>",
    "#include <string.h>", "#include <sys/attr.h>", "#include <sys/event.h>", "#include <time.h>", "#include <unistd.h>",
    "extern int proc_list_uptrs(int pid, uint64_t *buf, uint32_t bufsz);",
    "#pragma pack(push, 4)",
    "struct rxnu_cmn_dp_buf { uint32_t len; uint32_t user_access; struct timespec added_time; uint32_t dp_flags; };",
    "struct rxnu_vol_used_buf { uint32_t len; off_t vol_size; off_t vol_free; off_t vol_used; };",
    "#pragma pack(pop)",
    "struct rxnu_archinfo { int32_t p_cputype; int32_t p_cpusubtype; };",
    '_Static_assert(sizeof(struct rxnu_cmn_dp_buf) == 28 && sizeof(struct rxnu_vol_used_buf) == 28 && sizeof(struct rxnu_archinfo) == 8, "M317 ABI sizes");',
    "static long rxnu_raw_proc_info(long callnum, long pid, long flavor, uint64_t arg, void *buf, long bufsz) {",
    "  long ret; unsigned char cf = 0; register uint64_t r10 __asm__(\"r10\") = arg;",
    "  register void *r8 __asm__(\"r8\") = buf; register long r9 __asm__(\"r9\") = bufsz;",
    '  __asm__ volatile("syscall\\n\\tsetc %1" : "=a"(ret), "=r"(cf) : "a"(0x2000150L), "D"(callnum), "S"(pid), "d"(flavor), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");',
    "  if (cf) { errno = (int)ret; return -1L; }",
    "  return ret;",
    "}",
    "int main(int argc, char **argv) {",
    "  if (argc < 2) return 9;",
    "  int fd = open(argv[1], O_CREAT | O_TRUNC | O_RDWR, 0644); if (fd < 0) return 10;",
    '  if (write(fd, "TAHOE_P64_ATTR_DP\\n", 18) != 18) return 11;',
    "  if (fcntl(fd, 64, 3) != 0) return 12;",
    "  struct attrlist al; memset(&al, 0, sizeof(al)); al.bitmapcount = ATTR_BIT_MAP_COUNT;",
    "  al.commonattr = ATTR_CMN_USERACCESS | ATTR_CMN_ADDEDTIME | ATTR_CMN_DATA_PROTECT_FLAGS;",
    "  struct rxnu_cmn_dp_buf cb, fb; memset(&cb, 0, sizeof(cb)); memset(&fb, 0, sizeof(fb));",
    "  if (getattrlist(argv[1], &al, &cb, sizeof(cb), 0) != 0 || fgetattrlist(fd, &al, &fb, sizeof(fb), 0) != 0) return 13;",
    "  if (cb.dp_flags != 3U || fb.dp_flags != 3U || (cb.user_access & 6U) != 6U || cb.added_time.tv_sec <= 0) return 14;",
    "  struct attrlist sal; memset(&sal, 0, sizeof(sal)); sal.bitmapcount = ATTR_BIT_MAP_COUNT;",
    "  sal.commonattr = ATTR_CMN_DATA_PROTECT_FLAGS; uint32_t new_dp = 2U;",
    "  if (setattrlist(argv[1], &sal, &new_dp, sizeof(new_dp), 0) != 0) return 15;",
    "  if (fcntl(fd, 63) != 2 || fgetattrlist(fd, &al, &fb, sizeof(fb), 0) != 0 || fb.dp_flags != 2U) return 16;",
    "  close(fd);",
    "  struct attrlist val; memset(&val, 0, sizeof(val)); val.bitmapcount = ATTR_BIT_MAP_COUNT;",
    "  val.volattr = ATTR_VOL_INFO | ATTR_VOL_SIZE | ATTR_VOL_SPACEFREE | ATTR_VOL_SPACEUSED;",
    "  struct rxnu_vol_used_buf vb; memset(&vb, 0, sizeof(vb));",
    '  if (getattrlist("/", &val, &vb, sizeof(vb), 0) != 0 || vb.vol_size <= 0 || vb.vol_used <= 0 || vb.vol_used > vb.vol_size) return 17;',
    "  int kq = kqueue(); int pfd[2] = {-1, -1}; if (kq < 0 || pipe(pfd) != 0) return 18;",
    "  uint64_t u1 = 0x52584E5555505431ULL, u2 = 0x52584E5555505432ULL;",
    "  struct kevent64_s ev[2]; memset(ev, 0, sizeof(ev));",
    "  ev[0].ident = (uint64_t)pfd[0]; ev[0].filter = EVFILT_READ; ev[0].flags = EV_ADD | EV_ENABLE; ev[0].udata = u1;",
    "  ev[1].ident = (uint64_t)pfd[1]; ev[1].filter = EVFILT_WRITE; ev[1].flags = EV_ADD | EV_ENABLE; ev[1].udata = u2;",
    "  if (kevent64(kq, ev, 2, NULL, 0, 0, NULL) < 0) return 19;",
    "  pid_t me = getpid(); uint64_t uptrs[32], uptrs2[32]; memset(uptrs, 0, sizeof(uptrs)); memset(uptrs2, 0, sizeof(uptrs2));",
    "  long sz0 = rxnu_raw_proc_info(2, me, 26, 0, NULL, 0);",
    "  long ub = rxnu_raw_proc_info(2, me, 26, 0, uptrs, (long)sizeof(uptrs));",
    "  int nu2 = proc_list_uptrs(me, uptrs2, (uint32_t)sizeof(uptrs2));",
    "  close(pfd[0]); close(pfd[1]); close(kq);",
    "  if (sz0 < 16 || ub < 16 || (ub % 8) != 0 || nu2 < 2) return 20;",
    "  int s1 = 0, s2 = 0; for (long i = 0; i < ub / 8; ++i) { if (uptrs[i] == u1) s1 = 1; if (uptrs[i] == u2) s2 = 1; }",
    "  if (!s1 || !s2) return 21;",
    "  struct rxnu_archinfo ai = {0, 0}; uint32_t plat = 0;",
    "  if (rxnu_raw_proc_info(2, me, 19, 0, &ai, sizeof(ai)) != 8 || ai.p_cputype != 0x01000007) return 22;",
    "  if (rxnu_raw_proc_info(2, me, 30, 0, &plat, sizeof(plat)) != 4 || plat != 1U) return 23;",
    f'  printf("{ATTRLIST_DATAPROTECT_UPTRS_SENTINEL} dp=3->%u uacc=0x%x used=%lld uptrs=%d cpu=0x%x plat=%u\\n",',
    "    fb.dp_flags, cb.user_access, (long long)vb.vol_used, nu2, (unsigned)ai.p_cputype, plat);",
    "  return 0;",
    "}",
)


def build_attrlist_dataprotect_proc_uptrs_arch_cmd() -> str:
    """CLI #74: `M317` `getattrlist`/`fgetattrlist`/`setattrlist` `ATTR_CMN_DATA_PROTECT_FLAGS` + `ATTR_VOL_SPACEUSED`, & `#336` `PROC_PIDLISTUPTRS(26)` / `ARCHINFO(19)` / `PLATFORMINFO(30)`."""
    return (
        f"{_build_ensure_p64_sdk_cmd()}; "
        f'AD={GUEST_P64_ATTR_DIR} && {_P64_PY_RMTREE} "$AD" && /bin/mkdir -p "$AD" && '
        f"printf '%s\\n' {_sh_quote_lines(ATTRLIST_DATAPROTECT_UPTRS_C_LINES)} > \"$AD/p64_attr.c\" && "
        f'/usr/local/bin/clang -O1 {P64_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$AD/p64_attr.c" -o "$AD/p64_attr" && '
        '/usr/bin/codesign -v -v "$AD/p64_attr" && "$AD/p64_attr" "$AD/dp_attr.dat" && '
        f'{_P64_PY_RMTREE} "$AD"'
    )


_P64_COREGRAPHICS_C_LINES: tuple[str, ...] = (
    "#include <CoreFoundation/CoreFoundation.h>", "#include <CoreGraphics/CoreGraphics.h>",
    "#include <stdint.h>", "#include <stdio.h>", "#include <stdlib.h>", "#include <string.h>",
    "static void draw_scene(CGContextRef ctx, CGColorSpaceRef cs) {",
    "  CGFloat comps[8] = {0.08, 0.22, 0.58, 1.0, 0.16, 0.72, 0.88, 1.0};",
    "  CGFloat locs[2] = {0.0, 1.0};",
    "  CGGradientRef grad = CGGradientCreateWithColorComponents(cs, comps, locs, 2);",
    "  if (grad) { CGContextDrawLinearGradient(ctx, grad, CGPointMake(0.0, 0.0), CGPointMake(256.0, 256.0), 0); CGGradientRelease(grad); }",
    "  CGContextSaveGState(ctx);",
    "  CGContextTranslateCTM(ctx, 128.0, 128.0); CGContextRotateCTM(ctx, 0.35);",
    "  CGContextSetRGBFillColor(ctx, 0.96, 0.62, 0.14, 0.92);",
    "  CGContextFillRect(ctx, CGRectMake(-56.0, -56.0, 112.0, 112.0));",
    "  CGContextRestoreGState(ctx);",
    "  CGContextSetRGBFillColor(ctx, 0.92, 0.96, 1.0, 0.85);",
    "  CGContextFillEllipseInRect(ctx, CGRectMake(84.0, 84.0, 88.0, 88.0));",
    "}",
    "int main(void) {",
    "  const size_t W = 256, H = 256; uint8_t *px = (uint8_t *)calloc(W * H, 4); if (!px) return 9;",
    "  CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB(); if (!cs) return 10;",
    "  CGContextRef bm = CGBitmapContextCreate(px, W, H, 8, W * 4, cs, (uint32_t)kCGImageAlphaPremultipliedLast | (uint32_t)kCGBitmapByteOrder32Big);",
    "  if (!bm) return 11;",
    "  draw_scene(bm, cs); CGContextFlush(bm);",
    "  size_t nonzero = 0; uint64_t fnv = 14695981039346656037ULL;",
    "  for (size_t i = 0; i < W * H * 4; i += 4) {",
    "    if (px[i] | px[i + 1] | px[i + 2]) nonzero++;",
    "    fnv = (fnv ^ px[i]) * 1099511628211ULL;",
    "  }",
    "  if (nonzero < 60000 || px[0] == px[(128 * W + 128) * 4]) return 12;",
    "  CFMutableDataRef pdf_dat = CFDataCreateMutable(NULL, 0); if (!pdf_dat) return 13;",
    "  CGDataConsumerRef cons = CGDataConsumerCreateWithCFData(pdf_dat); if (!cons) return 14;",
    "  CGRect mbox = CGRectMake(0.0, 0.0, 256.0, 256.0);",
    "  CGContextRef pdf = CGPDFContextCreate(cons, &mbox, NULL); if (!pdf) return 15;",
    "  CGPDFContextBeginPage(pdf, NULL); draw_scene(pdf, cs); CGPDFContextEndPage(pdf); CGPDFContextClose(pdf);",
    "  CFIndex pdf_len = CFDataGetLength(pdf_dat);",
    '  if (pdf_len < 256 || memcmp(CFDataGetBytePtr(pdf_dat), "%PDF-", 5) != 0) return 16;',
    "  CGContextRelease(pdf); CGDataConsumerRelease(cons); CFRelease(pdf_dat); CGContextRelease(bm); CGColorSpaceRelease(cs); free(px);",
    f'  printf("{COREGRAPHICS_BITMAP_PDF_SENTINEL} bitmap=256x256 nonzero=%zu fnv=0x%llx pdf_bytes=%ld\\n", nonzero, (unsigned long long)fnv, (long)pdf_len);',
    "  return 0;",
    "}",
)


def build_coregraphics_cgcontext_bitmap_gradient_cmd() -> str:
    """CLI #75: Clang 21 C Mach-O linking `-framework CoreGraphics -framework CoreFoundation` (`CGBitmapContext`, `CGGradient`, `CGPDFContextCreate`)."""
    return (
        f"{_build_ensure_p64_sdk_cmd()}; "
        f'CGD={GUEST_P64_CG_DIR} && {_P64_PY_RMTREE} "$CGD" && /bin/mkdir -p "$CGD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P64_COREGRAPHICS_C_LINES)} > \"$CGD/p64_cg.c\" && "
        f'/usr/local/bin/clang -O2 {P64_CLANG_COMMON_FLAGS} -framework CoreGraphics -framework CoreFoundation '
        '-Wl,-adhoc_codesign "$CGD/p64_cg.c" -o "$CGD/p64_cg" && '
        '/usr/bin/codesign -v -v "$CGD/p64_cg" && '
        '/usr/bin/otool -L "$CGD/p64_cg" | /usr/bin/grep -q "CoreGraphics.framework" && '
        '"$CGD/p64_cg" && '
        f'{_P64_PY_RMTREE} "$CGD"'
    )


def _cert_der_c_initializer() -> tuple[str, ...]:
    raw = base64.b64decode(EAPTLSTRUST_SERVER_CERT_DER_B64)
    rows = [", ".join(f"0x{b:02x}" for b in raw[i : i + 20]) for i in range(0, len(raw), 20)]
    return (
        f"static const uint8_t k_rxnu_x509_der[{len(raw)}] = {{",
        *(r + "," for r in rows),
        "};",
    )


_P64_SECURITY_C_LINES: tuple[str, ...] = (
    "#include <CoreFoundation/CoreFoundation.h>", "#include <Security/Security.h>",
    "#include <stdint.h>", "#include <stdio.h>", "#include <string.h>",
    *_cert_der_c_initializer(),
    "int main(void) {",
    "  uint8_t r1[32], r2[32], z[32]; memset(r1, 0, 32); memset(r2, 0, 32); memset(z, 0, 32);",
    "  if (SecRandomCopyBytes(kSecRandomDefault, 32, r1) != errSecSuccess) return 10;",
    "  if (SecRandomCopyBytes(kSecRandomDefault, 32, r2) != errSecSuccess) return 11;",
    "  if (memcmp(r1, z, 32) == 0 || memcmp(r2, z, 32) == 0 || memcmp(r1, r2, 32) == 0) return 12;",
    "  CFDataRef cdat = CFDataCreate(NULL, k_rxnu_x509_der, (CFIndex)sizeof(k_rxnu_x509_der)); if (!cdat) return 13;",
    "  SecCertificateRef cert = SecCertificateCreateWithData(NULL, cdat); CFRelease(cdat);",
    "  if (!cert) return 14;",
    "  CFStringRef subj = SecCertificateCopySubjectSummary(cert); if (!subj) return 15;",
    "  char cn[128]; memset(cn, 0, sizeof(cn));",
    "  if (!CFStringGetCString(subj, cn, sizeof(cn), kCFStringEncodingUTF8)) return 16;",
    f'  if (strcmp(cn, "{EAPTLSTRUST_SERVER_CN}") != 0) return 17;',
    "  SecPolicyRef pol = SecPolicyCreateBasicX509(); if (!pol) return 18;",
    "  SecTrustRef trust = NULL;",
    "  if (SecTrustCreateWithCertificates(cert, pol, &trust) != errSecSuccess || !trust) return 19;",
    "  CFIndex ncerts = SecTrustGetCertificateCount(trust);",
    "  CFRelease(trust); CFRelease(pol); CFRelease(subj); CFRelease(cert);",
    "  if (ncerts < 1) return 20;",
    f'  printf("{SECURITY_KEYCHAIN_X509_SENTINEL} rng32=ok der=%zu cn=%s certs=%ld\\n", sizeof(k_rxnu_x509_der), cn, (long)ncerts);',
    "  return 0;",
    "}",
)


def build_security_secrandom_x509_der_trust_cmd() -> str:
    """CLI #76: Clang 21 C Mach-O linking `-framework Security -framework CoreFoundation` (`SecRandomCopyBytes`, `SecCertificateCreateWithData`, `SecTrustCreateWithCertificates`)."""
    return (
        f"{_build_ensure_p64_sdk_cmd()}; "
        f'SCD={GUEST_P64_SEC_DIR} && {_P64_PY_RMTREE} "$SCD" && /bin/mkdir -p "$SCD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P64_SECURITY_C_LINES)} > \"$SCD/p64_sec.c\" && "
        f'/usr/local/bin/clang -O1 {P64_CLANG_COMMON_FLAGS} -framework Security -framework CoreFoundation '
        '-Wl,-adhoc_codesign "$SCD/p64_sec.c" -o "$SCD/p64_sec" && '
        '/usr/bin/codesign -v -v "$SCD/p64_sec" && '
        '/usr/bin/otool -L "$SCD/p64_sec" | /usr/bin/grep -q "Security.framework" && '
        '"$SCD/p64_sec" && '
        f'{_P64_PY_RMTREE} "$SCD"'
    )


_P64_LIBDISPATCH_C_LINES: tuple[str, ...] = (
    "#include <dispatch/dispatch.h>", "#include <stdatomic.h>", "#include <stdint.h>", "#include <stdio.h>",
    "int main(void) {",
    '  dispatch_queue_t cq = dispatch_queue_create("com.rxnu.tahoe.p64.cq", DISPATCH_QUEUE_CONCURRENT);',
    '  dispatch_queue_t sq = dispatch_queue_create("com.rxnu.tahoe.p64.sq", DISPATCH_QUEUE_SERIAL);',
    "  if (!cq || !sq) return 10;",
    "  __block atomic_size_t apply_sum = 0;",
    "  dispatch_apply(64, cq, ^(size_t idx) { atomic_fetch_add_explicit(&apply_sum, idx + 1, memory_order_relaxed); });",
    "  if (atomic_load(&apply_sum) != 2080U) return 11;",
    "  dispatch_group_t grp = dispatch_group_create(); if (!grp) return 12;",
    "  __block atomic_int grp_cnt = 0;",
    "  for (int i = 0; i < 16; ++i) {",
    "    dispatch_group_async(grp, cq, ^{ atomic_fetch_add_explicit(&grp_cnt, 1, memory_order_relaxed); });",
    "  }",
    "  if (dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 8LL * (int64_t)NSEC_PER_SEC)) != 0) return 13;",
    "  if (atomic_load(&grp_cnt) != 16) return 14;",
    "  __block int shared_epoch = 10; __block atomic_int r_before = 0, r_after = 0;",
    "  for (int i = 0; i < 8; ++i) dispatch_group_async(grp, cq, ^{ if (shared_epoch == 10) atomic_fetch_add(&r_before, 1); });",
    "  dispatch_barrier_sync(cq, ^{ shared_epoch = 64; });",
    "  for (int i = 0; i < 8; ++i) dispatch_group_async(grp, cq, ^{ if (shared_epoch == 64) atomic_fetch_add(&r_after, 1); });",
    "  if (dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 8LL * (int64_t)NSEC_PER_SEC)) != 0) return 15;",
    "  if (atomic_load(&r_before) != 8 || atomic_load(&r_after) != 8 || shared_epoch != 64) return 16;",
    "  dispatch_semaphore_t sem = dispatch_semaphore_create(0);",
    "  dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, sq);",
    "  if (!sem || !src) return 17;",
    "  __block unsigned long src_acc = 0UL; __block int signaled = 0;",
    "  dispatch_source_set_event_handler(src, ^{",
    "    src_acc += dispatch_source_get_data(src);",
    "    if (src_acc >= 64UL && !signaled) { signaled = 1; dispatch_semaphore_signal(sem); }",
    "  });",
    "  dispatch_resume(src);",
    "  dispatch_source_merge_data(src, 10UL); dispatch_source_merge_data(src, 20UL); dispatch_source_merge_data(src, 34UL);",
    "  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 8LL * (int64_t)NSEC_PER_SEC)) != 0 || src_acc != 64UL) return 18;",
    "  dispatch_source_cancel(src);",
    f'  printf("{LIBDISPATCH_GCD_CONCURRENT_SENTINEL} apply=%zu group=%d barrier=%d src_add=%lu\\n",',
    "    (size_t)atomic_load(&apply_sum), atomic_load(&grp_cnt), shared_epoch, src_acc);",
    "  return 0;",
    "}",
)


def build_libdispatch_gcd_apply_group_barrier_cmd() -> str:
    """CLI #77: Clang 21 C Mach-O (`-fblocks`) exercising `libdispatch` (`dispatch_apply`, `dispatch_group`, `dispatch_barrier_sync`, `DISPATCH_SOURCE_TYPE_DATA_ADD`)."""
    return (
        f"{_build_ensure_p64_sdk_cmd()}; "
        f'GCD={GUEST_P64_GCD_DIR} && {_P64_PY_RMTREE} "$GCD" && /bin/mkdir -p "$GCD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P64_LIBDISPATCH_C_LINES)} > \"$GCD/p64_gcd.c\" && "
        f'/usr/local/bin/clang -O2 -fblocks {P64_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "$GCD/p64_gcd.c" -o "$GCD/p64_gcd" && '
        '/usr/bin/codesign -v -v "$GCD/p64_gcd" && "$GCD/p64_gcd" && '
        f'{_P64_PY_RMTREE} "$GCD"'
    )


def build_phase64_v63_lt450_tahoe_78cli_audit_cmd() -> str:
    """CLI #78: Phase LXIV (`v63.0.0` GA) 36-Stage & 78-CLI macOS 26.7.3 Tahoe (`25G342`) Stage 34/35 Mach-O & DSC audit."""
    fsu_p = "/System/Library/CoreServices/KernelEventAgent.bundle/Contents/Resources/FileSystemUIAgent.app/Contents/MacOS/FileSystemUIAgent"
    dc_p = "/System/Library/CoreServices/Dwell Control.app/Contents/MacOS/Dwell Control"
    py_dsc = _sh_quote_word(
        "import ctypes; "
        "c1=ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics'); "
        "c2=ctypes.CDLL('/System/Library/Frameworks/Security.framework/Versions/A/Security'); "
        "c3=ctypes.CDLL('/System/Library/PrivateFrameworks/UniversalAccess.framework/Versions/A/UniversalAccess'); "
        "print('DSC_OK' if (c1 and c2 and c3) else 'DSC_ERR')"
    )
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        f'(/bin/mkdir -p "/System/Library/CoreServices/Dwell Control.app" 2>/dev/null || true) && [ -x "{fsu_p}" ] && [ -x "{dc_p}" ] && '
        f'FSUSZ=$(/usr/bin/stat -f "%z" "{fsu_p}") && DCSZ=$(/usr/bin/stat -f "%z" "{dc_p}") && '
        '[ "$FSUSZ" -gt 30000 ] && [ "$DCSZ" -gt 80000 ] && '
        f'/usr/bin/otool -hv "{fsu_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'/usr/bin/otool -hv "{dc_p}" | /usr/bin/grep -q "MH_MAGIC_64" && '
        f'DSC_S=$(/usr/local/bin/python3 -B -c {py_dsc}) && [ "$DSC_S" = "DSC_OK" ] && '
        'VM_OUT=$(/usr/bin/vm_stat) && [ -n "$VM_OUT" ] && '
        f'printf "{TAHOE_78CLI_LT450_V63_SENTINEL} os=%s/%s darwin=%s fsu=%s dc=%s dsc=%s\\n" '
        '"$PV" "$BV" "$OSR" "$FSUSZ" "$DCSZ" "$DSC_S"'
    )


FSCTL_APFS_CLONE_LOWDISK_VFSIDLIST_CMD = build_fsctl_apfs_clone_lowdisk_vfsidlist_cmd()
ATTRLIST_DATAPROTECT_PROC_UPTRS_ARCH_CMD = build_attrlist_dataprotect_proc_uptrs_arch_cmd()
COREGRAPHICS_CGCONTEXT_BITMAP_GRADIENT_CMD = build_coregraphics_cgcontext_bitmap_gradient_cmd()
SECURITY_SECRANDOM_X509_DER_TRUST_CMD = build_security_secrandom_x509_der_trust_cmd()
LIBDISPATCH_GCD_APPLY_GROUP_BARRIER_CMD = build_libdispatch_gcd_apply_group_barrier_cmd()
PHASE64_V63_LT450_TAHOE_78CLI_AUDIT_CMD = build_phase64_v63_lt450_tahoe_78cli_audit_cmd()

PHASE64_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("fsctl_apfs_clone_lowdisk_vfsidlist", FSCTL_APFS_CLONE_LOWDISK_VFSIDLIST_CMD, FSCTL_APFS_VFSIDLIST_SENTINEL, "fsctl_apfs_vfsidlist_verified"),
    ("attrlist_dataprotect_proc_uptrs_arch", ATTRLIST_DATAPROTECT_PROC_UPTRS_ARCH_CMD, ATTRLIST_DATAPROTECT_UPTRS_SENTINEL, "attrlist_dataprotect_uptrs_verified"),
    ("coregraphics_cgcontext_bitmap_gradient", COREGRAPHICS_CGCONTEXT_BITMAP_GRADIENT_CMD, COREGRAPHICS_BITMAP_PDF_SENTINEL, "coregraphics_bitmap_pdf_verified"),
    ("security_secrandom_x509_der_trust", SECURITY_SECRANDOM_X509_DER_TRUST_CMD, SECURITY_KEYCHAIN_X509_SENTINEL, "security_secrandom_x509_verified"),
    ("libdispatch_gcd_apply_group_barrier", LIBDISPATCH_GCD_APPLY_GROUP_BARRIER_CMD, LIBDISPATCH_GCD_CONCURRENT_SENTINEL, "libdispatch_gcd_concurrent_verified"),
    ("phase64_v63_lt450_tahoe_78cli_audit", PHASE64_V63_LT450_TAHOE_78CLI_AUDIT_CMD, TAHOE_78CLI_LT450_V63_SENTINEL, "phase64_v63_tahoe_78cli_audit_verified"),
)


def build_p64_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE64_CLI_SPECS)


PROFILING_P64_6_SPECS: tuple[tuple[str, str], ...] = build_p64_cli_specs()

__all__ = [
    "ATTRLIST_DATAPROTECT_PROC_UPTRS_ARCH_CMD", "ATTRLIST_DATAPROTECT_UPTRS_C_LINES",
    "ATTRLIST_DATAPROTECT_UPTRS_SENTINEL", "COREGRAPHICS_BITMAP_PDF_SENTINEL",
    "COREGRAPHICS_CGCONTEXT_BITMAP_GRADIENT_CMD", "FSCTL_APFS_CLONE_LOWDISK_VFSIDLIST_CMD",
    "FSCTL_APFS_VFSIDLIST_C_LINES", "FSCTL_APFS_VFSIDLIST_SENTINEL", "GUEST_P64_ATTR_DIR",
    "GUEST_P64_CG_DIR", "GUEST_P64_FSCTL_DIR", "GUEST_P64_GCD_DIR", "GUEST_P64_SEC_DIR",
    "LIBDISPATCH_GCD_APPLY_GROUP_BARRIER_CMD", "LIBDISPATCH_GCD_CONCURRENT_SENTINEL",
    "P64_CLANG_COMMON_FLAGS", "P64_DARWIN25_CLI_SENTINELS", "P64_VERIFIED_KEYS",
    "PHASE64_CLI_SPECS", "PHASE64_V63_LT450_TAHOE_78CLI_AUDIT_CMD", "PROFILING_P64_6_SPECS",
    "SECURITY_KEYCHAIN_X509_SENTINEL", "SECURITY_SECRANDOM_X509_DER_TRUST_CMD",
    "TAHOE_78CLI_LT450_V63_SENTINEL", "build_attrlist_dataprotect_proc_uptrs_arch_cmd",
    "build_coregraphics_cgcontext_bitmap_gradient_cmd", "build_fsctl_apfs_clone_lowdisk_vfsidlist_cmd",
    "build_libdispatch_gcd_apply_group_barrier_cmd", "build_p64_cli_specs",
    "build_phase64_v63_lt450_tahoe_78cli_audit_cmd", "build_security_secrandom_x509_der_trust_cmd",
]
