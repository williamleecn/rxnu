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

from macos26_gui_p64_c_src import ATTRLIST_DATAPROTECT_UPTRS_C_LINES, FSCTL_APFS_VFSIDLIST_C_LINES  # noqa: E402,F401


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
