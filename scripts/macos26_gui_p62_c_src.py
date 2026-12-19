#!/usr/bin/env python3
"""Phase LXII C Source Fixtures (`_P62_ICONV_C_LINES`, `_P62_COMMONCRYPTO_C_LINES`) (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys
sys.dont_write_bytecode = True

POSIX_TEXT_ICONV_SENTINEL = "P62_POSIX_TEXT_ICONV_OK"
COMMONCRYPTO_NIST_SENTINEL = "P62_COMMONCRYPTO_NIST_OK"

_P62_ICONV_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>", "#include <stdint.h>", "#include <stdio.h>", "#include <string.h>",
    "#define RXNU_CF_ENC_UTF8 0x08000100U", "#define RXNU_CF_ENC_UTF16LE 0x14000100U",
    "struct rxnu_cfrange { long loc; long len; };",
    "typedef const void *(*fn_cfs_create_t)(const void *, const uint8_t *, long, uint32_t, unsigned char);",
    "typedef long (*fn_cfs_len_t)(const void *);",
    "typedef long (*fn_cfs_bytes_t)(const void *, struct rxnu_cfrange, uint32_t, uint8_t, unsigned char, uint8_t *, long, long *);",
    "typedef unsigned char (*fn_cfs_cstr_t)(const void *, char *, long, uint32_t);",
    "typedef void (*fn_cf_rel_t)(const void *);",
    "int main(void) {",
    '  void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY); if (!cf) return 10;',
    '  fn_cfs_create_t cfc = (fn_cfs_create_t)dlsym(cf, "CFStringCreateWithBytes");',
    '  fn_cfs_len_t cfl = (fn_cfs_len_t)dlsym(cf, "CFStringGetLength");',
    '  fn_cfs_bytes_t cfb = (fn_cfs_bytes_t)dlsym(cf, "CFStringGetBytes");',
    '  fn_cfs_cstr_t cfs = (fn_cfs_cstr_t)dlsym(cf, "CFStringGetCString");',
    '  fn_cf_rel_t cfr = (fn_cf_rel_t)dlsym(cf, "CFRelease");',
    "  if (!cfc || !cfl || !cfb || !cfs || !cfr) return 11;",
    '  const char *src = "Tahoe-26.7.3-UTF16LE-OK";',
    "  uint8_t u16[128]; char back[128]; memset(u16, 0, sizeof(u16)); memset(back, 0, sizeof(back));",
    "  const void *s1 = cfc(NULL, (const uint8_t *)src, (long)strlen(src), RXNU_CF_ENC_UTF8, 0); if (!s1) return 12;",
    "  long u16_bytes = 0; struct rxnu_cfrange r1 = {0L, cfl(s1)};",
    "  if (cfb(s1, r1, RXNU_CF_ENC_UTF16LE, 0, 0, u16, (long)sizeof(u16), &u16_bytes) <= 0) return 13;",
    "  cfr(s1); const void *s2 = cfc(NULL, u16, u16_bytes, RXNU_CF_ENC_UTF16LE, 0); if (!s2) return 14;",
    "  unsigned char ok = cfs(s2, back, (long)sizeof(back), RXNU_CF_ENC_UTF8); cfr(s2); dlclose(cf);",
    "  if (!ok || (size_t)u16_bytes != strlen(src) * 2 || u16[0] != 'T' || u16[1] != 0 || strcmp(back, src) != 0) return 15;",
    '  printf("ICONV_UTF16LE_BYTES=%ld ROUNDTRIP=%s\\n", u16_bytes, back); return 0;',
    "}",
)


_P62_COMMONCRYPTO_C_LINES: tuple[str, ...] = (
    "#include <CommonCrypto/CommonCryptor.h>", "#include <CommonCrypto/CommonHMAC.h>",
    "#include <CommonCrypto/CommonKeyDerivation.h>", "#include <stdint.h>", "#include <stdio.h>", "#include <string.h>",
    "static void to_hex(const uint8_t *in, size_t n, char *out) {",
    '  static const char hx[] = "0123456789abcdef";',
    "  for (size_t i = 0; i < n; ++i) { out[i * 2] = hx[in[i] >> 4]; out[i * 2 + 1] = hx[in[i] & 0xF]; }",
    "  out[n * 2] = '\\0'; }",
    "int main(void) {",
    '  uint8_t mac[32]; char hex[80]; CCHmac(kCCHmacAlgSHA256, "Jefe", 4, "what do ya want for nothing?", 28, mac);',
    '  to_hex(mac, 32, hex); if (strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0) return 10;',
    "  uint8_t dk1[20], dk256[32];",
    '  if (CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, (const uint8_t *)"salt", 4, kCCPRFHmacAlgSHA1, 4096, dk1, 20) != kCCSuccess) return 11;',
    '  to_hex(dk1, 20, hex); if (strcmp(hex, "4b007901b765489abead49d926f721d065a429c1") != 0) return 12;',
    '  if (CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, (const uint8_t *)"salt", 4, kCCPRFHmacAlgSHA256, 4096, dk256, 32) != kCCSuccess) return 13;',
    '  to_hex(dk256, 32, hex); if (strcmp(hex, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a") != 0) return 14;',
    "  static const uint8_t k_aes[32] = {0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,",
    "    0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4};",
    "  static const uint8_t iv[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};",
    "  static const uint8_t pt[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};",
    "  uint8_t ct[32], dec[32]; size_t moved = 0;",
    "  if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k_aes, 32, iv, pt, 16, ct, sizeof(ct), &moved) != kCCSuccess || moved != 16) return 15;",
    '  to_hex(ct, 16, hex); if (strcmp(hex, "f58c4c04d6e5f1ba779eabfb5f7bfbd6") != 0) return 16;',
    "  if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, k_aes, 32, iv, ct, 16, dec, sizeof(dec), &moved) != kCCSuccess || moved != 16) return 17;",
    "  if (memcmp(dec, pt, 16) != 0) return 18;",
    f'  printf("{COMMONCRYPTO_NIST_SENTINEL} aes256=%s\\n", hex); return 0;',
    "}",
)


__all__ = ["_P62_COMMONCRYPTO_C_LINES", "_P62_ICONV_C_LINES"]
