#!/usr/bin/env python3
"""Standalone Darwin 24 `libsbuf.dylib` (`1.0.0`) Cross-Compiler & `subr_sbuf.c` Source."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
from pathlib import Path
import subprocess
import tempfile

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_macho import (  # noqa: E402
    extract_macho_exports_trie_symbols,
    inspect_macho,
    resolve_host_darwin_cross_toolchain,
    verify_codesig_all_pages,
)

LIBSBUF_TBD_EXPORTS = (
    "_usbuf_bcat", "_usbuf_bcpy", "_usbuf_cat", "_usbuf_clear",
    "_usbuf_clear_flags", "_usbuf_count_drain", "_usbuf_cpy", "_usbuf_data",
    "_usbuf_delete", "_usbuf_done", "_usbuf_drain", "_usbuf_end_section",
    "_usbuf_error", "_usbuf_finish", "_usbuf_get_flags", "_usbuf_hexdump",
    "_usbuf_len", "_usbuf_new", "_usbuf_nl_terminate", "_usbuf_printf",
    "_usbuf_printf_drain", "_usbuf_putbuf", "_usbuf_putc", "_usbuf_set_drain",
    "_usbuf_set_flags", "_usbuf_setpos", "_usbuf_start_section", "_usbuf_trim",
    "_usbuf_vprintf",
)

_TBD_HEADER = ("-" * 3) + " !tapi-tbd\n"

MINIMAL_LIBSYSTEM_TBD = _TBD_HEADER + """tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
current-version: 1351.0.0
compatibility-version: 1.0.0
exports:
  - targets:         [ x86_64-macos ]
    symbols:         [ ___error, ___stack_chk_fail, ___stack_chk_guard, _calloc, _free,
                       _malloc, _memcpy, _memset, _printf, _realloc, _strlen, _vsnprintf,
                       dyld_stub_binder ]
...
"""

SUBR_SBUF_C_SOURCE = r"""
/*
 * FreeBSD / Apple Darwin 24 (`MacOSX26.7.sdk/usr/include/usbuf.h`) standalone `libsbuf.dylib`
 * (`install_name = /usr/lib/libsbuf.dylib`, `current_version = 1.0.0`, `compat = 1.0.0`).
 * Matches the exact 72-byte LP64 `struct usbuf` ABI and exports all 29 `_usbuf_*` symbols
 * from `MacOSX26.7.sdk/usr/lib/libsbuf.tbd` plus `_usbuf_new_auto` and `_sbuf_*` aliases.
 */
typedef __SIZE_TYPE__ size_t;
typedef long ssize_t;
typedef __builtin_va_list va_list;
#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_end(ap)         __builtin_va_end(ap)
#define va_copy(dst, src)  __builtin_va_copy(dst, src)

#define NULL ((void *)0)
#define EINVAL 22
#define ENOMEM 12

extern int *__error(void);
#define SBUF_ERRNO (*__error())

extern void *malloc(size_t size);
extern void *calloc(size_t count, size_t size);
extern void *realloc(void *ptr, size_t size);
extern void free(void *ptr);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *b, int c, size_t len);
extern size_t strlen(const char *s);
extern int vsnprintf(char *str, size_t size, const char *format, va_list ap);
extern int printf(const char *format, ...);

typedef int (usbuf_drain_func)(void *, const char *, int);

struct usbuf {
    char             *s_buf;
    usbuf_drain_func *s_drain_func;
    void             *s_drain_arg;
    int               s_error;
    ssize_t           s_size;
    ssize_t           s_len;
    int               s_flags;
    ssize_t           s_sect_len;
    ssize_t           s_rec_off;
};

_Static_assert(sizeof(struct usbuf) == 72, "Darwin LP64 struct usbuf must be 72 bytes");

#define USBUF_FIXEDLEN    0x00000000
#define USBUF_AUTOEXTEND  0x00000001
#define USBUF_INCLUDENUL  0x00000002
#define USBUF_DRAINTOEOR  0x00000004
#define USBUF_NOWAIT      0x00000008
#define USBUF_USRFLAGMSK  0x0000ffff
#define USBUF_DYNAMIC     0x00010000
#define USBUF_FINISHED    0x00020000
#define USBUF_DYNSTRUCT   0x00080000
#define USBUF_INSECTION   0x00100000
#define USBUF_DRAINATEOL  0x00200000

#define HD_COLUMN_MASK    0xff
#define HD_DELIM_MASK     0xff00
#define HD_OMIT_COUNT     (1 << 16)
#define HD_OMIT_HEX       (1 << 17)
#define HD_OMIT_CHARS     (1 << 18)

#define SBUF_MINEXTENDSIZE 16
#define SBUF_MAXEXTENDSIZE 4096
#define SBUF_MAXEXTENDINC  4096

static inline ssize_t sbuf_freespace(const struct usbuf *s) {
    return (s->s_size <= s->s_len + 1) ? 0 : (s->s_size - (s->s_len + 1));
}

static ssize_t sbuf_extendsize(ssize_t size) {
    ssize_t newsize = SBUF_MINEXTENDSIZE;
    while (newsize < size) {
        newsize = (newsize < SBUF_MAXEXTENDSIZE) ? (newsize * 2) : (newsize + SBUF_MAXEXTENDINC);
    }
    return newsize;
}

static int sbuf_extend(struct usbuf *s, ssize_t addlen) {
    if ((s->s_flags & USBUF_AUTOEXTEND) == 0 || addlen < 0) return -1;
    ssize_t newsize = sbuf_extendsize(s->s_size + addlen);
    if (newsize < s->s_len + 1 + addlen) {
        newsize = sbuf_extendsize(s->s_len + 1 + addlen);
    }
    char *newbuf;
    if ((s->s_flags & USBUF_DYNAMIC) != 0) {
        newbuf = (char *)realloc(s->s_buf, (size_t)newsize);
        if (newbuf == NULL) return -1;
    } else {
        newbuf = (char *)malloc((size_t)newsize);
        if (newbuf == NULL) return -1;
        if (s->s_buf != NULL && s->s_len > 0) {
            memcpy(newbuf, s->s_buf, (size_t)s->s_len);
        }
        s->s_flags |= USBUF_DYNAMIC;
    }
    s->s_buf = newbuf;
    s->s_size = newsize;
    return 0;
}

int usbuf_drain(struct usbuf *s);

static int sbuf_ensure_room(struct usbuf *s, ssize_t addlen) {
    if (s->s_error != 0) return -1;
    while (sbuf_freespace(s) < addlen) {
        if (s->s_drain_func != NULL && s->s_len > 0) {
            ssize_t prev_len = s->s_len;
            if (usbuf_drain(s) != 0) return -1;
            if (s->s_len < prev_len) continue;
        }
        if (sbuf_extend(s, addlen - sbuf_freespace(s)) != 0) {
            s->s_error = ENOMEM;
            return -1;
        }
    }
    return 0;
}

struct usbuf *usbuf_new(struct usbuf *s, char *buf, int length, int flags) {
    if (length < 0 || (flags & ~USBUF_USRFLAGMSK) != 0) {
        SBUF_ERRNO = EINVAL;
        return NULL;
    }
    flags &= USBUF_USRFLAGMSK;
    int dynstruct = 0;
    if (s == NULL) {
        s = (struct usbuf *)calloc(1, sizeof(*s));
        if (s == NULL) return NULL;
        dynstruct = USBUF_DYNSTRUCT;
    } else {
        memset(s, 0, sizeof(*s));
    }
    s->s_flags = flags | dynstruct;
    if (buf != NULL) {
        s->s_buf = buf;
        s->s_size = (ssize_t)length;
        return s;
    }
    ssize_t alloc_sz;
    if ((flags & USBUF_AUTOEXTEND) != 0) {
        alloc_sz = sbuf_extendsize(length > 0 ? (ssize_t)length : SBUF_MINEXTENDSIZE);
    } else if (length <= 0) {
        if (dynstruct) free(s);
        SBUF_ERRNO = EINVAL;
        return NULL;
    } else {
        alloc_sz = (ssize_t)length;
    }
    s->s_buf = (char *)malloc((size_t)alloc_sz);
    if (s->s_buf == NULL) {
        if (dynstruct) free(s);
        return NULL;
    }
    s->s_size = alloc_sz;
    s->s_flags |= USBUF_DYNAMIC;
    return s;
}

struct usbuf *usbuf_new_auto(void) { return usbuf_new(NULL, NULL, 0, USBUF_AUTOEXTEND); }
int usbuf_get_flags(struct usbuf *s) { return s->s_flags & USBUF_USRFLAGMSK; }
void usbuf_clear_flags(struct usbuf *s, int flags) { s->s_flags &= ~(flags & USBUF_USRFLAGMSK); }
void usbuf_set_flags(struct usbuf *s, int flags) { s->s_flags |= (flags & USBUF_USRFLAGMSK); }

void usbuf_clear(struct usbuf *s) {
    s->s_flags &= ~(USBUF_FINISHED | USBUF_INSECTION | USBUF_DRAINATEOL);
    s->s_error = 0;
    s->s_len = 0;
    s->s_sect_len = 0;
    s->s_rec_off = 0;
}

int usbuf_setpos(struct usbuf *s, ssize_t pos) {
    if (pos < 0 || pos > s->s_len) return -1;
    s->s_flags &= ~USBUF_FINISHED;
    if ((s->s_flags & USBUF_INSECTION) != 0) {
        ssize_t delta = s->s_len - pos;
        s->s_sect_len = (s->s_sect_len > delta) ? (s->s_sect_len - delta) : 0;
    }
    s->s_len = pos;
    return 0;
}

int usbuf_bcat(struct usbuf *s, const void *ptr, size_t len) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    if (len == 0) return 0;
    const char *src = (const char *)ptr;
    size_t rem = len;
    while (rem > 0) {
        ssize_t space = sbuf_freespace(s);
        if (space <= 0) {
            if (sbuf_ensure_room(s, (ssize_t)(rem < 4096 ? rem : 4096)) != 0) return -1;
            space = sbuf_freespace(s);
            if (space <= 0) { s->s_error = ENOMEM; return -1; }
        }
        size_t take = (rem < (size_t)space) ? rem : (size_t)space;
        memcpy(s->s_buf + s->s_len, src, take);
        s->s_len += (ssize_t)take;
        if ((s->s_flags & USBUF_INSECTION) != 0) s->s_sect_len += (ssize_t)take;
        src += take;
        rem -= take;
    }
    return 0;
}

int usbuf_bcpy(struct usbuf *s, const void *ptr, size_t len) { usbuf_clear(s); return usbuf_bcat(s, ptr, len); }
int usbuf_cat(struct usbuf *s, const char *str) { return (str == NULL) ? 0 : usbuf_bcat(s, str, strlen(str)); }
int usbuf_cpy(struct usbuf *s, const char *str) { usbuf_clear(s); return usbuf_cat(s, str); }

int usbuf_putc(struct usbuf *s, int c) {
    unsigned char ch = (unsigned char)c;
    return usbuf_bcat(s, &ch, 1);
}

int usbuf_nl_terminate(struct usbuf *s) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    if (s->s_len == 0) return ((s->s_flags & USBUF_DRAINATEOL) != 0) ? 0 : usbuf_putc(s, '\n');
    return (s->s_buf[s->s_len - 1] != '\n') ? usbuf_putc(s, '\n') : 0;
}

int usbuf_vprintf(struct usbuf *s, const char *fmt, va_list ap) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    if (fmt == NULL) return 0;
    for (;;) {
        ssize_t space = sbuf_freespace(s);
        va_list ap_copy;
        va_copy(ap_copy, ap);
        char scratch[2];
        char *dst = (space > 0 && s->s_buf != NULL) ? (s->s_buf + s->s_len) : scratch;
        size_t cap = (space > 0 && s->s_buf != NULL) ? (size_t)(space + 1) : 1;
        int needed = vsnprintf(dst, cap, fmt, ap_copy);
        va_end(ap_copy);
        if (needed < 0) {
            s->s_error = SBUF_ERRNO ? SBUF_ERRNO : EINVAL;
            return -1;
        }
        if ((ssize_t)needed <= space && s->s_buf != NULL) {
            s->s_len += (ssize_t)needed;
            if ((s->s_flags & USBUF_INSECTION) != 0) s->s_sect_len += (ssize_t)needed;
            return 0;
        }
        if (sbuf_ensure_room(s, (ssize_t)needed) != 0) {
            if (space > 0 && s->s_buf != NULL) s->s_len += space;
            return -1;
        }
    }
}

int usbuf_printf(struct usbuf *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int res = usbuf_vprintf(s, fmt, ap);
    va_end(ap);
    return res;
}

void usbuf_set_drain(struct usbuf *s, usbuf_drain_func *func, void *arg) {
    s->s_drain_func = func;
    s->s_drain_arg = arg;
}

int usbuf_drain(struct usbuf *s) {
    if (s->s_len == 0) return 0;
    if (s->s_error != 0) return -1;
    if (s->s_drain_func == NULL) { s->s_error = ENOMEM; return -1; }
    ssize_t drain_len = ((s->s_flags & USBUF_DRAINTOEOR) != 0 && s->s_rec_off > 0) ? s->s_rec_off : s->s_len;
    if (drain_len <= 0) { s->s_error = ENOMEM; return -1; }
    int r = s->s_drain_func(s->s_drain_arg, s->s_buf, (int)drain_len);
    if (r <= 0) { s->s_error = (r < 0) ? (-r) : ENOMEM; return -1; }
    if (r > (int)s->s_len) r = (int)s->s_len;
    if (s->s_buf[r - 1] == '\n') s->s_flags |= USBUF_DRAINATEOL;
    else s->s_flags &= ~USBUF_DRAINATEOL;
    ssize_t rem = s->s_len - (ssize_t)r;
    for (ssize_t i = 0; i < rem; i++) s->s_buf[i] = s->s_buf[i + r];
    s->s_len = rem;
    s->s_rec_off = (s->s_rec_off >= r) ? (s->s_rec_off - r) : 0;
    return 0;
}

int usbuf_trim(struct usbuf *s) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    while (s->s_len > 0) {
        unsigned char c = (unsigned char)s->s_buf[s->s_len - 1];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') {
            s->s_len--;
            if ((s->s_flags & USBUF_INSECTION) != 0 && s->s_sect_len > 0) s->s_sect_len--;
        } else {
            break;
        }
    }
    return 0;
}

int usbuf_error(const struct usbuf *s) { return s->s_error; }

int usbuf_finish(struct usbuf *s) {
    if (s->s_drain_func != NULL) {
        while (s->s_len > 0 && s->s_error == 0) {
            if (usbuf_drain(s) != 0) break;
        }
    }
    if (s->s_buf != NULL && s->s_size > 0) {
        ssize_t term_idx = (s->s_len < s->s_size) ? s->s_len : (s->s_size - 1);
        s->s_buf[term_idx] = '\0';
    }
    if ((s->s_flags & USBUF_INCLUDENUL) != 0 && s->s_error == 0) {
        if (s->s_len < s->s_size) s->s_len++;
        else s->s_error = ENOMEM;
    }
    if (s->s_error != 0) {
        SBUF_ERRNO = s->s_error;
        return -1;
    }
    s->s_flags |= USBUF_FINISHED;
    return 0;
}

char *usbuf_data(struct usbuf *s) { return s->s_buf; }
ssize_t usbuf_len(struct usbuf *s) { return (s->s_error != 0) ? -1 : s->s_len; }
int usbuf_done(const struct usbuf *s) { return (s->s_flags & USBUF_FINISHED) != 0; }

void usbuf_delete(struct usbuf *s) {
    if (s == NULL) return;
    int isdyn = (s->s_flags & USBUF_DYNSTRUCT);
    if ((s->s_flags & USBUF_DYNAMIC) != 0 && s->s_buf != NULL) free(s->s_buf);
    memset(s, 0, sizeof(*s));
    if (isdyn != 0) free(s);
}

void usbuf_start_section(struct usbuf *s, ssize_t *old_lenp) {
    if ((s->s_flags & USBUF_INSECTION) == 0) {
        s->s_sect_len = 0;
        s->s_flags |= USBUF_INSECTION;
        if (old_lenp != NULL) *old_lenp = -1;
    } else {
        if (old_lenp != NULL) *old_lenp = s->s_sect_len;
        s->s_sect_len = 0;
    }
}

ssize_t usbuf_end_section(struct usbuf *s, ssize_t old_len, size_t pad, int c) {
    ssize_t len = s->s_sect_len;
    if (pad > 1) {
        size_t rem = (size_t)len % pad;
        if (rem != 0) {
            size_t need = pad - rem;
            for (size_t i = 0; i < need && s->s_error == 0; i++) usbuf_putc(s, c);
            len = s->s_sect_len;
        }
    }
    if (old_len == -1) {
        s->s_sect_len = 0;
        s->s_flags &= ~USBUF_INSECTION;
        s->s_rec_off = s->s_len;
    } else {
        s->s_sect_len = old_len + len;
    }
    return (s->s_error != 0) ? -1 : len;
}

void usbuf_hexdump(struct usbuf *s, const void *ptr, int length, const char *hdr, int flags) {
    const unsigned char *buf = (const unsigned char *)ptr;
    int cols = (flags & HD_COLUMN_MASK) ? (flags & HD_COLUMN_MASK) : 16;
    int delim = ((flags & HD_DELIM_MASK) >> 8) ? ((flags & HD_DELIM_MASK) >> 8) : ' ';
    for (int i = 0; i < length; i += cols) {
        if (hdr != NULL) usbuf_cat(s, hdr);
        if ((flags & HD_OMIT_COUNT) == 0) usbuf_printf(s, "%04x  ", i);
        if ((flags & HD_OMIT_HEX) == 0) {
            for (int j = 0; j < cols; j++) {
                int k = i + j;
                if (k < length) usbuf_printf(s, "%c%02x", (j == 0 ? ' ' : delim), buf[k]);
                else usbuf_cat(s, "   ");
            }
        }
        if ((flags & HD_OMIT_CHARS) == 0) {
            usbuf_cat(s, "  |");
            for (int j = 0; j < cols && (i + j) < length; j++) {
                unsigned char ch = buf[i + j];
                usbuf_putc(s, (ch >= 0x20 && ch <= 0x7e) ? (int)ch : '.');
            }
            usbuf_putc(s, '|');
        }
        usbuf_putc(s, '\n');
    }
}

int usbuf_count_drain(void *arg, const char *data, int len) {
    (void)data;
    if (arg != NULL) *(size_t *)arg += (size_t)len;
    return len;
}

int usbuf_printf_drain(void *arg, const char *data, int len) {
    printf("%.*s", len, data);
    if (arg != NULL) *(size_t *)arg += (size_t)len;
    return len;
}

void usbuf_putbuf(struct usbuf *s) {
    if (s != NULL && s->s_buf != NULL) printf("%s", s->s_buf);
}

struct usbuf *sbuf_new(struct usbuf *s, char *buf, int length, int flags) { return usbuf_new(s, buf, length, flags); }
struct usbuf *sbuf_new_auto(void) { return usbuf_new_auto(); }
int sbuf_get_flags(struct usbuf *s) { return usbuf_get_flags(s); }
void sbuf_clear_flags(struct usbuf *s, int flags) { usbuf_clear_flags(s, flags); }
void sbuf_set_flags(struct usbuf *s, int flags) { usbuf_set_flags(s, flags); }
void sbuf_clear(struct usbuf *s) { usbuf_clear(s); }
int sbuf_setpos(struct usbuf *s, ssize_t pos) { return usbuf_setpos(s, pos); }
int sbuf_bcat(struct usbuf *s, const void *ptr, size_t len) { return usbuf_bcat(s, ptr, len); }
int sbuf_bcpy(struct usbuf *s, const void *ptr, size_t len) { return usbuf_bcpy(s, ptr, len); }
int sbuf_cat(struct usbuf *s, const char *str) { return usbuf_cat(s, str); }
int sbuf_cpy(struct usbuf *s, const char *str) { return usbuf_cpy(s, str); }
int sbuf_vprintf(struct usbuf *s, const char *fmt, va_list ap) { return usbuf_vprintf(s, fmt, ap); }
int sbuf_printf(struct usbuf *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = usbuf_vprintf(s, fmt, ap);
    va_end(ap);
    return r;
}
int sbuf_nl_terminate(struct usbuf *s) { return usbuf_nl_terminate(s); }
int sbuf_putc(struct usbuf *s, int c) { return usbuf_putc(s, c); }
void sbuf_set_drain(struct usbuf *s, usbuf_drain_func *func, void *arg) { usbuf_set_drain(s, func, arg); }
int sbuf_drain(struct usbuf *s) { return usbuf_drain(s); }
int sbuf_trim(struct usbuf *s) { return usbuf_trim(s); }
int sbuf_error(const struct usbuf *s) { return usbuf_error(s); }
int sbuf_finish(struct usbuf *s) { return usbuf_finish(s); }
char *sbuf_data(struct usbuf *s) { return usbuf_data(s); }
ssize_t sbuf_len(struct usbuf *s) { return usbuf_len(s); }
int sbuf_done(const struct usbuf *s) { return usbuf_done(s); }
void sbuf_delete(struct usbuf *s) { usbuf_delete(s); }
void sbuf_start_section(struct usbuf *s, ssize_t *old_lenp) { usbuf_start_section(s, old_lenp); }
ssize_t sbuf_end_section(struct usbuf *s, ssize_t old_len, size_t pad, int c) { return usbuf_end_section(s, old_len, pad, c); }
void sbuf_hexdump(struct usbuf *s, const void *ptr, int length, const char *hdr, int flags) { usbuf_hexdump(s, ptr, length, hdr, flags); }
int sbuf_count_drain(void *arg, const char *data, int len) { return usbuf_count_drain(arg, data, len); }
int sbuf_printf_drain(void *arg, const char *data, int len) { return usbuf_printf_drain(arg, data, len); }
void sbuf_putbuf(struct usbuf *s) { usbuf_putbuf(s); }
"""


def build_standalone_libsbuf_dylib(cache_dir: Path) -> bytes:
    """Compiles & links genuine `x86_64-apple-darwin24.2` `MH_DYLIB` `/usr/lib/libsbuf.dylib` (`1.0.0`) with ad-hoc SHA-256 `CS_CodeDirectory`."""
    cached_p = cache_dir / "libsbuf-1.0.0-x86_64-darwin24.dylib"
    src_digest = hashlib.sha256(SUBR_SBUF_C_SOURCE.encode("utf-8")).hexdigest()[:16]
    stamp_p = cache_dir / "libsbuf-1.0.0-x86_64-darwin24.dylib.sha256"
    if cached_p.exists() and stamp_p.exists() and stamp_p.read_text(encoding="utf-8").strip() == src_digest:
        raw = cached_p.read_bytes()
        if verify_codesig_all_pages(raw) and set(LIBSBUF_TBD_EXPORTS).issubset(extract_macho_exports_trie_symbols(raw)):
            return raw

    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()

    with tempfile.TemporaryDirectory(prefix="rxnu_libsbuf_build_") as td:
        td_p = Path(td)
        c_file = td_p / "subr_sbuf.c"
        o_file = td_p / "subr_sbuf.o"
        out_dylib = td_p / "libsbuf.dylib"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)
        c_file.write_text(SUBR_SBUF_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")

        subprocess.run(
            [
                clang_bin, "--target=x86_64-apple-darwin24.2", "-mmacosx-version-min=15.0",
                "-O2", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
                "-c", str(c_file), "-o", str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd, "-arch", "x86_64", "-platform_version", "macos", "15.0.0", "26.7.3",
                "-dylib", "-install_name", "/usr/lib/libsbuf.dylib",
                "-current_version", "1.0.0", "-compatibility_version", "1.0.0",
                "-adhoc_codesign", "-syslibroot", str(td_p), "-L", str(sdk_lib),
                "-lSystem", str(o_file), "-o", str(out_dylib),
            ],
            check=True,
        )
        raw = out_dylib.read_bytes()

    info = inspect_macho(raw)
    if info["filetype"] != 6 or info["id_dylib"] != "/usr/lib/libsbuf.dylib" or info["codesig"] is None:
        raise RuntimeError(f"Unexpected libsbuf.dylib Mach-O metadata: {info}")
    if not verify_codesig_all_pages(raw):
        raise RuntimeError("Ad-hoc CS_CodeDirectory SHA-256 verification failed on libsbuf.dylib")
    exported = extract_macho_exports_trie_symbols(raw)
    missing_syms = sorted(set(LIBSBUF_TBD_EXPORTS) - exported)
    if missing_syms:
        raise RuntimeError(f"libsbuf.dylib missing required MacOSX26.7.sdk exports: {missing_syms}")

    cached_p.write_bytes(raw)
    stamp_p.write_text(src_digest + "\n", encoding="utf-8")
    return raw
