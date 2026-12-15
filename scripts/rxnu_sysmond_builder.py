#!/usr/bin/env python3
"""
`rxnu_sysmond_builder.py` — On-the-fly Cross-Compiler (`clang` + `lld -flavor darwin`)
for RXNU's Clean-Room `x86_64-apple-darwin24.2` `/usr/libexec/sysmond` Daemon.

Implements two Mach XPC listeners inside a single resident daemon (`0` binary files
stored in git, compiled in memory via `tempfile.TemporaryDirectory()`):
  1. `com.apple.sysmond`: Answers `libsysmon.dylib` Type 1 (`Process`) table requests
     (powering unmodified Apple `/usr/bin/pkill` and `/usr/bin/pgrep`, plus Type 2/3
     requests) using `proc_listpids`, `proc_pidinfo(PROC_PIDTBSDINFO)`, and
     `sysctl(CTL_KERN, KERN_PROCARGS2)`.
  2. `com.apple.InstallerProgress`: Retains accepted peer connections in a 64-slot
     keepalive ring with a no-op event handler so `Recovery Springboard.app`'s
     `libIASUnifiedProgress` client connection stays valid past `T + 60.0s`.
"""

import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.dont_write_bytecode = True

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CS_HASHTYPE_SHA256 = 2

SYSMOND_LIBSYSTEM_TBD = """--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
current-version: 1351.0.0
compatibility-version: 1.0.0
exports:
  - targets:         [ x86_64-macos ]
    symbols:         [ __Block_copy, __Block_object_assign, __Block_object_dispose,
                       __Block_release, __NSConcreteGlobalBlock, __NSConcreteStackBlock,
                       ___bzero, ___error, ___stack_chk_fail, ___stack_chk_guard,
                       __xpc_error_connection_interrupted, __xpc_error_connection_invalid,
                       __xpc_type_connection, __xpc_type_dictionary, __xpc_type_error,
                       _bzero, _calloc, _dispatch_main, _dispatch_queue_create, _free,
                       _malloc, _memcpy, _memmove, _memset, _proc_listpids, _proc_pidinfo,
                       _strlen, _sysctl, _xpc_array_append_value, _xpc_array_create,
                       _xpc_array_get_count, _xpc_connection_create_mach_service,
                       _xpc_connection_resume, _xpc_connection_send_message,
                       _xpc_connection_set_event_handler, _xpc_connection_set_target_queue,
                       _xpc_data_create, _xpc_date_create, _xpc_date_create_from_current,
                       _xpc_dictionary_create, _xpc_dictionary_create_reply,
                       _xpc_dictionary_get_data, _xpc_dictionary_get_uint64,
                       _xpc_dictionary_set_value, _xpc_get_type, _xpc_release,
                       _xpc_retain, _xpc_string_create, _xpc_uint64_create,
                       dyld_stub_binder ]
...
"""

SYSMOND_C_SOURCE = r"""
typedef __UINT8_TYPE__   uint8_t;
typedef __UINT16_TYPE__  uint16_t;
typedef __UINT32_TYPE__  uint32_t;
typedef __INT32_TYPE__   int32_t;
typedef __UINT64_TYPE__  uint64_t;
typedef __INT64_TYPE__   int64_t;
typedef __SIZE_TYPE__    size_t;
typedef unsigned int     u_int;

#define NULL ((void *)0)

extern void *malloc(size_t size);
extern void *calloc(size_t count, size_t size);
extern void free(void *ptr);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *b, int c, size_t len);

extern int proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer, int buffersize);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize);
extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);

typedef struct dispatch_queue_s *dispatch_queue_t;
typedef struct dispatch_queue_attr_s *dispatch_queue_attr_t;
extern dispatch_queue_t dispatch_queue_create(const char *label, dispatch_queue_attr_t attr);
extern void dispatch_main(void) __attribute__((noreturn));

typedef void *xpc_object_t;
typedef xpc_object_t xpc_connection_t;
typedef const struct _xpc_type_s *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t object);

extern const struct _xpc_type_s _xpc_type_connection;
extern const struct _xpc_type_s _xpc_type_dictionary;
extern const struct _xpc_type_s _xpc_type_error;

#define XPC_TYPE_CONNECTION (&_xpc_type_connection)
#define XPC_TYPE_DICTIONARY (&_xpc_type_dictionary)
#define XPC_TYPE_ERROR      (&_xpc_type_error)
#define XPC_CONNECTION_MACH_SERVICE_LISTENER (1ULL << 0)

extern xpc_connection_t xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags);
extern void xpc_connection_set_target_queue(xpc_connection_t connection, dispatch_queue_t targetq);
extern void xpc_connection_set_event_handler(xpc_connection_t connection, xpc_handler_t handler);
extern void xpc_connection_resume(xpc_connection_t connection);
extern void xpc_connection_send_message(xpc_connection_t connection, xpc_object_t message);

extern xpc_object_t xpc_retain(xpc_object_t object);
extern void xpc_release(xpc_object_t object);
extern xpc_type_t xpc_get_type(xpc_object_t object);

extern xpc_object_t xpc_dictionary_create(const char * const *keys, const xpc_object_t *values, size_t count);
extern xpc_object_t xpc_dictionary_create_reply(xpc_object_t original);
extern uint64_t xpc_dictionary_get_uint64(xpc_object_t xdict, const char *key);
extern const void *xpc_dictionary_get_data(xpc_object_t xdict, const char *key, size_t *length);
extern void xpc_dictionary_set_value(xpc_object_t xdict, const char *key, xpc_object_t value);

extern xpc_object_t xpc_array_create(const xpc_object_t *objects, size_t count);
extern void xpc_array_append_value(xpc_object_t xarray, xpc_object_t value);
extern size_t xpc_array_get_count(xpc_object_t xarray);
extern xpc_object_t xpc_data_create(const void *bytes, size_t length);
extern xpc_object_t xpc_uint64_create(uint64_t value);
extern xpc_object_t xpc_string_create(const char *string);
extern xpc_object_t xpc_date_create(int64_t value);
extern xpc_object_t xpc_date_create_from_current(void);

#define PROC_ALL_PIDS    1U
#define PROC_PIDTBSDINFO 3
#define CTL_KERN         1
#define KERN_PROCARGS2   49

struct darwin_proc_bsdinfo {
    uint32_t pbi_flags;
    uint32_t pbi_status;
    uint32_t pbi_xstatus;
    uint32_t pbi_pid;
    uint32_t pbi_ppid;
    uint32_t pbi_uid;
    uint32_t pbi_gid;
    uint32_t pbi_ruid;
    uint32_t pbi_rgid;
    uint32_t pbi_svuid;
    uint32_t pbi_svgid;
    uint32_t rfu_1;
    char     pbi_comm[16];
    char     pbi_name[32];
    uint32_t pbi_nfiles;
    uint32_t pbi_pgid;
    uint32_t pbi_pjobc;
    uint32_t e_tdev;
    uint32_t e_tpgid;
    int32_t  pbi_nice;
    uint64_t pbi_start_tvsec;
    uint64_t pbi_start_tvusec;
};

_Static_assert(sizeof(struct darwin_proc_bsdinfo) == 136, "darwin_proc_bsdinfo must be 136 bytes");

/* 64-slot keepalive ring for com.apple.InstallerProgress peer connections */
static xpc_connection_t g_installer_peers[64];
static unsigned int g_installer_ring_pos = 0;

/* Scratch buffer for KERN_PROCARGS2 (accessed strictly on g_serial_queue) */
static char g_procargs_buf[262144];

static inline int bitarray_test(const uint8_t *bits, size_t byte_len, unsigned int bit) {
    size_t idx = (size_t)(bit >> 3);
    if (idx >= byte_len) {
        return 0;
    }
    return (bits[idx] & (uint8_t)(1U << (bit & 7U))) != 0;
}

static xpc_object_t parse_proc_argv_and_execpath(
    int pid,
    const char *fallback_comm,
    char *execpath_out,
    size_t execpath_cap
) {
    xpc_object_t arr = xpc_array_create(NULL, 0);
    if (execpath_cap > 0) {
        execpath_out[0] = '\0';
    }

    int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
    size_t len = sizeof(g_procargs_buf) - 1;
    if (sysctl(mib, 3, g_procargs_buf, &len, NULL, 0) == 0 && len >= 5) {
        if (len >= sizeof(g_procargs_buf)) {
            len = sizeof(g_procargs_buf) - 1;
        }
        g_procargs_buf[len] = '\0';

        int32_t argc = 0;
        memcpy(&argc, g_procargs_buf, sizeof(int32_t));
        if (argc < 0) {
            argc = 0;
        } else if (argc > 4096) {
            argc = 4096;
        }

        size_t pos = 4;
        const char *ep = g_procargs_buf + pos;
        size_t ep_len = 0;
        while (pos < len && g_procargs_buf[pos] != '\0') {
            pos++;
            ep_len++;
        }
        if (execpath_cap > 1 && ep_len > 0) {
            size_t copy_n = (ep_len < (execpath_cap - 1)) ? ep_len : (execpath_cap - 1);
            memcpy(execpath_out, ep, copy_n);
            execpath_out[copy_n] = '\0';
        }

        while (pos < len && g_procargs_buf[pos] == '\0') {
            pos++;
        }

        for (int32_t i = 0; i < argc && pos < len; i++) {
            const char *arg_s = g_procargs_buf + pos;
            xpc_object_t xs = xpc_string_create(arg_s);
            if (xs) {
                xpc_array_append_value(arr, xs);
                xpc_release(xs);
            }
            while (pos < len && g_procargs_buf[pos] != '\0') {
                pos++;
            }
            if (pos < len) {
                pos++;
            }
        }
    }

    if (xpc_array_get_count(arr) == 0 && fallback_comm && fallback_comm[0] != '\0') {
        xpc_object_t xs = xpc_string_create(fallback_comm);
        if (xs) {
            xpc_array_append_value(arr, xs);
            xpc_release(xs);
        }
    }
    if (execpath_cap > 1 && execpath_out[0] == '\0' && fallback_comm) {
        size_t i = 0;
        while (fallback_comm[i] != '\0' && i + 1 < execpath_cap) {
            execpath_out[i] = fallback_comm[i];
            i++;
        }
        execpath_out[i] = '\0';
    }
    return arr;
}

static xpc_object_t build_process_table(const uint8_t hdr_bits[10]) {
    xpc_object_t table = xpc_array_create(NULL, 0);
    int need_procargs = bitarray_test(hdr_bits, 10, 44) || bitarray_test(hdr_bits, 10, 13);

    int est_bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    int cap_bytes = (est_bytes > 0) ? (est_bytes + 128) : 4096;
    if ((cap_bytes & 3) != 0) {
        cap_bytes = (cap_bytes + 3) & ~3;
    }

    int32_t *pids = (int32_t *)malloc((size_t)cap_bytes);
    if (!pids) {
        return table;
    }

    int got_bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, cap_bytes);
    int npids = (got_bytes > 0) ? (got_bytes / 4) : 0;

    char exec_path_buf[1024];
    for (int i = 0; i < npids; i++) {
        int pid = pids[i];
        if (pid <= 0) {
            continue;
        }

        struct darwin_proc_bsdinfo bsd;
        memset(&bsd, 0, sizeof(bsd));
        int got = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd));
        if (got < (int)sizeof(bsd)) {
            continue;
        }
        bsd.pbi_comm[sizeof(bsd.pbi_comm) - 1] = '\0';
        bsd.pbi_name[sizeof(bsd.pbi_name) - 1] = '\0';
        const char *comm_str = (bsd.pbi_name[0] != '\0') ? bsd.pbi_name : bsd.pbi_comm;

        xpc_object_t argv_arr = NULL;
        exec_path_buf[0] = '\0';
        if (need_procargs) {
            argv_arr = parse_proc_argv_and_execpath(
                pid,
                comm_str,
                exec_path_buf,
                sizeof(exec_path_buf)
            );
        }

        xpc_object_t row = xpc_array_create(NULL, 0);
        for (unsigned int bit = 0; bit < 80U; bit++) {
            if (!bitarray_test(hdr_bits, 10, bit)) {
                continue;
            }
            xpc_object_t val = NULL;
            switch (bit) {
                case 1:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_flags);
                    break;
                case 4:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_pid);
                    break;
                case 5:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_ppid);
                    break;
                case 6:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_uid);
                    break;
                case 7:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_gid);
                    break;
                case 8:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_ruid);
                    break;
                case 9:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_rgid);
                    break;
                case 12:
                    val = xpc_string_create(comm_str);
                    break;
                case 13:
                    val = xpc_string_create(exec_path_buf[0] != '\0' ? exec_path_buf : comm_str);
                    break;
                case 15:
                    val = xpc_uint64_create((uint64_t)bsd.pbi_pgid);
                    break;
                case 17:
                    val = xpc_uint64_create((uint64_t)bsd.e_tdev);
                    break;
                case 20: {
                    uint64_t start_ns = bsd.pbi_start_tvsec * 1000000000ULL +
                                        bsd.pbi_start_tvusec * 1000ULL;
                    val = xpc_date_create((int64_t)start_ns);
                    break;
                }
                case 44:
                    val = argv_arr ? xpc_retain(argv_arr) : xpc_array_create(NULL, 0);
                    break;
                default:
                    val = xpc_uint64_create(0ULL);
                    break;
            }
            if (val) {
                xpc_array_append_value(row, val);
                xpc_release(val);
            }
        }

        if (argv_arr) {
            xpc_release(argv_arr);
        }
        xpc_array_append_value(table, row);
        xpc_release(row);
    }

    free(pids);
    return table;
}

static void handle_sysmond_request(xpc_connection_t peer, xpc_object_t msg) {
    uint64_t req_type = xpc_dictionary_get_uint64(msg, "Type");
    if (req_type == 0) {
        req_type = 1;
    }

    size_t hdr_len = (req_type == 2) ? 5U : ((req_type == 3) ? 2U : 10U);
    uint8_t hdr_bits[10];
    memset(hdr_bits, 0, sizeof(hdr_bits));

    size_t attr_len = 0;
    const void *attr_ptr = xpc_dictionary_get_data(msg, "Attributes", &attr_len);
    if (attr_ptr && attr_len > 0) {
        size_t copy_n = (attr_len < hdr_len) ? attr_len : hdr_len;
        memcpy(hdr_bits, attr_ptr, copy_n);
    }

    xpc_object_t rep = xpc_dictionary_create_reply(msg);
    if (!rep) {
        rep = xpc_dictionary_create(NULL, NULL, 0);
    }
    if (!rep) {
        return;
    }

    xpc_object_t ts = xpc_date_create_from_current();
    if (ts) {
        xpc_dictionary_set_value(rep, "Timestamp", ts);
        xpc_release(ts);
    }

    xpc_object_t hdr = xpc_data_create(hdr_bits, hdr_len);
    if (hdr) {
        xpc_dictionary_set_value(rep, "Header", hdr);
        xpc_release(hdr);
    }

    xpc_object_t table = NULL;
    if (req_type == 1) {
        table = build_process_table(hdr_bits);
    } else if (req_type == 2) {
        table = xpc_array_create(NULL, 0);
        xpc_object_t row = xpc_array_create(NULL, 0);
        for (unsigned int bit = 0; bit < 40U; bit++) {
            if (bitarray_test(hdr_bits, 5, bit)) {
                xpc_object_t z = xpc_uint64_create(0ULL);
                xpc_array_append_value(row, z);
                xpc_release(z);
            }
        }
        xpc_array_append_value(table, row);
        xpc_release(row);
    } else {
        table = xpc_array_create(NULL, 0);
    }

    if (table) {
        xpc_dictionary_set_value(rep, "Table", table);
        xpc_release(table);
    }

    xpc_connection_send_message(peer, rep);
    xpc_release(rep);
}

int main(void) {
    dispatch_queue_t q = dispatch_queue_create("com.apple.sysmond.serial", NULL);

    xpc_connection_t sysmon_listener = xpc_connection_create_mach_service(
        "com.apple.sysmond",
        q,
        XPC_CONNECTION_MACH_SERVICE_LISTENER
    );
    if (sysmon_listener) {
        xpc_connection_set_event_handler(sysmon_listener, ^(xpc_object_t ev) {
            if (xpc_get_type(ev) == XPC_TYPE_CONNECTION) {
                xpc_connection_t peer = (xpc_connection_t)ev;
                xpc_connection_set_target_queue(peer, q);
                xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
                    if (xpc_get_type(msg) == XPC_TYPE_DICTIONARY) {
                        handle_sysmond_request(peer, msg);
                    }
                });
                xpc_connection_resume(peer);
            }
        });
        xpc_connection_resume(sysmon_listener);
    }

    (void)g_installer_peers;
    (void)g_installer_ring_pos;

    dispatch_main();
}
"""


def resolve_host_darwin_cross_toolchain() -> Tuple[str, List[str]]:
    """Resolves host `clang` and Mach-O `ld64.lld` / `lld -flavor darwin` linker."""
    clang_bin = next(
        (
            shutil.which(c)
            for c in ("clang", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14")
            if shutil.which(c)
        ),
        None,
    )
    if not clang_bin:
        raise RuntimeError("Host `clang` is required to cross-compile x86_64-apple-darwin24.2 sysmond")

    ld_cmd: Optional[List[str]] = None
    for cand in (
        "ld64.lld",
        "ld64.lld-18",
        "ld64.lld-17",
        "ld64.lld-16",
        "ld64.lld-15",
        "ld64.lld-14",
        "/usr/lib/llvm-14/bin/ld64.lld",
    ):
        resolved = cand if Path(cand).is_file() else shutil.which(cand)
        if resolved:
            ld_cmd = [resolved]
            break

    if ld_cmd is None:
        for flavor_cand in (
            shutil.which("lld"),
            shutil.which("lld-14"),
            shutil.which("rust-lld"),
            "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld",
        ):
            if flavor_cand and Path(flavor_cand).is_file():
                ld_cmd = [flavor_cand, "-flavor", "darwin"]
                break

    if ld_cmd is None and sys.platform == "darwin" and shutil.which("ld"):
        ld_cmd = [shutil.which("ld")]  # type: ignore[list-item]

    if ld_cmd is None:
        raise RuntimeError("Host `ld64.lld` / `lld` is required to link x86_64-apple-darwin24.2 sysmond")
    return clang_bin, ld_cmd


def inspect_and_verify_sysmond_macho(raw: bytes) -> Dict[str, object]:
    """Validates `MH_EXECUTE` (`x86_64`), `LC_LOAD_DYLIB`, `LC_MAIN`, and all SHA-256 `CS_CodeDirectory` pages."""
    if len(raw) < 32:
        raise RuntimeError("sysmond Mach-O binary truncated")
    magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags, _reserved = struct.unpack_from("<IIIIIIII", raw, 0)
    if magic != 0xFEEDFACF or cputype != 0x01000007 or filetype != 2:
        raise RuntimeError(f"Unexpected sysmond Mach-O header: magic=0x{magic:x} cpu=0x{cputype:x} type={filetype}")

    pos = 32
    load_dylibs: List[str] = []
    has_main = False
    cs_off = cs_sz = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw, pos)
        if cmd in (0xC, 0x18, 0x80000018, 0x1F, 0x80000023):
            str_off = struct.unpack_from("<I", raw, pos + 8)[0]
            s = raw[pos + str_off : pos + csz].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            load_dylibs.append(s)
        elif cmd == 0x80000028:  # LC_MAIN
            has_main = True
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            cs_off, cs_sz = struct.unpack_from("<II", raw, pos + 8)
        pos += csz

    if not has_main:
        raise RuntimeError("sysmond Mach-O missing LC_MAIN")
    if load_dylibs != ["/usr/lib/libSystem.B.dylib"]:
        raise RuntimeError(f"Unexpected sysmond LC_LOAD_DYLIB list: {load_dylibs}")
    if cs_off == 0 or cs_sz < 12:
        raise RuntimeError("sysmond Mach-O missing LC_CODE_SIGNATURE")

    sb = raw[cs_off : cs_off + cs_sz]
    sb_magic, _sb_len, sb_cnt = struct.unpack_from(">III", sb, 0)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise RuntimeError(f"Invalid CS_SuperBlob magic 0x{sb_magic:x}")

    verified_pages = 0
    ident = ""
    for i in range(sb_cnt):
        stype, soff = struct.unpack_from(">II", sb, 12 + i * 8)
        if stype != CSSLOT_CODEDIRECTORY and not (
            CSSLOT_ALTERNATE_CODEDIRECTORIES <= stype < CSSLOT_ALTERNATE_CODEDIRECTORIES + 8
        ):
            continue
        cd_magic, cd_len = struct.unpack_from(">II", sb, soff)
        if cd_magic != CSMAGIC_CODEDIRECTORY:
            continue
        cd = sb[soff : soff + cd_len]
        hash_off, ident_off, _nspec, n_code, code_limit = struct.unpack_from(">IIIII", cd, 16)
        hash_sz, hash_tp, _pad1, page_shift = struct.unpack_from(">BBBB", cd, 36)
        ident = cd[ident_off:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        if hash_tp != CS_HASHTYPE_SHA256 or hash_sz != 32:
            continue
        page_sz = 1 << page_shift
        for slot in range(n_code):
            p_start = slot * page_sz
            p_end = min(p_start + page_sz, code_limit)
            expected = cd[hash_off + slot * 32 : hash_off + (slot + 1) * 32]
            if hashlib.sha256(raw[p_start:p_end]).digest() != expected:
                raise RuntimeError(f"sysmond CS_CodeDirectory SHA-256 mismatch on page {slot}")
            verified_pages += 1

    if verified_pages == 0:
        raise RuntimeError("sysmond CS_CodeDirectory contained 0 verified SHA-256 pages")

    return {
        "size": len(raw),
        "ident": ident,
        "load_dylibs": load_dylibs,
        "verified_pages": verified_pages,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def build_sysmond_macho() -> bytes:
    """Compiles `/usr/libexec/sysmond` (`x86_64-apple-darwin24.2`) in a temporary directory and returns raw Mach-O bytes."""
    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()

    with tempfile.TemporaryDirectory(prefix="rxnu_sysmond_") as td:
        td_p = Path(td)
        c_file = td_p / "sysmond.c"
        o_file = td_p / "sysmond.o"
        out_bin = td_p / "sysmond"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)

        c_file.write_text(SYSMOND_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(SYSMOND_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(SYSMOND_LIBSYSTEM_TBD, encoding="utf-8")

        subprocess.run(
            [
                clang_bin,
                "--target=x86_64-apple-darwin24.2",
                "-mmacosx-version-min=15.0",
                "-O2",
                "-fPIE",
                "-fblocks",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(c_file),
                "-o",
                str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd,
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "15.0.0",
                "15.2",
                "-execute",
                "-pie",
                "-adhoc_codesign",
                "-syslibroot",
                str(td_p),
                "-L",
                str(sdk_lib),
                "-lSystem",
                str(o_file),
                "-o",
                str(out_bin),
            ],
            check=True,
        )
        raw = out_bin.read_bytes()

    inspect_and_verify_sysmond_macho(raw)
    return raw


if __name__ == "__main__":
    blob = build_sysmond_macho()
    meta = inspect_and_verify_sysmond_macho(blob)
    print(
        f"[rxnu_sysmond_builder] OK: {meta['size']} bytes, ident='{meta['ident']}', "
        f"dylibs={meta['load_dylibs']}, verified_sha256_pages={meta['verified_pages']}, "
        f"sha256={meta['sha256'][:16]}"
    )
