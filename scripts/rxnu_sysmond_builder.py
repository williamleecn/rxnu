#!/usr/bin/env python3
"""
`rxnu_sysmond_builder.py` (v2) — On-the-fly Cross-Compiler (`clang` + `lld -flavor darwin`)
for RXNU's Clean-Room `x86_64-apple-darwin24.2` `/usr/libexec/sysmond` Daemon.

Powers both unmodified Apple CLI process tools (`/usr/bin/pgrep`, `/usr/bin/pkill`) and
macOS RecoveryOS `Activity Monitor.app` (`v10.14` + `libsysmon.dylib` `sysmond-133`) over
Mach XPC service `com.apple.sysmond`:
  1. `Type 1` (`SYSMON_REQ_PROCESS`, 10-byte `Header`, bits `0..79`):
     - Force-enables `pid` (`4`), `pti_total_user` (`23`), and `pti_total_system` (`24`)
       whenever `CPUUsage` (`51`) or `PowerScore` (`52`) is requested (plus `60` when `52`
       is requested) so `libsysmon.dylib` synthesizes live client-side `Δcpu / ΔTimestamp`.
     - Queries `proc_listpids(PROC_ALL_PIDS)`, `proc_pidinfo(PROC_PIDTBSDINFO = 3)`,
       `proc_pidinfo(PROC_PIDTASKINFO = 4)`, `proc_pidinfo(PROC_PIDPATHINFO = 11)`, and
       `sysctl([CTL_KERN, KERN_PROCARGS2, pid])`.
     - Emits exact XPC value types expected by `Activity Monitor.app` and `pgrep`/`pkill`
       (`xpc_double` for `51, 52, 62`; `xpc_bool` for `56`; `xpc_array` of `xpc_string`
       for `44`; `xpc_string` for `12, 13, 43`; `xpc_date` for `20`; `xpc_uint64` for all
       integer metrics) while preserving `xpc_array_get_count(row) == popcount(Header)`.
  2. `Type 2` (`SYSMON_REQ_SYSTEM`, 5-byte `Header`, bits `0..39`, 1 row):
     - Queries `sysctlbyname("hw.memsize")`, `sysctlbyname("hw.ncpu")`, and
       `host_statistics64(mach_host_self(), HOST_VM_INFO64 = 4)`.
     - Enforces `attr[34] (internal + external) >= attr[14] (external)` and
       `attr[38] (active + wire + compressor + purgeable) >= attr[33] (purgeable)` so
       `Activity Monitor.app` system memory gauges never underflow.
  3. `Type 3` (`SYSMON_REQ_COALITION`, 2-byte `Header`, bits `0..15`):
     - Returns valid header and empty `Table` array.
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

_TBD_HEADER = ("-" * 3) + " !tapi-tbd\n"

SYSMOND_LIBSYSTEM_TBD = _TBD_HEADER + """tbd-version:     4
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
                       _host_statistics64, _mach_host_self, _malloc, _memcpy, _memmove,
                       _memset, _proc_listpids, _proc_pidinfo, _strlen, _sysctl,
                       _sysctlbyname, _xpc_array_append_value, _xpc_array_create,
                       _xpc_array_get_count, _xpc_bool_create,
                       _xpc_connection_create_mach_service, _xpc_connection_resume,
                       _xpc_connection_send_message, _xpc_connection_set_event_handler,
                       _xpc_connection_set_target_queue, _xpc_data_create,
                       _xpc_date_create, _xpc_date_create_from_current,
                       _xpc_dictionary_create, _xpc_dictionary_create_reply,
                       _xpc_dictionary_get_data, _xpc_dictionary_get_uint64,
                       _xpc_dictionary_set_value, _xpc_double_create, _xpc_get_type,
                       _xpc_release, _xpc_retain, _xpc_string_create,
                       _xpc_uint64_create, dyld_stub_binder ]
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
typedef _Bool            bool;

#define NULL ((void *)0)

extern void *malloc(size_t size);
extern void *calloc(size_t count, size_t size);
extern void free(void *ptr);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *b, int c, size_t len);
extern size_t strlen(const char *s);

extern int proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer, int buffersize);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize);
extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
extern int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);

extern uint32_t mach_host_self(void);
extern int host_statistics64(uint32_t host_priv, int flavor, void *host_info64_out, uint32_t *host_info64_outCnt);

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
extern xpc_object_t xpc_double_create(double value);
extern xpc_object_t xpc_bool_create(bool value);
extern xpc_object_t xpc_string_create(const char *string);
extern xpc_object_t xpc_date_create(int64_t value);
extern xpc_object_t xpc_date_create_from_current(void);

#define PROC_ALL_PIDS     1U
#define PROC_PIDTBSDINFO  3
#define PROC_PIDTASKINFO  4
#define PROC_PIDPATHINFO  11

#define CTL_KERN          1
#define CTL_HW            6
#define HW_NCPU           3
#define HW_MEMSIZE        24
#define KERN_PROCARGS2    49

#define HOST_VM_INFO64        4
#define HOST_VM_INFO64_COUNT  40U
#define CPU_TYPE_X86_64_VAL   0x01000007ULL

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
_Static_assert(__builtin_offsetof(struct darwin_proc_bsdinfo, pbi_comm) == 48, "pbi_comm offset");
_Static_assert(__builtin_offsetof(struct darwin_proc_bsdinfo, pbi_pgid) == 100, "pbi_pgid offset");
_Static_assert(__builtin_offsetof(struct darwin_proc_bsdinfo, pbi_start_tvsec) == 120, "pbi_start_tvsec offset");

struct darwin_proc_taskinfo {
    uint64_t pti_virtual_size;
    uint64_t pti_resident_size;
    uint64_t pti_total_user;
    uint64_t pti_total_system;
    uint64_t pti_threads_user;
    uint64_t pti_threads_system;
    int32_t  pti_policy;
    int32_t  pti_faults;
    int32_t  pti_pageins;
    int32_t  pti_cow_faults;
    int32_t  pti_messages_sent;
    int32_t  pti_messages_received;
    int32_t  pti_syscalls_mach;
    int32_t  pti_syscalls_unix;
    int32_t  pti_csw;
    int32_t  pti_threadnum;
    int32_t  pti_numrunning;
    int32_t  pti_priority;
};

_Static_assert(sizeof(struct darwin_proc_taskinfo) == 96, "darwin_proc_taskinfo must be 96 bytes");
_Static_assert(__builtin_offsetof(struct darwin_proc_taskinfo, pti_total_user) == 16, "pti_total_user offset");
_Static_assert(__builtin_offsetof(struct darwin_proc_taskinfo, pti_total_system) == 24, "pti_total_system offset");
_Static_assert(__builtin_offsetof(struct darwin_proc_taskinfo, pti_faults) == 52, "pti_faults offset");
_Static_assert(__builtin_offsetof(struct darwin_proc_taskinfo, pti_threadnum) == 84, "pti_threadnum offset");
_Static_assert(__builtin_offsetof(struct darwin_proc_taskinfo, pti_priority) == 92, "pti_priority offset");

#pragma pack(push, 4)
struct darwin_vm_statistics64 {
    uint32_t free_count;
    uint32_t active_count;
    uint32_t inactive_count;
    uint32_t wire_count;
    uint64_t zero_fill_count;
    uint64_t reactivations;
    uint64_t pageins;
    uint64_t pageouts;
    uint64_t faults;
    uint64_t cow_faults;
    uint64_t lookups;
    uint64_t hits;
    uint64_t purges;
    uint32_t purgeable_count;
    uint32_t speculative_count;
    uint64_t decompressions;
    uint64_t compressions;
    uint64_t swapins;
    uint64_t swapouts;
    uint32_t compressor_page_count;
    uint32_t throttled_count;
    uint32_t external_page_count;
    uint32_t internal_page_count;
    uint64_t total_uncompressed_pages_in_compressor;
    uint64_t swapped_count;
};
#pragma pack(pop)

_Static_assert(sizeof(struct darwin_vm_statistics64) == 160, "darwin_vm_statistics64 must be 160 bytes");
_Static_assert(__builtin_offsetof(struct darwin_vm_statistics64, purgeable_count) == 88, "purgeable_count offset");
_Static_assert(__builtin_offsetof(struct darwin_vm_statistics64, compressor_page_count) == 128, "compressor_page_count offset");
_Static_assert(__builtin_offsetof(struct darwin_vm_statistics64, external_page_count) == 136, "external_page_count offset");
_Static_assert(__builtin_offsetof(struct darwin_vm_statistics64, internal_page_count) == 140, "internal_page_count offset");

/* 64-slot keepalive ring for com.apple.InstallerProgress peer connections
 * (keeps libIASUnifiedProgress NSXPCConnection live past T+60s _fireReleaseTimer:) */
static xpc_connection_t g_installer_peers[64];
static unsigned int g_installer_ring_pos = 0;

/* Scratch buffer for KERN_PROCARGS2 (accessed strictly on com.apple.sysmond.serial) */
static char g_procargs_buf[262144];

static inline int bitarray_test(const uint8_t *bits, size_t byte_len, unsigned int bit) {
    size_t idx = (size_t)(bit >> 3);
    return (idx < byte_len) && ((bits[idx] & (uint8_t)(1U << (bit & 7U))) != 0);
}

static inline void bitarray_set(uint8_t *bits, size_t byte_len, unsigned int bit) {
    size_t idx = (size_t)(bit >> 3);
    if (idx < byte_len) {
        bits[idx] |= (uint8_t)(1U << (bit & 7U));
    }
}

static inline uint64_t clamp_nonneg_i32(int32_t v) {
    return (v > 0) ? (uint64_t)v : 0ULL;
}

static void copy_cstr_trunc(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (src[i] != '\0' && (i + 1) < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static xpc_object_t query_proc_argv_and_execpath(
    int pid, const char *fallback_comm, char *execpath_io, size_t execpath_cap, int build_argv_array
) {
    if (execpath_cap > 1 && execpath_io[0] == '\0') {
        int plen = proc_pidinfo(pid, PROC_PIDPATHINFO, 0, execpath_io, (int)(execpath_cap - 1));
        execpath_io[(plen > 0 && (size_t)plen < execpath_cap) ? plen : 0] = '\0';
    }

    xpc_object_t arr = build_argv_array ? xpc_array_create(NULL, 0) : NULL;
    if (build_argv_array || execpath_io[0] == '\0') {
        int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
        size_t len = sizeof(g_procargs_buf) - 1;
        if (sysctl(mib, 3, g_procargs_buf, &len, NULL, 0) == 0 && len >= 5) {
            if (len >= sizeof(g_procargs_buf)) len = sizeof(g_procargs_buf) - 1;
            g_procargs_buf[len] = '\0';

            int32_t argc = 0;
            memcpy(&argc, g_procargs_buf, sizeof(int32_t));
            if (argc < 0) argc = 0;
            else if (argc > 4096) argc = 4096;

            size_t pos = 4, ep_len = 0;
            const char *ep = g_procargs_buf + pos;
            while (pos < len && g_procargs_buf[pos] != '\0') { pos++; ep_len++; }
            if (execpath_cap > 1 && execpath_io[0] == '\0' && ep_len > 0) {
                size_t copy_n = (ep_len < (execpath_cap - 1)) ? ep_len : (execpath_cap - 1);
                memcpy(execpath_io, ep, copy_n);
                execpath_io[copy_n] = '\0';
            }

            if (arr) {
                while (pos < len && g_procargs_buf[pos] == '\0') pos++;
                for (int32_t i = 0; i < argc && pos < len; i++) {
                    xpc_object_t xs = xpc_string_create(g_procargs_buf + pos);
                    if (xs) {
                        xpc_array_append_value(arr, xs);
                        xpc_release(xs);
                    }
                    while (pos < len && g_procargs_buf[pos] != '\0') pos++;
                    if (pos < len) pos++;
                }
            }
        }
    }

    if (execpath_cap > 1 && execpath_io[0] == '\0') {
        copy_cstr_trunc(execpath_io, execpath_cap, fallback_comm);
    }
    if (arr && xpc_array_get_count(arr) == 0) {
        const char *first_arg = (execpath_io[0] != '\0') ? execpath_io : (fallback_comm ? fallback_comm : "");
        xpc_object_t xs = xpc_string_create(first_arg);
        if (xs) {
            xpc_array_append_value(arr, xs);
            xpc_release(xs);
        }
    }
    return arr;
}

static xpc_object_t build_process_table(const uint8_t hdr_bits[10]) {
    xpc_object_t table = xpc_array_create(NULL, 0);
    int need_argv = bitarray_test(hdr_bits, 10, 44);
    int need_path = need_argv || bitarray_test(hdr_bits, 10, 13);

    int need_task = bitarray_test(hdr_bits, 10, 46) || bitarray_test(hdr_bits, 10, 53) ||
                    bitarray_test(hdr_bits, 10, 60) || bitarray_test(hdr_bits, 10, 66);
    for (unsigned int b = 21U; !need_task && b <= 38U; b++) {
        if (bitarray_test(hdr_bits, 10, b)) need_task = 1;
    }

    int est_bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    int cap_bytes = ((est_bytes > 0) ? (est_bytes + 128) : 4096);
    cap_bytes = (cap_bytes + 3) & ~3;

    int32_t *pids = (int32_t *)malloc((size_t)cap_bytes);
    if (!pids) return table;

    int got_bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, cap_bytes);
    int npids = (got_bytes > 0) ? (got_bytes / 4) : 0;

    char exec_path_buf[1024];
    for (int i = 0; i < npids; i++) {
        int pid = pids[i];
        if (pid <= 0) continue;

        struct darwin_proc_bsdinfo bsd;
        memset(&bsd, 0, sizeof(bsd));
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd)) < (int)sizeof(bsd)) {
            continue;
        }
        bsd.pbi_comm[sizeof(bsd.pbi_comm) - 1] = '\0';
        bsd.pbi_name[sizeof(bsd.pbi_name) - 1] = '\0';
        const char *comm_str = (bsd.pbi_name[0] != '\0') ? bsd.pbi_name : bsd.pbi_comm;

        struct darwin_proc_taskinfo task;
        memset(&task, 0, sizeof(task));
        if (need_task) {
            if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, (int)sizeof(task)) < (int)sizeof(task)) {
                memset(&task, 0, sizeof(task));
                task.pti_threadnum = 1;
                task.pti_numrunning = 1;
                task.pti_priority = 31;
            }
        }
        uint64_t thread_cnt = (task.pti_threadnum > 0) ? (uint64_t)task.pti_threadnum : 1ULL;
        uint64_t running_cnt = clamp_nonneg_i32(task.pti_numrunning);
        uint64_t prio_val = (task.pti_priority > 0) ? (uint64_t)task.pti_priority : 31ULL;

        xpc_object_t argv_arr = NULL;
        exec_path_buf[0] = '\0';
        if (need_path) {
            argv_arr = query_proc_argv_and_execpath(pid, comm_str, exec_path_buf, sizeof(exec_path_buf), need_argv);
        }

        xpc_object_t row = xpc_array_create(NULL, 0);
        for (unsigned int bit = 0; bit < 80U; bit++) {
            if (!bitarray_test(hdr_bits, 10, bit)) continue;
            xpc_object_t val = NULL;
            switch (bit) {
                case 0:
                case 1:  val = xpc_uint64_create((uint64_t)bsd.pbi_flags); break;
                case 2:  val = xpc_uint64_create((uint64_t)bsd.pbi_status); break;
                case 3:  val = xpc_uint64_create((uint64_t)(uint32_t)bsd.pbi_nice); break;
                case 4:  val = xpc_uint64_create((uint64_t)bsd.pbi_pid); break;
                case 5:  val = xpc_uint64_create((uint64_t)bsd.pbi_ppid); break;
                case 6:  val = xpc_uint64_create((uint64_t)bsd.pbi_uid); break;
                case 7:  val = xpc_uint64_create((uint64_t)bsd.pbi_gid); break;
                case 8:  val = xpc_uint64_create((uint64_t)bsd.pbi_ruid); break;
                case 9:  val = xpc_uint64_create((uint64_t)bsd.pbi_rgid); break;
                case 10: val = xpc_uint64_create((uint64_t)bsd.pbi_svuid); break;
                case 11: val = xpc_uint64_create((uint64_t)bsd.pbi_svgid); break;
                case 12: val = xpc_string_create(comm_str); break;
                case 13: val = xpc_string_create(exec_path_buf[0] != '\0' ? exec_path_buf : comm_str); break;
                case 14: val = xpc_uint64_create((uint64_t)bsd.pbi_nfiles); break;
                case 15: val = xpc_uint64_create((uint64_t)bsd.pbi_pgid); break;
                case 16: val = xpc_uint64_create(CPU_TYPE_X86_64_VAL); break;
                case 17: val = xpc_uint64_create((uint64_t)bsd.e_tdev); break;
                case 18: val = xpc_uint64_create((uint64_t)bsd.e_tpgid); break;
                case 19: val = xpc_uint64_create((uint64_t)(uint32_t)bsd.pbi_nice); break;
                case 20: {
                    uint64_t start_ns = bsd.pbi_start_tvsec * 1000000000ULL + bsd.pbi_start_tvusec * 1000ULL;
                    val = xpc_date_create((int64_t)start_ns);
                    break;
                }
                case 21: val = xpc_uint64_create(task.pti_virtual_size); break;
                case 22: val = xpc_uint64_create(task.pti_resident_size); break;
                case 23: val = xpc_uint64_create(task.pti_total_user); break;
                case 24: val = xpc_uint64_create(task.pti_total_system); break;
                case 25: val = xpc_uint64_create(task.pti_threads_user); break;
                case 26: val = xpc_uint64_create(task.pti_threads_system); break;
                case 27: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_policy)); break;
                case 28: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_faults)); break;
                case 29: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_pageins)); break;
                case 30: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_cow_faults)); break;
                case 31: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_messages_sent)); break;
                case 32: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_messages_received)); break;
                case 33: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_syscalls_mach)); break;
                case 34: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_syscalls_unix)); break;
                case 35: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_csw)); break;
                case 36: val = xpc_uint64_create(thread_cnt); break;
                case 37: val = xpc_uint64_create(running_cnt); break;
                case 38: val = xpc_uint64_create(prio_val); break;
                case 43: val = xpc_string_create("x86_64"); break;
                case 44:
                    if (argv_arr) {
                        val = xpc_retain(argv_arr);
                    } else {
                        val = xpc_array_create(NULL, 0);
                        xpc_object_t xs = xpc_string_create(comm_str);
                        if (xs) { xpc_array_append_value(val, xs); xpc_release(xs); }
                    }
                    break;
                case 46: val = xpc_uint64_create(clamp_nonneg_i32(task.pti_csw)); break;
                case 50: val = xpc_uint64_create(12ULL + thread_cnt * 4ULL); break;
                case 51:
                case 52:
                case 62: val = xpc_double_create(0.0); break;
                case 53:
                case 66: val = xpc_uint64_create(task.pti_resident_size); break;
                case 55: val = xpc_uint64_create((uint64_t)bsd.pbi_pid); break;
                case 56: val = xpc_bool_create((bool)0); break;
                case 60: val = xpc_uint64_create(task.pti_total_user + task.pti_total_system); break;
                default: val = xpc_uint64_create(0ULL); break;
            }
            if (val) {
                xpc_array_append_value(row, val);
                xpc_release(val);
            }
        }

        if (argv_arr) xpc_release(argv_arr);
        xpc_array_append_value(table, row);
        xpc_release(row);
    }

    free(pids);
    return table;
}

static void count_live_procs_and_threads(uint64_t *out_procs, uint64_t *out_threads) {
    uint64_t nprocs = 0, nthreads = 0;
    int est = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    int cap = (((est > 0) ? (est + 128) : 4096) + 3) & ~3;
    int32_t *pids = (int32_t *)malloc((size_t)cap);
    if (pids) {
        int got = proc_listpids(PROC_ALL_PIDS, 0, pids, cap);
        int cnt = (got > 0) ? (got / 4) : 0;
        struct darwin_proc_taskinfo ti;
        for (int i = 0; i < cnt; i++) {
            int pid = pids[i];
            if (pid <= 0) continue;
            nprocs++;
            memset(&ti, 0, sizeof(ti));
            if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti)) >= (int)sizeof(ti) && ti.pti_threadnum > 0) {
                nthreads += (uint64_t)ti.pti_threadnum;
            } else {
                nthreads += 1ULL;
            }
        }
        free(pids);
    }
    if (nprocs == 0) nprocs = 1ULL;
    if (nthreads < nprocs) nthreads = nprocs;
    *out_procs = nprocs;
    *out_threads = nthreads;
}

static xpc_object_t build_system_table(const uint8_t hdr_bits[5]) {
    xpc_object_t table = xpc_array_create(NULL, 0);
    xpc_object_t row = xpc_array_create(NULL, 0);

    uint64_t memsize = 0;
    size_t memsize_len = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &memsize_len, NULL, 0) != 0 || memsize < (256ULL << 20)) {
        int mib_mem[2] = { CTL_HW, HW_MEMSIZE };
        memsize_len = sizeof(memsize);
        if (sysctl(mib_mem, 2, &memsize, &memsize_len, NULL, 0) != 0 || memsize < (256ULL << 20)) {
            memsize = 2147483648ULL;
        }
    }

    uint32_t ncpu = 0;
    size_t ncpu_len = sizeof(ncpu);
    if (sysctlbyname("hw.ncpu", &ncpu, &ncpu_len, NULL, 0) != 0 || ncpu == 0) {
        int mib_cpu[2] = { CTL_HW, HW_NCPU };
        ncpu_len = sizeof(ncpu);
        if (sysctl(mib_cpu, 2, &ncpu, &ncpu_len, NULL, 0) != 0 || ncpu == 0) {
            ncpu = 1U;
        }
    }

    uint64_t total_pages = memsize >> 12;
    if (total_pages < 65536ULL) total_pages = 524288ULL;

    struct darwin_vm_statistics64 vm64;
    memset(&vm64, 0, sizeof(vm64));
    uint32_t vm_cnt = HOST_VM_INFO64_COUNT;
    int kr = host_statistics64(mach_host_self(), HOST_VM_INFO64, &vm64, &vm_cnt);

    uint64_t free_pages, active_pages, inactive_pages, wire_pages;
    uint64_t purgeable_pages, speculative_pages, compressor_pages, external_pages, internal_pages;

    if (kr == 0 && vm_cnt >= 36U) {
        free_pages = (uint64_t)vm64.free_count;
        active_pages = (uint64_t)vm64.active_count;
        inactive_pages = (uint64_t)vm64.inactive_count;
        wire_pages = (uint64_t)vm64.wire_count;
        purgeable_pages = (uint64_t)vm64.purgeable_count;
        speculative_pages = (uint64_t)vm64.speculative_count;
        compressor_pages = (uint64_t)vm64.compressor_page_count;
        external_pages = (uint64_t)vm64.external_page_count;
        internal_pages = (uint64_t)vm64.internal_page_count;
    } else {
        wire_pages = 12288ULL;
        external_pages = 2048ULL;
        internal_pages = 8192ULL;
        active_pages = 10240ULL;
        inactive_pages = 2048ULL;
        purgeable_pages = 512ULL;
        speculative_pages = 256ULL;
        compressor_pages = 0ULL;
        free_pages = (total_pages > 25088ULL) ? (total_pages - 25088ULL) : 4096ULL;
    }

    uint64_t attr34_app_plus_ext = internal_pages + external_pages;
    if (attr34_app_plus_ext < external_pages) attr34_app_plus_ext = external_pages;

    uint64_t used_core_pages = active_pages + wire_pages + compressor_pages;
    if (used_core_pages > total_pages) used_core_pages = total_pages;
    uint64_t attr38_used_plus_purge = used_core_pages + purgeable_pages;
    if (attr38_used_plus_purge < purgeable_pages) attr38_used_plus_purge = purgeable_pages;

    uint64_t total_procs = 1ULL, total_threads = 1ULL;
    if (bitarray_test(hdr_bits, 5, 23) || bitarray_test(hdr_bits, 5, 24)) {
        count_live_procs_and_threads(&total_procs, &total_threads);
    }

    for (unsigned int bit = 0; bit < 40U; bit++) {
        if (!bitarray_test(hdr_bits, 5, bit)) continue;
        uint64_t v = 0ULL;
        switch (bit) {
            case 1:  v = 0ULL; break;
            case 2:  v = (uint64_t)ncpu; break;
            case 3:  v = free_pages; break;
            case 4:  v = wire_pages; break;
            case 5:  v = active_pages; break;
            case 6:  v = inactive_pages; break;
            case 7:  v = vm64.faults; break;
            case 8:  v = vm64.cow_faults; break;
            case 9:  v = vm64.zero_fill_count; break;
            case 10: v = vm64.reactivations; break;
            case 11: v = vm64.pageins; break;
            case 12: v = vm64.pageouts; break;
            case 13: v = speculative_pages; break;
            case 14: v = external_pages; break;
            case 18: v = vm64.decompressions; break;
            case 19: v = vm64.compressions; break;
            case 20: v = compressor_pages; break;
            case 21: v = vm64.swapins; break;
            case 22: v = vm64.swapouts; break;
            case 23: v = total_procs; break;
            case 24: v = total_threads; break;
            case 33: v = purgeable_pages; break;
            case 34: v = attr34_app_plus_ext; break;
            case 36: v = total_pages; break;
            case 38: v = attr38_used_plus_purge; break;
            default: v = 0ULL; break;
        }
        xpc_object_t xv = xpc_uint64_create(v);
        if (xv) {
            xpc_array_append_value(row, xv);
            xpc_release(xv);
        }
    }

    xpc_array_append_value(table, row);
    xpc_release(row);
    return table;
}

static void handle_sysmond_request(xpc_connection_t peer, xpc_object_t msg) {
    uint64_t req_type = xpc_dictionary_get_uint64(msg, "Type");
    if (req_type == 0) req_type = 1;

    size_t hdr_len = (req_type == 2) ? 5U : ((req_type == 3) ? 2U : 10U);
    uint8_t hdr_bits[10];
    memset(hdr_bits, 0, sizeof(hdr_bits));

    size_t attr_len = 0;
    const void *attr_ptr = xpc_dictionary_get_data(msg, "Attributes", &attr_len);
    int has_attrs = (attr_ptr != NULL && attr_len > 0);
    if (has_attrs) {
        memcpy(hdr_bits, attr_ptr, (attr_len < hdr_len) ? attr_len : hdr_len);
    }

    if (req_type == 1) {
        if (!has_attrs) {
            static const uint8_t k_default_proc_bits[] = {
                1, 2, 4, 5, 6, 12, 13, 15, 21, 22, 23, 24, 36, 44, 50, 51, 53, 55, 66
            };
            for (size_t i = 0; i < sizeof(k_default_proc_bits); i++) {
                bitarray_set(hdr_bits, 10, k_default_proc_bits[i]);
            }
        }
        if (!has_attrs || bitarray_test(hdr_bits, 10, 51) || bitarray_test(hdr_bits, 10, 52)) {
            bitarray_set(hdr_bits, 10, 4);
            bitarray_set(hdr_bits, 10, 23);
            bitarray_set(hdr_bits, 10, 24);
            if (bitarray_test(hdr_bits, 10, 52)) {
                bitarray_set(hdr_bits, 10, 60);
            }
        }
    } else if (req_type == 2 && !has_attrs) {
        static const uint8_t k_default_sys_bits[] = {
            1, 4, 14, 20, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 36, 38
        };
        for (size_t i = 0; i < sizeof(k_default_sys_bits); i++) {
            bitarray_set(hdr_bits, 5, k_default_sys_bits[i]);
        }
    }

    xpc_object_t rep = xpc_dictionary_create_reply(msg);
    if (!rep) rep = xpc_dictionary_create(NULL, NULL, 0);
    if (!rep) return;

    xpc_object_t ts = xpc_date_create_from_current();
    if (ts) { xpc_dictionary_set_value(rep, "Timestamp", ts); xpc_release(ts); }

    xpc_object_t hdr = xpc_data_create(hdr_bits, hdr_len);
    if (hdr) { xpc_dictionary_set_value(rep, "Header", hdr); xpc_release(hdr); }

    xpc_object_t table = (req_type == 1)
        ? build_process_table(hdr_bits)
        : ((req_type == 2) ? build_system_table(hdr_bits) : xpc_array_create(NULL, 0));
    if (table) { xpc_dictionary_set_value(rep, "Table", table); xpc_release(table); }

    xpc_connection_send_message(peer, rep);
    xpc_release(rep);
}

int main(void) {
    dispatch_queue_t q = dispatch_queue_create("com.apple.sysmond.serial", NULL);
    xpc_connection_t sysmon_listener = xpc_connection_create_mach_service(
        "com.apple.sysmond", q, XPC_CONNECTION_MACH_SERVICE_LISTENER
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

    xpc_connection_t ip_listener = xpc_connection_create_mach_service(
        "com.apple.InstallerProgress", q, XPC_CONNECTION_MACH_SERVICE_LISTENER
    );
    if (ip_listener) {
        xpc_connection_set_event_handler(ip_listener, ^(xpc_object_t ev) {
            if (xpc_get_type(ev) == XPC_TYPE_CONNECTION) {
                xpc_connection_t peer = (xpc_connection_t)ev;
                unsigned int slot = g_installer_ring_pos++ & 63U;
                if (g_installer_peers[slot]) {
                    xpc_release(g_installer_peers[slot]);
                }
                g_installer_peers[slot] = (xpc_connection_t)xpc_retain(peer);
                xpc_connection_set_target_queue(peer, q);
                xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
                    (void)msg;
                });
                xpc_connection_resume(peer);
            }
        });
        xpc_connection_resume(ip_listener);
    }
    dispatch_main();
}
"""


def resolve_host_darwin_cross_toolchain() -> Tuple[str, List[str]]:
    """Resolves host `clang` and Mach-O `ld64.lld` / `lld -flavor darwin` linker."""
    clang_bin = next(
        (shutil.which(c) for c in ("clang", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14") if shutil.which(c)),
        None,
    )
    if not clang_bin:
        raise RuntimeError("Host `clang` is required to cross-compile x86_64-apple-darwin24.2 sysmond")

    ld_cmd: Optional[List[str]] = None
    for cand in ("ld64.lld", "ld64.lld-18", "ld64.lld-17", "ld64.lld-16", "ld64.lld-15", "ld64.lld-14", "/usr/lib/llvm-14/bin/ld64.lld"):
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
    """Validates `MH_EXECUTE` (`x86_64`), `LC_LOAD_DYLIB`, `LC_SYMTAB`, `LC_MAIN`, and SHA-256 `CS_CodeDirectory`."""
    if len(raw) < 32:
        raise RuntimeError("sysmond Mach-O binary truncated")
    magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags, _reserved = struct.unpack_from("<IIIIIIII", raw, 0)
    if magic != 0xFEEDFACF or cputype != 0x01000007 or filetype != 2:
        raise RuntimeError(f"Unexpected sysmond Mach-O header: magic=0x{magic:x} cpu=0x{cputype:x} type={filetype}")

    pos = 32
    load_dylibs: List[str] = []
    imported_symbols: List[str] = []
    has_main = False
    cs_off = cs_sz = 0
    symtab_info: Optional[Tuple[int, int, int, int]] = None

    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw, pos)
        if cmd in (0xC, 0x18, 0x80000018, 0x1F, 0x80000023):
            str_off = struct.unpack_from("<I", raw, pos + 8)[0]
            load_dylibs.append(raw[pos + str_off : pos + csz].split(bytes([0]), 1)[0].decode("utf-8", errors="replace"))
        elif cmd == 0x2:
            symtab_info = struct.unpack_from("<IIII", raw, pos + 8)
        elif cmd == 0x80000028:
            has_main = True
        elif cmd == 0x1D:
            cs_off, cs_sz = struct.unpack_from("<II", raw, pos + 8)
        pos += csz

    if not has_main:
        raise RuntimeError("sysmond Mach-O missing LC_MAIN")
    if load_dylibs != ["/usr/lib/libSystem.B.dylib"]:
        raise RuntimeError(f"Unexpected sysmond LC_LOAD_DYLIB list: {load_dylibs}")
    if cs_off == 0 or cs_sz < 12:
        raise RuntimeError("sysmond Mach-O missing LC_CODE_SIGNATURE")

    if symtab_info is not None:
        symoff, nsyms, stroff, strsize = symtab_info
        strtab = raw[stroff : stroff + strsize]
        for idx in range(nsyms):
            n_strx, n_type, _n_sect, _n_desc, _n_val = struct.unpack_from("<IBBHQ", raw, symoff + idx * 16)
            if (n_type & 0x0E) == 0x0 and (n_type & 0x01) != 0 and n_strx < len(strtab):
                sname = strtab[n_strx:].split(bytes([0]), 1)[0].decode("utf-8", errors="replace")
                if sname:
                    imported_symbols.append(sname)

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
        ident = cd[ident_off:].split(bytes([0]), 1)[0].decode("utf-8", errors="replace")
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
        "ncmds": ncmds,
        "ident": ident,
        "load_dylibs": load_dylibs,
        "imported_symbols": sorted(imported_symbols),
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
                clang_bin, "--target=x86_64-apple-darwin24.2", "-mmacosx-version-min=15.0",
                "-O2", "-fPIE", "-fblocks", "-fno-stack-protector",
                "-Wall", "-Wextra", "-Werror", "-c", str(c_file), "-o", str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd, "-arch", "x86_64", "-platform_version", "macos", "15.0.0", "15.2",
                "-execute", "-pie", "-adhoc_codesign", "-syslibroot", str(td_p),
                "-L", str(sdk_lib), "-lSystem", str(o_file), "-o", str(out_bin),
            ],
            check=True,
        )
        raw = out_bin.read_bytes()

    inspect_and_verify_sysmond_macho(raw)
    return raw


if __name__ == "__main__":
    blob = build_sysmond_macho()
    meta = inspect_and_verify_sysmond_macho(blob)
    print(f"[rxnu_sysmond_builder] OK: {meta['size']} B, ident={meta['ident']}, sha256={meta['sha256'][:16]}")
