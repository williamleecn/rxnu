#!/usr/bin/env python3
"""
`rxnu_sysmond_payload.py` — Embedded `libSystem.B.tbd` Stub & C Source Payload (Part 1:
Darwin Kernel Structs & Process Table Builder) for RXNU's `/usr/libexec/sysmond` Daemon.
"""

import sys

sys.dont_write_bytecode = True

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

SYSMOND_C_HEADER_AND_PROC = r"""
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
"""
