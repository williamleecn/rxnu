// rxnu-early.dylib — early-startup instrumentation for RXNU guest processes.
//
// Inject with DYLD_INSERT_LIBRARIES (works for platform binaries on RXNU). Features are
// selected by environment variables and all output goes to RXNU_EARLY_LOG (default
// /tmp/rxnu-early.<pid>.log), one line per event with a millisecond timestamp:
//
//   RXNU_EARLY_OSLOG=1        decode every os_log message (_os_log_impl/_error/_fault/_debug)
//                             including %{public}@ objects; private args are printed too.
//   RXNU_EARLY_OSLOG_FILTER=s only keep os_log lines whose subsystem/format contains `s`.
//   RXNU_EARLY_SVC=1          log bootstrap_look_up*/xpc_connection_create*(service) + result.
//   RXNU_EARLY_FS=1           log getattrlist/fgetattrlist/statfs/access requests + returned bytes,
//                             to see which kernel-reported attribute makes a framework bail out.
//   RXNU_EARLY_WAIT=<secs>    block in the constructor until /tmp/rxnu-early.go.<pid> exists
//                             (or the timeout expires) so Frida can attach before main().
//
// Example: launchctl asuser 501 env DYLD_INSERT_LIBRARIES=/usr/local/lib/rxnu-early.dylib \
//            RXNU_EARLY_OSLOG=1 RXNU_EARLY_SVC=1 "/System/Applications/System Settings.app/Contents/MacOS/System Settings"
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <pthread.h>
#include <servers/bootstrap.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <xpc/xpc.h>
#include <CoreFoundation/CoreFoundation.h>

#define DYLD_INTERPOSE(_replacement, _replacee)                                      \
    __attribute__((used)) static struct {                                            \
        const void *replacement;                                                     \
        const void *replacee;                                                        \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {      \
        (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee};

static FILE *g_out;
static int g_oslog, g_svc, g_fs;
static const char *g_filter;
static uint64_t g_t0;
static mach_timebase_info_data_t g_tb;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static double now_ms(void) {
    return (double)(mach_absolute_time() - g_t0) * g_tb.numer / g_tb.denom / 1e6;
}

static void emit(const char *fmt, ...) {
    if (!g_out) return;
    pthread_mutex_lock(&g_mu);
    fprintf(g_out, "[%9.3f ms tid=%llx] ", now_ms(), (unsigned long long)pthread_mach_thread_np(pthread_self()));
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_out, fmt, ap);
    va_end(ap);
    fputc('\n', g_out);
    fflush(g_out);
    pthread_mutex_unlock(&g_mu);
}

// ---- os_log buffer decoding -------------------------------------------------------------
// Layout: [summary u8][count u8] then `count` items of [desc u8][size u8][data size bytes].
// desc high nibble = type: 0 scalar, 1 count, 2 string, 3 pointer/data, 4 object, 5 wide str,
// 6 errno; low nibble flags (bit0 private, bit1 public).
static void describe_object(void *obj, char *dst, size_t cap) {
    if (!obj) { snprintf(dst, cap, "(null)"); return; }
    CFStringRef d = CFCopyDescription((CFTypeRef)obj);
    if (!d || !CFStringGetCString(d, dst, (CFIndex)cap, kCFStringEncodingUTF8)) snprintf(dst, cap, "<obj %p>", obj);
    if (d) CFRelease(d);
}

static void format_oslog(const char *fmt, const uint8_t *buf, uint32_t size, char *out, size_t cap) {
    uint8_t argv_desc[32], argv_size[32];
    const uint8_t *argv_data[32];
    int nargs = 0;
    if (buf && size >= 2) {
        uint8_t count = buf[1];
        uint32_t off = 2;
        for (int i = 0; i < count && nargs < 32 && off + 2 <= size; i++) {
            uint8_t desc = buf[off], sz = buf[off + 1];
            if (off + 2 + sz > size) break;
            argv_desc[nargs] = desc;
            argv_size[nargs] = sz;
            argv_data[nargs] = buf + off + 2;
            nargs++;
            off += 2 + sz;
        }
    }
    size_t o = 0;
    int ai = 0;
    for (const char *p = fmt; *p && o + 1 < cap; p++) {
        if (*p != '%') { out[o++] = *p; continue; }
        if (p[1] == '%') { out[o++] = '%'; p++; continue; }
        const char *q = p + 1;
        if (*q == '{') { while (*q && *q != '}') q++; if (*q) q++; }
        while (*q && strchr("-+ #0123456789.*hlqLjzt", *q)) {
            if (*q == '*' && ai < nargs && (argv_desc[ai] >> 4) == 1) ai++;  // precision/count arg
            q++;
        }
        char conv = *q;
        if (!conv) break;
        p = q;
        char tmp[1024] = "?";
        if (ai < nargs) {
            uint8_t type = argv_desc[ai] >> 4, sz = argv_size[ai];
            const uint8_t *d = argv_data[ai];
            uint64_t v = 0;
            memcpy(&v, d, sz < 8 ? sz : 8);
            if (type == 0 || type == 6) {
                if (conv == 'f' || conv == 'g' || conv == 'e') { double dv; memcpy(&dv, d, 8); snprintf(tmp, sizeof tmp, "%g", dv); }
                else if (conv == 'x' || conv == 'X' || conv == 'p') snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long)v);
                else if (conv == 'u') snprintf(tmp, sizeof tmp, "%llu", (unsigned long long)v);
                else if (conv == 'c') snprintf(tmp, sizeof tmp, "%c", (int)v);
                else snprintf(tmp, sizeof tmp, "%lld", sz == 4 ? (long long)(int32_t)v : (long long)v);
            } else if (type == 2 && sz == 8) {
                snprintf(tmp, sizeof tmp, "%s", v ? (const char *)(uintptr_t)v : "(null)");
            } else if (type == 4 && sz == 8) {
                describe_object((void *)(uintptr_t)v, tmp, sizeof tmp);
            } else {
                snprintf(tmp, sizeof tmp, "<t%d:%d>", type, sz);
            }
            ai++;
        }
        size_t n = strlen(tmp);
        if (o + n >= cap) n = cap - o - 1;
        memcpy(out + o, tmp, n);
        o += n;
    }
    out[o] = 0;
}

static const char *subsystem_of(os_log_t log, char *dst, size_t cap) {
    dst[0] = 0;
    if (log == OS_LOG_DEFAULT || !log) return dst;
    // os_log_t is an ObjC object (OS_os_log); its description includes subsystem:category.
    describe_object((void *)log, dst, cap);
    return dst;
}

typedef void (*os_log_impl_fn)(void *, os_log_t, os_log_type_t, const char *, uint8_t *, uint32_t);
extern void _os_log_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size);
extern void _os_log_error_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size);
extern void _os_log_fault_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size);
extern void _os_log_debug_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size);

static __thread int t_in_hook;

static void log_message(const char *tag, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size) {
    if (!g_oslog || t_in_hook || !format) return;
    t_in_hook = 1;
    char msg[4096], sub[256];
    format_oslog(format, buf, size, msg, sizeof msg);
    subsystem_of(log, sub, sizeof sub);
    if (!g_filter || strstr(sub, g_filter) || strstr(msg, g_filter)) {
        const char *lvl = type == OS_LOG_TYPE_FAULT ? "FAULT" : type == OS_LOG_TYPE_ERROR ? "ERROR"
                        : type == OS_LOG_TYPE_DEBUG ? "debug" : type == OS_LOG_TYPE_INFO ? "info" : "default";
        emit("oslog %s %s [%s] %s", tag, lvl, sub, msg);
    }
    t_in_hook = 0;
}

static void my_os_log_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size) {
    log_message("", log, type, format, buf, size);
    _os_log_impl(dso, log, type, format, buf, size);
}
static void my_os_log_error_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size) {
    log_message("", log, OS_LOG_TYPE_ERROR, format, buf, size);
    _os_log_error_impl(dso, log, type, format, buf, size);
}
static void my_os_log_fault_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size) {
    log_message("", log, OS_LOG_TYPE_FAULT, format, buf, size);
    _os_log_fault_impl(dso, log, type, format, buf, size);
}
static void my_os_log_debug_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size) {
    log_message("", log, type, format, buf, size);
    _os_log_debug_impl(dso, log, type, format, buf, size);
}
DYLD_INTERPOSE(my_os_log_impl, _os_log_impl)
DYLD_INTERPOSE(my_os_log_error_impl, _os_log_error_impl)
DYLD_INTERPOSE(my_os_log_fault_impl, _os_log_fault_impl)
DYLD_INTERPOSE(my_os_log_debug_impl, _os_log_debug_impl)

// ---- Mach / XPC service lookups -----------------------------------------------------------
extern kern_return_t bootstrap_look_up2(mach_port_t bp, const name_t name, mach_port_t *sp, pid_t pid, uint64_t flags);
extern kern_return_t bootstrap_look_up3(mach_port_t bp, const name_t name, mach_port_t *sp, pid_t pid,
                                        const uuid_t inst, uint64_t flags);

static kern_return_t my_bootstrap_look_up(mach_port_t bp, const name_t name, mach_port_t *sp) {
    kern_return_t kr = bootstrap_look_up(bp, name, sp);
    if (g_svc) emit("svc bootstrap_look_up(%s) = %d%s", name, kr, kr == 1102 ? " UNKNOWN_SERVICE" : "");
    return kr;
}
static kern_return_t my_bootstrap_look_up2(mach_port_t bp, const name_t name, mach_port_t *sp, pid_t pid, uint64_t flags) {
    kern_return_t kr = bootstrap_look_up2(bp, name, sp, pid, flags);
    if (g_svc) emit("svc bootstrap_look_up2(%s) = %d%s", name, kr, kr == 1102 ? " UNKNOWN_SERVICE" : "");
    return kr;
}
static kern_return_t my_bootstrap_look_up3(mach_port_t bp, const name_t name, mach_port_t *sp, pid_t pid,
                                           const uuid_t inst, uint64_t flags) {
    kern_return_t kr = bootstrap_look_up3(bp, name, sp, pid, inst, flags);
    if (g_svc) emit("svc bootstrap_look_up3(%s) = %d%s", name, kr, kr == 1102 ? " UNKNOWN_SERVICE" : "");
    return kr;
}
static xpc_connection_t my_xpc_connection_create_mach_service(const char *name, dispatch_queue_t q, uint64_t flags) {
    if (g_svc) emit("svc xpc_connection_create_mach_service(%s, flags=0x%llx)", name ? name : "(null)", (unsigned long long)flags);
    return xpc_connection_create_mach_service(name, q, flags);
}
static xpc_connection_t my_xpc_connection_create(const char *name, dispatch_queue_t q) {
    if (g_svc && name) emit("svc xpc_connection_create(%s)", name);
    return xpc_connection_create(name, q);
}
DYLD_INTERPOSE(my_bootstrap_look_up, bootstrap_look_up)
DYLD_INTERPOSE(my_bootstrap_look_up2, bootstrap_look_up2)
DYLD_INTERPOSE(my_bootstrap_look_up3, bootstrap_look_up3)
DYLD_INTERPOSE(my_xpc_connection_create_mach_service, xpc_connection_create_mach_service)
DYLD_INTERPOSE(my_xpc_connection_create, xpc_connection_create)

// ---- File-system attribute queries ---------------------------------------------------------
#include <sys/attr.h>
#include <sys/mount.h>
static void hex(const void *p, size_t n, char *dst, size_t cap) {
    const unsigned char *b = p;
    size_t o = 0;
    for (size_t i = 0; i < n && o + 3 < cap; i++) o += snprintf(dst + o, cap - o, "%02x", b[i]);
    dst[o] = 0;
}
static int my_getattrlist(const char *path, void *al, void *buf, size_t size, unsigned int opts) {
    int r = getattrlist(path, al, buf, size, opts);
    if (g_fs && !t_in_hook) {
        struct attrlist *a = al;
        char h[200];
        hex(buf, r == 0 ? (size < 64 ? size : 64) : 0, h, sizeof h);
        emit("fs getattrlist(%s) cmn=0x%x vol=0x%x dir=0x%x file=0x%x fork=0x%x opts=0x%x -> %d %s",
             path, a->commonattr, a->volattr, a->dirattr, a->fileattr, a->forkattr, opts, r, h);
    }
    return r;
}
static int my_fgetattrlist(int fd, void *al, void *buf, size_t size, unsigned int opts) {
    int r = fgetattrlist(fd, al, buf, size, opts);
    if (g_fs && !t_in_hook) {
        struct attrlist *a = al;
        char h[200];
        hex(buf, r == 0 ? (size < 64 ? size : 64) : 0, h, sizeof h);
        emit("fs fgetattrlist(fd=%d) cmn=0x%x vol=0x%x dir=0x%x file=0x%x opts=0x%x -> %d %s",
             fd, a->commonattr, a->volattr, a->dirattr, a->fileattr, opts, r, h);
    }
    return r;
}
static int my_statfs(const char *path, struct statfs *s) {
    int r = statfs(path, s);
    if (g_fs && !t_in_hook)
        emit("fs statfs(%s) -> %d type=%s flags=0x%x owner=%u from=%s on=%s", path, r, r ? "" : s->f_fstypename,
             r ? 0 : s->f_flags, r ? 0 : s->f_owner, r ? "" : s->f_mntfromname, r ? "" : s->f_mntonname);
    return r;
}
static int my_access(const char *path, int mode) {
    int r = access(path, mode);
    if (g_fs && !t_in_hook) emit("fs access(%s, 0x%x) -> %d", path, mode, r);
    return r;
}
DYLD_INTERPOSE(my_getattrlist, getattrlist)
DYLD_INTERPOSE(my_fgetattrlist, fgetattrlist)
DYLD_INTERPOSE(my_statfs, statfs)
DYLD_INTERPOSE(my_access, access)

__attribute__((constructor)) static void rxnu_early_init(void) {
    mach_timebase_info(&g_tb);
    g_t0 = mach_absolute_time();
    g_oslog = getenv("RXNU_EARLY_OSLOG") != NULL;
    g_svc = getenv("RXNU_EARLY_SVC") != NULL;
    g_fs = getenv("RXNU_EARLY_FS") != NULL;
    g_filter = getenv("RXNU_EARLY_OSLOG_FILTER");
    const char *path = getenv("RXNU_EARLY_LOG");
    char def[128];
    if (!path) { snprintf(def, sizeof def, "/tmp/rxnu-early.%d.log", getpid()); path = def; }
    g_out = fopen(path, "a");
    if (g_out) chmod(path, 0666);
    char exe[1024] = "?";
    uint32_t n = sizeof exe;
    extern int _NSGetExecutablePath(char *, uint32_t *);
    _NSGetExecutablePath(exe, &n);
    emit("rxnu-early loaded pid=%d uid=%d exe=%s oslog=%d svc=%d", getpid(), getuid(), exe, g_oslog, g_svc);
    // Don't propagate into children unless explicitly requested.
    if (!getenv("RXNU_EARLY_INHERIT")) unsetenv("DYLD_INSERT_LIBRARIES");

    const char *w = getenv("RXNU_EARLY_WAIT");
    if (w) {
        char gate[128];
        snprintf(gate, sizeof gate, "/tmp/rxnu-early.go.%d", getpid());
        double secs = atof(w);
        emit("waiting up to %.1fs for %s (attach Frida now)", secs, gate);
        for (double t = 0; t < secs && access(gate, F_OK) != 0; t += 0.02) usleep(20000);
        emit("gate released");
    }
}
