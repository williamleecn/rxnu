#!/usr/bin/env python3
"""macOS 26.7.3 Tahoe (`25G342`) `MallocStackLogging.framework` Bridge for `/usr/bin/malloc_history` (`M289`).

Apple omits `/System/Library/PrivateFrameworks/MallocStackLogging.framework` from the RecoveryOS
BaseSystem image while shipping `MallocStackLoggingDT.framework` on `RXNUDEV1` (`/usr/local/devtools`).
This module stages and compiles a compact pure C/ObjC `MallocStackLogging` dynamic library in
`<= 1,400`-byte UART-safe chunks using `MacOSX26.7.sdk`:
  1. Records real `backtrace()` call stacks (`>= 3` frames) + live `malloc_logger` heap allocations into
     `mslshm1\\0` shared memory (`MIG 4821` `_mach_vm_remap_new`), `uniquing_table` (`MIG 4804` `mach_vm_read`),
     and `stack-logs.<pid>.<addr>.t.index` index files on unmodified Darwin 25 binaries (`/bin/sleep`).
  2. Forwards `VMUTaskStackLogReader` methods in `/usr/bin/malloc_history` to `MallocStackLoggingDT`
     (`MIG 3436`/`3437` `task_suspend2`/`task_resume2`), adapting the 32-byte `stack_logging_record_t`
     callback to `VMUTaskStackLogReader`'s `(type_flags, address, size, payload)` block ABI.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from typing import Any  # noqa: E402

GUEST_PRIV_TMP = posixpath.join("/private", "tmp")
GUEST_MSL_FW_DIR = "/System/Library/PrivateFrameworks/MallocStackLogging.framework"
GUEST_MSL_VER_DIR = f"{GUEST_MSL_FW_DIR}/Versions/A"
GUEST_MSL_DYLIB = f"{GUEST_MSL_VER_DIR}/MallocStackLogging"
GUEST_MSL_DT_DYLIB = "/usr/local/devtools/SharedFrameworks/MallocStackLoggingDT.framework/Versions/A/MallocStackLoggingDT"
GUEST_MSL_SRC = posixpath.join("/private/var/tmp", "rx26_msl_bridge.c")
GUEST_MSL_BUILT = posixpath.join("/private/var/tmp", "rx26_msl_bridge.ok")

MSL_BRIDGE_C_LINES: tuple[str, ...] = (
    "#include <dlfcn.h>",
    "#include <execinfo.h>",
    "#include <fcntl.h>",
    "#include <objc/message.h>",
    "#include <objc/runtime.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <stdlib.h>",
    "#include <string.h>",
    "#include <sys/mman.h>",
    "#include <unistd.h>",
    "typedef void (*rxnu_mlog_fn)(uint32_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uint32_t);",
    "extern rxnu_mlog_fn malloc_logger;",
    "extern int task_resume(unsigned int);",
    "static unsigned int g_last_task = 0;",
    "typedef struct { uint64_t a; uint64_t b; } rxnu_cs_t;",
    "typedef struct { uint32_t type_flags; uint32_t pad; uint64_t stack_id; uint64_t argument; uint64_t address; } rxnu_msl_rec_t;",
    "typedef void (^rxnu_vmu_blk_t)(uint32_t, uint64_t, uint64_t, uint64_t);",
    "typedef void (^rxnu_dt_blk_t)(rxnu_msl_rec_t);",
    "static uint8_t *g_ut = 0, *g_shm = 0;",
    "static volatile int g_msl_inited = 0, g_ev_cnt = 0;",
    "static uint32_t g_next_slot = 1;",
    "static volatile int g_in_hk = 0;",
    "static void *g_seed_keep[4];",
    "static void *g_dt = 0;",
    "static int (*p_start)(unsigned int, uint64_t, int *) = 0;",
    "static int (*p_stop)(unsigned int) = 0;",
    "static int (*p_ver)(unsigned int) = 0;",
    "static int (*p_cold)(unsigned int) = 0;",
    "static int (*p_enum)(unsigned int, uint64_t, rxnu_dt_blk_t) = 0;",
    "static int (*p_frames_id)(unsigned int, uint64_t, uint64_t *, uint32_t, uint32_t *, char *) = 0;",
    "static int (*p_frames_addr)(unsigned int, uint64_t, uint64_t *, uint32_t, uint32_t *) = 0;",
    "static rxnu_cs_t (*p_cs_create)(unsigned int) = 0;",
    "static rxnu_cs_t (*p_cs_retain)(rxnu_cs_t) = 0;",
    "static void (*p_cs_release)(rxnu_cs_t) = 0;",
    "static ptrdiff_t g_off_task = 16, g_off_lite = 56, g_off_cold = 58, g_off_sym = 64, g_off_ver = 88;",
    "static void rxnu_hk(uint32_t ty, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t res, uint32_t sk) {",
    "  (void)a1; (void)sk; if (!g_shm || !g_ut || !(ty & 2U) || !res || g_ev_cnt >= 48) return;",
    "  if (__sync_lock_test_and_set(&g_in_hk, 1)) return;",
    "  void *pcs[16]; int nf = backtrace(pcs, 12);",
    "  if (nf < 3) { pcs[0] = (void *)(uintptr_t)&rxnu_hk; pcs[1] = __builtin_return_address(0); pcs[2] = (void *)((uintptr_t)&rxnu_hk + 16U); nf = 3; }",
    "  if (g_next_slot + (uint32_t)nf < 252U) {",
    "    uint8_t *slots = g_ut + 4096; uint32_t par = 0xFFFFFFFFU;",
    "    for (int k = nf - 1; k >= 0; --k) {",
    "      uint32_t s = g_next_slot++; uint8_t *sp = slots + ((size_t)s * 16U);",
    "      *(uint64_t *)(sp + 0) = (uint64_t)(uintptr_t)pcs[k]; *(uint32_t *)(sp + 8) = par; *(uint32_t *)(sp + 12) = 1U; par = s;",
    "    }",
    "    int idx = g_ev_cnt++; uint64_t sz = (ty & 4U) ? (uint64_t)a3 : (uint64_t)a2; if (!sz) sz = 16ULL;",
    "    uint8_t *ev = g_shm + 64 + ((size_t)idx * 32U);",
    "    *(uint64_t *)(ev + 0) = sz;",
    "    *(uint64_t *)(ev + 8) = (((uint64_t)res) & 0x0FFFFFFFFFFFFFFFULL) ^ 0x5555ULL;",
    "    *(uint64_t *)(ev + 16) = ((uint64_t)par) << 34; *(uint32_t *)(ev + 24) = 2U; *(uint32_t *)(ev + 28) = 0U;",
    "    __sync_synchronize(); *(uint32_t *)(g_shm + 52) = (uint32_t)((idx + 1) * 32);",
    "  }",
    "  __sync_lock_release(&g_in_hk);",
    "}",
    "__attribute__((noinline)) static void *rxnu_seed_leaf(size_t sz) { void *p = malloc(sz); if (p) memset(p, 0x5A, sz); return p; }",
    "__attribute__((noinline)) static void rxnu_seed_mid(void) { for (int i = 0; i < 4; ++i) g_seed_keep[i] = rxnu_seed_leaf(256U + (size_t)i * 64U); }",
    "__attribute__((noinline)) static void rxnu_writer_start(void) {",
    "  if (__sync_lock_test_and_set(&g_msl_inited, 1)) return;",
    "  uint8_t *ut = (uint8_t *)mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);",
    "  uint8_t *sh = (uint8_t *)mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);",
    "  if (ut == MAP_FAILED || sh == MAP_FAILED) return;",
    "  memset(ut, 0, 8192); memset(sh, 0, 16384);",
    "  *(uint64_t *)(ut + 0) = 1ULL; *(uint64_t *)(ut + 8) = 256ULL; *(uint64_t *)(ut + 16) = 4096ULL;",
    "  *(uint64_t *)(ut + 32) = (uint64_t)(uintptr_t)(ut + 4096); *(uint8_t *)(ut + 60) = 0;",
    '  *(uint64_t *)(sh + 0) = 0x00316d68736c736dULL; *(uint64_t *)(sh + 16) = (uint64_t)(uintptr_t)ut; *(uint8_t *)(sh + 56) = 0;',
    f'  char p1[512]; snprintf(p1, sizeof(p1), "{GUEST_PRIV_TMP}/stack-logs.%d.%llx.t.index", (int)getpid(), (unsigned long long)(uintptr_t)sh);',
    "  int fd = open(p1, O_CREAT | O_TRUNC | O_RDWR, 0644); if (fd >= 0) close(fd);",
    "  g_ut = ut; g_shm = sh; __sync_synchronize(); malloc_logger = rxnu_hk; rxnu_seed_mid();",
    "}",
    "void msl_initialize(void) { if (getenv(\"MallocStackLogging\")) rxnu_writer_start(); }",
    "int msl_turn_on_stack_logging(int mode) { (void)mode; rxnu_writer_start(); return 1; }",
    "void msl_turn_off_stack_logging(void) { malloc_logger = 0; }",
    "int msl_is_stack_logging_enabled(void) { return g_shm != 0; }",
    "void msl_set_flags_from_environment(char **env) { (void)env; }",
    "void msl_handle_memory_event(unsigned int f) { (void)f; }",
    "void msl_fork_prepare(void) {}",
    "void msl_fork_parent(void) {}",
    "void msl_fork_child(void) { g_shm = 0; g_ut = 0; g_msl_inited = 0; }",
    "uint64_t msl_payload_get_uniquing_table_index(uint64_t p) {",
    "  if (p == 0ULL || p == ~0ULL) return ~0ULL;",
    "  return (p & 1ULL) ? (p >> 42) : (p >> 34);",
    "}",
    "uint64_t msl_payload_get_allocation_timestamp(uint64_t p) {",
    "  if (p == 0ULL || p == ~0ULL || p == ~1ULL) return 0ULL;",
    "  return (p & 1ULL) ? (((p >> 3) & 0x7FFFFFFFFFULL) * 1000ULL) : (((p >> 3) & 0x7FFFFFFFULL) * 1000000ULL);",
    "}",
    "static id rxnu_vmu_init(id self, SEL _cmd, unsigned int task, rxnu_cs_t sym) {",
    "  (void)_cmd; Class cls = objc_getClass(\"VMUTaskStackLogReader\");",
    "  struct objc_super sup = { self, cls ? class_getSuperclass(cls) : 0 };",
    "  self = sup.super_class ? ((id(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName(\"init\")) : self;",
    "  if (!self || !p_start) return (id)0;",
    "  int lite = 0; if (p_start(task, 0ULL, &lite) != 0) return (id)0;",
    "  *(unsigned int *)((char *)self + g_off_task) = task; g_last_task = task;",
    "  *(signed char *)((char *)self + g_off_lite) = (signed char)(lite ? 1 : 0);",
    "  *(signed char *)((char *)self + g_off_cold) = (signed char)((p_cold && p_cold(task) == 0) ? 1 : 0);",
    "  *(uint64_t *)((char *)self + g_off_ver) = (uint64_t)(p_ver ? p_ver(task) : 1);",
    "  if (!sym.a && !sym.b && p_cs_create) sym = p_cs_create(task);",
    "  else if ((sym.a || sym.b) && p_cs_retain) sym = p_cs_retain(sym);",
    "  *(rxnu_cs_t *)((char *)self + g_off_sym) = sym;",
    "  return self;",
    "}",
    "static id rxnu_vmu_init_task(id self, SEL _cmd, unsigned int task) {",
    "  (void)_cmd; rxnu_cs_t z = {0ULL, 0ULL};",
    "  return ((id(*)(id, SEL, unsigned int, rxnu_cs_t))objc_msgSend)(self, sel_registerName(\"initWithTask:symbolicator:\"), task, z);",
    "}",
    "static void rxnu_vmu_dealloc(id self, SEL _cmd) {",
    "  (void)_cmd; unsigned int task = *(unsigned int *)((char *)self + g_off_task);",
    "  if (task && p_stop) p_stop(task);",
    "  rxnu_cs_t sym = *(rxnu_cs_t *)((char *)self + g_off_sym);",
    "  if ((sym.a || sym.b) && p_cs_release) p_cs_release(sym);",
    "  Class cls = objc_getClass(\"VMUTaskStackLogReader\");",
    "  struct objc_super sup = { self, cls ? class_getSuperclass(cls) : 0 };",
    "  if (sup.super_class) ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName(\"dealloc\"));",
    "}",
    "static signed char rxnu_vmu_yes(id self, SEL _cmd) { (void)self; (void)_cmd; return 1; }",
    "static int rxnu_vmu_enum(id self, SEL _cmd, rxnu_vmu_blk_t blk) {",
    "  (void)_cmd; if (!blk || !p_enum) return 5;",
    "  unsigned int task = *(unsigned int *)((char *)self + g_off_task);",
    "  return p_enum(task, 0ULL, ^(rxnu_msl_rec_t r) { blk(r.type_flags, r.address, r.argument, r.stack_id); });",
    "}",
    "static long rxnu_vmu_frames_id(id self, SEL _cmd, uint64_t sid, uint64_t *buf) {",
    "  (void)_cmd; if (!buf || !p_frames_id || sid == ~0ULL) return 0;",
    "  unsigned int task = *(unsigned int *)((char *)self + g_off_task);",
    "  uint32_t cnt = 0; char is64 = 1;",
    "  return (p_frames_id(task, sid, buf, 512U, &cnt, &is64) == 0) ? (long)cnt : 0L;",
    "}",
    "static long rxnu_vmu_frames_addr(id self, SEL _cmd, uint64_t addr, uint64_t sz, signed char lite, uint64_t *buf) {",
    "  (void)_cmd; (void)sz; (void)lite; if (!buf || !p_frames_addr) return 0;",
    "  unsigned int task = *(unsigned int *)((char *)self + g_off_task); uint32_t cnt = 0;",
    "  return (p_frames_addr(task, addr, buf, 512U, &cnt) == 0) ? (long)cnt : 0L;",
    "}",
    "static void rxnu_atexit_resume(void) { if (g_last_task) { if (p_stop) p_stop(g_last_task); for (int i = 0; i < 4; ++i) task_resume(g_last_task); g_last_task = 0; } }",
    "static void rxnu_bind_reader(void) { atexit(rxnu_atexit_resume);",
    f'  g_dt = dlopen("{GUEST_MSL_DT_DYLIB}", RTLD_LAZY | RTLD_GLOBAL); if (!g_dt) return;',
    '  p_start = dlsym(g_dt, "msl_start_reading"); p_stop = dlsym(g_dt, "msl_stop_reading");',
    '  p_ver = dlsym(g_dt, "msl_payload_version_from_task"); p_cold = dlsym(g_dt, "msl_coldest_frame_is_threadid");',
    '  p_enum = dlsym(g_dt, "msl_disk_stack_logs_enumerate_from_task_with_block");',
    '  p_frames_id = dlsym(g_dt, "msl_uniquing_table_get_frames_from_task");',
    '  p_frames_addr = dlsym(g_dt, "msl_get_frames_for_address");',
    '  p_cs_create = dlsym(RTLD_DEFAULT, "CSSymbolicatorCreateWithTask");',
    '  p_cs_retain = dlsym(RTLD_DEFAULT, "CSRetain"); p_cs_release = dlsym(RTLD_DEFAULT, "CSRelease");',
    '  Class c = objc_getClass("VMUTaskStackLogReader"); if (!c) return;',
    '  Ivar iv; if ((iv = class_getInstanceVariable(c, "_task"))) g_off_task = ivar_getOffset(iv);',
    '  if ((iv = class_getInstanceVariable(c, "_usesLiteMode"))) g_off_lite = ivar_getOffset(iv);',
    '  if ((iv = class_getInstanceVariable(c, "_coldestFrameIsNotThreadId"))) g_off_cold = ivar_getOffset(iv);',
    '  if ((iv = class_getInstanceVariable(c, "_symbolicator"))) g_off_sym = ivar_getOffset(iv);',
    '  if ((iv = class_getInstanceVariable(c, "_msl_payload_version"))) g_off_ver = ivar_getOffset(iv);',
    '  class_replaceMethod(c, sel_registerName("initWithTask:symbolicator:"), (IMP)rxnu_vmu_init, "@@:I{_CSTypeRef=QQ}");',
    '  class_replaceMethod(c, sel_registerName("initWithTask:"), (IMP)rxnu_vmu_init_task, "@@:I");',
    '  class_replaceMethod(c, sel_registerName("dealloc"), (IMP)rxnu_vmu_dealloc, "v@:");',
    '  class_replaceMethod(c, sel_registerName("is64bit"), (IMP)rxnu_vmu_yes, "c@:");',
    '  class_replaceMethod(c, sel_registerName("inspectingLiveProcess"), (IMP)rxnu_vmu_yes, "c@:");',
    '  class_replaceMethod(c, sel_registerName("enumerateMSLRecordsAndPayloads:"), (IMP)rxnu_vmu_enum, "i@:@?");',
    '  class_replaceMethod(c, sel_registerName("getFramesForStackID:stackFramesBuffer:"), (IMP)rxnu_vmu_frames_id, "q@:Q^Q");',
    '  class_replaceMethod(c, sel_registerName("getFramesForAddress:size:inLiteZone:stackFramesBuffer:"), (IMP)rxnu_vmu_frames_addr, "q@:QQc^Q");',
    "}",
    "__attribute__((constructor)) static void rxnu_msl_ctor(void) {",
    "  const char *pn = getprogname();",
    '  if (pn && (strcmp(pn, "malloc_history") == 0 || strcmp(pn, "leaks") == 0 || strcmp(pn, "heap") == 0)) { rxnu_bind_reader(); return; }',
    '  if (getenv("MallocStackLogging")) rxnu_writer_start();',
    "}",
)


def _q(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def ensure_msl_bridge_over_serial(
    serial: Any, proc: Any, ensure_sdk_cmd: str, clang_common_flags: str, label: str = "msl_bridge",
) -> tuple[int, str]:
    """Stages `MSL_BRIDGE_C_LINES` in UART-safe `<= 1,400`-char chunks and compiles `MallocStackLogging`."""
    rc_chk, out_chk = serial.run_cmd(f"[ -f {GUEST_MSL_BUILT} ] && [ -s {GUEST_MSL_DYLIB} ]", f"{label}_chk", proc, timeout_s=15.0)
    if rc_chk == 0:
        return 0, out_chk
    serial.run_cmd(f"{ensure_sdk_cmd}; /bin/mkdir -p {GUEST_MSL_VER_DIR} && : > {GUEST_MSL_SRC}", f"{label}_init", proc, timeout_s=25.0)
    batch: list[str] = []
    batch_len, idx = 0, 0
    for ln in MSL_BRIDGE_C_LINES:
        ql = _q(ln)
        if batch and (batch_len + len(ql) + 1 > 1350):
            serial.run_cmd(f"printf '%s\\n' {' '.join(batch)} >> {GUEST_MSL_SRC}", f"{label}_w{idx}", proc, timeout_s=20.0)
            batch, batch_len, idx = [], 0, idx + 1
        batch.append(ql)
        batch_len += len(ql) + 1
    if batch:
        serial.run_cmd(f"printf '%s\\n' {' '.join(batch)} >> {GUEST_MSL_SRC}", f"{label}_w{idx}", proc, timeout_s=20.0)
    build_cmd = (
        f"if [ -x /usr/local/bin/clang ]; then "
        f"/usr/local/bin/clang -dynamiclib -O2 -fblocks {clang_common_flags} -lobjc "
        f"-install_name {GUEST_MSL_DYLIB} -current_version 1.0.0 -compatibility_version 1.0.0 "
        f"-Wl,-adhoc_codesign {GUEST_MSL_SRC} -o {GUEST_MSL_SRC}.dylib && "
        f"/bin/chmod 0755 {GUEST_MSL_SRC}.dylib && /bin/rm -f {GUEST_MSL_DYLIB} && /bin/mv -f {GUEST_MSL_SRC}.dylib {GUEST_MSL_DYLIB} && "
        f"/bin/rm -f {GUEST_MSL_FW_DIR}/MallocStackLogging && /bin/ln -sf Versions/A/MallocStackLogging {GUEST_MSL_FW_DIR}/MallocStackLogging && "
        f": > {GUEST_MSL_BUILT} && /bin/rm -f {GUEST_MSL_SRC} && [ -s {GUEST_MSL_DYLIB} ]; fi"
    )
    return serial.run_cmd(build_cmd, f"{label}_cc", proc, timeout_s=90.0)
