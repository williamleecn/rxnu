#!/usr/local/bin/python3
"""rxnu-truss: Zero-overhead kernel syscall tracer CLI over kern.rxnu_trace_{pid,dump}."""

import re
import subprocess
import sys
import time

BSD_NAMES = {
    1: "exit", 2: "fork", 3: "read", 4: "write", 5: "open", 6: "close", 7: "wait4",
    9: "link", 10: "unlink", 20: "getpid", 24: "getuid", 25: "geteuid", 33: "access",
    37: "kill", 41: "dup", 42: "pipe", 46: "sigaction", 48: "sigprocmask", 54: "ioctl",
    58: "readlink", 59: "execve", 65: "msync", 73: "munmap", 74: "mprotect", 90: "dup2",
    92: "fcntl", 93: "select", 97: "socket", 98: "connect", 104: "bind", 105: "setsockopt",
    106: "listen", 111: "sigsuspend", 118: "getsockopt", 121: "writev", 128: "rename",
    133: "sendto", 136: "mkdir", 153: "pread", 154: "pwrite", 169: "csops", 170: "csops_audittoken",
    184: "sigreturn", 197: "mmap", 199: "lseek", 202: "sysctl", 220: "getattrlist",
    230: "poll", 244: "posix_spawn", 266: "shm_open", 274: "sysctlbyname",
    293: "identitysvc", 297: "psynch_mutexwait",
    298: "psynch_mutexdrop", 299: "psynch_cvbroad", 300: "psynch_cvsignal", 301: "psynch_cvwait",
    302: "psynch_rw_rdlock", 303: "psynch_rw_wrlock", 304: "psynch_rw_unlock",
    305: "psynch_rw_downgrade", 327: "issetugid",
    328: "pthread_kill", 329: "pthread_sigmask", 336: "proc_info", 338: "stat64", 339: "fstat64",
    340: "lstat64", 344: "getdirentries64", 360: "bsdthread_create", 361: "bsdthread_terminate",
    362: "kqueue", 363: "kevent", 366: "bsdthread_register", 367: "workq_open",
    368: "workq_kernreturn", 369: "kevent64", 372: "thread_selfid", 374: "kevent_qos",
    375: "kevent_id", 381: "sandbox_ms", 396: "read_nocancel", 397: "write_nocancel", 398: "open_nocancel",
    399: "close_nocancel", 463: "openat", 466: "fstatat64", 494: "getentropy",
    515: "ulock_wait", 516: "ulock_wake", 520: "terminate_with_payload", 521: "abort_with_payload",
    544: "ulock_wait2",
}

MACH_NAMES = {
    10: "_kernelrpc_mach_vm_allocate", 12: "_kernelrpc_mach_vm_deallocate",
    14: "_kernelrpc_mach_vm_protect", 15: "_kernelrpc_mach_vm_map",
    16: "_kernelrpc_mach_port_allocate", 17: "_kernelrpc_mach_port_destroy",
    18: "_kernelrpc_mach_port_deallocate", 19: "_kernelrpc_mach_port_mod_refs",
    20: "_kernelrpc_mach_port_move_member", 21: "_kernelrpc_mach_port_insert_right",
    24: "_kernelrpc_mach_port_construct", 25: "_kernelrpc_mach_port_destruct",
    26: "mach_reply_port", 27: "thread_self_trap", 28: "task_self_trap", 29: "host_self_trap",
    31: "mach_msg_trap", 32: "mach_msg_overwrite_trap", 33: "semaphore_signal_trap",
    36: "semaphore_wait_trap", 45: "task_for_pid", 46: "pid_for_task",
    47: "mach_msg2_trap", 89: "mach_timebase_info", 91: "mk_timer_create", 93: "mk_timer_arm",
}

LINE_RE = re.compile(r"^(\d+) pid=(\d+) tid=(0x[0-9a-f]+) (bsd|mach|mdep|iokit|diag|ipc|raw)#(\d+)\(([^)]*)\)\s*(->.*)$")
BSD_NAMES.update({
    15: "chmod", 16: "chown", 34: "chflags", 35: "fchflags", 123: "fchown", 124: "fchmod",
    221: "setattrlist", 228: "fgetattrlist", 229: "fsetattrlist", 234: "getxattr", 235: "fgetxattr",
    236: "setxattr", 237: "fsetxattr", 238: "removexattr", 239: "fremovexattr", 240: "listxattr",
    241: "flistxattr", 223: "exchangedata", 345: "statfs64", 346: "fstatfs64", 462: "clonefileat",
    464: "renameat", 465: "faccessat", 472: "mkdirat", 488: "renameatx_np", 517: "clonefileat",
    460: "fclonefileat", 461: "fsgetpath", 322: "iopolicysys", 334: "__semwait_signal",
})


def set_pid(pid: int):
    subprocess.run(["sysctl", "-w", f"kern.rxnu_trace_pid={pid}"],
                   capture_output=True, check=False)


def dump_trace():
    r = subprocess.run(["sysctl", "-n", "kern.rxnu_trace_dump"],
                       capture_output=True, text=True, check=False)
    return r.stdout


def decode_and_print(raw: str, filter_pid=None):
    t0 = None
    for ln in raw.splitlines():
        m = LINE_RE.match(ln)
        if not m:
            print(ln)
            continue
        ts, pid_s, tid, cls, num_s, args_s, ret_s = m.groups()
        pid = int(pid_s)
        if filter_pid is not None and pid != filter_pid:
            continue
        ts_i = int(ts)
        if t0 is None:
            t0 = ts_i
        num = int(num_s)
        name = (BSD_NAMES.get(num) if cls == "bsd" else MACH_NAMES.get(num) if cls == "mach" else None)
        label = f"{cls}:{name}({num})" if name else f"{cls}#{num}"
        print(f"+{(ts_i - t0) / 1000.0:8.3f}ms pid={pid} tid={tid} {label}({args_s}) {ret_s}")


def sysctl_w(name: str, value: str):
    subprocess.run(["sysctl", "-w", f"{name}={value}"], capture_output=True, check=False)


def main():
    args = sys.argv[1:]
    errors_only = "--errors" in args
    args = [a for a in args if a != "--errors"]
    if not args or args[0] in ("-h", "--help"):
        print("Usage:")
        print("  rxnu-truss <pid> [seconds] [--errors]       # trace live PID (default 1.0s)")
        print("  rxnu-truss --cmd <prog> [args] [--errors]   # trace newly spawned command")
        print("  rxnu-truss --comm <substr> <seconds> [--errors]")
        print("        # arm BEFORE the process starts: traces every process whose comm contains")
        print("        # <substr> (e.g. 'lsd', 'System Settings'); 4096-entry ring, latest kept")
        print("  rxnu-truss --off                             # disable tracing")
        print("  --errors: record only syscalls that returned an error (kern.rxnu_trace_flags=1)")
        return 2

    sysctl_w("kern.rxnu_trace_flags", "1" if errors_only else "0")
    if args[0] == "--off":
        set_pid(0)
        sysctl_w("kern.rxnu_trace_comm", "")
        print("kern.rxnu_trace_pid=0")
        return 0

    if args[0] == "--comm":
        if len(args) < 3:
            print("Usage: rxnu-truss --comm <substr> <seconds>", file=sys.stderr)
            return 2
        sysctl_w("kern.rxnu_trace_comm", args[1])
        try:
            time.sleep(float(args[2]))
            raw = dump_trace()
        finally:
            sysctl_w("kern.rxnu_trace_comm", "")
            set_pid(0)
        decode_and_print(raw)
        return 0

    if args[0] == "--cmd":
        if len(args) < 2:
            print("Missing command after --cmd", file=sys.stderr)
            return 2
        set_pid(-1)
        try:
            p = subprocess.Popen(args[1:])
            rc = p.wait()
            raw = dump_trace()
        finally:
            set_pid(0)
        decode_and_print(raw, filter_pid=p.pid)
        return rc

    pid = int(args[0])
    secs = float(args[1]) if len(args) > 1 else 1.0
    set_pid(pid)
    try:
        time.sleep(secs)
        raw = dump_trace()
    finally:
        set_pid(0)
    decode_and_print(raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
