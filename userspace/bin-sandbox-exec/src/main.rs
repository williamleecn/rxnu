#![no_std]
#![no_main]

//! `/usr/bin/sandbox-exec` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Seatbelt Sandbox Launcher & Policy Verifier (`Stage M50` — `v9.0.0` GA).
//!
//! Supported usage (`sandbox-exec(1)`):
//! - `sandbox-exec -n <profile-name> [-D key=val ...] <command> [args...]`
//! - `sandbox-exec -p '<sbpl-policy>' [-D key=val ...] <command> [args...]`
//! - `sandbox-exec -f <profile-file> [-D key=val ...] <command> [args...]`
//! - `sandbox-exec {-n <name> | -p '<sbpl>'} --check <operation> [path_or_service]`

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_EXECVE: u32 = 59;
const SYS_MMAP: u32 = 197;
const SYS_MAC_SYSCALL: u32 = 381;

const O_RDONLY: u64 = 0x0000;

const SANDBOX_SYSCALL_APPLY: u64 = 0;
const SANDBOX_SYSCALL_CHECK: u64 = 2;

const SANDBOX_FILTER_NONE: u32 = 0;
const SANDBOX_FILTER_PATH: u32 = 1;
const SANDBOX_FILTER_GLOBAL_NAME: u32 = 2;

#[repr(C)]
struct SandboxProfileWire {
    builtin_ptr: u64,
    data_ptr: u64,
    data_len: u64,
}

#[repr(C)]
struct SandboxCheckWire {
    pid: i32,
    filter_type: u32,
    op_ptr: u64,
    item_ptr: u64,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "lea rdx, [rsi + rdi*8 + 8]",
    "and rsp, -16",
    "call sandbox_exec_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

#[inline(always)]
unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

unsafe fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        bsd_write(fd, b"0");
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    bsd_write(fd, &buf[i..20]);
}

unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

unsafe fn mmap_anon_64k() -> Option<&'static mut [u8]> {
    let len = 65_536usize;
    let va = bsd_syscall6(SYS_MMAP, 0, len as u64, 0x03, 0x1002, (-1i32) as u64, 0).ok()?;
    if va == 0 {
        return None;
    }
    Some(core::slice::from_raw_parts_mut(va as *mut u8, len))
}

unsafe fn read_file_into_anon(path_cstr: *const u8) -> Result<(*const u8, usize), u64> {
    let fd = bsd_syscall6(SYS_OPEN, path_cstr as u64, O_RDONLY, 0, 0, 0, 0)? as i32;
    let Some(buf) = mmap_anon_64k() else {
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return Err(12);
    };
    let mut total = 0usize;
    while total + 1 < buf.len() {
        match bsd_syscall6(
            SYS_READ,
            fd as u64,
            buf.as_mut_ptr().add(total) as u64,
            (buf.len() - 1 - total) as u64,
            0,
            0,
            0,
        ) {
            Ok(0) => break,
            Ok(n) => total += n as usize,
            Err(e) => {
                let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
                return Err(e);
            }
        }
    }
    buf[total] = 0;
    let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
    Ok((buf.as_ptr(), total))
}

#[no_mangle]
pub unsafe extern "C" fn sandbox_exec_entry(
    argc: usize,
    argv: *const *const u8,
    envp: *const *const u8,
) -> i32 {
    if argc < 3 {
        bsd_write(
            2,
            b"usage: sandbox-exec {-n profile | -p sbpl | -f file} command [args...]\n",
        );
        return 64;
    }

    let mut named_ptr: *const u8 = core::ptr::null();
    let mut sbpl_ptr: *const u8 = core::ptr::null();
    let mut sbpl_len: usize = 0;
    let mut idx = 1usize;

    while idx < argc {
        let arg_p = *argv.add(idx);
        let arg = cstr_slice(arg_p);
        if arg == b"-n" {
            if idx + 1 >= argc {
                bsd_write(2, b"sandbox-exec: -n requires a profile name\n");
                return 64;
            }
            named_ptr = *argv.add(idx + 1);
            idx += 2;
        } else if arg == b"-p" {
            if idx + 1 >= argc {
                bsd_write(2, b"sandbox-exec: -p requires an SBPL string\n");
                return 64;
            }
            let p = *argv.add(idx + 1);
            sbpl_ptr = p;
            sbpl_len = cstr_slice(p).len();
            idx += 2;
        } else if arg == b"-f" {
            if idx + 1 >= argc {
                bsd_write(2, b"sandbox-exec: -f requires a profile path\n");
                return 64;
            }
            let fpath = *argv.add(idx + 1);
            match read_file_into_anon(fpath) {
                Ok((p, l)) => {
                    sbpl_ptr = p;
                    sbpl_len = l;
                }
                Err(e) => {
                    bsd_write(2, b"sandbox-exec: cannot read profile file (errno=");
                    write_u64_dec(2, e);
                    bsd_write(2, b")\n");
                    return 66;
                }
            }
            idx += 2;
        } else if arg == b"-D" {
            if idx + 1 >= argc {
                return 64;
            }
            idx += 2;
        } else if arg == b"--" {
            idx += 1;
            break;
        } else {
            break;
        }
    }

    if named_ptr.is_null() && sbpl_ptr.is_null() {
        bsd_write(2, b"sandbox-exec: one of -n, -p, or -f is required\n");
        return 64;
    }
    if idx >= argc {
        bsd_write(2, b"sandbox-exec: missing command\n");
        return 64;
    }

    let policy_name = b"Sandbox\0";
    let wire = SandboxProfileWire {
        builtin_ptr: named_ptr as u64,
        data_ptr: sbpl_ptr as u64,
        data_len: sbpl_len as u64,
    };

    if let Err(errno) = bsd_syscall6(
        SYS_MAC_SYSCALL,
        policy_name.as_ptr() as u64,
        SANDBOX_SYSCALL_APPLY,
        (&wire as *const SandboxProfileWire) as u64,
        0,
        0,
        0,
    ) {
        bsd_write(2, b"sandbox-exec: sandbox_init failed (errno=");
        write_u64_dec(2, errno);
        bsd_write(2, b")\n");
        return 65;
    }

    let cmd_ptr = *argv.add(idx);
    let cmd = cstr_slice(cmd_ptr);

    // Built-in diagnostic mode: `sandbox-exec {-n|-p} --check <op> [target]`
    if cmd == b"--check" {
        if idx + 1 >= argc {
            bsd_write(2, b"sandbox-exec: --check requires <op> [target]\n");
            return 64;
        }
        let op_p = *argv.add(idx + 1);
        let op_b = cstr_slice(op_p);
        let (flt, item_p) = if idx + 2 < argc {
            let ip = *argv.add(idx + 2);
            let f = if op_b == b"mach-lookup" || op_b == b"mach*" {
                SANDBOX_FILTER_GLOBAL_NAME
            } else {
                SANDBOX_FILTER_PATH
            };
            (f, ip as u64)
        } else {
            (SANDBOX_FILTER_NONE, 0)
        };
        let chk = SandboxCheckWire {
            pid: 0,
            filter_type: flt,
            op_ptr: op_p as u64,
            item_ptr: item_p,
        };
        match bsd_syscall6(
            SYS_MAC_SYSCALL,
            policy_name.as_ptr() as u64,
            SANDBOX_SYSCALL_CHECK,
            (&chk as *const SandboxCheckWire) as u64,
            0,
            0,
            0,
        ) {
            Ok(0) => {
                bsd_write(1, b"SANDBOX_CHECK=ALLOW\n");
                return 0;
            }
            Ok(_) | Err(_) => {
                bsd_write(1, b"SANDBOX_CHECK=DENY\n");
                return 1;
            }
        }
    }

    let sub_argv = argv.add(idx);
    if cmd.contains(&b'/') {
        let Err(errno) = bsd_syscall6(
            SYS_EXECVE,
            cmd_ptr as u64,
            sub_argv as u64,
            envp as u64,
            0,
            0,
            0,
        ) else {
            return 0;
        };
        bsd_write(2, b"sandbox-exec: execve failed (errno=");
        write_u64_dec(2, errno);
        bsd_write(2, b")\n");
        return if errno == 1 { 126 } else { 127 };
    }

    let prefixes: [&[u8]; 5] = [
        b"/usr/bin/",
        b"/bin/",
        b"/usr/sbin/",
        b"/sbin/",
        b"/usr/local/bin/",
    ];
    let mut path_buf = [0u8; 1024];
    let mut last_err = 2u64;
    for pfx in prefixes {
        if pfx.len() + cmd.len() + 1 >= path_buf.len() {
            continue;
        }
        path_buf[..pfx.len()].copy_from_slice(pfx);
        path_buf[pfx.len()..pfx.len() + cmd.len()].copy_from_slice(cmd);
        path_buf[pfx.len() + cmd.len()] = 0;
        if let Err(e) = bsd_syscall6(
            SYS_EXECVE,
            path_buf.as_ptr() as u64,
            sub_argv as u64,
            envp as u64,
            0,
            0,
            0,
        ) {
            last_err = e;
            if e == 1 {
                break;
            }
        }
    }

    bsd_write(2, b"sandbox-exec: command failed (errno=");
    write_u64_dec(2, last_err);
    bsd_write(2, b")\n");
    if last_err == 1 {
        126
    } else {
        127
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    unsafe {
        let _ = bsd_syscall6(1, 70, 0, 0, 0, 0, 0);
        asm!("ud2", options(noreturn));
    }
}
