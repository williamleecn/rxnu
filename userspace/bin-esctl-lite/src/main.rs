#![no_std]
#![no_main]

//! `/usr/bin/esctl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M85 (`v16.0.0` GA) Darwin Graded Read-Only Task Ports (`#538 task_inspect_for_pid`,
//! `#539 task_read_for_pid`), `#552 sys_record_system_event` Boot/Lifecycle Ring, & Darwin
//! `EndpointSecurity` (`/dev/es` MAC Event Bus & `IrqRwLock` Auth Cache) + `sysctl [1, 166]`.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call esctl_lite_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn esctl_lite_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let task_self = mach_trap0(MACH_TRAP_TASK_SELF) as u32;
    let Ok((self_pid, _)) = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"esctl_lite: getpid failed\n");
        return 1;
    };

    // 1. Verify `#538 task_inspect_for_pid` and `#539 task_read_for_pid` return `0` and non-zero ports.
    let mut insp_port: u32 = 0;
    let Ok((rc_insp, _)) = bsd_syscall6(
        SYS_TASK_INSPECT_FOR_PID,
        task_self as u64,
        self_pid,
        (&mut insp_port as *mut u32) as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"esctl_lite: task_inspect_for_pid failed\n");
        return 2;
    };
    if rc_insp != 0 || insp_port == 0 {
        write_all(2, b"esctl_lite: task_inspect_for_pid invalid port\n");
        return 3;
    }

    let mut read_port: u32 = 0;
    let Ok((rc_read, _)) = bsd_syscall6(
        SYS_TASK_READ_FOR_PID,
        task_self as u64,
        self_pid,
        (&mut read_port as *mut u32) as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"esctl_lite: task_read_for_pid failed\n");
        return 4;
    };
    if rc_read != 0 || read_port == 0 {
        write_all(2, b"esctl_lite: task_read_for_pid invalid port\n");
        return 5;
    }

    // 2. Verify `#552 sys_record_system_event(1, 2, "rxnu.phase17.m85\0", "{\"status\":\"ready\"}\0")` -> `0`.
    let Ok((rc_ev, _)) = bsd_syscall6(
        SYS_RECORD_SYSTEM_EVENT,
        1,
        2,
        b"rxnu.phase17.m85\0".as_ptr() as u64,
        b"{\"status\":\"ready\"}\0".as_ptr() as u64,
        0,
        0,
    ) else {
        write_all(2, b"esctl_lite: sys_record_system_event failed\n");
        return 6;
    };
    if rc_ev != 0 {
        write_all(2, b"esctl_lite: sys_record_system_event non-zero\n");
        return 7;
    }

    // 3. Open `/dev/es` (`O_RDWR`), subscribe to `AUTH_OPEN | AUTH_EXEC`, and install cacheable `DENY` rule.
    let Ok((es_fd, _)) = bsd_syscall6(SYS_OPEN, b"/dev/es\0".as_ptr() as u64, O_RDWR, 0, 0, 0, 0)
    else {
        write_all(2, b"esctl_lite: open /dev/es failed\n");
        return 8;
    };

    let sub_mask: u32 = (1u32 << ES_EVENT_TYPE_AUTH_EXEC) | (1u32 << ES_EVENT_TYPE_AUTH_OPEN);
    if bsd_syscall6(
        SYS_IOCTL,
        es_fd,
        ES_IOC_SUBSCRIBE,
        (&sub_mask as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
        write_all(2, b"esctl_lite: ES_IOC_SUBSCRIBE failed\n");
        return 9;
    }

    let blocked_prefix = b"/tmp/es_blocked_m85";
    let mut rule = EsPathRuleWire {
        event_type: ES_EVENT_TYPE_AUTH_OPEN,
        auth_result: ES_AUTH_RESULT_DENY,
        cacheable: 1,
        reserved: 0,
        path_prefix: [0u8; 56],
    };
    rule.path_prefix[..blocked_prefix.len()].copy_from_slice(blocked_prefix);

    if bsd_syscall6(
        SYS_IOCTL,
        es_fd,
        ES_IOC_SET_PATH_RULE,
        (&rule as *const EsPathRuleWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
        write_all(2, b"esctl_lite: ES_IOC_SET_PATH_RULE failed\n");
        return 10;
    }

    // Ensure clean state before creating `/tmp/es_allowed_m85` and probing `/tmp/es_blocked_m85`.
    let _ = bsd_syscall6(
        SYS_UNLINK,
        b"/tmp/es_allowed_m85\0".as_ptr() as u64,
        0,
        0,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(
        SYS_UNLINK,
        b"/tmp/es_blocked_m85\0".as_ptr() as u64,
        0,
        0,
        0,
        0,
        0,
    );

    let Ok((allow_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        b"/tmp/es_allowed_m85\0".as_ptr() as u64,
        O_CREAT | O_RDWR,
        0o600,
        0,
        0,
        0,
    ) else {
        let _ = bsd_syscall6(SYS_IOCTL, es_fd, ES_IOC_CLEAR_RULES, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
        write_all(2, b"esctl_lite: open /tmp/es_allowed_m85 failed\n");
        return 11;
    };
    let _ = bsd_syscall6(SYS_CLOSE, allow_fd, 0, 0, 0, 0, 0);

    // Attempt `open("/tmp/es_blocked_m85", O_CREAT | O_RDWR, 0o600)` twice; both must fail with `EPERM (1)`.
    for attempt in 0..2 {
        if bsd_syscall6(
            SYS_OPEN,
            b"/tmp/es_blocked_m85\0".as_ptr() as u64,
            O_CREAT | O_RDWR,
            0o600,
            0,
            0,
            0,
        ) != Err(EPERM)
        {
            let _ = bsd_syscall6(SYS_IOCTL, es_fd, ES_IOC_CLEAR_RULES, 0, 0, 0, 0);
            let _ = bsd_syscall6(
                SYS_UNLINK,
                b"/tmp/es_allowed_m85\0".as_ptr() as u64,
                0,
                0,
                0,
                0,
                0,
            );
            let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
            if attempt == 0 {
                write_all(2, b"esctl_lite: first blocked open did not return EPERM\n");
            } else {
                write_all(2, b"esctl_lite: cached blocked open did not return EPERM\n");
            }
            return 12;
        }
    }

    // Pop queued `EsEventWire` records via `ES_IOC_POP_EVENT` until `EAGAIN`.
    let mut popped = 0u32;
    let mut saw_deny = false;
    let mut saw_cached = false;
    for _ in 0..64 {
        let mut ev = EsEventWire {
            seq: 0,
            event_type: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            auth_result: 0,
            cached_hit: 0,
            target_path: [0u8; 48],
        };
        match bsd_syscall6(
            SYS_IOCTL,
            es_fd,
            ES_IOC_POP_EVENT,
            (&mut ev as *mut EsEventWire) as u64,
            0,
            0,
            0,
        ) {
            Ok(_) => {
                if ev.seq == 0 || ev.pid == 0 || ev.target_path[0] == 0 {
                    let _ = bsd_syscall6(SYS_IOCTL, es_fd, ES_IOC_CLEAR_RULES, 0, 0, 0, 0);
                    let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
                    write_all(2, b"esctl_lite: malformed EsEventWire\n");
                    return 13;
                }
                if ev.event_type == ES_EVENT_TYPE_AUTH_OPEN && ev.auth_result == ES_AUTH_RESULT_DENY
                {
                    saw_deny = true;
                    if ev.cached_hit != 0 {
                        saw_cached = true;
                    }
                }
                popped += 1;
            }
            Err(EAGAIN) => break,
            Err(_) => {
                let _ = bsd_syscall6(SYS_IOCTL, es_fd, ES_IOC_CLEAR_RULES, 0, 0, 0, 0);
                let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
                write_all(2, b"esctl_lite: ES_IOC_POP_EVENT failed\n");
                return 14;
            }
        }
    }

    // Clear rules, unsubscribe (`0`) to restore zero-overhead fast path, unlink temp file, and close `/dev/es`.
    if bsd_syscall6(SYS_IOCTL, es_fd, ES_IOC_CLEAR_RULES, 0, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);
        write_all(2, b"esctl_lite: ES_IOC_CLEAR_RULES failed\n");
        return 15;
    }
    let zero_sub: u32 = 0;
    let _ = bsd_syscall6(
        SYS_IOCTL,
        es_fd,
        ES_IOC_SUBSCRIBE,
        (&zero_sub as *const u32) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(
        SYS_UNLINK,
        b"/tmp/es_allowed_m85\0".as_ptr() as u64,
        0,
        0,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0);

    if popped == 0 || !saw_deny || !saw_cached {
        write_all(2, b"esctl_lite: missing expected DENY/cached EsEventWire\n");
        return 16;
    }

    // 4. Query `sysctl [1, 166]` (`kern.endpoint_sec_summary`) and validate telemetry counters.
    let mib: [i32; 2] = [1, KERN_ENDPOINT_SEC_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"esctl_lite: sysctl [1, 166] failed\n");
        return 17;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"inspect_ports=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"read_ports=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sys_events=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"auth_evals=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"cache_hits=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"es_denials=").unwrap_or(0) < 2
    {
        write_all(2, b"esctl_lite: unexpected endpoint_sec_summary counters\n");
        return 18;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"esctl_lite: inspect_port=OK sys_event=OK mac_deny=EPERM cache_hit=OK ",
    );
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
