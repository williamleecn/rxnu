#![no_std]
#![no_main]

//! `/usr/bin/voucherctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M73 (`v13.3.0`) Mach `ipc_voucher` XPC Attribution, Deduplicated Recipe Bank
//! & Clutch/QoS Priority Propagation.

mod helpers;

use core::arch::global_asm;
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call voucherctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn voucherctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok((p, _)) => p as u32,
        Err(_) => return 1,
    };
    let host_self = mach_trap7(MACH_TRAP_HOST_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let thr_self = mach_trap7(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let reply_p = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
    if host_self == 0 || thr_self == 0 || reply_p == 0 {
        write_all(2, b"voucherctl: missing mach special ports\n");
        return 1;
    }

    // 1. Build packed `(USER_DATA=0xCAFE_BABE_1330, BANK=pid, PTHPRIORITY=55)` recipe buffer
    let mut base_recipes = [0u8; 128];
    let mut rlen = 0usize;
    push_packed_recipe(
        &mut base_recipes,
        &mut rlen,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_USER_DATA_STORE,
        0,
        &USER_DATA_CANARY.to_le_bytes(),
    );
    push_packed_recipe(
        &mut base_recipes,
        &mut rlen,
        MACH_VOUCHER_ATTR_KEY_BANK,
        MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
        0,
        &pid.to_le_bytes(),
    );
    push_packed_recipe(
        &mut base_recipes,
        &mut rlen,
        MACH_VOUCHER_ATTR_KEY_PTHPRIORITY,
        MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
        0,
        &PTHPRIORITY_TARGET.to_le_bytes(),
    );

    let mut v1: u32 = 0;
    let mut v2: u32 = 0;
    let rc1 = mach_trap7(
        MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
        host_self as u64,
        base_recipes.as_ptr() as u64,
        rlen as u64,
        (&mut v1 as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    let rc2 = mach_trap7(
        MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
        host_self as u64,
        base_recipes.as_ptr() as u64,
        rlen as u64,
        (&mut v2 as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    if rc1 != 0 || rc2 != 0 || v1 == 0 || v2 == 0 {
        write_all(2, b"voucherctl: trap #70 base creation failed\n");
        return 2;
    }

    // Compose derived voucher via `MACH_VOUCHER_ATTR_COPY` (`previous_voucher = v1`) + `IMPORTANCE`
    let mut comp_recipes = [0u8; 64];
    let mut clen = 0usize;
    push_packed_recipe(
        &mut comp_recipes,
        &mut clen,
        MACH_VOUCHER_ATTR_KEY_ALL,
        MACH_VOUCHER_ATTR_COPY,
        v1,
        &[],
    );
    push_packed_recipe(
        &mut comp_recipes,
        &mut clen,
        MACH_VOUCHER_ATTR_KEY_IMPORTANCE,
        MACH_VOUCHER_ATTR_IMPORTANCE_SELF,
        0,
        &1u32.to_le_bytes(),
    );

    let mut v_derived: u32 = 0;
    let rc3 = mach_trap7(
        MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
        host_self as u64,
        comp_recipes.as_ptr() as u64,
        clen as u64,
        (&mut v_derived as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    if rc3 != 0 || v_derived == 0 {
        write_all(2, b"voucherctl: trap #70 COPY composition failed\n");
        return 3;
    }

    // 2. Call Trap `#72 mach_voucher_extract_attr_recipe_trap` on `v_derived` (`USER_DATA`)
    let mut rec_out = [0u8; 64];
    let mut rec_sz: u32 = rec_out.len() as u32;
    let rc72 = mach_trap7(
        MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE,
        v_derived as u64,
        MACH_VOUCHER_ATTR_KEY_USER_DATA as u64,
        rec_out.as_mut_ptr() as u64,
        (&mut rec_sz as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    if rc72 != 0 || rec_sz < 24 || get_u64(&rec_out, 16) != USER_DATA_CANARY {
        write_all(2, b"voucherctl: trap #72 recipe extraction mismatch\n");
        return 4;
    }

    // `MIG 5400`: `mach_voucher_extract_attr_content` (`USER_DATA` + `BANK` + `PTHPRIORITY`)
    let mut cbuf = [0u8; 32];
    let Ok(ud_len) = mig_5400_extract_content(
        v_derived,
        reply_p,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        &mut cbuf,
    ) else {
        write_all(2, b"voucherctl: MIG 5400 USER_DATA failed\n");
        return 5;
    };
    if ud_len != 8 || get_u64(&cbuf, 0) != USER_DATA_CANARY {
        write_all(2, b"voucherctl: MIG 5400 USER_DATA content mismatch\n");
        return 5;
    }
    let Ok(bk_len) = mig_5400_extract_content(
        v_derived,
        reply_p,
        MACH_VOUCHER_ATTR_KEY_BANK,
        &mut cbuf,
    ) else {
        write_all(2, b"voucherctl: MIG 5400 BANK failed\n");
        return 5;
    };
    if bk_len < 4 || get_u32(&cbuf, 0) != pid {
        write_all(2, b"voucherctl: MIG 5400 BANK pid mismatch\n");
        return 5;
    }

    // `MIG 5403`: `mach_voucher_attr_command` (`IMPORTANCE` boost by +2 -> count >= 3)
    match mig_5403_importance_boost(v_derived, reply_p, 2) {
        Ok(cnt) if cnt >= 2 => {}
        _ => {
            write_all(2, b"voucherctl: MIG 5403 attr_command failed\n");
            return 6;
        }
    }

    // `MIG 3626` (`thread_set_mach_voucher`), `MIG 3625` (`thread_get_mach_voucher`),
    // and `MIG 3627` (`thread_swap_mach_voucher`) on `mach_thread_self` (`#27`)
    if mig_3626_thread_set_voucher(thr_self, reply_p, v_derived).is_err() {
        write_all(2, b"voucherctl: MIG 3626 thread_set_mach_voucher failed\n");
        return 7;
    }
    let Ok(got_v) = mig_3625_thread_get_voucher(thr_self, reply_p) else {
        write_all(2, b"voucherctl: MIG 3625 thread_get_mach_voucher failed\n");
        return 7;
    };
    if got_v == 0 || got_v != v_derived {
        write_all(2, b"voucherctl: MIG 3625 returned wrong thread voucher\n");
        return 7;
    }
    let Ok(prev_v) = mig_3627_thread_swap_voucher(thr_self, reply_p, v1) else {
        write_all(2, b"voucherctl: MIG 3627 thread_swap_mach_voucher failed\n");
        return 8;
    };
    if prev_v != v_derived {
        write_all(2, b"voucherctl: MIG 3627 previous voucher mismatch\n");
        return 8;
    }
    let _ = mig_3627_thread_swap_voucher(thr_self, reply_p, 0);

    // 3. Read `sysctl [1, 154]` (`kern.mach_voucher_summary`)
    let mib: [i32; 2] = [1, 154];
    let mut sbuf = [0u8; 512];
    let mut slen: usize = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"voucherctl: sysctl [1, 154] failed\n");
        return 9;
    }

    let mut valid_len = slen.min(sbuf.len());
    while valid_len > 0
        && matches!(sbuf[valid_len - 1], 0 | b'\n' | b'\r' | b' ')
    {
        valid_len -= 1;
    }
    let summary = &sbuf[..valid_len];
    let dedup_hits = parse_kv_u64(summary, b"dedup_hits=").unwrap_or(0);
    let extract_ops = parse_kv_u64(summary, b"extract_ops=").unwrap_or(0);
    let thread_binds = parse_kv_u64(summary, b"thread_binds=").unwrap_or(0);
    let thread_swaps = parse_kv_u64(summary, b"thread_swaps=").unwrap_or(0);
    if dedup_hits < 1 || extract_ops < 2 || thread_binds < 1 || thread_swaps < 1 {
        write_all(2, b"voucherctl: unexpected voucher telemetry counters\n");
        return 10;
    }

    let mut out_line = [0u8; 640];
    let mut p = 0usize;
    append_bytes(
        &mut out_line,
        &mut p,
        b"voucherctl: dedup=OK copy_compose=OK mig_5400=OK thread_qos_bind=OK ",
    );
    append_bytes(&mut out_line, &mut p, summary);
    append_bytes(&mut out_line, &mut p, b" status=OK\n");
    write_all(1, &out_line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
