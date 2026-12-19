#![no_std]
#![no_main]

//! `/usr/bin/rxnu25ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v25.0.0` Quarter-Bicentennial Milestone GA (`130` Milestones & `26` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M130):
//! 1. Registers an `EVFILT_USER (-10)` knote (`ident = 0x2500`, `EV_ADD | EV_ENABLE | EV_CLEAR`,
//!    `udata = 0x130`) on workloop `kq_id = 0x2500_0130` via BSD `#375 kevent_id`.
//! 2. Triggers the knote with `NOTE_TRIGGER | NOTE_FFCOPY | 0x5A5` and polls 1 ready 64-byte
//!    `KeventIdQosWire` in a single `#375 kevent_id` call, verifying
//!    `nready == 1 && out.udata == 0x130 && (out.fflags & 0x00FF_FFFF) == 0x5A5`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 211]` (`kern.kqueue_gcd_v25_summary`), prints:
//!    `rxnu25ctl: release=v25.0.0 milestones=130 kevent_id=OK evfilt_user=0x5a5 smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn rxnu25ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Register EVFILT_USER (-10) knote (ident = 0x2500, EV_ADD | EV_ENABLE | EV_CLEAR,
    //    udata = 0x130) on workloop kq_id = 0x2500_0130 via BSD #375 kevent_id.
    let mut reg_ev = KeventIdQosWire::zeroed();
    reg_ev.ident = USER_KNOTE_IDENT;
    reg_ev.filter = EVFILT_USER_DARWIN;
    reg_ev.flags = EV_ADD_FLAG | EV_ENABLE_FLAG | EV_CLEAR_FLAG;
    reg_ev.udata = USER_KNOTE_UDATA;
    let reg_wire = reg_ev.encode();

    if bsd_kevent_id(WORKLOOP_KQ_ID, reg_wire.as_ptr() as u64, 1, 0, 0, 0) != Ok(0) {
        write_all(2, b"rxnu25ctl: kevent_id EVFILT_USER registration failed\n");
        return 1;
    }

    // 2. Trigger EVFILT_USER with NOTE_TRIGGER | NOTE_FFCOPY | 0x5A5 and poll 1 ready 64-byte
    //    KeventIdQosWire in a single #375 kevent_id call.
    let mut trig_ev = KeventIdQosWire::zeroed();
    trig_ev.ident = USER_KNOTE_IDENT;
    trig_ev.filter = EVFILT_USER_DARWIN;
    trig_ev.fflags = NOTE_TRIGGER | NOTE_FFCOPY | USER_TRIGGER_PAYLOAD;
    let trig_wire = trig_ev.encode();
    let mut out_wire = [0u8; KEVENT_ID_WIRE_LEN];

    let nready = match bsd_kevent_id(
        WORKLOOP_KQ_ID,
        trig_wire.as_ptr() as u64,
        1,
        out_wire.as_mut_ptr() as u64,
        1,
        0,
    ) {
        Ok(n) => n,
        Err(_) => {
            write_all(2, b"rxnu25ctl: kevent_id EVFILT_USER trigger+poll failed\n");
            return 2;
        }
    };
    let out = KeventIdQosWire::decode(&out_wire);
    if nready != 1
        || out.ident != USER_KNOTE_IDENT
        || out.filter != EVFILT_USER_DARWIN
        || out.udata != USER_KNOTE_UDATA
        || (out.fflags & NOTE_FFLAGSMASK) != USER_TRIGGER_PAYLOAD
    {
        write_all(2, b"rxnu25ctl: unexpected EVFILT_USER KeventIdQosWire output\n");
        return 3;
    }

    // 3. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        write_all(2, b"rxnu25ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 4;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu25ctl: Commpage v14 version/active_cpus mismatch\n");
        return 5;
    }

    // 4. Query sysctl [1, 211] (kern.kqueue_gcd_v25_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_KQUEUE_GCD_V25_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"rxnu25ctl: sysctl kern.kqueue_gcd_v25_summary [1, 211] failed\n");
        return 6;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"active_workloops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"kevent_id_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"user_triggers=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu25ctl: unexpected kqueue_gcd_v25_summary telemetry\n");
        return 7;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu25ctl: release=v25.0.0 milestones=130 kevent_id=OK evfilt_user=0x5a5 smp_cpus=4 ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
