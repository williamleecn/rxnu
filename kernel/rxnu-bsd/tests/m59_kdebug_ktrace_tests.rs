#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::kdebug_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_TASK_SELF, SYSCALL_CLASS_MACH,
    SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn mach_frame(num: u32) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, num),
        arg0_rdi: 0,
        arg1_rsi: 0,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn unwrap_ret(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn stage_m59_kdebug_typefilter_signposts_ring_buffer_and_live_syscall_tracepoints() {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new_with_ppid(400, 1, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3400_0000, false, false, 65536, 0xFFF, VmProt::RW)
        .unwrap();
    let mut st = SyscallStats::default();

    // 1. `#177 kdebug_typefilter` maps 8192-byte read-only bitmap initialized to 0xFF
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(177, va, va + 8, 0, 0, 0, 0), &mut st)),
        0
    );
    let tf_va = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let tf_sz = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va + 8, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(tf_va, 0);
    assert_eq!(tf_sz, KDBG_TYPEFILTER_BITMAP_SIZE as u64);
    assert_eq!(
        proc.task.vm.lock().read_user_bytes(tf_va, 4).unwrap(),
        [0xFF, 0xFF, 0xFF, 0xFF]
    );

    // 2. `KERN_KDSETBUF(1024)` + `KERN_KDSETUP` + `KERN_KDGETBUF` + `KERN_KDENABLE(1)`
    let mib_va = va + 64;
    let write_mib = |proc: &BsdProcess, m: &[i32]| {
        let mut raw = alloc::vec::Vec::with_capacity(m.len() * 4);
        for &v in m {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        proc.task.vm.lock().write_user_bytes(mib_va, &raw).unwrap();
        m.len() as u64
    };

    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDSETBUF, 1024]);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(202, mib_va, len, 0, 0, 0, 0), &mut st)),
        0
    );
    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDSETUP]);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(202, mib_va, len, 0, 0, 0, 0), &mut st)),
        0
    );

    let info_va = va + 128;
    let len_va = va + 160;
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &20u64.to_le_bytes())
        .unwrap();
    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDGETBUF]);
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(202, mib_va, len, info_va, len_va, 0, 0),
            &mut st
        )),
        0
    );
    let info = proc.task.vm.lock().read_user_bytes(info_va, 20).unwrap();
    assert_eq!(i32::from_le_bytes(info[0..4].try_into().unwrap()), 1024);
    assert_eq!(i32::from_le_bytes(info[4..8].try_into().unwrap()), 1); // nolog == 1 before enable

    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDENABLE, 1]);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(202, mib_va, len, 0, 0, 0, 0), &mut st)),
        0
    );
    assert!(vfs.kdebug.is_enabled());

    // 3. Emit `#178 kdebug_trace_string`, `#179 kdebug_trace64`, `#20 getpid`, and Mach `#28`
    let str_va = va + 256;
    proc.task
        .vm
        .lock()
        .write_user_bytes(str_va, b"M59_UNIT_SIGNPOST\0")
        .unwrap();
    let str_code = kdbg_eventid(DBG_APPS, 2, 0x10);
    let sid = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(178, str_code as u64, 0, str_va, 0, 0, 0),
        &mut st,
    ));
    assert_eq!(sid, 1);

    let sp_code = kdbg_eventid(DBG_APPS, 2, 0x20);
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(179, sp_code as u64, 0xABCD_EF01_2345_6789, 42, 0, 0, 0),
            &mut st
        )),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(20, 0, 0, 0, 0, 0, 0), &mut st)),
        400
    );
    let _ = unwrap_ret(router.dispatch(&proc, &mach_frame(MACH_TRAP_TASK_SELF), &mut st));

    // 4. Disable & drain `KERN_KDREADTR`
    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDENABLE, 0]);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(202, mib_va, len, 0, 0, 0, 0), &mut st)),
        0
    );

    let tr_va = va + 1024;
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &(64u64 * 64).to_le_bytes())
        .unwrap();
    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDREADTR]);
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(202, mib_va, len, tr_va, len_va, 0, 0),
            &mut st
        )),
        0
    );
    let events_read = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    assert!(events_read >= 5);

    let raw_events = proc
        .task
        .vm
        .lock()
        .read_user_bytes(tr_va, events_read * 64)
        .unwrap();
    let mut saw_sp = false;
    let mut saw_getpid = false;
    let mut saw_mach = false;
    for ev in raw_events.chunks_exact(64) {
        let arg1 = u64::from_le_bytes(ev[8..16].try_into().unwrap());
        let debugid = u32::from_le_bytes(ev[48..52].try_into().unwrap()) & KDBG_EVENTID_MASK;
        if debugid == sp_code && arg1 == 0xABCD_EF01_2345_6789 {
            saw_sp = true;
        }
        if debugid == kdbg_eventid(DBG_BSD, DBG_BSD_EXCP_SC, 20) {
            saw_getpid = true;
        }
        if debugid == kdbg_eventid(DBG_MACH, DBG_MACH_EXCP_SC, MACH_TRAP_TASK_SELF as u16) {
            saw_mach = true;
        }
    }
    assert!(saw_sp && saw_getpid && saw_mach);

    let summary = vfs.kdebug.format_summary();
    assert!(summary.contains("enabled=0 nkdbufs=1024"));

    let len = write_mib(&proc, &[1, KERN_KDEBUG, KERN_KDREMOVE]);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(202, mib_va, len, 0, 0, 0, 0), &mut st)),
        0
    );
}
