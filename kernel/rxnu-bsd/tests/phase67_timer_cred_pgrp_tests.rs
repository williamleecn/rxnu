#![forbid(unsafe_code)]

//! Phase LXVII (`M331`, `v66.0.0` GA) — Darwin 25 BSD Process-Group, Session,
//! Interval Timer & Credential Integrity Integration Tests (16 tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_GETGROUPS, SYS_GETITIMER, SYS_GETPGID, SYS_GETPGRP, SYS_GETSID, SYS_ISSETUGID,
    SYS_SETGROUPS, SYS_SETITIMER, SYS_SETPGID, SYS_SETSID,
};
use rxnu_bsd::syscall::timer_cred_pgrp_p67::{
    DARWIN_ITIMERVAL_SIZE, ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL, IT_OFF_INTERVAL_SEC,
    IT_OFF_INTERVAL_USEC, IT_OFF_VALUE_SEC, IT_OFF_VALUE_USEC,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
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

struct TestEnv {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl TestEnv {
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 0x10000, 0, VmProt::RW)
            .unwrap();
        Self {
            vfs,
            router,
            proc,
            va,
        }
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
        dst
    }

    fn read_bytes(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc
            .task
            .vm
            .lock()
            .read_user_bytes(self.va + off, len)
            .unwrap()
    }

    fn ok(&self, num: u32, a0: u64, a1: u64, a2: u64) -> i64 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame6(num, a0, a1, a2, 0, 0, 0), &mut st)
        {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("expected ReturnToUser, got {:?}", other),
        }
    }

    fn err(&self, num: u32, a0: u64, a1: u64, a2: u64) -> u32 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame6(num, a0, a1, a2, 0, 0, 0), &mut st)
        {
            SyscallAction::ReturnBsdError(c) => c,
            other => panic!("expected ReturnBsdError, got {:?}", other),
        }
    }

    fn write_itimer(&self, off: u64, isec: i64, iusec: i32, vsec: i64, vusec: i32) -> u64 {
        let mut buf = [0u8; DARWIN_ITIMERVAL_SIZE];
        buf[IT_OFF_INTERVAL_SEC..IT_OFF_INTERVAL_SEC + 8].copy_from_slice(&isec.to_le_bytes());
        buf[IT_OFF_INTERVAL_USEC..IT_OFF_INTERVAL_USEC + 4].copy_from_slice(&iusec.to_le_bytes());
        buf[IT_OFF_VALUE_SEC..IT_OFF_VALUE_SEC + 8].copy_from_slice(&vsec.to_le_bytes());
        buf[IT_OFF_VALUE_USEC..IT_OFF_VALUE_USEC + 4].copy_from_slice(&vusec.to_le_bytes());
        self.write_bytes(off, &buf)
    }

    fn read_itimer(&self, off: u64) -> [i64; 4] {
        let buf = self.read_bytes(off, DARWIN_ITIMERVAL_SIZE);
        [
            i64::from_le_bytes(buf[IT_OFF_INTERVAL_SEC..IT_OFF_INTERVAL_SEC + 8].try_into().unwrap()),
            i32::from_le_bytes(buf[IT_OFF_INTERVAL_USEC..IT_OFF_INTERVAL_USEC + 4].try_into().unwrap()) as i64,
            i64::from_le_bytes(buf[IT_OFF_VALUE_SEC..IT_OFF_VALUE_SEC + 8].try_into().unwrap()),
            i32::from_le_bytes(buf[IT_OFF_VALUE_USEC..IT_OFF_VALUE_USEC + 4].try_into().unwrap()) as i64,
        ]
    }
}

#[test]
fn p67_getitimer_default_zero_for_all_three_timers() {
    let e = TestEnv::new(6701, 501);
    let out = e.write_bytes(0x100, &[0xFFu8; DARWIN_ITIMERVAL_SIZE]);
    for which in [ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF] {
        assert_eq!(e.ok(SYS_GETITIMER, which as u64, out, 0), 0);
        assert_eq!(e.read_itimer(0x100), [0, 0, 0, 0]);
    }
}

#[test]
fn p67_setitimer_roundtrip_and_previous_ovalue() {
    let e = TestEnv::new(6702, 501);
    let in1 = e.write_itimer(0x100, 1, 250_000, 5, 500_000);
    let old = e.write_bytes(0x140, &[0xAAu8; DARWIN_ITIMERVAL_SIZE]);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_REAL as u64, in1, old), 0);
    assert_eq!(e.read_itimer(0x140), [0, 0, 0, 0]);

    let out = e.write_bytes(0x180, &[0u8; DARWIN_ITIMERVAL_SIZE]);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_REAL as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x180), [1, 250_000, 5, 500_000]);

    let in2 = e.write_itimer(0x1C0, 0, 0, 0, 0);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_REAL as u64, in2, old), 0);
    assert_eq!(e.read_itimer(0x140), [1, 250_000, 5, 500_000]);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_REAL as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x180), [0, 0, 0, 0]);
}

#[test]
fn p67_itimer_virtual_and_prof_are_isolated() {
    let e = TestEnv::new(6703, 501);
    let iv = e.write_itimer(0x100, 2, 100, 3, 200);
    let ip = e.write_itimer(0x140, 4, 300, 5, 400);
    let out = e.write_bytes(0x180, &[0u8; DARWIN_ITIMERVAL_SIZE]);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_VIRTUAL as u64, iv, 0), 0);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_PROF as u64, ip, 0), 0);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_VIRTUAL as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x180), [2, 100, 3, 200]);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_PROF as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x180), [4, 300, 5, 400]);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_REAL as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x180), [0, 0, 0, 0]);
}

#[test]
fn p67_itimer_invalid_which_einval() {
    let e = TestEnv::new(6704, 501);
    let buf = e.write_itimer(0x100, 0, 0, 1, 0);
    assert_eq!(e.err(SYS_GETITIMER, 3, buf, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_GETITIMER, (-1i32) as i64 as u64, buf, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETITIMER, 99, buf, 0), Errno::Einval as u32);
}

#[test]
fn p67_setitimer_rejects_negative_and_usec_overflow() {
    let e = TestEnv::new(6705, 501);
    let neg_sec = e.write_itimer(0x100, -1, 0, 0, 0);
    let neg_usec = e.write_itimer(0x140, 0, 0, 0, -5);
    let bad_usec = e.write_itimer(0x180, 0, 1_000_000, 0, 0);
    let bad_vusec = e.write_itimer(0x1C0, 0, 0, 1, 1_000_001);
    assert_eq!(e.err(SYS_SETITIMER, ITIMER_REAL as u64, neg_sec, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETITIMER, ITIMER_REAL as u64, neg_usec, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETITIMER, ITIMER_VIRTUAL as u64, bad_usec, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETITIMER, ITIMER_PROF as u64, bad_vusec, 0), Errno::Einval as u32);
}

#[test]
fn p67_setitimer_ignores_darwin_timeval_padding_garbage() {
    let e = TestEnv::new(6715, 0);
    let mut raw = [0u8; DARWIN_ITIMERVAL_SIZE];
    raw[0..8].copy_from_slice(&0i64.to_le_bytes());
    raw[8..12].copy_from_slice(&0i32.to_le_bytes());
    raw[12..16].copy_from_slice(&0x7FFF_DEADu32.to_le_bytes());
    raw[16..24].copy_from_slice(&120i64.to_le_bytes());
    raw[24..28].copy_from_slice(&250_000i32.to_le_bytes());
    raw[28..32].copy_from_slice(&0xBEEF_CAFEu32.to_le_bytes());
    let iv = e.write_bytes(0x100, &raw);
    let out = e.write_bytes(0x140, &[0xFFu8; DARWIN_ITIMERVAL_SIZE]);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_REAL as u64, iv, 0), 0);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_REAL as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x140), [0, 0, 120, 250_000]);
}

#[test]
fn p67_itimer_unmapped_user_ptr_efault() {
    let e = TestEnv::new(6706, 501);
    let unmapped = 0xDEAD_BEE0u64;
    let valid = e.write_itimer(0x100, 0, 0, 1, 0);
    assert_eq!(e.err(SYS_GETITIMER, ITIMER_REAL as u64, unmapped, 0), Errno::Efault as u32);
    assert_eq!(e.err(SYS_SETITIMER, ITIMER_REAL as u64, unmapped, 0), Errno::Efault as u32);
    assert_eq!(e.err(SYS_SETITIMER, ITIMER_REAL as u64, valid, unmapped), Errno::Efault as u32);
}

#[test]
fn p67_setitimer_null_value_preserves_and_reads_ovalue() {
    let e = TestEnv::new(6707, 501);
    let iv = e.write_itimer(0x100, 0, 500, 2, 0);
    let old = e.write_bytes(0x140, &[0u8; DARWIN_ITIMERVAL_SIZE]);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_REAL as u64, iv, 0), 0);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_REAL as u64, 0, old), 0);
    assert_eq!(e.read_itimer(0x140), [0, 500, 2, 0]);
}

#[test]
fn p67_getpgrp_and_getpgid_self_match() {
    let e = TestEnv::new(6708, 501);
    let pg = e.ok(SYS_GETPGRP, 0, 0, 0);
    assert_eq!(pg, e.ok(SYS_GETPGID, 0, 0, 0));
    assert_eq!(pg, e.ok(SYS_GETPGID, e.proc.pid as u64, 0, 0));
}

#[test]
fn p67_getpgid_and_getsid_negative_einval_unknown_esrch() {
    let e = TestEnv::new(6709, 501);
    assert_eq!(e.err(SYS_GETPGID, (-1i32) as i64 as u64, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_GETSID, (-1i32) as i64 as u64, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_GETPGID, 999_999, 0, 0), Errno::Esrch as u32);
    assert_eq!(e.err(SYS_GETSID, 999_999, 0, 0), Errno::Esrch as u32);
}

#[test]
fn p67_setpgid_negative_einval_and_unknown_esrch() {
    let e = TestEnv::new(6710, 501);
    assert_eq!(e.err(SYS_SETPGID, (-1i32) as i64 as u64, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETPGID, 0, (-1i32) as i64 as u64, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_SETPGID, 999_998, 999_998, 0), Errno::Esrch as u32);
}

#[test]
fn p67_setsid_creates_session_and_rejects_second_call_eperm() {
    let e = TestEnv::new(6711, 501);
    assert_eq!(e.ok(SYS_SETSID, 0, 0, 0), e.proc.pid as i64);
    assert_eq!(e.ok(SYS_GETSID, 0, 0, 0), e.proc.pid as i64);
    assert_eq!(e.ok(SYS_GETPGRP, 0, 0, 0), e.proc.pid as i64);
    assert_eq!(e.err(SYS_SETSID, 0, 0, 0), Errno::Eperm as u32);
}

#[test]
fn p67_session_leader_cannot_change_own_pgid_eperm() {
    let e = TestEnv::new(6712, 501);
    assert_eq!(e.ok(SYS_SETSID, 0, 0, 0), e.proc.pid as i64);
    assert_eq!(e.ok(SYS_SETPGID, 0, e.proc.pid as u64, 0), 0);
    assert_eq!(e.err(SYS_SETPGID, 0, 1, 0), Errno::Eperm as u32);
}

#[test]
fn p67_cross_process_setpgid_and_getsid() {
    let e = TestEnv::new(6713, 0);
    let child = BsdProcess::spawn_new_with_ppid(6799, e.proc.pid, 0, Arc::clone(&e.vfs), false);
    assert_eq!(e.ok(SYS_SETPGID, child.pid as u64, e.proc.pid as u64, 0), 0);
    assert_eq!(e.ok(SYS_GETPGID, child.pid as u64, 0, 0), e.proc.pid as i64);
    assert_eq!(e.ok(SYS_GETSID, child.pid as u64, 0, 0), child.pid as i64);
    child.sid.store(e.proc.pid, core::sync::atomic::Ordering::Release);
    assert_eq!(e.ok(SYS_GETSID, child.pid as u64, 0, 0), e.ok(SYS_GETSID, 0, 0, 0));
}

#[test]
fn p67_getgroups_rejects_negative_and_null_nonzero() {
    let e = TestEnv::new(6714, 501);
    assert_eq!(e.err(SYS_GETGROUPS, (-1i32) as i64 as u64, 0, 0), Errno::Einval as u32);
    assert_eq!(e.err(SYS_GETGROUPS, 4, 0, 0), Errno::Efault as u32);
}

#[test]
fn p67_setgroups_unprivileged_eperm_and_root_negative_einval() {
    let user = TestEnv::new(6715, 501);
    assert_eq!(user.err(SYS_SETGROUPS, 0, 0, 0), Errno::Eperm as u32);
    assert_eq!(user.err(SYS_SETGROUPS, (-1i32) as i64 as u64, 0, 0), Errno::Eperm as u32);

    let root = TestEnv::new(6716, 0);
    assert_eq!(root.err(SYS_SETGROUPS, (-1i32) as i64 as u64, 0, 0), Errno::Einval as u32);
}

#[test]
fn p67_setgroups_roundtrip_taints_issetugid() {
    let root = TestEnv::new(6717, 0);
    assert_eq!(root.ok(SYS_ISSETUGID, 0, 0, 0), 0);
    let grps: [u32; 3] = [0, 20, 80];
    let mut raw = Vec::with_capacity(12);
    for g in grps {
        raw.extend_from_slice(&g.to_le_bytes());
    }
    let in_va = root.write_bytes(0x200, &raw);
    assert_eq!(root.ok(SYS_SETGROUPS, 3, in_va, 0), 0);
    assert_eq!(root.ok(SYS_ISSETUGID, 0, 0, 0), 1);
    let out_va = root.write_bytes(0x240, &[0u8; 16]);
    assert_eq!(root.ok(SYS_GETGROUPS, 4, out_va, 0), 3);
    let got = root.read_bytes(0x240, 12);
    assert_eq!(u32::from_le_bytes(got[8..12].try_into().unwrap()), 80);
}

#[test]
fn p67_setitimer_ignores_darwin_suseconds_t_stack_padding() {
    let e = TestEnv::new(6718, 0);
    let mut buf = [0xDEu8; DARWIN_ITIMERVAL_SIZE];
    buf[0..8].copy_from_slice(&0i64.to_le_bytes());
    buf[8..12].copy_from_slice(&0i32.to_le_bytes());
    buf[16..24].copy_from_slice(&120i64.to_le_bytes());
    buf[24..28].copy_from_slice(&0i32.to_le_bytes());
    let va = e.write_bytes(0x300, &buf);
    assert_eq!(e.ok(SYS_SETITIMER, ITIMER_REAL as u64, va, 0), 0);
    let out = e.write_bytes(0x340, &[0xFFu8; DARWIN_ITIMERVAL_SIZE]);
    assert_eq!(e.ok(SYS_GETITIMER, ITIMER_REAL as u64, out, 0), 0);
    assert_eq!(e.read_itimer(0x340), [0, 0, 120, 0]);
}
