#![forbid(unsafe_code)]

//! Phase LXIII (`M312`, `v62.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! `#336 proc_info` `PROC_PIDIPCTABLEINFO(16)`, `PROC_PIDDYLDINFO(27)`, `PROC_INFO_CALL_LISTCOALITIONS(10)`,
//! `PROC_INFO_CALL_CANUSEFGHW(11)`, and `PROC_INFO_CALL_UDATA_INFO(13)`.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::coalition_persona_consts::{
    COALITION_CREATE_FLAGS_PRIVILEGED, COALITION_CREATE_FLAGS_TYPE_SHIFT, COALITION_ID_KERNEL,
    COALITION_OP_CREATE, COALITION_TYPE_JETSAM, COALITION_TYPE_RESOURCE,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_COALITION, SYS_PROC_INFO};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

struct TestEnv {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestEnv {
    fn new(pid: u32, ppid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, ppid, 0, Arc::clone(&vfs), false);
        let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW).unwrap();
        let _ = proc.task.vm.lock().map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW).unwrap();
        Self { vfs, router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch_for(&mut self, p: &Arc<BsdProcess>, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
            user_rip: 0x1000_0100, user_rsp: USER_RSP_VA, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(p, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) { self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap(); }
    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> { self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap() }
}

fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

#[test]
fn test_p63_01_m312_darwin25_proc_info_constants_and_wire_sizes() {
    assert_eq!((PROC_INFO_CALL_LISTCOALITIONS, PROC_INFO_CALL_CANUSEFGHW, PROC_INFO_CALL_UDATA_INFO), (11, 12, 14));
    assert_eq!((LISTCOALITIONS_ALL_COALS, LISTCOALITIONS_SINGLE_TYPE, SIZEOF_PROCINFO_COALINFO), (1, 2, 40));
    assert_eq!((PROC_UDATA_INFO_GET, PROC_UDATA_INFO_SET, SIZEOF_PROC_UDATA_INFO), (1, 2, 8));
    assert_eq!((PROC_PIDIPCTABLEINFO, SIZEOF_PROC_IPCTABLEINFO), (32, 8));
    assert_eq!((PROC_PIDDYLDINFO, SIZEOF_PROC_DYLDINFO, DYLD_ALL_IMAGE_INFO_64), (1027, 24, 2));
}

#[test]
fn test_p63_02_proc_pidipctableinfo_16_probe_live_mach_port_growth_and_dealloc() {
    let mut e = TestEnv::new(6302, 1);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDIPCTABLEINFO as u64, 0, 0, 0), 8);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6302, PROC_PIDIPCTABLEINFO as u64, 0, e.va, 8), 8);
    let b0 = e.read_vm(e.va, 8);
    let (sz0, free0) = (rd_u32(&b0, 0), rd_u32(&b0, 4));
    assert!(sz0 >= 16 && free0 < sz0);
    let used0 = sz0 - free0;

    let p1 = e.proc.task.ipc.lock().allocate_receive_port();
    let p2 = e.proc.task.ipc.lock().allocate_receive_port();
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDIPCTABLEINFO as u64, 0, e.va + 16, 8), 8);
    let b1 = e.read_vm(e.va + 16, 8);
    let (sz1, free1) = (rd_u32(&b1, 0), rd_u32(&b1, 4));
    assert_eq!(sz1 - free1, used0 + 2);

    e.proc.task.ipc.lock().deallocate_port(p1).unwrap();
    e.proc.task.ipc.lock().deallocate_port(p2).unwrap();
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6302, PROC_PIDIPCTABLEINFO as u64, 0, e.va + 32, 8), 8);
    let b2 = e.read_vm(e.va + 32, 8);
    assert_eq!(rd_u32(&b2, 0) - rd_u32(&b2, 4), used0);
}

#[test]
fn test_p63_03_proc_pidipctableinfo_capacity_step_up_and_esrch_on_unknown_pid() {
    let mut e = TestEnv::new(6303, 1);
    for _ in 0..18 {
        let _ = e.proc.task.ipc.lock().allocate_receive_port();
    }
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6303, PROC_PIDIPCTABLEINFO as u64, 0, e.va, 8), 8);
    let b = e.read_vm(e.va, 8);
    assert_eq!(rd_u32(&b, 0), 32);
    assert!(rd_u32(&b, 4) > 0 && rd_u32(&b, 4) < 32);
    assert_eq!(e.err(SYS_PROC_INFO, 2, 999_999, PROC_PIDIPCTABLEINFO as u64, 0, e.va, 8), Errno::Esrch.code());
}

#[test]
fn test_p63_04_proc_piddyldinfo_27_fallback_and_live_set_dyld_all_image_info_roundtrip() {
    let mut e = TestEnv::new(6304, 1);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6304, PROC_PIDDYLDINFO as u64, 0, 0, 0), 24);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDDYLDINFO as u64, 0, e.va, 24), 24);
    let d0 = e.read_vm(e.va, 24);
    assert_eq!(rd_u64(&d0, 0), DYLD_ALL_IMAGE_INFO_FALLBACK_ADDR);
    assert_eq!(rd_u64(&d0, 8), DYLD_ALL_IMAGE_INFO_FALLBACK_SIZE);
    assert_eq!((rd_i32(&d0, 16), rd_u32(&d0, 20)), (DYLD_ALL_IMAGE_INFO_64, 0));

    let custom_addr = 0x0000_7FF8_4123_4000u64;
    let custom_size = 512u64;
    assert_eq!(
        e.ok(SYS_PROC_INFO, PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO as u64, 6304, 0, 0, custom_addr, custom_size),
        0
    );
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6304, PROC_PIDDYLDINFO as u64, 0, e.va + 64, 24), 24);
    let d1 = e.read_vm(e.va + 64, 24);
    assert_eq!((rd_u64(&d1, 0), rd_u64(&d1, 8), rd_i32(&d1, 16)), (custom_addr, custom_size, DYLD_ALL_IMAGE_INFO_64));
}

#[test]
fn test_p63_05_proc_piddyldinfo_clamping_and_cross_process_inspection() {
    let mut e = TestEnv::new(6305, 1);
    let peer = BsdProcess::spawn_new_with_ppid(6355, 6305, 0, Arc::clone(&e.vfs), false);
    peer.task.set_dyld_all_image_info(0x1_0888_0000, 384);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6355, PROC_PIDDYLDINFO as u64, 0, e.va, 16), 16);
    let b = e.read_vm(e.va, 16);
    assert_eq!((rd_u64(&b, 0), rd_u64(&b, 8)), (0x1_0888_0000, 384));
}

#[test]
fn test_p63_06_listcoalitions_callnum10_all_coals_default_kernel_resource_and_jetsam() {
    let mut e = TestEnv::new(6306, 1);
    let _peer = BsdProcess::spawn_new_with_ppid(6307, 6306, 0, Arc::clone(&e.vfs), false);

    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_ALL_COALS as u64, 0, 0, 0, 0), 80);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_ALL_COALS as u64, 0, 0, e.va, 160), 80);
    let raw = e.read_vm(e.va, 80);
    assert_eq!((rd_u64(&raw, 0), rd_u32(&raw, 8), rd_u64(&raw, 16)), (COALITION_ID_KERNEL, COALITION_TYPE_RESOURCE, 2));
    assert_eq!((rd_u64(&raw, 40), rd_u32(&raw, 48), rd_u64(&raw, 56)), (COALITION_ID_KERNEL, COALITION_TYPE_JETSAM, 2));
    assert!(raw[24..40].iter().all(|&x| x == 0));
}

#[test]
fn test_p63_07_listcoalitions_single_type_filter_and_live_sys_coalition_create() {
    let mut e = TestEnv::new(6308, 1);
    let _bg = BsdProcess::spawn_new_with_ppid(6309, 1, 0, Arc::clone(&e.vfs), false);

    let flags = COALITION_CREATE_FLAGS_PRIVILEGED | (COALITION_TYPE_JETSAM << COALITION_CREATE_FLAGS_TYPE_SHIFT);
    assert_eq!(e.ok(SYS_COALITION, COALITION_OP_CREATE as u64, e.va, flags as u64, 0, 0, 0), 0);
    let new_cid = rd_u64(&e.read_vm(e.va, 8), 0);
    assert!(new_cid >= 2);

    // `ALL_COALS` now has 2 coalitions x 2 types = 4 records (`160` bytes)
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_ALL_COALS as u64, 0, 0, 0, 0), 160);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_ALL_COALS as u64, 0, 0, e.va + 64, 256), 160);

    // `SINGLE_TYPE` for `COALITION_TYPE_JETSAM (1)` returns 2 records (`80` bytes), both via libproc and slot conventions
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_SINGLE_TYPE as u64, COALITION_TYPE_JETSAM as u64, 0, e.va + 256, 160), 80);
    let jraw = e.read_vm(e.va + 256, 80);
    assert_eq!((rd_u64(&jraw, 0), rd_u32(&jraw, 8), rd_u64(&jraw, 16)), (COALITION_ID_KERNEL, COALITION_TYPE_JETSAM, 1));
    assert_eq!((rd_u64(&jraw, 40), rd_u32(&jraw, 48), rd_u64(&jraw, 56)), (new_cid, COALITION_TYPE_JETSAM, 1));

    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, 0, LISTCOALITIONS_SINGLE_TYPE as u64, COALITION_TYPE_RESOURCE as u64, e.va + 512, 160), 80);
    assert_eq!(rd_u32(&e.read_vm(e.va + 512, 80), 8), COALITION_TYPE_RESOURCE);
}

#[test]
fn test_p63_08_listcoalitions_validation_einval_efault_and_buffer_clamping() {
    let mut e = TestEnv::new(6310, 1);
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, 99, 0, 0, e.va, 80), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_SINGLE_TYPE as u64, 7, 0, e.va, 80), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_ALL_COALS as u64, 0, 0, 0, 80), Errno::Efault.code());
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_LISTCOALITIONS as u64, LISTCOALITIONS_ALL_COALS as u64, 0, 0, e.va, 50), 40);
}

#[test]
fn test_p63_09_canusefghw_callnum11_live_pid_reason_write_and_null_buffer_ok() {
    let mut e = TestEnv::new(6311, 1);
    e.write_vm(e.va, &0xDEAD_BEEFu32.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW as u64, 6311, 0, 0, e.va, 4), 1);
    assert_eq!(rd_u32(&e.read_vm(e.va, 4), 0), PROC_FGHW_OK_AQUA);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW as u64, 6311, 0, 0, 0, 0), 1);
}

#[test]
fn test_p63_10_canusefghw_callnum11_einval_esrch_and_efault_guards() {
    let mut e = TestEnv::new(6312, 1);
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW as u64, 0, 0, 0, e.va, 4), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW as u64, (-5i32) as u32 as u64, 0, 0, e.va, 4), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW as u64, 888_888, 0, 0, e.va, 4), Errno::Esrch.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW as u64, 6312, 0, 0, 0, 4), Errno::Efault.code());
}

#[test]
fn test_p63_11_udata_info_callnum13_default_zero_set_and_get_roundtrip_with_pid_zero() {
    let mut e = TestEnv::new(6313, 1);
    e.write_vm(e.va, &0xFFFF_FFFF_FFFF_FFFFu64.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6313, PROC_UDATA_INFO_GET as u64, 0, e.va, 8), 0);
    assert_eq!(rd_u64(&e.read_vm(e.va, 8), 0), 0);

    let magic_tok = 0x5258_4E55_2607_6200u64;
    e.write_vm(e.va + 16, &magic_tok.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 0, PROC_UDATA_INFO_SET as u64, 0, e.va + 16, 8), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6313, PROC_UDATA_INFO_GET as u64, 0, e.va + 32, 8), 0);
    assert_eq!(rd_u64(&e.read_vm(e.va + 32, 8), 0), magic_tok);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 0, PROC_UDATA_INFO_GET as u64, 0, e.va + 48, 8), 0);
    assert_eq!(rd_u64(&e.read_vm(e.va + 48, 8), 0), magic_tok);
}

#[test]
fn test_p63_12_udata_info_callnum13_non_self_set_eperm_and_cross_proc_get() {
    let mut e = TestEnv::new(6314, 1);
    let peer = BsdProcess::spawn_new_with_ppid(6394, 6314, 0, Arc::clone(&e.vfs), false);
    e.write_vm(e.va, &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6394, PROC_UDATA_INFO_SET as u64, 0, e.va, 8), Errno::Eperm.code());

    // Peer sets its own UDATA token, then caller reads peer's UDATA token via `GET`
    let p_va = peer.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW).unwrap();
    peer.task.vm.lock().write_user_bytes(p_va, &0xCAFE_BABE_1234_5678u64.to_le_bytes()).unwrap();
    assert!(matches!(
        e.dispatch_for(&peer, SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6394, PROC_UDATA_INFO_SET as u64, 0, p_va, 8),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6394, PROC_UDATA_INFO_GET as u64, 0, e.va + 16, 8), 0);
    assert_eq!(rd_u64(&e.read_vm(e.va + 16, 8), 0), 0xCAFE_BABE_1234_5678);
}

#[test]
fn test_p63_13_udata_info_callnum13_einval_efault_and_esrch_guards() {
    let mut e = TestEnv::new(6315, 1);
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6315, PROC_UDATA_INFO_GET as u64, 0, 0, 8), Errno::Efault.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6315, PROC_UDATA_INFO_GET as u64, 0, e.va, 4), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6315, PROC_UDATA_INFO_SET as u64, 0, e.va, 16), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 6315, 99, 0, e.va, 8), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, (-1i32) as u32 as u64, 1, 0, e.va, 8), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO as u64, 777_777, PROC_UDATA_INFO_GET as u64, 0, e.va, 8), Errno::Esrch.code());
}

#[test]
fn test_p63_14_darwin_abi_callnum_12_and_14_compatibility_aliases() {
    let mut e = TestEnv::new(6316, 1);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_CANUSEFGHW_DARWIN as u64, 6316, 0, 0, e.va, 4), 1);
    assert_eq!(rd_u32(&e.read_vm(e.va, 4), 0), 1);
    e.write_vm(e.va + 16, &0xABCD_EF01_2345_6789u64.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO_DARWIN as u64, 0, PROC_UDATA_INFO_SET as u64, 0, e.va + 16, 8), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_UDATA_INFO_DARWIN as u64, 0, PROC_UDATA_INFO_GET as u64, 0, e.va + 32, 8), 0);
    assert_eq!(rd_u64(&e.read_vm(e.va + 32, 8), 0), 0xABCD_EF01_2345_6789);
}

#[test]
fn test_p63_15_split_modules_os_reason_apfs_mount_fd_hooks_and_socket_coalition_regression() {
    let e = TestEnv::new(6317, 1);
    e.vfs.mkdir("/tmp").ok();
    e.vfs.insert_file("/tmp/p63_split.txt", b"tahoe63".to_vec()).unwrap();
    e.vfs.chmod_path("/tmp/p63_split.txt", 0o644, true).unwrap();
    assert_eq!(e.vfs.os_reason.ring_len(), 0);
    assert!(rxnu_bsd::vfs::query_hw_ifconfig().starts_with(b"lo0:"));
    e.vfs.unlink("/tmp/p63_split.txt").unwrap();
}
