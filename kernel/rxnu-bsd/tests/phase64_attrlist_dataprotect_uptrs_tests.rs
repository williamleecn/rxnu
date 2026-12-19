#![forbid(unsafe_code)]

//! Phase LXIV (`M317`, `v63.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! Extended `getattrlist` / `setattrlist` (`ATTR_CMN_USERACCESS`, `ATTR_CMN_ADDEDTIME`,
//! `ATTR_CMN_DATA_PROTECT_FLAGS`, `ATTR_VOL_SPACEUSED`) & `#336 proc_info`
//! `PROC_PIDARCHINFO(19)` / `PROC_PIDPLATFORMINFO(30)` / `PROC_PIDLISTUPTRS(26)`.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_apfs::{APFS_VOL_ROLE_NONE, NativeApfsVolume};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    EV_ADD, EV_CLEAR, EV_DELETE, EV_ONESHOT, EV_UDATA_SPECIFIC, EVFILT_READ, EVFILT_TIMER,
    EVFILT_USER, Kevent64Wire, KeventQosWire, KeventWire, NOTE_TRIGGER,
};
use rxnu_bsd::mount_privexec::ApfsMountArgsWire;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist_consts::*;
use rxnu_bsd::vfs::{
    F_GETPROTECTIONCLASS, F_SETPROTECTIONCLASS, O_CREAT, O_RDONLY, O_RDWR, PROTECTION_CLASS_A,
    PROTECTION_CLASS_B, PROTECTION_CLASS_CX, PROTECTION_CLASS_D, PROTECTION_CLASS_DEFAULT,
    PROTECTION_CLASS_F, RamFs, provision_dynamic_ramdisk_in_vfs,
};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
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
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = Self::alloc_proc_vm(&proc);
        Self { vfs, router, proc, va, stats: SyscallStats::default() }
    }

    fn alloc_proc_vm(p: &Arc<BsdProcess>) -> u64 {
        let mut vm = p.task.vm.lock();
        let va = vm.map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW).unwrap();
        let _ = vm.map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW).unwrap();
        va
    }

    fn dispatch_as(&mut self, p: &Arc<BsdProcess>, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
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
        self.ok_as(&p, num, a0, a1, a2, a3, a4, a5)
    }

    fn ok_as(&mut self, p: &Arc<BsdProcess>, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self.dispatch_as(p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_as(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) { self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap(); }
    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> { self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap() }
}

fn encode_attrlist(cmn: u32, vol: u32, dir: u32, file: u32, fork: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    for (i, w) in [cmn, vol, dir, file, fork].into_iter().enumerate() {
        b[4 + i * 4..8 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    b
}

fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_i64(b: &[u8], o: usize) -> i64 { i64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

#[test]
fn test_p64_01_m317_darwin25_attrlist_and_proc_info_constants() {
    assert_eq!((ATTR_CMN_USERACCESS, ATTR_CMN_ADDEDTIME, ATTR_CMN_DATA_PROTECT_FLAGS), (0x0020_0000, 0x1000_0000, 0x4000_0000));
    assert_eq!((ATTR_VOL_SPACEUSED, ATTR_VOL_INFO), (0x0080_0000, 0x8000_0000));
    assert_eq!((PROC_PIDARCHINFO, SIZEOF_PROC_ARCHINFO, CPU_TYPE_X86_64_DARWIN, CPU_SUBTYPE_X86_64_ALL_DARWIN), (19, 8, 0x0100_0007, 3));
    assert_eq!((PROC_PIDLISTUPTRS, SIZEOF_PROC_UPTR, PROC_PIDPLATFORMINFO, SIZEOF_PROC_PLATFORMINFO, DARWIN_PLATFORM_MACOS), (26, 8, 30, 4, 1));
}

#[test]
fn test_p64_02_getattrlist_default_data_protect_flags_is_class_d_4() {
    let mut e = TestEnv::new(6402, 0);
    e.vfs.mkdir("/dp_dir").unwrap();
    e.vfs.insert_file_with_mode("/dp_dir/def.txt", 0o100644, b"tahoe".to_vec()).unwrap();
    e.write_vm(e.va, b"/dp_dir/def.txt\0");
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_DATA_PROTECT_FLAGS, 0, 0, 0, 0));
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va, e.va + 64, e.va + 256, 64, 0, 0), 0);
    let out = e.read_vm(e.va + 256, 28);
    assert_eq!((rd_u32(&out, 0), rd_u32(&out, 24)), (28, PROTECTION_CLASS_D as u32));
}

#[test]
fn test_p64_03_fcntl_f_setprotectionclass_roundtrips_through_getattrlist_fgetattrlist_and_at() {
    let mut e = TestEnv::new(6403, 0);
    e.vfs.mkdir("/p64_dp").unwrap();
    e.vfs.insert_file_with_mode("/p64_dp/secret.db", 0o100600, b"keychain".to_vec()).unwrap();
    e.write_vm(e.va, b"/p64_dp/secret.db\0");
    e.write_vm(e.va + 32, b"secret.db\0");
    let fd = e.ok(SYS_OPEN, e.va, O_RDWR as u64, 0, 0, 0, 0) as u64;
    let dir_fd = e.proc.fds.lock().open("/p64_dp", O_RDONLY).unwrap() as u64;
    assert_eq!(e.ok(SYS_FCNTL, fd, F_SETPROTECTIONCLASS as u64, PROTECTION_CLASS_A as u64, 0, 0, 0), 0);
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_DATA_PROTECT_FLAGS, 0, 0, 0, 0));
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va, e.va + 64, e.va + 256, 16, 0, 0), 0);
    assert_eq!(rd_u32(&e.read_vm(e.va + 256, 8), 4), PROTECTION_CLASS_A as u32);
    assert_eq!(e.ok(SYS_FCNTL, fd, F_SETPROTECTIONCLASS as u64, PROTECTION_CLASS_F as u64, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_FGETATTRLIST, fd, e.va + 64, e.va + 280, 16, 0, 0), 0);
    assert_eq!(rd_u32(&e.read_vm(e.va + 280, 8), 4), PROTECTION_CLASS_F as u32);
    assert_eq!(e.ok(SYS_GETATTRLISTAT, dir_fd, e.va + 32, e.va + 64, e.va + 304, 16, 0), 0);
    assert_eq!(rd_u32(&e.read_vm(e.va + 304, 8), 4), PROTECTION_CLASS_F as u32);
}

#[test]
fn test_p64_04_setattrlist_fsetattrlist_setattrlistat_data_protect_flags_and_validation() {
    let mut e = TestEnv::new(6404, 0);
    e.vfs.mkdir("/p64_set").unwrap();
    e.vfs.insert_file_with_mode("/p64_set/item.bin", 0o100644, b"payload".to_vec()).unwrap();
    e.write_vm(e.va, b"/p64_set/item.bin\0");
    e.write_vm(e.va + 32, b"item.bin\0");
    let fd = e.ok(SYS_OPEN, e.va, O_RDWR as u64, 0, 0, 0, 0) as u64;
    let dir_fd = e.proc.fds.lock().open("/p64_set", O_RDONLY).unwrap() as u64;
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_DATA_PROTECT_FLAGS, 0, 0, 0, 0));
    e.write_vm(e.va + 128, &(PROTECTION_CLASS_B as u32).to_le_bytes());
    assert_eq!(e.ok(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 4, 0, 0), 0);
    assert_eq!(e.ok(SYS_FCNTL, fd, F_GETPROTECTIONCLASS as u64, 0, 0, 0, 0), PROTECTION_CLASS_B as i64);
    e.write_vm(e.va + 128, &(PROTECTION_CLASS_DEFAULT as u32).to_le_bytes());
    assert_eq!(e.ok(SYS_FSETATTRLIST, fd, e.va + 64, e.va + 128, 4, 0, 0), 0);
    assert_eq!(e.ok(SYS_FCNTL, fd, F_GETPROTECTIONCLASS as u64, 0, 0, 0, 0), PROTECTION_CLASS_D as i64);
    e.write_vm(e.va + 128, &(PROTECTION_CLASS_CX as u32).to_le_bytes());
    assert_eq!(e.ok(SYS_SETATTRLISTAT, dir_fd, e.va + 32, e.va + 64, e.va + 128, 4, 0), 0);
    assert_eq!(e.ok(SYS_FCNTL, fd, F_GETPROTECTIONCLASS as u64, 0, 0, 0, 0), PROTECTION_CLASS_CX as i64);
    e.write_vm(e.va + 128, &8u32.to_le_bytes());
    assert_eq!(e.err(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 4, 0, 0), Errno::Einval.code());
    e.write_vm(e.va + 128, &(-1i32).to_le_bytes());
    assert_eq!(e.err(SYS_FSETATTRLIST, fd, e.va + 64, e.va + 128, 4, 0, 0), Errno::Einval.code());
    assert_eq!(e.err(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 2, 0, 0), Errno::Einval.code());
    assert_eq!(e.ok(SYS_FCNTL, fd, F_GETPROTECTIONCLASS as u64, 0, 0, 0, 0), PROTECTION_CLASS_CX as i64);
}

#[test]
fn test_p64_05_getattrlist_useraccess_owner_group_other_and_root_exec_semantics() {
    let mut e = TestEnv::new(6405, 0);
    e.vfs.mkdir("/p64_ua").unwrap();
    e.vfs.insert_file_with_mode("/p64_ua/doc.txt", 0o100640, b"doc".to_vec()).unwrap();
    e.vfs.insert_file_with_mode("/p64_ua/tool.sh", 0o100751, b"#!/bin/sh".to_vec()).unwrap();
    for p in ["/p64_ua/doc.txt", "/p64_ua/tool.sh", "/p64_ua"] {
        e.vfs.set_path_owner(p, Some(501), Some(20), false).unwrap();
    }
    e.vfs.set_dir_mode_override("/p64_ua", 0o750, false).unwrap();
    let owner_p = BsdProcess::spawn_new(6451, 501, Arc::clone(&e.vfs), false);
    let group_p = BsdProcess::spawn_new(6452, 502, Arc::clone(&e.vfs), false);
    let other_p = BsdProcess::spawn_new(6453, 503, Arc::clone(&e.vfs), false);
    other_p.egid.store(99, Ordering::Release);
    let query_ua = |env: &mut TestEnv, p: &Arc<BsdProcess>, path: &[u8]| -> u32 {
        let va = TestEnv::alloc_proc_vm(p);
        p.task.vm.lock().write_user_bytes(va, path).unwrap();
        p.task.vm.lock().write_user_bytes(va + 64, &encode_attrlist(ATTR_CMN_USERACCESS, 0, 0, 0, 0)).unwrap();
        assert_eq!(env.ok_as(p, SYS_GETATTRLIST, va, va + 64, va + 128, 16, 0, 0), 0);
        rd_u32(&p.task.vm.lock().read_user_bytes(va + 128, 8).unwrap(), 4)
    };
    let root_p = Arc::clone(&e.proc);
    assert_eq!((query_ua(&mut e, &root_p, b"/p64_ua/doc.txt\0"), query_ua(&mut e, &root_p, b"/p64_ua/tool.sh\0"), query_ua(&mut e, &root_p, b"/p64_ua\0")), (6, 7, 7));
    assert_eq!((query_ua(&mut e, &owner_p, b"/p64_ua/doc.txt\0"), query_ua(&mut e, &group_p, b"/p64_ua/doc.txt\0"), query_ua(&mut e, &other_p, b"/p64_ua/doc.txt\0")), (6, 4, 0));
    assert_eq!((query_ua(&mut e, &other_p, b"/p64_ua/tool.sh\0"), query_ua(&mut e, &group_p, b"/p64_ua\0"), query_ua(&mut e, &other_p, b"/p64_ua\0")), (1, 5, 0));
}

#[test]
fn test_p64_06_getattrlistbulk_packs_useraccess_addedtime_and_data_protect_in_bit_order() {
    let mut e = TestEnv::new(6406, 501);
    e.vfs.mkdir("/p64_bulk").unwrap();
    e.vfs.insert_file_with_mode("/p64_bulk/a.txt", 0o100640, b"aaa".to_vec()).unwrap();
    e.vfs.insert_file_with_mode("/p64_bulk/b.exe", 0o100755, b"bbb".to_vec()).unwrap();
    e.vfs.set_path_owner("/p64_bulk/a.txt", Some(501), Some(20), false).unwrap();
    e.vfs.set_path_owner("/p64_bulk/b.exe", Some(0), Some(0), false).unwrap();
    e.vfs.dataprotect_attrtag.set_protection_class_for_canon("/p64_bulk/a.txt", PROTECTION_CLASS_A).unwrap();
    let dir_fd = e.proc.fds.lock().open("/p64_bulk", O_RDONLY).unwrap() as u64;
    let cmn = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_USERACCESS | ATTR_CMN_FILEID | ATTR_CMN_ADDEDTIME | ATTR_CMN_DATA_PROTECT_FLAGS;
    e.write_vm(e.va, &encode_attrlist(cmn, 0, 0, 0, 0));
    assert_eq!(e.ok(SYS_GETATTRLISTBULK, dir_fd, e.va, e.va + 256, 1024, 0, 0), 2);
    let raw = e.read_vm(e.va + 256, 256);
    let r0_len = rd_u32(&raw, 0) as usize;
    assert_eq!((r0_len & 7, rd_u32(&raw, 4), rd_u32(&raw, 32), rd_u32(&raw, 60)), (0, cmn, 6, PROTECTION_CLASS_A as u32));
    assert!(rd_i64(&raw, 44) > 0);
    assert_eq!((rd_u32(&raw[r0_len..], 32), rd_u32(&raw[r0_len..], 60)), (5, PROTECTION_CLASS_D as u32));
}

#[test]
fn test_p64_07_getattrlist_addedtime_birthtime_preserved_across_modtime_and_crtime_setattr() {
    let mut e = TestEnv::new(6407, 0);
    e.vfs.insert_file_with_mode("/birthtime.dat", 0o100644, b"x".to_vec()).unwrap();
    e.write_vm(e.va, b"/birthtime.dat\0");
    e.write_vm(e.va + 32, &encode_attrlist(ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_ADDEDTIME, 0, 0, 0, 0));
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va, e.va + 32, e.va + 256, 64, 0, 0), 0);
    let b0 = e.read_vm(e.va + 256, 52);
    let orig_added_sec = rd_i64(&b0, 36);
    assert!(orig_added_sec > 1_700_000_000 && rd_i64(&b0, 4) == orig_added_sec);
    let mut ts = [0u8; 16];
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_MODTIME, 0, 0, 0, 0));
    ts[0..8].copy_from_slice(&1_899_000_000i64.to_le_bytes());
    ts[8..16].copy_from_slice(&123_456_789i64.to_le_bytes());
    e.write_vm(e.va + 128, &ts);
    assert_eq!(e.ok(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 16, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va, e.va + 32, e.va + 256, 64, 0, 0), 0);
    let b1 = e.read_vm(e.va + 256, 52);
    assert_eq!((rd_i64(&b1, 20), rd_i64(&b1, 28), rd_i64(&b1, 36)), (1_899_000_000, 123_456_789, orig_added_sec));
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_CRTIME, 0, 0, 0, 0));
    ts[0..8].copy_from_slice(&1_711_222_333i64.to_le_bytes());
    ts[8..16].copy_from_slice(&987_654_321i64.to_le_bytes());
    e.write_vm(e.va + 128, &ts);
    assert_eq!(e.ok(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 16, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va, e.va + 32, e.va + 256, 64, 0, 0), 0);
    let b2 = e.read_vm(e.va + 256, 52);
    assert_eq!((rd_i64(&b2, 36), rd_i64(&b2, 44)), (1_711_222_333, 987_654_321));
}

#[test]
fn test_p64_08_getattrlist_vol_spaceused_bit_order_and_statfs64_consistency() {
    let mut e = TestEnv::new(6408, 0);
    e.write_vm(e.va, b"/\0");
    assert_eq!(e.ok(SYS_STATFS64, e.va, e.va + 512, 0, 0, 0, 0), 0);
    let stfs = e.read_vm(e.va + 512, 64);
    let (f_bsize, f_blocks, f_bfree) = (rd_u32(&stfs, 0) as u64, rd_u64(&stfs, 8), rd_u64(&stfs, 16));
    let vol_mask = ATTR_VOL_INFO | ATTR_VOL_SIZE | ATTR_VOL_SPACEFREE | ATTR_VOL_SPACEAVAIL | ATTR_VOL_SPACEUSED | ATTR_VOL_MINALLOCATION;
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_RETURNED_ATTRS, vol_mask, 0, 0, 0));
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va, e.va + 64, e.va + 256, 128, 0, 0), 0);
    let out = e.read_vm(e.va + 256, 72);
    assert_eq!((rd_u32(&out, 8), rd_u64(&out, 48), rd_u64(&out, 56)), (vol_mask, (f_blocks - f_bfree) * f_bsize, f_bsize));
}

#[test]
fn test_p64_09_getattrlist_vol_spaceused_live_cow_growth_on_mounted_apfs() {
    let mut e = TestEnv::new(6409, 0);
    e.vfs.mkdir("/mnt_p64").unwrap();
    let (_, _, disk) = provision_dynamic_ramdisk_in_vfs(&e.vfs, 32_768, 512).unwrap();
    let (blk, _) = disk.backing_block_device_and_start_lba().unwrap();
    NativeApfsVolume::format_on_device(blk, 0, 4096, "P64Vol", APFS_VOL_ROLE_NONE, true).unwrap().flush().unwrap();
    e.write_vm(e.va, b"apfs\0");
    e.write_vm(e.va + 32, b"/mnt_p64\0");
    e.write_vm(e.va + 64, b"/dev/rdisk5\0");
    e.write_vm(e.va + 128, &ApfsMountArgsWire::new_filesystem(e.va + 64, 0).encode());
    assert_eq!(e.ok(SYS_MOUNT, e.va, e.va + 32, 0, e.va + 128, 0, 0), 0);
    e.write_vm(e.va + 512, &encode_attrlist(0, ATTR_VOL_SPACEUSED, 0, 0, 0));
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va + 32, e.va + 512, e.va + 600, 32, 0, 0), 0);
    let used0 = rd_u64(&e.read_vm(e.va + 600, 12), 4);
    e.write_vm(e.va + 700, b"/mnt_p64/grow.bin\0");
    e.write_vm(e.va + 4096, &vec![0x5Au8; 16 * 1024]);
    let fd = e.ok(SYS_OPEN, e.va + 700, (O_CREAT | O_RDWR) as u64, 0o644, 0, 0, 0) as u64;
    assert_eq!(e.ok(SYS_WRITE, fd, e.va + 4096, 16 * 1024, 0, 0, 0), 16 * 1024);
    assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_GETATTRLIST, e.va + 32, e.va + 512, e.va + 600, 32, 0, 0), 0);
    assert!(rd_u64(&e.read_vm(e.va + 600, 12), 4) >= used0 + 16 * 1024);
}

#[test]
fn test_p64_10_proc_pidarchinfo_19_probe_x86_64_wire_and_self_pid_zero() {
    let mut e = TestEnv::new(6410, 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDARCHINFO as u64, 0, 0, 0), 8);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6410, PROC_PIDARCHINFO as u64, 0, e.va, 8), 8);
    let b = e.read_vm(e.va, 8);
    assert_eq!((rd_i32(&b, 0), rd_i32(&b, 4)), (0x0100_0007, 3));
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDARCHINFO as u64, 0, e.va + 16, 8), 8);
    let b2 = e.read_vm(e.va + 16, 8);
    assert_eq!((rd_i32(&b2, 0), rd_i32(&b2, 4)), (0x0100_0007, 3));
    assert_eq!(e.err(SYS_PROC_INFO, 2, 999_999, PROC_PIDARCHINFO as u64, 0, e.va, 8), Errno::Esrch.code());
}

#[test]
fn test_p64_11_proc_pidplatforminfo_30_probe_macos_platform_and_errors() {
    let mut e = TestEnv::new(6411, 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6411, PROC_PIDPLATFORMINFO as u64, 0, 0, 0), 4);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDPLATFORMINFO as u64, 0, e.va, 4), 4);
    assert_eq!(rd_u32(&e.read_vm(e.va, 4), 0), DARWIN_PLATFORM_MACOS);
    assert_eq!(e.err(SYS_PROC_INFO, 2, 6411, PROC_PIDPLATFORMINFO as u64, 0, 0, 4), Errno::Efault.code());
    assert_eq!(e.err(SYS_PROC_INFO, 2, 888_888, PROC_PIDPLATFORMINFO as u64, 0, e.va, 4), Errno::Esrch.code());
}

#[test]
fn test_p64_12_proc_pidlistuptrs_26_empty_and_zero_udata_filtered() {
    let mut e = TestEnv::new(6412, 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6412, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 0);
    let kq = e.ok(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) as u64;
    let mut raw = Vec::new();
    (KeventWire { ident: 1, filter: EVFILT_USER, flags: EV_ADD, fflags: 0, data: 0, udata: 0 }).encode(&mut raw);
    e.write_vm(e.va, &raw);
    assert_eq!(e.ok(SYS_KEVENT, kq, e.va, 1, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6412, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6412, PROC_PIDLISTUPTRS as u64, 0, e.va + 128, 64), 0);
}

#[test]
fn test_p64_13_proc_pidlistuptrs_26_across_kevent_kevent64_and_kevent_qos_multi_kqueue() {
    let mut e = TestEnv::new(6413, 0);
    let kq1 = e.ok(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) as u64;
    e.write_vm(e.va + 8, &0xCAFE_0001u64.to_le_bytes());
    let kq2 = e.ok(SYS_GUARDED_KQUEUE_NP, e.va + 8, 0x2, 0, 0, 0, 0) as u64;
    let mut ch32 = Vec::new();
    (KeventWire { ident: 0, filter: EVFILT_READ, flags: EV_ADD, fflags: 0, data: 0, udata: 0x1000_AAA0 }).encode(&mut ch32);
    e.write_vm(e.va + 64, &ch32);
    assert_eq!(e.ok(SYS_KEVENT, kq1, e.va + 64, 1, 0, 0, 0), 0);
    let mut ch64 = Vec::new();
    (Kevent64Wire { ident: 7, filter: EVFILT_TIMER, flags: EV_ADD, fflags: 0, data: 5000, udata: 0x2000_BBB0, ext: [0, 0] }).encode(&mut ch64);
    (Kevent64Wire { ident: 9, filter: EVFILT_USER, flags: EV_ADD, fflags: 0, data: 0, udata: 0x1000_AAA0, ext: [0, 0] }).encode(&mut ch64);
    e.write_vm(e.va + 128, &ch64);
    assert_eq!(e.ok(SYS_KEVENT64, kq1, e.va + 128, 2, 0, 0, 1), 0);
    let mut chq = Vec::new();
    (KeventQosWire { ident: 42, filter: EVFILT_USER, flags: EV_ADD | EV_CLEAR | EV_UDATA_SPECIFIC, qos: 0, udata: 0x3000_CCC0, fflags: 0, xflags: 0, data: 0, ext: [0; 4] }).encode(&mut chq);
    e.write_vm(e.va + 256, &chq);
    e.write_vm(USER_RSP_VA + 8, &[0u8; 16]);
    assert_eq!(e.ok(SYS_KEVENT_QOS, kq2, e.va + 256, 1, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 24);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6413, PROC_PIDLISTUPTRS as u64, 0, e.va + 512, 64), 24);
    let out = e.read_vm(e.va + 512, 24);
    assert_eq!([rd_u64(&out, 0), rd_u64(&out, 8), rd_u64(&out, 16)], [0x1000_AAA0, 0x2000_BBB0, 0x3000_CCC0]);
}

#[test]
fn test_p64_14_proc_pidlistuptrs_26_truncation_and_sub_u64_buffer() {
    let mut e = TestEnv::new(6414, 0);
    let kq = e.ok(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) as u64;
    let mut raw = Vec::new();
    for (i, uptr) in [0xAA01u64, 0xAA02, 0xAA03].into_iter().enumerate() {
        (KeventWire { ident: (i + 1) as u64, filter: EVFILT_USER, flags: EV_ADD, fflags: 0, data: 0, udata: uptr }).encode(&mut raw);
    }
    e.write_vm(e.va, &raw);
    assert_eq!(e.ok(SYS_KEVENT, kq, e.va, 3, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6414, PROC_PIDLISTUPTRS as u64, 0, e.va + 256, 16), 16);
    let two = e.read_vm(e.va + 256, 16);
    assert_eq!([rd_u64(&two, 0), rd_u64(&two, 8)], [0xAA01, 0xAA02]);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6414, PROC_PIDLISTUPTRS as u64, 0, e.va + 300, 4), 0);
}

#[test]
fn test_p64_15_proc_pidlistuptrs_26_ev_delete_ev_oneshot_and_close_cleanup() {
    let mut e = TestEnv::new(6415, 0);
    let kq1 = e.ok(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) as u64;
    let kq2 = e.ok(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) as u64;
    let mut add1 = Vec::new();
    (KeventWire { ident: 10, filter: EVFILT_USER, flags: EV_ADD, fflags: 0, data: 0, udata: 0xD001 }).encode(&mut add1);
    (KeventWire { ident: 11, filter: EVFILT_USER, flags: EV_ADD | EV_ONESHOT, fflags: NOTE_TRIGGER, data: 0, udata: 0xD002 }).encode(&mut add1);
    e.write_vm(e.va, &add1);
    assert_eq!(e.ok(SYS_KEVENT, kq1, e.va, 2, 0, 0, 0), 0);
    let mut add2 = Vec::new();
    (KeventWire { ident: 20, filter: EVFILT_USER, flags: EV_ADD, fflags: 0, data: 0, udata: 0xD003 }).encode(&mut add2);
    e.write_vm(e.va + 128, &add2);
    assert_eq!(e.ok(SYS_KEVENT, kq2, e.va + 128, 1, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6415, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 24);
    e.write_vm(e.va + 200, &[0u8; 16]);
    assert_eq!(e.ok(SYS_KEVENT, kq1, 0, 0, e.va + 256, 4, e.va + 200), 1);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6415, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 16);
    let mut del1 = Vec::new();
    (KeventWire { ident: 10, filter: EVFILT_USER, flags: EV_DELETE, fflags: 0, data: 0, udata: 0 }).encode(&mut del1);
    e.write_vm(e.va, &del1);
    assert_eq!(e.ok(SYS_KEVENT, kq1, e.va, 1, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6415, PROC_PIDLISTUPTRS as u64, 0, e.va + 512, 32), 8);
    assert_eq!(rd_u64(&e.read_vm(e.va + 512, 8), 0), 0xD003);
    assert_eq!(e.ok(SYS_CLOSE, kq2, 0, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6415, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 0);
}

#[test]
fn test_p64_16_proc_pidlistuptrs_26_workloop_kevent_id_and_cross_pid_isolation() {
    let mut e = TestEnv::new(6416, 0);
    let peer = BsdProcess::spawn_new(6417, 501, Arc::clone(&e.vfs), false);
    let peer_va = TestEnv::alloc_proc_vm(&peer);
    let mut chq = Vec::new();
    (KeventQosWire { ident: 77, filter: EVFILT_TIMER, flags: EV_ADD | EV_UDATA_SPECIFIC, qos: 0, udata: 0x7FFF_1234_5678, fflags: 0, xflags: 0, data: 9000, ext: [0; 4] }).encode(&mut chq);
    e.write_vm(e.va, &chq);
    e.write_vm(USER_RSP_VA + 8, &[0u8; 16]);
    assert_eq!(e.ok(SYS_KEVENT_ID, 0x9900_1122, e.va, 1, 0, 0, 0), 0);
    assert_eq!(e.ok_as(&peer, SYS_PROC_INFO, 2, 0, PROC_PIDLISTUPTRS as u64, 0, 0, 0), 0);
    assert_eq!(e.ok_as(&peer, SYS_PROC_INFO, 2, 6416, PROC_PIDLISTUPTRS as u64, 0, peer_va, 32), 8);
    assert_eq!(rd_u64(&peer.task.vm.lock().read_user_bytes(peer_va, 8).unwrap(), 0), 0x7FFF_1234_5678);
}
