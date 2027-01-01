#![forbid(unsafe_code)]

//! Wave 15 Track 3 Integration Tests (`xnu-12377.121.6` / macOS 26.7.3 Tahoe parity):
//! - Extended `mman.h` `mmap(2)` flags (`MAP_TRANSLATED_ALLOW_EXECUTE`, `MAP_NORESERVE`,
//!   `MAP_HASSEMAPHORE`, `MAP_NOCACHE`, `MAP_RENAME`, `MAP_NOEXTEND`, `MAP_32BIT`, `MAP_UNIX03`).
//! - Extended `attr.h` attributes (`ATTR_CMN_NAMEDATTRCOUNT`, `ATTR_CMN_NAMEDATTRLIST`,
//!   `ATTR_FILE_FORKCOUNT`, `ATTR_FILE_DATAEXTENTS`, `ATTR_FILE_RSRCEXTENTS`) across
//!   `getattrlist`, `fgetattrlist`, and `getattrlistbulk`.

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist_consts::*;
use rxnu_bsd::vfs::{O_CREAT, O_RDONLY, O_RDWR, RamFs};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

const MAP_RENAME: i32 = 0x0020;
const MAP_NORESERVE: i32 = 0x0040;
const MAP_NOEXTEND: i32 = 0x0100;
const MAP_HASSEMAPHORE: i32 = 0x0200;
const MAP_NOCACHE: i32 = 0x0400;
const MAP_32BIT: i32 = 0x8000;
const MAP_TRANSLATED_ALLOW_EXECUTE: i32 = 0x2_0000;
const MAP_UNIX03: i32 = 0x4_0000;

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
        let va = {
            let mut vm = proc.task.vm.lock();
            let base = vm
                .map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW)
                .unwrap();
            let _ = vm
                .map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW)
                .unwrap();
            base
        };
        Self {
            vfs,
            router,
            proc,
            va,
            stats: SyscallStats::default(),
        }
    }

    fn dispatch(
        &mut self,
        num: u32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> SyscallAction {
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0,
            arg1_rsi: a1,
            arg2_rdx: a2,
            arg3_r10: a3,
            arg4_r8: a4,
            arg5_r9: a5,
            user_rip: 0x1000_0100,
            user_rsp: USER_RSP_VA,
            user_rflags: 0x202,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        self.router.dispatch(&self.proc, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self.dispatch(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        match self.dispatch(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap();
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }
}

fn encode_attrlist(cmn: u32, vol: u32, dir: u32, file: u32, fork: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    for (i, w) in [cmn, vol, dir, file, fork].into_iter().enumerate() {
        b[4 + i * 4..8 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    b
}

fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn rd_i32(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn rd_i64(b: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[test]
fn test_mmap_translated_allow_execute_rejected_einval() {
    let mut env = TestEnv::new(9101, 501);
    let flags = MAP_PRIVATE | MAP_ANON | MAP_TRANSLATED_ALLOW_EXECUTE;
    let err = env.err(SYS_MMAP, 0, 4096, 0x05, flags as u64, u64::MAX, 0);
    assert_eq!(err, Errno::Einval as u32);
}

#[test]
fn test_mmap_advisory_flags_and_32bit_placement() {
    let mut env = TestEnv::new(9102, 501);
    let advisory = MAP_PRIVATE
        | MAP_ANON
        | MAP_RENAME
        | MAP_NORESERVE
        | MAP_NOEXTEND
        | MAP_HASSEMAPHORE
        | MAP_NOCACHE
        | MAP_UNIX03;
    let va_adv = env.ok(SYS_MMAP, 0, 4096, 0x03, advisory as u64, u64::MAX, 0) as u64;
    assert!(va_adv >= 0x1000);
    env.write_vm(va_adv, b"rxnu-w15");
    assert_eq!(&env.read_vm(va_adv, 8), b"rxnu-w15");

    let va_32 = env.ok(
        SYS_MMAP,
        0,
        4096,
        0x03,
        (MAP_PRIVATE | MAP_ANON | MAP_32BIT) as u64,
        u64::MAX,
        0,
    ) as u64;
    assert!(va_32 >= 0x1000 && va_32 < 0x1_0000_0000, "va_32={va_32:#x}");
}

#[test]
fn test_getattrlist_namedattr_count_and_list_live_xattrs() {
    let mut env = TestEnv::new(9103, 0);
    let path = "/tmp/w15_namedattr.txt";
    env.vfs.insert_file(path, b"hello world".to_vec()).unwrap();
    env.vfs
        .set_xattr(path, "com.example.alpha", b"v1".to_vec(), 0)
        .unwrap();
    env.vfs
        .set_xattr(path, "com.example.beta", b"v2".to_vec(), 0)
        .unwrap();

    let path_va = env.va;
    let al_va = env.va + 0x100;
    let buf_va = env.va + 0x200;
    let mut pbytes = path.as_bytes().to_vec();
    pbytes.push(0);
    env.write_vm(path_va, &pbytes);

    let al = encode_attrlist(
        ATTR_CMN_NAMEDATTRCOUNT | ATTR_CMN_NAMEDATTRLIST,
        0,
        0,
        0,
        0,
    );
    env.write_vm(al_va, &al);
    let rc = env.ok(SYS_GETATTRLIST, path_va, al_va, buf_va, 512, 0, 0);
    assert_eq!(rc, 0);

    let raw = env.read_vm(buf_va, 512);
    let total_len = rd_u32(&raw, 0) as usize;
    assert!(total_len >= 16);
    let count = rd_u32(&raw, 4);
    assert_eq!(count, 2);

    let rel_off = rd_i32(&raw, 8);
    let attr_len = rd_u32(&raw, 12) as usize;
    assert!(rel_off >= 8);
    let data_start = (8isize + rel_off as isize) as usize;
    let payload = &raw[data_start..data_start + attr_len];
    let names: Vec<&str> = payload
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| std::str::from_utf8(s).unwrap())
        .collect();
    assert_eq!(names, vec!["com.example.alpha", "com.example.beta"]);
}

#[test]
fn test_getattrlist_cmn_extended_preserves_gencount_and_docid() {
    let mut env = TestEnv::new(9104, 0);
    let path = "/tmp/w15_ext_bits.txt";
    env.vfs.insert_file(path, b"data".to_vec()).unwrap();
    env.vfs.set_xattr(path, "user.tag", b"1".to_vec(), 0).unwrap();

    let path_va = env.va;
    let al_va = env.va + 0x100;
    let buf_va = env.va + 0x200;
    let mut pbytes = path.as_bytes().to_vec();
    pbytes.push(0);
    env.write_vm(path_va, &pbytes);

    let al = encode_attrlist(ATTR_CMN_GEN_COUNT | ATTR_CMN_DOCUMENT_ID, 0, 0, 0, 0);
    env.write_vm(al_va, &al);
    let rc = env.ok(
        SYS_GETATTRLIST,
        path_va,
        al_va,
        buf_va,
        128,
        FSOPT_ATTR_CMN_EXTENDED,
        0,
    );
    assert_eq!(rc, 0);
    let raw = env.read_vm(buf_va, 32);
    assert_eq!(rd_u32(&raw, 0), 12);
    assert_eq!(rd_u32(&raw, 4), 1); // ATTR_CMN_GEN_COUNT
    assert_eq!(rd_u32(&raw, 8), 0); // ATTR_CMN_DOCUMENT_ID
}

#[test]
fn test_getattrlist_file_forkcount_and_extents_without_and_with_rsrc_fork() {
    let mut env = TestEnv::new(9105, 0);
    let path = "/tmp/w15_forks.bin";
    let data = vec![0xABu8; 5000]; // 2 x 4096B blocks
    env.vfs.insert_file(path, data.clone()).unwrap();

    let path_va = env.va;
    let al_va = env.va + 0x100;
    let buf_va = env.va + 0x200;
    let mut pbytes = path.as_bytes().to_vec();
    pbytes.push(0);
    env.write_vm(path_va, &pbytes);

    let file_bits = ATTR_FILE_FORKCOUNT
        | ATTR_FILE_DATALENGTH
        | ATTR_FILE_DATAEXTENTS
        | ATTR_FILE_RSRCLENGTH
        | ATTR_FILE_RSRCALLOCSIZE
        | ATTR_FILE_RSRCEXTENTS;
    let al = encode_attrlist(0, 0, 0, file_bits, 0);
    env.write_vm(al_va, &al);

    // Without resource fork: fork_count == 1, data extents populated, rsrc extents zeroed.
    let rc = env.ok(SYS_GETATTRLIST, path_va, al_va, buf_va, 512, 0, 0);
    assert_eq!(rc, 0);
    let raw = env.read_vm(buf_va, 256);
    assert_eq!(rd_u32(&raw, 4), 1); // fork_count
    assert_eq!(rd_i64(&raw, 8), 5000); // datalength
    let d_start = rd_u32(&raw, 16);
    let d_cnt = rd_u32(&raw, 20);
    assert_ne!(d_start, 0);
    assert_eq!(d_cnt, 2);
    assert!(raw[24..80].iter().all(|&b| b == 0));
    assert_eq!(rd_i64(&raw, 80), 0); // rsrclength
    assert_eq!(rd_i64(&raw, 88), 0); // rsrcallocsize
    assert!(raw[96..160].iter().all(|&b| b == 0)); // rsrcextents

    // Add com.apple.ResourceFork (100 bytes -> 1 x 4096B block).
    env.vfs
        .set_xattr(path, "com.apple.ResourceFork", vec![0x55u8; 100], 0)
        .unwrap();
    let rc2 = env.ok(SYS_GETATTRLIST, path_va, al_va, buf_va, 512, 0, 0);
    assert_eq!(rc2, 0);
    let raw2 = env.read_vm(buf_va, 256);
    assert_eq!(rd_u32(&raw2, 4), 2); // fork_count
    assert_eq!(rd_i64(&raw2, 80), 100); // rsrclength
    assert_eq!(rd_i64(&raw2, 88), 4096); // rsrcallocsize
    let r_start = rd_u32(&raw2, 96);
    let r_cnt = rd_u32(&raw2, 100);
    assert_ne!(r_start, 0);
    assert_eq!(r_cnt, 1);
    assert!(raw2[104..160].iter().all(|&b| b == 0));
}

#[test]
fn test_fgetattrlist_and_getattrlistbulk_parity() {
    let mut env = TestEnv::new(9106, 0);
    let dir = "/tmp/w15_bulk_dir";
    let file_path = "/tmp/w15_bulk_dir/item.dat";
    env.vfs.mkdir(dir).unwrap();
    env.vfs.insert_file(file_path, b"payload123".to_vec()).unwrap();
    env.vfs
        .set_xattr(file_path, "com.example.meta", b"ok".to_vec(), 0)
        .unwrap();
    env.vfs
        .set_xattr(file_path, "com.apple.ResourceFork", b"rsrc".to_vec(), 0)
        .unwrap();

    let path_va = env.va;
    let al_va = env.va + 0x100;
    let buf_va = env.va + 0x200;

    // fgetattrlist
    let mut fbytes = file_path.as_bytes().to_vec();
    fbytes.push(0);
    env.write_vm(path_va, &fbytes);
    let fd = env.ok(SYS_OPEN, path_va, (O_RDONLY | O_RDWR | O_CREAT) as u64, 0o644, 0, 0, 0);
    let al = encode_attrlist(ATTR_CMN_NAMEDATTRCOUNT, 0, 0, ATTR_FILE_FORKCOUNT, 0);
    env.write_vm(al_va, &al);
    let rc = env.ok(SYS_FGETATTRLIST, fd as u64, al_va, buf_va, 128, 0, 0);
    assert_eq!(rc, 0);
    let fraw = env.read_vm(buf_va, 32);
    assert_eq!(rd_u32(&fraw, 4), 2); // meta + ResourceFork
    assert_eq!(rd_u32(&fraw, 8), 2); // data + ResourceFork

    // getattrlistbulk
    let mut dbytes = dir.as_bytes().to_vec();
    dbytes.push(0);
    env.write_vm(path_va, &dbytes);
    let dfd = env.ok(SYS_OPEN, path_va, O_RDONLY as u64, 0, 0, 0, 0);
    let al_bulk = encode_attrlist(
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_NAMEDATTRCOUNT,
        0,
        0,
        ATTR_FILE_FORKCOUNT,
        0,
    );
    env.write_vm(al_va, &al_bulk);
    let cnt = env.ok(SYS_GETATTRLISTBULK, dfd as u64, al_va, buf_va, 512, 0, 0);
    assert_eq!(cnt, 1);
    let braw = env.read_vm(buf_va, 128);
    let ret_cmn = rd_u32(&braw, 4);
    let ret_file = rd_u32(&braw, 16);
    assert_ne!(ret_cmn & ATTR_CMN_NAMEDATTRCOUNT, 0);
    assert_ne!(ret_file & ATTR_FILE_FORKCOUNT, 0);
    // Offset 24: name attrreference (8 bytes), 32: namedattrcount (u32), 36: forkcount (u32)
    assert_eq!(rd_u32(&braw, 32), 2);
    assert_eq!(rd_u32(&braw, 36), 2);
}
