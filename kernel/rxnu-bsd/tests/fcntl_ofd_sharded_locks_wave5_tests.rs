#![forbid(unsafe_code)]

//! Wave 5 Track 7: Sharded `fcntl` OFD advisory byte-range locking (32 shards,
//! FNV-1a 64-bit path hash) and sharded `FD_OWNER_PGID_MAP`/`FD_LEASE_MAP` (16 shards).

use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SYS_FCNTL, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_RDWR, SEEK_SET};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const F_GETOWN: u64 = 5;
const F_SETOWN: u64 = 6;
const F_OFD_SETLK: u64 = 90;
const F_OFD_SETLKW: u64 = 91;
const F_OFD_GETLK: u64 = 92;
const F_OFD_SETLKWTIMEOUT: u64 = 93;
const F_OFD_GETLKPID: u64 = 94;
const F_SETLEASE: u64 = 106;
const F_GETLEASE: u64 = 107;

const F_RDLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const F_WRLCK: i16 = 3;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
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

fn encode_flock(l_start: i64, l_len: i64, l_pid: i32, l_type: i16, l_whence: i16) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..8].copy_from_slice(&l_start.to_le_bytes());
    b[8..16].copy_from_slice(&l_len.to_le_bytes());
    b[16..20].copy_from_slice(&l_pid.to_le_bytes());
    b[20..22].copy_from_slice(&l_type.to_le_bytes());
    b[22..24].copy_from_slice(&l_whence.to_le_bytes());
    b
}

fn decode_flock(b: &[u8]) -> (i64, i64, i32, i16, i16) {
    assert_eq!(b.len(), 24);
    (
        i64::from_le_bytes(b[0..8].try_into().unwrap()),
        i64::from_le_bytes(b[8..16].try_into().unwrap()),
        i32::from_le_bytes(b[16..20].try_into().unwrap()),
        i16::from_le_bytes(b[20..22].try_into().unwrap()),
        i16::from_le_bytes(b[22..24].try_into().unwrap()),
    )
}

fn new_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_err(act: SyscallAction, want: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, want.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

fn setup_proc(pid: u32, vfs: &Arc<RamFs>, va: u64) -> Arc<BsdProcess> {
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(vfs), false);
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    proc
}

#[test]
fn test_wave5_track7_concurrent_fcntl_locks_across_16_plus_files() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w5t7_dbs").unwrap();
    let names = [
        "tccd", "lsd", "logd", "cfprefsd", "keychain", "trustd", "secd", "cloudd",
        "bird", "nsurlsessiond", "mds", "coreduetd", "knowledgec", "callhistory",
        "biome", "siri", "spotlight", "analyticsd", "contextstore", "usernoted",
    ];
    let mut paths = Vec::with_capacity(names.len());
    for name in names {
        let p = format!("/tmp/w5t7_dbs/{}.db", name);
        vfs.insert_file_with_mode(&p, 0o100644, vec![0u8; 4096]).unwrap();
        paths.push(p);
    }

    let router = new_router();
    let mut handles = Vec::with_capacity(paths.len());
    for (idx, path) in paths.into_iter().enumerate() {
        let vfs_c = Arc::clone(&vfs);
        let router_c = Arc::clone(&router);
        handles.push(thread::spawn(move || {
            let va = 0x4100_0000u64;
            let pid = 7100u32 + idx as u32;
            let proc = setup_proc(pid, &vfs_c, va);
            let mut stats = SyscallStats::default();
            let fd = proc.fds.lock().open(&path, O_RDWR).unwrap() as u64;

            for iter in 0..8i64 {
                let start = iter * 128;
                proc.task.vm.lock().write_user_bytes(
                    va,
                    &encode_flock(start, 64, 0, F_WRLCK, SEEK_SET as i16),
                ).unwrap();
                assert_eq!(
                    expect_ok(router_c.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_OFD_SETLK, va), &mut stats)),
                    0
                );
                proc.task.vm.lock().write_user_bytes(
                    va,
                    &encode_flock(start, 64, 0, F_RDLCK, SEEK_SET as i16),
                ).unwrap();
                assert_eq!(
                    expect_ok(router_c.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_OFD_GETLK, va), &mut stats)),
                    0
                );
                let (_, _, _, l_type, _) = decode_flock(&proc.task.vm.lock().read_user_bytes(va, 24).unwrap());
                assert_eq!(l_type, F_UNLCK);
                proc.task.vm.lock().write_user_bytes(
                    va,
                    &encode_flock(start, 64, 0, F_UNLCK, SEEK_SET as i16),
                ).unwrap();
                assert_eq!(
                    expect_ok(router_c.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_OFD_SETLK, va), &mut stats)),
                    0
                );
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn test_wave5_track7_ofd_conflict_and_validation() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w5t7_val").unwrap();
    let path = "/tmp/w5t7_val/sqlite.db";
    vfs.insert_file_with_mode(path, 0o100644, vec![0u8; 4096]).unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let va = 0x4200_0000u64;
    let proc_a = setup_proc(7201, &vfs, va);
    let proc_b = setup_proc(7202, &vfs, va);

    let fd_a = proc_a.fds.lock().open(path, O_RDWR).unwrap() as u64;
    let fd_b = proc_b.fds.lock().open(path, O_RDWR).unwrap() as u64;

    for bad_type in [0i16, 4i16, 99i16] {
        proc_a.task.vm.lock().write_user_bytes(
            va,
            &encode_flock(0, 16, 0, bad_type, SEEK_SET as i16),
        ).unwrap();
        expect_err(
            router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_SETLK, va), &mut stats),
            Errno::Einval,
        );
    }

    proc_a.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(0, 16, 0, F_UNLCK, SEEK_SET as i16),
    ).unwrap();
    expect_err(
        router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_GETLK, va), &mut stats),
        Errno::Einval,
    );

    for (start, len) in [(-1i64, 10i64), (-16i64, 0i64), (4i64, -10i64)] {
        proc_a.task.vm.lock().write_user_bytes(
            va,
            &encode_flock(start, len, 0, F_WRLCK, SEEK_SET as i16),
        ).unwrap();
        expect_err(
            router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_SETLK, va), &mut stats),
            Errno::Einval,
        );
    }

    proc_a.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(100, 50, 0, F_WRLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_SETLK, va), &mut stats)),
        0
    );

    proc_b.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(120, 10, 0, F_RDLCK, SEEK_SET as i16),
    ).unwrap();
    expect_err(
        router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_SETLK, va), &mut stats),
        Errno::Eagain,
    );
    expect_err(
        router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_SETLKW, va), &mut stats),
        Errno::Eagain,
    );
    expect_err(
        router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_SETLKWTIMEOUT, va), &mut stats),
        Errno::Etimedout,
    );

    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_GETLK, va), &mut stats)),
        0
    );
    assert_eq!(
        decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()),
        (100, 50, -1, F_WRLCK, SEEK_SET as i16)
    );

    proc_b.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(120, 10, proc_a.pid as i32, F_RDLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_GETLKPID, va), &mut stats)),
        0
    );
    assert_eq!(
        decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()),
        (100, 50, proc_a.pid as i32, F_WRLCK, SEEK_SET as i16)
    );
}

#[test]
fn test_wave5_track7_unlock_range_split_and_coalesce() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w5t7_split").unwrap();
    let path = "/tmp/w5t7_split/range.db";
    vfs.insert_file_with_mode(path, 0o100644, vec![0u8; 4096]).unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let va = 0x4300_0000u64;
    let proc_a = setup_proc(7301, &vfs, va);
    let proc_b = setup_proc(7302, &vfs, va);

    let fd_a = proc_a.fds.lock().open(path, O_RDWR).unwrap() as u64;
    let fd_b = proc_b.fds.lock().open(path, O_RDWR).unwrap() as u64;

    proc_a.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(0, 100, 0, F_WRLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_SETLK, va), &mut stats)),
        0
    );
    proc_a.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(25, 25, 0, F_UNLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_SETLK, va), &mut stats)),
        0
    );

    proc_b.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(25, 25, 0, F_WRLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_GETLK, va), &mut stats)),
        0
    );
    assert_eq!(decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()).3, F_UNLCK);

    proc_b.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(0, 100, 0, F_WRLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_GETLK, va), &mut stats)),
        0
    );
    assert_eq!(
        decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()),
        (0, 25, -1, F_WRLCK, SEEK_SET as i16)
    );

    proc_a.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(25, 25, 0, F_WRLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd_a, F_OFD_SETLK, va), &mut stats)),
        0
    );
    proc_b.task.vm.lock().write_user_bytes(
        va,
        &encode_flock(0, 100, 0, F_WRLCK, SEEK_SET as i16),
    ).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, F_OFD_GETLK, va), &mut stats)),
        0
    );
    assert_eq!(
        decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()),
        (0, 100, -1, F_WRLCK, SEEK_SET as i16)
    );
}

#[test]
fn test_wave5_track7_sharded_f_setown_getown_and_leases() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w5t7_own").unwrap();
    let path = "/tmp/w5t7_own/io.dat";
    vfs.insert_file_with_mode(path, 0o100644, vec![0u8; 64]).unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let va = 0x4400_0000u64;
    let proc = setup_proc(7401, &vfs, va);

    let mut fds = Vec::new();
    for i in 0..20i32 {
        let fd = proc.fds.lock().open(path, O_RDWR).unwrap() as u64;
        assert_eq!(
            expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_GETOWN, 0), &mut stats)),
            0
        );
        let owner_val = (1000 + i * 7) as u64;
        let lease_val = (i % 3 + 1) as u64;
        assert_eq!(
            expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_SETOWN, owner_val), &mut stats)),
            0
        );
        assert_eq!(
            expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_SETLEASE, lease_val), &mut stats)),
            0
        );
        fds.push((fd, owner_val as i64, lease_val as i64));
    }

    for (fd, want_owner, want_lease) in fds {
        assert_eq!(
            expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_GETOWN, 0), &mut stats)),
            want_owner
        );
        assert_eq!(
            expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_GETLEASE, 0), &mut stats)),
            want_lease
        );
    }
}
