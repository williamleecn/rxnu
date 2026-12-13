//! Stage M98 (`v18.3.0`) — Host Integration Tests for Darwin `#462 clonefileat` &
//! `#517 fclonefileat` Copy-on-Write VFS Clones, `#479 openbyid_np` Root-Privileged Inode-ID
//! File Resolution, `#293 identitysvc` Bidirectional UID/UUID Directory Service, `#445 usrctl`
//! User Execution Control Flags, and `sysctl` `[1, 179]` summary telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_OPEN, SYS_READ, SYS_STAT64, SYS_SYSCTL,
    SYS_WRITE,
};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_IDENTITYSVC: u32 = 293;
const SYS_USRCTL: u32 = 445;
const SYS_CLONEFILEAT: u32 = 462;
const SYS_OPENBYID_NP: u32 = 479;
const SYS_FCLONEFILEAT: u32 = 517;

const AT_FDCWD_DARWIN: u64 = (-2i64) as u64;
const DARWIN_STAT64_WIRE_LEN: usize = 144;
const DARWIN_FSID_WIRE_LEN: usize = 8;
const IDENTITYSVC_WIRE_LEN: usize = 24;
const IDENTITYSVC_OP_UID_TO_UUID: u64 = 1;
const IDENTITYSVC_OP_UUID_TO_UID: u64 = 2;
const NON_ROOT_TEST_UID: u32 = 501;
const USRCTL_TEST_FLAGS: u64 = 0x7;

const ORIG_PATH_CSTR: &[u8] = b"/tmp/m98_orig.txt\0";
const CLONE1_PATH_CSTR: &[u8] = b"/tmp/m98_c1.txt\0";
const CLONE2_PATH_CSTR: &[u8] = b"/tmp/m98_c2.txt\0";
const COW_PAYLOAD: &[u8] = b"RXNU-COW-98";

const CTL_KERN: i32 = 1;
const KERN_VFS_CLONE_USRCTL_SUMMARY_OID: i32 = 179;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

fn encode_identitysvc_wire(uid: u32, flags: u32, uuid: &[u8; 16]) -> [u8; IDENTITYSVC_WIRE_LEN] {
    let mut out = [0u8; IDENTITYSVC_WIRE_LEN];
    out[0..4].copy_from_slice(&uid.to_le_bytes());
    out[4..8].copy_from_slice(&flags.to_le_bytes());
    out[8..24].copy_from_slice(uuid);
    out
}

#[test]
fn test_m98_clonefileat_fclonefileat_openbyid_np_identitysvc_usrctl_and_sysctl() {
    assert_eq!(SYS_IDENTITYSVC, 293);
    assert_eq!(SYS_STAT64, 338);
    assert_eq!(SYS_USRCTL, 445);
    assert_eq!(SYS_CLONEFILEAT, 462);
    assert_eq!(SYS_OPENBYID_NP, 479);
    assert_eq!(SYS_FCLONEFILEAT, 517);
    assert_eq!(Errno::Eperm.code(), 1);
    assert_eq!(Errno::Eexist.code(), 17);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(9801, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(9802, NON_ROOT_TEST_UID, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let (orig_va, c1_va, c2_va, write_buf_va, read_buf_va) =
        (va, va + 0x40, va + 0x80, va + 0xC0, va + 0x100);
    let (stat_va, fsid_va, ino_va, idsvc_va) = (va + 0x140, va + 0x200, va + 0x210, va + 0x240);

    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(orig_va, ORIG_PATH_CSTR).unwrap();
        vm.write_user_bytes(c1_va, CLONE1_PATH_CSTR).unwrap();
        vm.write_user_bytes(c2_va, CLONE2_PATH_CSTR).unwrap();
        vm.write_user_bytes(write_buf_va, COW_PAYLOAD).unwrap();
    }

    // 1. Write `"/tmp/m98_orig.txt"` (`b"RXNU-COW-98"`), `#462` (`clonefileat`) -> `0`, dup -> `EEXIST (17)`.
    let create_flags = (O_RDWR | O_CREAT | O_TRUNC) as u64;
    let seed_fd = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_OPEN, orig_va, create_flags, 0o644, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 3 => fd as u64,
        other => panic!("open(/tmp/m98_orig.txt, O_CREAT) failed: {:?}", other),
    };
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_WRITE, seed_fd, write_buf_va, COW_PAYLOAD.len() as u64, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(n) if n == COW_PAYLOAD.len() as i64
    ));
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_CLOSE, seed_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let clone1_frame = bsd_frame(
        SYS_CLONEFILEAT,
        AT_FDCWD_DARWIN,
        orig_va,
        AT_FDCWD_DARWIN,
        c1_va,
        0,
        0,
    );
    assert!(matches!(
        router.dispatch(&root_proc, &clone1_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&root_proc, &clone1_frame, &mut stats),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eexist.code()
    ));

    // 2. Open `orig_fd`, dispatch `#517` (`fclonefileat`, `orig_fd, -2, "/tmp/m98_c2.txt", 0`) -> `0`.
    let orig_fd = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_OPEN, orig_va, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 3 => fd as u64,
        other => panic!("open(/tmp/m98_orig.txt, O_RDONLY) failed: {:?}", other),
    };
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_FCLONEFILEAT, orig_fd, AT_FDCWD_DARWIN, c2_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 3. `SYS_STAT64 = 338` on `"/tmp/m98_c1.txt"` -> `st_ino` (`[8..16]`), non-root `#479` -> `EPERM (1)`,
    //    root `#479(&fsid, &st_ino, 0)` opens valid FD whose `SYS_READ` returns `b"RXNU-COW-98"`.
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_STAT64, c1_va, stat_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let stat_raw = root_proc.task.vm.lock().read_user_bytes(stat_va, DARWIN_STAT64_WIRE_LEN).unwrap();
    let st_dev = i32::from_le_bytes(stat_raw[0..4].try_into().unwrap());
    let st_ino = u64::from_le_bytes(stat_raw[8..16].try_into().unwrap());
    assert_ne!(st_dev, 0);
    assert_ne!(st_ino, 0);

    let mut fsid_wire = [0u8; DARWIN_FSID_WIRE_LEN];
    fsid_wire[0..4].copy_from_slice(&st_dev.to_le_bytes());
    {
        let mut uvm = user_proc.task.vm.lock();
        uvm.write_user_bytes(user_va, &fsid_wire).unwrap();
        uvm.write_user_bytes(user_va + 0x10, &st_ino.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(SYS_OPENBYID_NP, user_va, user_va + 0x10, O_RDONLY as u64, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(fsid_va, &fsid_wire).unwrap();
        vm.write_user_bytes(ino_va, &st_ino.to_le_bytes()).unwrap();
    }
    let byid_fd = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_OPENBYID_NP, fsid_va, ino_va, O_RDONLY as u64, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 3 => fd as u64,
        other => panic!("root openbyid_np failed: {:?}", other),
    };
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_READ, byid_fd, read_buf_va, COW_PAYLOAD.len() as u64, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(n) if n == COW_PAYLOAD.len() as i64
    ));
    let read_back = root_proc.task.vm.lock().read_user_bytes(read_buf_va, COW_PAYLOAD.len()).unwrap();
    assert_eq!(read_back.as_slice(), COW_PAYLOAD);

    // 4. `#293` (`identitysvc`, `op = 1`, `[uid=501, flags=0, uuid=0]`) -> non-zero UUID,
    //    `op = 2` -> `uid == 501`, `#445` (`usrctl(0x7)`), and `sysctl [1, 179]`.
    let req_op1 = encode_identitysvc_wire(NON_ROOT_TEST_UID, 0, &[0u8; 16]);
    root_proc.task.vm.lock().write_user_bytes(idsvc_va, &req_op1).unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_IDENTITYSVC, IDENTITYSVC_OP_UID_TO_UUID, idsvc_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let resp_op1 = root_proc.task.vm.lock().read_user_bytes(idsvc_va, IDENTITYSVC_WIRE_LEN).unwrap();
    let uuid: [u8; 16] = resp_op1[8..24].try_into().unwrap();
    assert_ne!(uuid, [0u8; 16], "expected non-zero UUID from identitysvc op=1");

    let req_op2 = encode_identitysvc_wire(0, 0, &uuid);
    root_proc.task.vm.lock().write_user_bytes(idsvc_va, &req_op2).unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_IDENTITYSVC, IDENTITYSVC_OP_UUID_TO_UID, idsvc_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let resp_op2 = root_proc.task.vm.lock().read_user_bytes(idsvc_va, IDENTITYSVC_WIRE_LEN).unwrap();
    assert_eq!(u32::from_le_bytes(resp_op2[0..4].try_into().unwrap()), NON_ROOT_TEST_UID);

    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_USRCTL, USRCTL_TEST_FLAGS, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let (mib_va, len_va, sum_va) = (va + 0x500, va + 0x510, va + 0x540);
    {
        let mut vm = root_proc.task.vm.lock();
        let mib = [CTL_KERN.to_le_bytes(), KERN_VFS_CLONE_USRCTL_SUMMARY_OID.to_le_bytes()].concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = root_proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "clone_ops=1",
        "fclone_ops=1",
        "openbyid_ops=1",
        "identity_ops=2",
        "usrctl_ops=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    for fd in [byid_fd, orig_fd] {
        assert!(matches!(
            router.dispatch(&root_proc, &bsd_frame(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut stats),
            SyscallAction::ReturnToUser(0)
        ));
    }
}
