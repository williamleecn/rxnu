//! Stage M95 (`v18.0.0` GA) — Host Integration Tests for Darwin `#549 graftdmg` /
//! `#555 ungraftdmg` Cryptex/Image Overlay Graft Mounts, `#553 mkfifoat` / `#554 mknodat`
//! Relative Special-Node Creation, `#493 grab_pgo_data` Binary LLVM Raw PGO Profile Exporter,
//! and `sysctl` `[1, 176]` summary telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_OPEN, SYS_SYSCTL};
use rxnu_bsd::vfs::{RamFs, O_RDONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_GRAB_PGO_DATA: u32 = 493;
const SYS_GRAFTDMG: u32 = 549;
const SYS_MKFIFOAT: u32 = 553;
const SYS_MKNODAT: u32 = 554;
const SYS_UNGRAFTDMG: u32 = 555;

const AT_FDCWD_DARWIN: u64 = (-2i64) as u64;
const GRAFTDMG_TYPE_CRYPTEX_PAYLOAD: u64 = 1;

const FIFO_MODE_0644: u64 = 0o644;
const CHR_DEV_MODE_020600: u64 = 0o020600;
const CHR_DEV_RDEV_0201: u64 = 0x0201;

const PGO_EXPORT_WIRE_LEN: usize = 64;
const LLVM_INSTR_PROF_RAW_MAGIC_64: u64 = 0xFF6C_7072_6F66_7281;

const MNT_DIR_STR: &str = "/tmp/m95_mnt";
const DMG_PATH_STR: &str = "/tmp/m95_img.dmg";
const MNT_DIR_CSTR: &[u8] = b"/tmp/m95_mnt\0";
const DMG_PATH_CSTR: &[u8] = b"/tmp/m95_img.dmg\0";
const FIFO_PATH_CSTR: &[u8] = b"/tmp/m95_test.fifo\0";
const DEV_NODE_PATH_CSTR: &[u8] = b"/tmp/m95_dev0\0";

const CTL_KERN: i32 = 1;
const KERN_GRAFT_PGO_SUMMARY_OID: i32 = 176;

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

#[test]
fn test_m95_graftdmg_ungraftdmg_mkfifoat_mknodat_grab_pgo_data_and_sysctl() {
    assert_eq!(SYS_OPEN, 5);
    assert_eq!(SYS_GRAB_PGO_DATA, 493);
    assert_eq!(SYS_GRAFTDMG, 549);
    assert_eq!(SYS_MKFIFOAT, 553);
    assert_eq!(SYS_MKNODAT, 554);
    assert_eq!(SYS_UNGRAFTDMG, 555);
    assert_eq!(Errno::Ebusy.code(), 16);
    assert_eq!(Errno::Eexist.code(), 17);

    let vfs = RamFs::new(true);
    vfs.mkdir(MNT_DIR_STR).unwrap();
    vfs.insert_file(DMG_PATH_STR, b"RXNU_M95_CRYPTEX_DMG_IMAGE_V1".to_vec())
        .unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(9501, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4300_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let mnt_va = va;
    let dmg_va = va + 0x40;
    let fifo_va = va + 0x80;
    let dev_va = va + 0xC0;
    let pgo_buf_va = va + 0x100;

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(mnt_va, MNT_DIR_CSTR).unwrap();
        vm.write_user_bytes(dmg_va, DMG_PATH_CSTR).unwrap();
        vm.write_user_bytes(fifo_va, FIFO_PATH_CSTR).unwrap();
        vm.write_user_bytes(dev_va, DEV_NODE_PATH_CSTR).unwrap();
    }

    // 1. Open `dmg_fd` (`SYS_OPEN = 5`), call `#549` (`SYS_GRAFTDMG`, `dmg_fd, "/tmp/m95_mnt", 1, 0`)
    //    asserting `0` and duplicate graft returns `EBUSY (16)`, then `#555` (`SYS_UNGRAFTDMG`,
    //    `"/tmp/m95_mnt", 0`) asserting `0`.
    let dmg_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, dmg_va, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 3 => fd as u64,
        other => panic!("open(/tmp/m95_img.dmg) failed: {:?}", other),
    };

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_GRAFTDMG,
                dmg_fd,
                mnt_va,
                GRAFTDMG_TYPE_CRYPTEX_PAYLOAD,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_GRAFTDMG,
                dmg_fd,
                mnt_va,
                GRAFTDMG_TYPE_CRYPTEX_PAYLOAD,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Ebusy.code()
    ));

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_UNGRAFTDMG, mnt_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 2. `#553` (`SYS_MKFIFOAT = 553`, `-2, "/tmp/m95_test.fifo", 0o644`) returns `0` and
    //    duplicate returns `EEXIST (17)`, plus `#554` (`SYS_MKNODAT = 554`, `-2, "/tmp/m95_dev0",
    //    0o020600, 0x0201`) returns `0`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_MKFIFOAT, AT_FDCWD_DARWIN, fifo_va, FIFO_MODE_0644, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_MKFIFOAT, AT_FDCWD_DARWIN, fifo_va, FIFO_MODE_0644, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eexist.code()
    ));

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MKNODAT,
                AT_FDCWD_DARWIN,
                dev_va,
                CHR_DEV_MODE_020600,
                CHR_DEV_RDEV_0201,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 3. `#493` (`SYS_GRAB_PGO_DATA = 493`, `0, 0, 0, 0`) size query returns `ReturnToUser(64)`,
    //    then `#493(0, 0, pgo_buf_va, 64)` returns `ReturnToUser(64)` with first `u64`
    //    equal to `0xFF6C_7072_6F66_7281`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_GRAB_PGO_DATA, 0, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(n) if n == PGO_EXPORT_WIRE_LEN as i64
    ));

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_GRAB_PGO_DATA,
                0,
                0,
                pgo_buf_va,
                PGO_EXPORT_WIRE_LEN as u64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(n) if n == PGO_EXPORT_WIRE_LEN as i64
    ));

    let pgo_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(pgo_buf_va, PGO_EXPORT_WIRE_LEN)
        .unwrap();
    let pgo_magic = u64::from_le_bytes(pgo_raw[0..8].try_into().unwrap());
    assert_eq!(pgo_magic, LLVM_INSTR_PROF_RAW_MAGIC_64);

    // 4. Query `sysctl [1, 176]` asserting `active_grafts=0`, `graft_ops=1`, `ungraft_ops=1`,
    //    `fifos=1`, `special_nodes=1`, `pgo_exports=1`.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                CTL_KERN.to_le_bytes(),
                KERN_GRAFT_PGO_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "active_grafts=0",
        "graft_ops=1",
        "ungraft_ops=1",
        "fifos=1",
        "special_nodes=1",
        "pgo_exports=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, dmg_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
