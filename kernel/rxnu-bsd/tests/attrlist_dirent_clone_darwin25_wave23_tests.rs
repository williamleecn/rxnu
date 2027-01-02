#![forbid(unsafe_code)]

//! Wave 23 Track 6 (Phase 138) Integration Tests:
//! Darwin 25 (`xnu-12377.121.6`) `bsd/sys/{dirent.h, attr.h, clonefile.h, snapshot.h}`
//! complete constants parity + live `getattrlist` (`#220`) and `clonefileat` (`#462`) checks.

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist_consts::*;
use rxnu_bsd::vfs::consts::{
    S_IFBLK_DARWIN, S_IFCHR_DARWIN, S_IFDIR_DARWIN, S_IFIFO_DARWIN, S_IFLNK_DARWIN,
    S_IFREG_DARWIN, S_IFSOCK_DARWIN, S_IFWHT_DARWIN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs_clone_usrctl_consts::*;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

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
        user_rsp: USER_RSP_VA,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn encode_attrlist(cmn: u32, vol: u32, dir: u32, file: u32, fork: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    b[4..8].copy_from_slice(&cmn.to_le_bytes());
    b[8..12].copy_from_slice(&vol.to_le_bytes());
    b[12..16].copy_from_slice(&dir.to_le_bytes());
    b[16..20].copy_from_slice(&file.to_le_bytes());
    b[20..24].copy_from_slice(&fork.to_le_bytes());
    b
}

struct Env {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl Env {
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW)
            .unwrap();
        Self {
            vfs,
            router,
            proc,
            va,
            stats: SyscallStats::default(),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap();
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn call(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self
            .router
            .dispatch(&self.proc, &bsd_frame(num, a0, a1, a2, a3, a4, a5), &mut self.stats)
        {
            SyscallAction::ReturnToUser(v) => v as i64,
            other => panic!("unexpected syscall action: {other:?}"),
        }
    }
}

#[test]
fn dirent_darwin25_dt_constants_and_conversions() {
    assert_eq!(MAXNAMLEN_DARWIN, 255);
    assert_eq!(__DARWIN_MAXPATHLEN, 1024);

    let pairs: &[(u8, u16)] = &[
        (DT_UNKNOWN, 0),
        (DT_FIFO, S_IFIFO_DARWIN),
        (DT_CHR, S_IFCHR_DARWIN),
        (DT_DIR, S_IFDIR_DARWIN),
        (DT_BLK, S_IFBLK_DARWIN),
        (DT_REG, S_IFREG_DARWIN),
        (DT_LNK, S_IFLNK_DARWIN),
        (DT_SOCK, S_IFSOCK_DARWIN),
        (DT_WHT, S_IFWHT_DARWIN),
    ];
    let expected_dt: &[u8] = &[0, 1, 2, 4, 6, 8, 10, 12, 14];
    for (idx, &(dt, mode)) in pairs.iter().enumerate() {
        assert_eq!(dt, expected_dt[idx]);
        assert_eq!(dttoif_darwin(dt), mode);
        assert_eq!(iftodt_darwin(mode | 0o0755), dt);
    }
}

#[test]
fn attr_fsopt_and_vol_capabilities_indices() {
    assert_eq!(FSOPT_NOFOLLOW, 0x0000_0001);
    assert_eq!(FSOPT_NOINMEMUPDATE, 0x0000_0002);
    assert_eq!(FSOPT_REPORT_FULLSIZE, 0x0000_0004);
    assert_eq!(FSOPT_PACK_INVAL_ATTRS, 0x0000_0008);
    assert_eq!(FSOPT_ATTR_CMN_EXTENDED, 0x0000_0020);
    assert_eq!(FSOPT_RETURN_REALDEV, 0x0000_0200);
    assert_eq!(FSOPT_NOFOLLOW_ANY, 0x0000_0800);
    assert_eq!(FSOPT_RESOLVE_BENEATH, 0x0000_1000);
    assert_eq!(FSOPT_UNIQUE, 0x0000_2000);
    assert_eq!(SEARCHFS_MAX_SEARCHPARMS, 4096);
    assert_eq!(ATTR_MAX_BUFFER_XNU, 8192);

    assert_eq!(VOL_CAPABILITIES_FORMAT, 0);
    assert_eq!(VOL_CAPABILITIES_INTERFACES, 1);
    assert_eq!(VOL_CAPABILITIES_RESERVED1, 2);
    assert_eq!(VOL_CAPABILITIES_RESERVED2, 3);
}

#[test]
fn attr_vol_cap_fmt_and_int_darwin25_parity() {
    assert_eq!(VOL_CAP_FMT_PERSISTENTOBJECTIDS, 0x0000_0001);
    assert_eq!(VOL_CAP_FMT_CASE_SENSITIVE, 0x0000_0100);
    assert_eq!(VOL_CAP_FMT_OPENDENYMODES, 0x0000_1000);
    assert_eq!(VOL_CAP_FMT_NO_VOLUME_SIZES, 0x0000_8000);
    assert_eq!(VOL_CAP_FMT_DIR_HARDLINKS, 0x0004_0000);
    assert_eq!(VOL_CAP_FMT_CLONE, 0x0004_0000);
    assert_eq!(VOL_CAP_FMT_DOCUMENT_ID, 0x0008_0000);
    assert_eq!(VOL_CAP_FMT_WRITE_GENERATION_COUNT, 0x0010_0000);
    assert_eq!(VOL_CAP_FMT_NO_IMMUTABLE_FILES, 0x0020_0000);
    assert_eq!(VOL_CAP_FMT_NO_PERMISSIONS, 0x0040_0000);
    assert_eq!(VOL_CAP_FMT_SHARED_SPACE, 0x0080_0000);
    assert_eq!(VOL_CAP_FMT_VOL_GROUPS, 0x0100_0000);
    assert_eq!(VOL_CAP_FMT_SEALED, 0x0200_0000);
    assert_eq!(VOL_CAP_FMT_CLONE_MAPPING, 0x0400_0000);

    assert_eq!(VOL_CAP_INT_SEARCHFS, 0x0000_0001);
    assert_eq!(VOL_CAP_INT_ATTRLIST, 0x0000_0002);
    assert_eq!(VOL_CAP_INT_NFSEXPORT, 0x0000_0004);
    assert_eq!(VOL_CAP_INT_READDIRATTR, 0x0000_0008);
    assert_eq!(VOL_CAP_INT_EXCHANGEDATA, 0x0000_0010);
    assert_eq!(VOL_CAP_INT_COPYFILE, 0x0000_0020);
    assert_eq!(VOL_CAP_INT_ALLOCATE, 0x0000_0040);
    assert_eq!(VOL_CAP_INT_VOL_RENAME, 0x0000_0080);
    assert_eq!(VOL_CAP_INT_ADVLOCK, 0x0000_0100);
    assert_eq!(VOL_CAP_INT_FLOCK, 0x0000_0200);
    assert_eq!(VOL_CAP_INT_EXTENDED_SECURITY, 0x0000_0400);
    assert_eq!(VOL_CAP_INT_USERACCESS, 0x0000_0800);
    assert_eq!(VOL_CAP_INT_MANLOCK, 0x0000_1000);
    assert_eq!(VOL_CAP_INT_NAMEDSTREAMS, 0x0000_2000);
    assert_eq!(VOL_CAP_INT_EXTENDED_ATTR, 0x0000_4000);
    assert_eq!(VOL_CAP_INT_CLONE, 0x0001_0000);
    assert_eq!(VOL_CAP_INT_SNAPSHOT, 0x0002_0000);
    assert_eq!(VOL_CAP_INT_RENAME_SWAP, 0x0004_0000);
    assert_eq!(VOL_CAP_INT_RENAME_EXCL, 0x0008_0000);
    assert_eq!(VOL_CAP_INT_RENAME_OPENFAIL, 0x0010_0000);
    assert_eq!(VOL_CAP_INT_RENAME_SECLUDE, 0x0020_0000);
    assert_eq!(VOL_CAP_INT_ATTRIBUTION_TAG, 0x0040_0000);
    assert_eq!(VOL_CAP_INT_PUNCHHOLE, 0x0080_0000);
    assert_eq!(VOL_CAP_INT_BARRIERFSYNC, 0x0100_0000);
}

#[test]
fn attr_group_valid_set_masks_and_srchfs() {
    assert_eq!(ATTR_CMN_VALIDMASK, 0xFFFF_FFFF);
    assert_eq!(ATTR_CMN_SETMASK, 0x51C7_FF00);
    assert_eq!(ATTR_CMN_VOLSETMASK, 0x0000_6700);
    assert_eq!(ATTR_BULK_REQUIRED, ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS);

    assert_eq!(ATTR_VOL_VALIDMASK, 0xF0FF_FFFF);
    assert_eq!(ATTR_VOL_SETMASK, 0x8000_2000);

    assert_eq!(DIR_MNTSTATUS_MNTPOINT, 0x0000_0001);
    assert_eq!(DIR_MNTSTATUS_TRIGGER, 0x0000_0002);
    assert_eq!(ATTR_DIR_VALIDMASK, 0x0000_003F);
    assert_eq!(ATTR_DIR_SETMASK, 0x0000_0000);

    assert_eq!(ATTR_FILE_FILETYPE, 0x0000_0040);
    assert_eq!(ATTR_FILE_FORKLIST, 0x0000_0100);
    assert_eq!(ATTR_FILE_VALIDMASK, 0x0000_37FF);
    assert_eq!(ATTR_FILE_SETMASK, 0x0000_0020);

    assert_eq!(ATTR_CMNEXT_RECURSIVE_GENCOUNT, 0x0000_0400);
    assert_eq!(ATTR_CMNEXT_ATTRIBUTION_TAG, 0x0000_0800);
    assert_eq!(ATTR_CMNEXT_CLONE_REFCNT, 0x0000_1000);
    assert_eq!(ATTR_CMNEXT_VALIDMASK, 0x0000_1FFC);
    assert_eq!(ATTR_CMNEXT_SETMASK, 0x0000_0000);

    assert_eq!(ATTR_FORK_TOTALSIZE_XNU25, 0x0000_0001);
    assert_eq!(ATTR_FORK_ALLOCSIZE_XNU25, 0x0000_0002);
    assert_eq!(ATTR_FORK_RESERVED, 0xFFFF_FFFF);
    assert_eq!(ATTR_FORK_VALIDMASK, 0x0000_0003);
    assert_eq!(ATTR_FORK_SETMASK, 0x0000_0000);

    assert_eq!(SRCHFS_START, 0x0000_0001);
    assert_eq!(SRCHFS_MATCHPARTIALNAMES, 0x0000_0002);
    assert_eq!(SRCHFS_MATCHDIRS, 0x0000_0004);
    assert_eq!(SRCHFS_MATCHFILES, 0x0000_0008);
    assert_eq!(SRCHFS_SKIPLINKS, 0x0000_0010);
    assert_eq!(SRCHFS_SKIPINVISIBLE, 0x0000_0020);
    assert_eq!(SRCHFS_SKIPPACKAGES, 0x0000_0040);
    assert_eq!(SRCHFS_SKIPINAPPROPRIATE, 0x0000_0080);
    assert_eq!(SRCHFS_NOFOLLOW, 0x0000_0100);
    assert_eq!(SRCHFS_NOFOLLOW_ANY, 0x0000_0200);
    assert_eq!(SRCHFS_NEGATEPARAMS, 0x8000_0000);
    assert_eq!(SRCHFS_VALIDOPTIONSMASK, 0x8000_03FF);
    assert_eq!(FST_EOF, -1);
}

#[test]
fn clonefile_and_snapshot_darwin25_constants() {
    assert_eq!(CLONE_NOFOLLOW, 0x0001);
    assert_eq!(CLONE_NOOWNERCOPY, 0x0002);
    assert_eq!(CLONE_ACL, 0x0004);
    assert_eq!(CLONE_NOFOLLOW_ANY, 0x0008);
    assert_eq!(CLONE_RESOLVE_BENEATH, 0x0010);
    assert_eq!(CLONE_VALID_FLAGS_MASK, 0x001F);

    assert_eq!(SYS_FS_SNAPSHOT_NUM, 518);
    assert_eq!(SNAPSHOT_MNT_RESERVED1, 0x0000_0001);
    assert_eq!(SNAPSHOT_MNT_NOEXEC, 0x0000_0004);
    assert_eq!(SNAPSHOT_MNT_NOSUID, 0x0000_0008);
    assert_eq!(SNAPSHOT_MNT_NODEV, 0x0000_0010);
    assert_eq!(SNAPSHOT_MNT_DONTBROWSE, 0x0010_0000);
    assert_eq!(SNAPSHOT_MNT_IGNORE_OWNERSHIP, 0x0020_0000);
    assert_eq!(SNAPSHOT_MNT_NOFOLLOW, 0x0800_0000);
    assert_eq!(
        SNAPSHOT_MNT_VALIDMASK,
        SNAPSHOT_MNT_RESERVED1
            | SNAPSHOT_MNT_NOEXEC
            | SNAPSHOT_MNT_NOSUID
            | SNAPSHOT_MNT_NODEV
            | SNAPSHOT_MNT_DONTBROWSE
            | SNAPSHOT_MNT_IGNORE_OWNERSHIP
            | SNAPSHOT_MNT_NOFOLLOW
    );

    assert_eq!(SNAPSHOT_OP_CREATE, 0x01);
    assert_eq!(SNAPSHOT_OP_DELETE, 0x02);
    assert_eq!(SNAPSHOT_OP_RENAME, 0x03);
    assert_eq!(SNAPSHOT_OP_MOUNT, 0x04);
    assert_eq!(SNAPSHOT_OP_REVERT, 0x05);
    assert_eq!(SNAPSHOT_OP_ROOT, 0x06);

    assert_eq!(snapshot_op_name(SNAPSHOT_OP_CREATE), "SNAPSHOT_OP_CREATE");
    assert_eq!(snapshot_op_name(SNAPSHOT_OP_DELETE), "SNAPSHOT_OP_DELETE");
    assert_eq!(snapshot_op_name(SNAPSHOT_OP_RENAME), "SNAPSHOT_OP_RENAME");
    assert_eq!(snapshot_op_name(SNAPSHOT_OP_MOUNT), "SNAPSHOT_OP_MOUNT");
    assert_eq!(snapshot_op_name(SNAPSHOT_OP_REVERT), "SNAPSHOT_OP_REVERT");
    assert_eq!(snapshot_op_name(SNAPSHOT_OP_ROOT), "SNAPSHOT_OP_ROOT");
    assert_eq!(snapshot_op_name(0xFF), "SNAPSHOT_OP_UNKNOWN");
}

#[test]
fn live_getattrlist_with_darwin25_fsopt_and_attr_bits() {
    let mut env = Env::new(2301, 501);
    env.vfs
        .insert_file("/tmp/w23_t6_attr.txt", b"darwin25-attr".to_vec())
        .unwrap();

    let path_va = env.va;
    let al_va = env.va + 0x100;
    let out_va = env.va + 0x200;

    env.write_vm(path_va, b"/tmp/w23_t6_attr.txt\0");
    let al = encode_attrlist(
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID,
        0,
        0,
        0,
        0,
    );
    env.write_vm(al_va, &al);

    let rc = env.call(
        SYS_GETATTRLIST,
        path_va,
        al_va,
        out_va,
        256,
        FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
        0,
    );
    assert_eq!(rc, 0);

    let buf = env.read_vm(out_va, 40);
    let total_len = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let ret_cmn = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let objtype = u32::from_le_bytes(buf[24..28].try_into().unwrap());
    let fileid = u64::from_le_bytes(buf[28..36].try_into().unwrap());

    assert!(total_len >= 36);
    assert_ne!(ret_cmn & ATTR_CMN_OBJTYPE, 0);
    assert_ne!(ret_cmn & ATTR_CMN_FILEID, 0);
    assert_eq!(objtype, VREG_DARWIN);
    assert_ne!(fileid, 0);
}

#[test]
fn live_clonefileat_with_darwin25_flags() {
    let mut env = Env::new(2302, 501);
    let payload = b"wave23-track6-clone-payload";
    env.vfs
        .insert_file("/tmp/w23_t6_src.bin", payload.to_vec())
        .unwrap();

    let src_va = env.va;
    let dst_va = env.va + 0x100;
    env.write_vm(src_va, b"/tmp/w23_t6_src.bin\0");
    env.write_vm(dst_va, b"/tmp/w23_t6_dst.bin\0");

    let rc = env.call(
        SYS_CLONEFILEAT_NUM,
        rxnu_bsd::vfs_clone_usrctl_consts::AT_FDCWD_DARWIN as u64,
        src_va,
        rxnu_bsd::vfs_clone_usrctl_consts::AT_FDCWD_DARWIN as u64,
        dst_va,
        (CLONE_NOFOLLOW | CLONE_ACL) as u64,
        0,
    );
    assert_eq!(rc, 0);

    let src_bytes = env.vfs.read_file_bytes("/tmp/w23_t6_src.bin").unwrap();
    let dst_bytes = env.vfs.read_file_bytes("/tmp/w23_t6_dst.bin").unwrap();
    assert_eq!(src_bytes.as_slice(), payload);
    assert_eq!(dst_bytes.as_slice(), payload);
}
