#![forbid(unsafe_code)]

//! Phase LXV (`M321`, `v64.0.0` GA) — Darwin 25 `pathconf`/`fpathconf`,
//! `FSIOC_FIOSEEKHOLE`/`FSIOC_FIOSEEKDATA`, `vfs.generic.conf` (`msdos` index 5),
//! & `vfs.generic.nspace` (`[3, 0, 10]`) Integration Tests (16 tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CLOSE, SYS_FCNTL, SYS_FFSCTL, SYS_FPATHCONF, SYS_FSCTL, SYS_OPEN, SYS_PATHCONF,
    SYS_SYSCTL, SYS_SYSCTLBYNAME,
};
use rxnu_bsd::syscall::fsctl_consts::{FSIOC_FIOSEEKDATA, FSIOC_FIOSEEKHOLE};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_RDONLY, O_RDWR};
use rxnu_bsd::vfs::pathconf_vfsnspace_p65::{
    compute_seek_data_offset, compute_seek_hole_offset, eval_pathconf_for_mount,
    APFS_LINK_MAX, DARWIN_MAX_NAME_LEN, DARWIN_MAX_PATH_LEN, DARWIN_PIPE_BUF_BYTES,
    DARWIN_POSIX_VERSION_200112, DARWIN_SYMLINK_MAX_LEN, DARWIN_VDISABLE_BYTE, FAT32_LINK_MAX,
    HFSPLUS_LINK_MAX, VFSCONF_TYPENUM_MSDOS, VFS_GENERIC_NSPACE_DEFAULT,
    _PC_2_SYMLINKS, _PC_ALLOC_SIZE_MIN, _PC_ASYNC_IO, _PC_AUTH_OPAQUE_NP, _PC_CASE_PRESERVING,
    _PC_CASE_SENSITIVE, _PC_CHOWN_RESTRICTED, _PC_EXTENDED_SECURITY_NP, _PC_FILESIZEBITS,
    _PC_LINK_MAX, _PC_MAX_CANON, _PC_MAX_INPUT, _PC_MIN_HOLE_SIZE, _PC_NAME_CHARS_MAX,
    _PC_NAME_MAX, _PC_NO_TRUNC, _PC_PATH_MAX, _PC_PIPE_BUF, _PC_PRIO_IO, _PC_REC_INCR_XFER_SIZE,
    _PC_REC_MAX_XFER_SIZE, _PC_REC_MIN_ALIGN, _PC_REC_XFER_ALIGN, _PC_SYMLINK_MAX, _PC_SYNC_IO,
    _PC_VDISABLE, _PC_XATTR_SIZE_BITS,
};
use rxnu_bsd::vfs::xattr_firmlink::VfsMountStatEntry;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs_volfs_punchhole::F_PUNCHHOLE_DARWIN;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

struct TestEnv {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl TestEnv {
    fn new(pid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
        let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(
            0x3D00_0000, false, true, 0x10000, 0, VmProt::RW,
        ).unwrap();
        Self { vfs, router, proc, va }
    }

    fn write_cstr(&self, off: u64, s: &str) -> u64 {
        let mut b = Vec::with_capacity(s.len() + 1);
        b.extend_from_slice(s.as_bytes());
        b.push(0);
        self.write_bytes(off, &b)
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
        dst
    }

    fn read_bytes(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(self.va + off, len).unwrap()
    }

    fn ok(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame6(num, a0, a1, a2, a3, a4, a5), &mut st) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("expected ReturnToUser, got {:?}", other),
        }
    }

    fn err(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let mut st = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame6(num, a0, a1, a2, a3, a4, a5), &mut st) {
            SyscallAction::ReturnBsdError(c) => c,
            other => panic!("expected ReturnBsdError, got {:?}", other),
        }
    }

    fn open(&self, path: &str, flags: i32) -> i32 {
        let p_va = self.write_cstr(0x100, path);
        self.ok(SYS_OPEN, p_va, flags as u64, 0, 0, 0, 0) as i32
    }

    fn punch_hole(&self, fd: i32, offset: i64, length: i64) {
        let mut raw = [0u8; 24];
        raw[8..16].copy_from_slice(&offset.to_le_bytes());
        raw[16..24].copy_from_slice(&length.to_le_bytes());
        let p = self.write_bytes(0x600, &raw);
        assert_eq!(self.ok(SYS_FCNTL, fd as u64, F_PUNCHHOLE_DARWIN as u64, p, 0, 0, 0), 0);
    }

    fn sysctl_read(&self, mib: &[i32], out_off: u64, cap: usize) -> Vec<u8> {
        let mut mib_bytes = Vec::with_capacity(mib.len() * 4);
        for &v in mib {
            mib_bytes.extend_from_slice(&v.to_le_bytes());
        }
        let mib_va = self.write_bytes(0x200, &mib_bytes);
        let out_va = self.write_bytes(out_off, &vec![0u8; cap]);
        let len_va = self.write_bytes(0x300, &(cap as u64).to_le_bytes());
        assert_eq!(self.ok(SYS_SYSCTL, mib_va, mib.len() as u64, out_va, len_va, 0, 0), 0);
        let actual = u64::from_le_bytes(self.read_bytes(0x300, 8).try_into().unwrap()) as usize;
        self.read_bytes(out_off, actual)
    }
}

fn mock_mnt(fstype_name: &'static [u8], fssubtype: u32, bsize: u32, iosize: u32) -> VfsMountStatEntry {
    VfsMountStatEntry {
        fstype_id: 0, fssubtype, fstype_name,
        mnton: String::from("/mnt"), mntfrom: String::from("/dev/disk9s1"),
        bsize, iosize, blocks: 1024, bfree: 512, bavail: 512,
        files: 256, ffree: 128, fsid0: 0x0900_0001, owner: 0, flags: 0,
        vol_name: None, vol_uuid: None,
    }
}

#[test]
fn pathconf_apfs_case_insensitive_core_selectors() {
    let e = TestEnv::new(6501);
    e.vfs.insert_file_with_mode("/tmp/p65_core.txt", 0o644, b"hi".to_vec()).unwrap();
    let p = e.write_cstr(0x200, "/tmp/p65_core.txt");
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_NAME_MAX as u64, 0, 0, 0, 0), DARWIN_MAX_NAME_LEN);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_PATH_MAX as u64, 0, 0, 0, 0), DARWIN_MAX_PATH_LEN);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_PIPE_BUF as u64, 0, 0, 0, 0), DARWIN_PIPE_BUF_BYTES);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_CASE_SENSITIVE as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_CASE_PRESERVING as u64, 0, 0, 0, 0), 1);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_LINK_MAX as u64, 0, 0, 0, 0), APFS_LINK_MAX);
}

#[test]
fn pathconf_apfs_darwin25_extended_selectors() {
    let e = TestEnv::new(6502);
    e.vfs.insert_file_with_mode("/tmp/p65_ext.txt", 0o644, b"ext".to_vec()).unwrap();
    let p = e.write_cstr(0x200, "/tmp/p65_ext.txt");
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_EXTENDED_SECURITY_NP as u64, 0, 0, 0, 0), 1);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_AUTH_OPAQUE_NP as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_2_SYMLINKS as u64, 0, 0, 0, 0), 1);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_FILESIZEBITS as u64, 0, 0, 0, 0), 64);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_XATTR_SIZE_BITS as u64, 0, 0, 0, 0), 64);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_MIN_HOLE_SIZE as u64, 0, 0, 0, 0), 4096);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_ALLOC_SIZE_MIN as u64, 0, 0, 0, 0), 4096);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_SYMLINK_MAX as u64, 0, 0, 0, 0), DARWIN_SYMLINK_MAX_LEN);
}

#[test]
fn pathconf_posix_constants_and_rec_xfer() {
    let e = TestEnv::new(6503);
    e.vfs.insert_file_with_mode("/tmp/p65_posix.txt", 0o644, b"posix".to_vec()).unwrap();
    let p = e.write_cstr(0x200, "/tmp/p65_posix.txt");
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_MAX_CANON as u64, 0, 0, 0, 0), 1024);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_MAX_INPUT as u64, 0, 0, 0, 0), 1024);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_NAME_CHARS_MAX as u64, 0, 0, 0, 0), 255);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_CHOWN_RESTRICTED as u64, 0, 0, 0, 0), DARWIN_POSIX_VERSION_200112);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_NO_TRUNC as u64, 0, 0, 0, 0), DARWIN_POSIX_VERSION_200112);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_VDISABLE as u64, 0, 0, 0, 0), DARWIN_VDISABLE_BYTE);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_ASYNC_IO as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_PRIO_IO as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_SYNC_IO as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_REC_MIN_ALIGN as u64, 0, 0, 0, 0), 4096);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_REC_XFER_ALIGN as u64, 0, 0, 0, 0), 4096);
    assert!(e.ok(SYS_PATHCONF, p, _PC_REC_INCR_XFER_SIZE as u64, 0, 0, 0, 0) >= 4096);
    assert!(e.ok(SYS_PATHCONF, p, _PC_REC_MAX_XFER_SIZE as u64, 0, 0, 0, 0) >= 4096);
}

#[test]
fn pathconf_devfs_semantics() {
    let e = TestEnv::new(6504);
    let p = e.write_cstr(0x200, "/dev/null");
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_CASE_SENSITIVE as u64, 0, 0, 0, 0), 1);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_MIN_HOLE_SIZE as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_EXTENDED_SECURITY_NP as u64, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PATHCONF, p, _PC_FILESIZEBITS as u64, 0, 0, 0, 0), 32);
}

#[test]
fn pathconf_nonexistent_path_returns_enoent() {
    let e = TestEnv::new(6505);
    let p = e.write_cstr(0x200, "/tmp/does_not_exist_p65");
    assert_eq!(e.err(SYS_PATHCONF, p, _PC_NAME_MAX as u64, 0, 0, 0, 0), Errno::Enoent as u32);
}

#[test]
fn pathconf_invalid_selector_returns_einval() {
    let e = TestEnv::new(6506);
    e.vfs.insert_file_with_mode("/tmp/p65_inv.txt", 0o644, b"x".to_vec()).unwrap();
    let p = e.write_cstr(0x200, "/tmp/p65_inv.txt");
    for bad in [0i32, -1i32, 999i32] {
        assert_eq!(e.err(SYS_PATHCONF, p, bad as i64 as u64, 0, 0, 0, 0), Errno::Einval as u32);
    }
}

#[test]
fn fpathconf_valid_fd_and_bad_fd() {
    let e = TestEnv::new(6507);
    e.vfs.insert_file_with_mode("/tmp/p65_fd.txt", 0o644, b"fd".to_vec()).unwrap();
    let fd = e.open("/tmp/p65_fd.txt", O_RDONLY);
    assert_eq!(e.ok(SYS_FPATHCONF, fd as u64, _PC_LINK_MAX as u64, 0, 0, 0, 0), APFS_LINK_MAX);
    assert_eq!(e.ok(SYS_FPATHCONF, fd as u64, _PC_PIPE_BUF as u64, 0, 0, 0, 0), DARWIN_PIPE_BUF_BYTES);
    assert_eq!(e.err(SYS_FPATHCONF, 99, _PC_NAME_MAX as u64, 0, 0, 0, 0), Errno::Ebadf as u32);
    let _ = e.ok(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn pathconf_mount_eval_hfs_and_msdos_matrix() {
    let hfs = mock_mnt(b"hfs", 1, 4096, 65536);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_LINK_MAX).unwrap(), HFSPLUS_LINK_MAX);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_XATTR_SIZE_BITS).unwrap(), 32);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_MIN_HOLE_SIZE).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_CASE_SENSITIVE).unwrap(), 0);

    let msdos = mock_mnt(b"msdos", 0, 4096, 4096);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_LINK_MAX).unwrap(), FAT32_LINK_MAX);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_2_SYMLINKS).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_SYMLINK_MAX).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_FILESIZEBITS).unwrap(), 32);

    let apfs_cs = mock_mnt(b"apfs", 2, 4096, 1_048_576);
    assert_eq!(eval_pathconf_for_mount(&apfs_cs, _PC_CASE_SENSITIVE).unwrap(), 1);
    assert_eq!(eval_pathconf_for_mount(&apfs_cs, _PC_MIN_HOLE_SIZE).unwrap(), 4096);
}

#[test]
fn fsctl_fioseekhole_and_fioseekdata_sparse_file() {
    let e = TestEnv::new(6509);
    let file_size = 24_576u64;
    e.vfs.insert_file_with_mode("/tmp/p65_sparse.bin", 0o644, vec![0xAA; file_size as usize]).unwrap();
    let fd = e.open("/tmp/p65_sparse.bin", O_RDWR);
    e.punch_hole(fd, 4096, 8192);
    let _ = e.ok(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);

    let p = e.write_cstr(0x200, "/tmp/p65_sparse.bin");
    let query = |cmd: u64, start: i64| -> i64 {
        let va = e.write_bytes(0x400, &start.to_le_bytes());
        assert_eq!(e.ok(SYS_FSCTL, p, cmd, va, 0, 0, 0), 0);
        i64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap())
    };
    assert_eq!(query(FSIOC_FIOSEEKHOLE, 0), 4096);
    assert_eq!(query(FSIOC_FIOSEEKHOLE, 4096), 4096);
    assert_eq!(query(FSIOC_FIOSEEKDATA, 4096), 12288);
    assert_eq!(query(FSIOC_FIOSEEKHOLE, 12288), file_size as i64);
}

#[test]
fn fsctl_fioseekhole_dense_file_returns_eof() {
    let e = TestEnv::new(6510);
    e.vfs.insert_file_with_mode("/tmp/p65_dense.bin", 0o644, vec![0xBB; 8192]).unwrap();
    let p = e.write_cstr(0x200, "/tmp/p65_dense.bin");
    let va = e.write_bytes(0x400, &0i64.to_le_bytes());
    assert_eq!(e.ok(SYS_FSCTL, p, FSIOC_FIOSEEKHOLE, va, 0, 0, 0), 0);
    assert_eq!(i64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap()), 8192);
    let va2 = e.write_bytes(0x400, &0i64.to_le_bytes());
    assert_eq!(e.ok(SYS_FSCTL, p, FSIOC_FIOSEEKDATA, va2, 0, 0, 0), 0);
    assert_eq!(i64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap()), 0);
}

#[test]
fn fsctl_fioseekhole_merges_overlapping_and_adjacent_holes() {
    let holes = [(8192, 4096), (4096, 4096), (6144, 4096), (12288, 2048)];
    assert_eq!(compute_seek_hole_offset(16384, &holes, 0).unwrap(), 4096);
    assert_eq!(compute_seek_data_offset(16384, &holes, 4096).unwrap(), 14336);
    assert_eq!(compute_seek_hole_offset(16384, &holes, 14336).unwrap(), 16384);
    assert_eq!(compute_seek_data_offset(16384, &[(0, 16384)], 0), Err(Errno::Enxio));
}

#[test]
fn fsctl_fioseekhole_error_paths() {
    let e = TestEnv::new(6512);
    e.vfs.insert_file_with_mode("/tmp/p65_err.bin", 0o644, vec![0xCC; 4096]).unwrap();
    let p = e.write_cstr(0x200, "/tmp/p65_err.bin");
    assert_eq!(e.err(SYS_FSCTL, p, FSIOC_FIOSEEKHOLE, 0, 0, 0, 0), Errno::Efault as u32);
    let neg = e.write_bytes(0x400, &(-1i64).to_le_bytes());
    assert_eq!(e.err(SYS_FSCTL, p, FSIOC_FIOSEEKHOLE, neg, 0, 0, 0), Errno::Einval as u32);
    let eof = e.write_bytes(0x400, &4096i64.to_le_bytes());
    assert_eq!(e.err(SYS_FSCTL, p, FSIOC_FIOSEEKHOLE, eof, 0, 0, 0), Errno::Enxio as u32);
    let dir = e.write_cstr(0x280, "/tmp");
    let zero = e.write_bytes(0x400, &0i64.to_le_bytes());
    assert_eq!(e.err(SYS_FSCTL, dir, FSIOC_FIOSEEKHOLE, zero, 0, 0, 0), Errno::Eisdir as u32);
}

#[test]
fn ffsctl_fioseekhole_by_fd() {
    let e = TestEnv::new(6513);
    e.vfs.insert_file_with_mode("/tmp/p65_ffs.bin", 0o644, vec![0xDD; 16384]).unwrap();
    let fd = e.open("/tmp/p65_ffs.bin", O_RDWR);
    e.punch_hole(fd, 4096, 4096);
    let va = e.write_bytes(0x400, &0i64.to_le_bytes());
    assert_eq!(e.ok(SYS_FFSCTL, fd as u64, FSIOC_FIOSEEKHOLE, va, 0, 0, 0), 0);
    assert_eq!(i64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap()), 4096);
    let _ = e.ok(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn sysctl_vfs_generic_conf_includes_msdos_index5() {
    let e = TestEnv::new(6514);
    let max_b = e.sysctl_read(&[3, 0, 1], 0x400, 4);
    assert_eq!(i32::from_le_bytes(max_b.try_into().unwrap()), 5);
    let conf = e.sysctl_read(&[3, 0, 2, 5], 0x500, 40);
    assert_eq!(conf.len(), 40);
    assert_eq!(&conf[4..9], b"msdos");
    assert_eq!(i32::from_le_bytes(conf[20..24].try_into().unwrap()), VFSCONF_TYPENUM_MSDOS);
}

#[test]
fn sysctl_vfs_generic_nspace_oid_and_name_lookup() {
    let e = TestEnv::new(6515);
    let name_va = e.write_cstr(0x200, "vfs.generic.nspace");
    let out_va = e.write_bytes(0x400, &[0u8; 4]);
    let len_va = e.write_bytes(0x300, &4u64.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTLBYNAME, name_va, 18, out_va, len_va, 0, 0), 0);
    assert_eq!(i32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), VFS_GENERIC_NSPACE_DEFAULT);

    let mib_q = e.write_bytes(0x280, &[0i32, 3].into_iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>());
    let oid_buf = e.write_bytes(0x480, &[0u8; 16]);
    let oid_len = e.write_bytes(0x340, &16u64.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTL, mib_q, 2, oid_buf, oid_len, name_va, 18), 0);
    let got_mib = e.read_bytes(0x480, 12);
    assert_eq!(got_mib, [3i32, 0, 10].into_iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>());

    let fmt = e.sysctl_read(&[0, 4, 3, 0, 10], 0x500, 16);
    assert_eq!(&fmt[4..6], b"I\0");
}

#[test]
fn vfs_live_conf_refcount_tracks_active_mounts() {
    let e = TestEnv::new(6516);
    assert!(e.vfs.live_vfsconf_refcount(b"apfs") >= 1);
    assert_eq!(e.vfs.live_vfsconf_refcount(b"devfs"), 1);
    assert_eq!(e.vfs.live_vfsconf_refcount(b"msdos"), 0);
}
