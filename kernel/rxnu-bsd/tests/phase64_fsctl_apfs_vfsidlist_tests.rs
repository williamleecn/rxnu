#![forbid(unsafe_code)]

//! Phase LXIV (`M316`, `v63.0.0` GA) — Darwin 25 APFS & VFS `fsctl` / `ffsctl` (`#242` / `#245`)
//! Extended Volume, CoW Clone Info, Sparse Extent, Directory Stats, Low-Disk Watermark Multiplexer,
//! & `vfs.generic.vfsidlist` (`[3, 0, 5]`) Integration Tests for macOS 26.7.3 Tahoe (`25G342`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_apfs::{ApfsVolume, NativeApfsVolume, APFS_VOL_ROLE_DATA};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    AT_FDCWD_DARWIN, SYS_CLONEFILEAT, SYS_CLOSE, SYS_FCLONEFILEAT, SYS_FCNTL, SYS_FFSCTL,
    SYS_FSCTL, SYS_OPEN, SYS_SYSCTL, SYS_SYSCTLBYNAME,
};
use rxnu_bsd::syscall::fsctl_consts::{
    APFSIOC_GET_CLONE_INFO, APFSIOC_GET_DIR_STATS_EXT, APFSIOC_GET_NEAR_LOW_DISK, APFSIOC_IS_SPARSE,
    APFSIOC_MAINTAIN_DIR_STATS, APFSIOC_SET_NEAR_LOW_DISK, APFS_CLONE_INFO_FLAG_CLONED,
    DEFAULT_APFS_NEAR_LOW_DISK_BYTES, FSOPT_NOFOLLOW, HFSIOC_VOLUME_STATUS, VQ_LOWDISK,
    VQ_VERYLOWDISK,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_DIRECTORY, O_RDONLY, O_RDWR};
use rxnu_bsd::vfs::fsctl_apfs_vol_p64::{
    ApfsCloneInfoWire, ApfsDirStatsExtWire, APFS_CLONE_INFO_WIRE_SIZE,
    APFS_DIR_STATS_EXT_WIRE_SIZE, DARWIN_FSID_WIRE_SIZE,
};
use rxnu_bsd::vfs::{provision_dynamic_ramdisk_in_vfs, RamFs};
use rxnu_bsd::vfs_clone_usrctl_consts::CLONE_NOFOLLOW;
use rxnu_bsd::vfs_volfs_punchhole::{DarwinFPunchHole, F_PUNCHHOLE_DARWIN};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::RamBlockDevice;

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
            0x3C00_0000, false, true, 0x10000, 0, VmProt::RW,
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
}

#[test]
fn test_m316_ioctl_constants_and_wire_struct_roundtrip() {
    assert_eq!((APFSIOC_GET_CLONE_INFO, APFS_CLONE_INFO_FLAG_CLONED), (0x4010_4A3D, 0x1));
    assert_eq!(APFSIOC_IS_SPARSE, 0x4004_4A1A);
    assert_eq!((APFSIOC_GET_NEAR_LOW_DISK, APFSIOC_SET_NEAR_LOW_DISK), (0x4008_4A12, 0x8008_4A13));
    assert_eq!(DEFAULT_APFS_NEAR_LOW_DISK_BYTES, 536_870_912);
    assert_eq!((HFSIOC_VOLUME_STATUS, VQ_LOWDISK, VQ_VERYLOWDISK), (0x4004_6818, 0x0002, 0x0200));
    assert_eq!((APFSIOC_GET_DIR_STATS_EXT, APFSIOC_MAINTAIN_DIR_STATS), (0xC020_4A37, 0xC020_4A37));

    let ci = ApfsCloneInfoWire { private_id: 0x1122_3344_5566_7788, clone_flags: 1 };
    assert_eq!(ApfsCloneInfoWire::decode_le(&ci.encode_le()), ci);
    let ds = ApfsDirStatsExtWire { num_children: 42, total_size: 98_304, chained_key: 0xABCD, flags: 7 };
    assert_eq!(ApfsDirStatsExtWire::decode_le(&ds.encode_le()), ds);
}

#[test]
fn test_apfsioc_get_clone_info_uncloned_vs_clonefileat_by_path() {
    let e = TestEnv::new(6401);
    e.vfs.insert_file_with_mode("/tmp/orig.bin", 0o644, vec![0x5A; 4096]).unwrap();
    e.vfs.insert_file_with_mode("/tmp/plain.bin", 0o644, vec![0x11; 512]).unwrap();
    let orig_ino = e.vfs.stat_path_ex("/tmp/orig.bin", false).unwrap().ino;

    let p_orig = e.write_cstr(0x200, "/tmp/orig.bin");
    let out_va = e.write_bytes(0x400, &[0u8; APFS_CLONE_INFO_WIRE_SIZE]);
    assert_eq!(e.ok(SYS_FSCTL, p_orig, APFSIOC_GET_CLONE_INFO, out_va, 0, 0, 0), 0);
    let before = ApfsCloneInfoWire::decode_le(&e.read_bytes(0x400, 16).try_into().unwrap());
    assert_eq!((before.private_id, before.clone_flags), (orig_ino, 0));

    let p_dst = e.write_cstr(0x300, "/tmp/cloned.bin");
    let at = AT_FDCWD_DARWIN as i64 as u64;
    assert_eq!(e.ok(SYS_CLONEFILEAT, at, p_orig, at, p_dst, 0, 0), 0);

    let dst_ino = e.vfs.stat_path_ex("/tmp/cloned.bin", false).unwrap().ino;
    assert_ne!(dst_ino, orig_ino);
    assert_eq!(e.ok(SYS_FSCTL, p_dst, APFSIOC_GET_CLONE_INFO, out_va, 0, 0, 0), 0);
    let cloned = ApfsCloneInfoWire::decode_le(&e.read_bytes(0x400, 16).try_into().unwrap());
    assert_eq!((cloned.private_id, cloned.clone_flags), (dst_ino, APFS_CLONE_INFO_FLAG_CLONED));

    assert_eq!(e.ok(SYS_FSCTL, p_orig, APFSIOC_GET_CLONE_INFO, out_va, 0, 0, 0), 0);
    let src_after = ApfsCloneInfoWire::decode_le(&e.read_bytes(0x400, 16).try_into().unwrap());
    assert_eq!(src_after.clone_flags, APFS_CLONE_INFO_FLAG_CLONED);

    let p_plain = e.write_cstr(0x380, "/tmp/plain.bin");
    assert_eq!(e.ok(SYS_FSCTL, p_plain, APFSIOC_GET_CLONE_INFO, out_va, 0, 0, 0), 0);
    assert_eq!(ApfsCloneInfoWire::decode_le(&e.read_bytes(0x400, 16).try_into().unwrap()).clone_flags, 0);
}

#[test]
fn test_apfsioc_get_clone_info_fclonefileat_and_ffsctl_by_fd() {
    let e = TestEnv::new(6402);
    e.vfs.insert_file_with_mode("/tmp/fsrc.bin", 0o600, b"tahoe-cow-payload".to_vec()).unwrap();
    let src_fd = e.open("/tmp/fsrc.bin", O_RDONLY);
    let p_dst = e.write_cstr(0x200, "/tmp/fdst.bin");
    assert_eq!(e.ok(SYS_FCLONEFILEAT, src_fd as u64, AT_FDCWD_DARWIN as i64 as u64, p_dst, 0, 0, 0), 0);

    let dst_fd = e.open("/tmp/fdst.bin", O_RDONLY);
    let out_va = e.write_bytes(0x500, &[0u8; 16]);
    assert_eq!(e.ok(SYS_FFSCTL, dst_fd as u64, APFSIOC_GET_CLONE_INFO, out_va, 0, 0, 0), 0);
    let info = ApfsCloneInfoWire::decode_le(&e.read_bytes(0x500, 16).try_into().unwrap());
    assert_eq!(info.private_id, e.vfs.stat_path_ex("/tmp/fdst.bin", false).unwrap().ino);
    assert_eq!(info.clone_flags, APFS_CLONE_INFO_FLAG_CLONED);
    let _ = e.ok(SYS_CLOSE, src_fd as u64, 0, 0, 0, 0, 0);
    let _ = e.ok(SYS_CLOSE, dst_fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn test_apfsioc_get_clone_info_symlink_fsopt_nofollow() {
    let e = TestEnv::new(6403);
    e.vfs.insert_file_with_mode("/tmp/real_target.txt", 0o644, b"target".to_vec()).unwrap();
    e.vfs.insert_symlink("/tmp/link_src", "/tmp/real_target.txt").unwrap();
    let (p_src, p_dst) = (e.write_cstr(0x200, "/tmp/link_src"), e.write_cstr(0x300, "/tmp/link_clone"));
    let at = AT_FDCWD_DARWIN as i64 as u64;
    assert_eq!(e.ok(SYS_CLONEFILEAT, at, p_src, at, p_dst, CLONE_NOFOLLOW as u64, 0), 0);

    let out_va = e.write_bytes(0x500, &[0u8; 16]);
    assert_eq!(e.ok(SYS_FSCTL, p_dst, APFSIOC_GET_CLONE_INFO, out_va, FSOPT_NOFOLLOW as u64, 0, 0), 0);
    let link_info = ApfsCloneInfoWire::decode_le(&e.read_bytes(0x500, 16).try_into().unwrap());
    let link_ino = e.vfs.stat_path_ex("/tmp/link_clone", false).unwrap().ino;
    let target_ino = e.vfs.stat_path_ex("/tmp/real_target.txt", false).unwrap().ino;
    assert_eq!((link_info.private_id, link_info.clone_flags), (link_ino, APFS_CLONE_INFO_FLAG_CLONED));
    assert_ne!(link_ino, target_ino);

    assert_eq!(e.ok(SYS_FSCTL, p_dst, APFSIOC_GET_CLONE_INFO, out_va, 0, 0, 0), 0);
    let followed = ApfsCloneInfoWire::decode_le(&e.read_bytes(0x500, 16).try_into().unwrap());
    assert_eq!((followed.private_id, followed.clone_flags), (target_ino, 0));
}

#[test]
fn test_apfsioc_is_sparse_dense_vs_fcntl_punchhole() {
    let e = TestEnv::new(6404);
    e.vfs.insert_file_with_mode("/tmp/sparse.bin", 0o644, vec![0u8; 8192]).unwrap();
    let p_va = e.write_cstr(0x200, "/tmp/sparse.bin");
    let flag_va = e.write_bytes(0x400, &99u32.to_le_bytes());

    assert_eq!(e.ok(SYS_FSCTL, p_va, APFSIOC_IS_SPARSE, flag_va, 0, 0, 0), 0);
    assert_eq!(u32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), 0);

    let fd = e.open("/tmp/sparse.bin", O_RDWR);
    let fp = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 0, fp_length: 4096 };
    let fp_va = e.write_bytes(0x480, &fp.encode_le());
    assert_eq!(e.ok(SYS_FCNTL, fd as u64, F_PUNCHHOLE_DARWIN as u64, fp_va, 0, 0, 0), 0);

    assert_eq!(e.ok(SYS_FFSCTL, fd as u64, APFSIOC_IS_SPARSE, flag_va, 0, 0, 0), 0);
    assert_eq!(u32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), 1);

    e.write_bytes(0x400, &0u32.to_le_bytes());
    assert_eq!(e.ok(SYS_FSCTL, p_va, APFSIOC_IS_SPARSE, flag_va, 0, 0, 0), 0);
    assert_eq!(u32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), 1);
    let _ = e.ok(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn test_apfsioc_near_low_disk_default_and_per_mount_isolation() {
    let e = TestEnv::new(6405);
    e.vfs.enable_data_volume_firmlinks();
    let (p_root, p_data) = (e.write_cstr(0x200, "/"), e.write_cstr(0x280, "/Users"));
    let wm_va = e.write_bytes(0x400, &[0u8; 8]);

    assert_eq!(e.ok(SYS_FSCTL, p_root, APFSIOC_GET_NEAR_LOW_DISK, wm_va, 0, 0, 0), 0);
    assert_eq!(u64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap()), DEFAULT_APFS_NEAR_LOW_DISK_BYTES);

    let custom_root_wm: u64 = 1_073_741_824;
    e.write_bytes(0x400, &custom_root_wm.to_le_bytes());
    assert_eq!(e.ok(SYS_FSCTL, p_root, APFSIOC_SET_NEAR_LOW_DISK, wm_va, 0, 0, 0), 0);

    e.write_bytes(0x400, &0u64.to_le_bytes());
    assert_eq!(e.ok(SYS_FSCTL, p_root, APFSIOC_GET_NEAR_LOW_DISK, wm_va, 0, 0, 0), 0);
    assert_eq!(u64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap()), custom_root_wm);

    assert_eq!(e.ok(SYS_FSCTL, p_data, APFSIOC_GET_NEAR_LOW_DISK, wm_va, 0, 0, 0), 0);
    assert_eq!(u64::from_le_bytes(e.read_bytes(0x400, 8).try_into().unwrap()), DEFAULT_APFS_NEAR_LOW_DISK_BYTES);
}

#[test]
fn test_hfsioc_volume_status_healthy_lowdisk_and_verylowdisk_thresholds() {
    let e = TestEnv::new(6406);
    let root_fd = e.open("/", O_RDONLY | O_DIRECTORY);
    let st_va = e.write_bytes(0x400, &0xFFFFu32.to_le_bytes());
    let wm_va = e.write_bytes(0x480, &[0u8; 8]);

    assert_eq!(e.ok(SYS_FFSCTL, root_fd as u64, HFSIOC_VOLUME_STATUS, st_va, 0, 0, 0), 0);
    assert_eq!(u32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), 0);

    e.write_bytes(0x480, &1_073_741_824u64.to_le_bytes());
    assert_eq!(e.ok(SYS_FFSCTL, root_fd as u64, APFSIOC_SET_NEAR_LOW_DISK, wm_va, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_FFSCTL, root_fd as u64, HFSIOC_VOLUME_STATUS, st_va, 0, 0, 0), 0);
    assert_eq!(u32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), VQ_LOWDISK);

    e.write_bytes(0x480, &4_294_967_296u64.to_le_bytes());
    assert_eq!(e.ok(SYS_FFSCTL, root_fd as u64, APFSIOC_SET_NEAR_LOW_DISK, wm_va, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_FFSCTL, root_fd as u64, HFSIOC_VOLUME_STATUS, st_va, 0, 0, 0), 0);
    assert_eq!(u32::from_le_bytes(e.read_bytes(0x400, 4).try_into().unwrap()), VQ_LOWDISK | VQ_VERYLOWDISK);
    let _ = e.ok(SYS_CLOSE, root_fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn test_apfsioc_get_dir_stats_ext_recursive_tree_and_ffsctl() {
    let e = TestEnv::new(6407);
    e.vfs.mkdir("/tmp/dirstats").unwrap();
    e.vfs.mkdir("/tmp/dirstats/sub").unwrap();
    e.vfs.insert_file_with_mode("/tmp/dirstats/a.dat", 0o644, vec![1u8; 1000]).unwrap();
    e.vfs.insert_file_with_mode("/tmp/dirstats/sub/b.dat", 0o644, vec![2u8; 2500]).unwrap();
    e.vfs.insert_symlink("/tmp/dirstats/sub/up", "..").unwrap();

    let dir_ino = e.vfs.stat_path_ex("/tmp/dirstats", false).unwrap().ino;
    let p_dir = e.write_cstr(0x200, "/tmp/dirstats");
    let req = ApfsDirStatsExtWire { num_children: 0, total_size: 0, chained_key: 0, flags: 0x3 };
    let buf_va = e.write_bytes(0x500, &req.encode_le());

    assert_eq!(e.ok(SYS_FSCTL, p_dir, APFSIOC_GET_DIR_STATS_EXT, buf_va, 0, 0, 0), 0);
    let out = ApfsDirStatsExtWire::decode_le(&e.read_bytes(0x500, APFS_DIR_STATS_EXT_WIRE_SIZE).try_into().unwrap());
    assert_eq!((out.num_children, out.total_size, out.chained_key, out.flags), (4, 3502, dir_ino, 0x3));

    let dir_fd = e.open("/tmp/dirstats", O_RDONLY | O_DIRECTORY);
    e.write_bytes(0x500, &[0u8; 32]);
    assert_eq!(e.ok(SYS_FFSCTL, dir_fd as u64, APFSIOC_MAINTAIN_DIR_STATS, buf_va, 0, 0, 0), 0);
    let out2 = ApfsDirStatsExtWire::decode_le(&e.read_bytes(0x500, 32).try_into().unwrap());
    assert_eq!((out2.num_children, out2.total_size), (4, 3502));
    let _ = e.ok(SYS_CLOSE, dir_fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn test_apfsioc_get_dir_stats_ext_enotdir_on_regular_file() {
    let e = TestEnv::new(6408);
    e.vfs.insert_file_with_mode("/tmp/not_a_dir.txt", 0o644, b"hello".to_vec()).unwrap();
    let (p_va, buf_va) = (e.write_cstr(0x200, "/tmp/not_a_dir.txt"), e.write_bytes(0x500, &[0u8; 32]));
    assert_eq!(e.err(SYS_FSCTL, p_va, APFSIOC_GET_DIR_STATS_EXT, buf_va, 0, 0, 0), Errno::Enotdir.code());
    let fd = e.open("/tmp/not_a_dir.txt", O_RDONLY);
    assert_eq!(e.err(SYS_FFSCTL, fd as u64, APFSIOC_GET_DIR_STATS_EXT, buf_va, 0, 0, 0), Errno::Enotdir.code());
    let _ = e.ok(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
}

#[test]
fn test_fsctl_and_ffsctl_efault_enoent_ebadf_error_handling() {
    let e = TestEnv::new(6409);
    let p_root = e.write_cstr(0x200, "/");
    for cmd in [
        APFSIOC_GET_CLONE_INFO, APFSIOC_IS_SPARSE, APFSIOC_GET_NEAR_LOW_DISK,
        APFSIOC_SET_NEAR_LOW_DISK, HFSIOC_VOLUME_STATUS, APFSIOC_GET_DIR_STATS_EXT,
    ] {
        assert_eq!(e.err(SYS_FSCTL, p_root, cmd, 0, 0, 0, 0), Errno::Efault.code());
    }
    let (p_missing, buf_va) = (e.write_cstr(0x300, "/tmp/does_not_exist_p64"), e.write_bytes(0x500, &[0u8; 32]));
    assert_eq!(e.err(SYS_FSCTL, p_missing, APFSIOC_IS_SPARSE, buf_va, 0, 0, 0), Errno::Enoent.code());
    assert_eq!(e.err(SYS_FFSCTL, 999, HFSIOC_VOLUME_STATUS, buf_va, 0, 0, 0), Errno::Ebadf.code());
}

#[test]
fn test_sysctl_vfs_generic_vfsidlist_mib_and_size_probe() {
    let e = TestEnv::new(6410);
    let mib_bytes: Vec<u8> = [3i32, 0, 5].iter().flat_map(|v| v.to_le_bytes()).collect();
    let (mib_va, len_va) = (e.write_bytes(0x200, &mib_bytes), e.write_bytes(0x240, &0usize.to_le_bytes()));

    assert_eq!(e.ok(SYS_SYSCTL, mib_va, 3, 0, len_va, 0, 0), 0);
    let probed_len = usize::from_le_bytes(e.read_bytes(0x240, 8).try_into().unwrap());
    let mounts = e.vfs.active_mount_entries();
    assert_eq!(probed_len, mounts.len() * DARWIN_FSID_WIRE_SIZE);
    assert!(probed_len >= 16);

    let out_va = e.write_bytes(0x400, &vec![0u8; probed_len]);
    e.write_bytes(0x240, &probed_len.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTL, mib_va, 3, out_va, len_va, 0, 0), 0);
    let raw = e.read_bytes(0x400, probed_len);
    for (idx, mnt) in mounts.iter().enumerate() {
        let b = idx * 8;
        let fsid0 = i32::from_le_bytes(raw[b..b + 4].try_into().unwrap());
        let fstype = i32::from_le_bytes(raw[b + 4..b + 8].try_into().unwrap());
        assert_eq!((fsid0, fstype), (mnt.fsid0, mnt.fstype_id as i32));
    }
}

#[test]
fn test_sysctlbyname_vfsidlist_dynamic_apfs_mount_and_enomem() {
    let e = TestEnv::new(6411);
    let name_str = "vfs.generic.vfsidlist";
    let (name_va, len_va) = (e.write_cstr(0x100, name_str), e.write_bytes(0x180, &0usize.to_le_bytes()));

    assert_eq!(e.ok(SYS_SYSCTLBYNAME, name_va, name_str.len() as u64, 0, len_va, 0, 0), 0);
    assert_eq!(usize::from_le_bytes(e.read_bytes(0x180, 8).try_into().unwrap()), 16);

    e.vfs.enable_data_volume_firmlinks();
    e.write_bytes(0x180, &0usize.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTLBYNAME, name_va, name_str.len() as u64, 0, len_va, 0, 0), 0);
    assert_eq!(usize::from_le_bytes(e.read_bytes(0x180, 8).try_into().unwrap()), 24);

    let (_unit, bsd_name, vdisk) = provision_dynamic_ramdisk_in_vfs(&e.vfs, 8192, 4096).unwrap();
    let (bdev, lba) = vdisk.backing_block_device_and_start_lba().unwrap();
    NativeApfsVolume::format_on_device(bdev, lba, 1024, "TahoeScratch", APFS_VOL_ROLE_DATA, true).unwrap();
    e.vfs.mkdir("/Volumes").unwrap();
    e.vfs.mkdir("/Volumes/TahoeScratch").unwrap();
    e.vfs.mount_dynamic_native_apfs_from_fspec_with_owner(
        &format!("/dev/{}", bsd_name), "/Volumes/TahoeScratch", 0, 0x0100_0055, 0,
    ).unwrap();

    e.write_bytes(0x180, &8usize.to_le_bytes());
    let out_va = e.write_bytes(0x400, &[0u8; 64]);
    assert_eq!(e.err(SYS_SYSCTLBYNAME, name_va, name_str.len() as u64, out_va, len_va, 0, 0), Errno::Enomem.code());

    e.write_bytes(0x180, &64usize.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTLBYNAME, name_va, name_str.len() as u64, out_va, len_va, 0, 0), 0);
    assert_eq!(usize::from_le_bytes(e.read_bytes(0x180, 8).try_into().unwrap()), 32);
    let raw = e.read_bytes(0x400, 32);
    assert_eq!(i32::from_le_bytes(raw[24..28].try_into().unwrap()), 0x0100_0055);
    assert_eq!(i32::from_le_bytes(raw[28..32].try_into().unwrap()), 0x1A);
}

#[test]
fn test_ctl_sysctl_meta_introspection_for_vfsidlist() {
    let e = TestEnv::new(6412);
    let mib_n2o: Vec<u8> = [0i32, 3].iter().flat_map(|v| v.to_le_bytes()).collect();
    let mib_va = e.write_bytes(0x100, &mib_n2o);
    let name_s = "vfs.generic.vfsidlist";
    let (newp, out_va) = (e.write_cstr(0x140, name_s), e.write_bytes(0x200, &[0u8; 64]));
    let len_va = e.write_bytes(0x1C0, &64usize.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTL, mib_va, 2, out_va, len_va, newp, name_s.len() as u64), 0);
    let oid_raw = e.read_bytes(0x200, 12);
    assert_eq!(oid_raw, [3i32, 0, 5].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>());

    let mib_nm: Vec<u8> = [0i32, 1, 3, 0, 5].iter().flat_map(|v| v.to_le_bytes()).collect();
    let nm_va = e.write_bytes(0x280, &mib_nm);
    e.write_bytes(0x1C0, &64usize.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTL, nm_va, 5, out_va, len_va, 0, 0), 0);
    let nlen = usize::from_le_bytes(e.read_bytes(0x1C0, 8).try_into().unwrap());
    assert_eq!(&e.read_bytes(0x200, nlen), b"vfs.generic.vfsidlist\0");

    let mib_nx: Vec<u8> = [0i32, 2, 3, 0, 1].iter().flat_map(|v| v.to_le_bytes()).collect();
    let nx_va = e.write_bytes(0x300, &mib_nx);
    e.write_bytes(0x1C0, &64usize.to_le_bytes());
    assert_eq!(e.ok(SYS_SYSCTL, nx_va, 5, out_va, len_va, 0, 0), 0);
    assert_eq!(e.read_bytes(0x200, 12), oid_raw);
}

#[test]
fn test_split_rxnu_apfs_cow_ops_and_telemetry_snapshot() {
    let dev = RamBlockDevice::new_zeroed(1024);
    let bdev = dev.as_ref();
    let mut vol = ApfsVolume::format_on_block_device(bdev, "TahoeData", APFS_VOL_ROLE_DATA).unwrap();
    vol.commit_mkdir_cow("/etc", 0o755, Some(bdev)).unwrap();
    vol.commit_write_file_with_mode_cow("/etc/hosts", 0o644, b"127.0.0.1 localhost".to_vec(), Some(bdev)).unwrap();
    vol.commit_symlink_cow("/etc/hosts.lnk", "/etc/hosts", Some(bdev)).unwrap();
    vol.commit_set_xattr_cow("/etc/hosts", "com.apple.FinderInfo", vec![7u8; 32], Some(bdev)).unwrap();
    assert_eq!(vol.list_xattrs("/etc/hosts").unwrap(), vec!["com.apple.FinderInfo"]);
    vol.commit_rename_cow("/etc/hosts.lnk", "/etc/hosts2.lnk", Some(bdev)).unwrap();
    vol.commit_unlink_any_cow("/etc/hosts2.lnk", Some(bdev)).unwrap();

    let e = TestEnv::new(6413);
    let _ = e.vfs.encode_vfsidlist_bytes();
    assert_eq!(e.vfs.fsctl_apfs_vol.snapshot().vfsidlist_queries, 1);
}
