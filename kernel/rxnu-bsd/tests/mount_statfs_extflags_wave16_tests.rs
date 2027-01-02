#![forbid(unsafe_code)]

//! Wave 16 Track 1 Integration Tests: Darwin 25 `bsd/sys/mount.h` Extended Mount Flags
//! (`MNT_EXT_ROOT_DATA_VOL`, `MNT_EXT_FSKIT`, `MNT_CPROTECT`, `MNT_NOATIME`, `MNT_STRICTATIME`,
//! `MNT_SNAPSHOT`, `MNT_WAIT`/`MNT_NOWAIT`/`MNT_DWAIT`) and `statfs64.f_flags_ext` wire layout.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fh_mac_mount_consts::{
    compute_mount_extflags, is_valid_getfsstat_flags, MNT_ASYNC, MNT_AUTOMOUNTED, MNT_CMDFLAGS,
    MNT_CPROTECT, MNT_DEFWRITE, MNT_DONTBROWSE, MNT_DOVOLFS, MNT_DWAIT, MNT_EXPORTED,
    MNT_EXT_FSKIT, MNT_EXT_ROOT_DATA_VOL, MNT_EXT_VALID_MASK, MNT_FORCE, MNT_IGNORE_OWNERSHIP,
    MNT_IMGSRC_BY_INDEX, MNT_JOURNALED, MNT_LOCAL, MNT_MULTILABEL, MNT_NOATIME, MNT_NOBLOCK,
    MNT_NODEV, MNT_NOEXEC, MNT_NOFOLLOW, MNT_NOSUID, MNT_NOUSERXATTR, MNT_NOWAIT, MNT_QUARANTINE,
    MNT_QUOTA, MNT_RDONLY, MNT_RELOAD, MNT_REMOVABLE, MNT_ROOTFS, MNT_SNAPSHOT, MNT_STRICTATIME,
    MNT_SYNCHRONOUS, MNT_UNION, MNT_UNKNOWNPERMISSIONS, MNT_UPDATE, MNT_VISFLAGMASK, MNT_WAIT,
    STATFS64_F_FLAGS_EXT_OFFSET, STATFS64_F_FLAGS_OFFSET, STATFS64_F_RESERVED_LEN,
    STATFS64_F_RESERVED_OFFSET, STATFS64_WIRE_LEN, SYS_MAC_GETFSSTAT,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_FSTATFS64, SYS_GETFSSTAT64, SYS_OPEN,
    SYS_STATFS64,
};
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct MemBlockDev {
    data: IrqSpinLock<Vec<u8>>,
    sectors: u64,
}

impl MemBlockDev {
    fn new_blocks(blocks_4k: u64) -> Arc<Self> {
        let bytes = (blocks_4k * 4096) as usize;
        Arc::new(Self {
            data: IrqSpinLock::new(vec![0u8; bytes]),
            sectors: (bytes / SECTOR_SIZE) as u64,
        })
    }
}

impl BlockDevice for MemBlockDev {
    fn total_sectors(&self) -> u64 {
        self.sectors
    }
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let off = (lba as usize) * SECTOR_SIZE;
        let data = self.data.lock();
        if off + buf.len() > data.len() {
            return Err(StorageError::IoError);
        }
        buf.copy_from_slice(&data[off..off + buf.len()]);
        Ok(())
    }
    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let off = (lba as usize) * SECTOR_SIZE;
        let mut data = self.data.lock();
        if off + buf.len() > data.len() {
            return Err(StorageError::IoError);
        }
        data[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

const SCRATCH_BASE: u64 = 0x2000_0000;
const SCRATCH_SIZE: u64 = 0x10_000;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

fn setup_env() -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, SyscallStats, u64) {
    let sys_dev: Arc<dyn BlockDevice> = MemBlockDev::new_blocks(256);
    let mut sys = NativeApfsVolume::format_on_device(
        sys_dev,
        0,
        256,
        "Macintosh HD",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format System APFS volume");
    sys.mkdir_all_cow("/System/Volumes/Data", 0o755).unwrap();

    let data_dev: Arc<dyn BlockDevice> = MemBlockDev::new_blocks(256);
    let mut data = NativeApfsVolume::format_on_device(
        data_dev,
        0,
        256,
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format Data APFS volume");
    data.mkdir_all_cow("/testdir", 0o755).unwrap();
    data.write_file_cow("/testdir/hello.txt", b"DUAL_VOL_OK", 0o644)
        .unwrap();

    let vfs = Arc::new(RamFs::new(false));
    vfs.mount_native_apfs_root(Arc::new(IrqRwLock::new(sys)))
        .unwrap();
    vfs.mount_native_apfs_data_lazy(Arc::new(IrqRwLock::new(data)))
        .unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(1601, 0, Arc::clone(&vfs), false);
    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(SCRATCH_BASE, false, true, SCRATCH_SIZE as usize, 0, VmProt::RW)
        .expect("map scratch");
    (router, proc, SyscallStats::default(), sc)
}

fn call_ok(
    router: &Arc<XnuSyscallRouter>,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i64 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnToUser(v) => v as i64,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(
    router: &Arc<XnuSyscallRouter>,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i32 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnBsdError(code) => code as i32,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_cstr(buf: &[u8], off: usize, max_len: usize) -> String {
    let end = buf[off..off + max_len]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(max_len);
    String::from_utf8_lossy(&buf[off..off + end]).into_owned()
}

#[test]
fn test_mount_h_darwin25_constants_exact_parity() {
    assert_eq!(MNT_EXT_ROOT_DATA_VOL, 0x0000_0001);
    assert_eq!(MNT_EXT_FSKIT, 0x0000_0002);
    assert_eq!(MNT_EXT_VALID_MASK, 0x0000_0003);

    assert_eq!(MNT_RDONLY, 0x0000_0001);
    assert_eq!(MNT_SYNCHRONOUS, 0x0000_0002);
    assert_eq!(MNT_NOEXEC, 0x0000_0004);
    assert_eq!(MNT_NOSUID, 0x0000_0008);
    assert_eq!(MNT_NODEV, 0x0000_0010);
    assert_eq!(MNT_UNION, 0x0000_0020);
    assert_eq!(MNT_ASYNC, 0x0000_0040);
    assert_eq!(MNT_CPROTECT, 0x0000_0080);
    assert_eq!(MNT_EXPORTED, 0x0000_0100);
    assert_eq!(MNT_REMOVABLE, 0x0000_0200);
    assert_eq!(MNT_QUARANTINE, 0x0000_0400);
    assert_eq!(MNT_LOCAL, 0x0000_1000);
    assert_eq!(MNT_QUOTA, 0x0000_2000);
    assert_eq!(MNT_ROOTFS, 0x0000_4000);
    assert_eq!(MNT_DOVOLFS, 0x0000_8000);
    assert_eq!(MNT_UPDATE, 0x0001_0000);
    assert_eq!(MNT_NOBLOCK, 0x0002_0000);
    assert_eq!(MNT_RELOAD, 0x0004_0000);
    assert_eq!(MNT_FORCE, 0x0008_0000);
    assert_eq!(MNT_CMDFLAGS, 0x000F_0000);
    assert_eq!(MNT_DONTBROWSE, 0x0010_0000);
    assert_eq!(MNT_IGNORE_OWNERSHIP, 0x0020_0000);
    assert_eq!(MNT_UNKNOWNPERMISSIONS, MNT_IGNORE_OWNERSHIP);
    assert_eq!(MNT_AUTOMOUNTED, 0x0040_0000);
    assert_eq!(MNT_JOURNALED, 0x0080_0000);
    assert_eq!(MNT_NOUSERXATTR, 0x0100_0000);
    assert_eq!(MNT_DEFWRITE, 0x0200_0000);
    assert_eq!(MNT_MULTILABEL, 0x0400_0000);
    assert_eq!(MNT_NOFOLLOW, 0x0800_0000);
    assert_eq!(MNT_NOATIME, 0x1000_0000);
    assert_eq!(MNT_IMGSRC_BY_INDEX, 0x2000_0000);
    assert_eq!(MNT_SNAPSHOT, 0x4000_0000);
    assert_eq!(MNT_STRICTATIME, 0x8000_0000);
    assert_eq!(MNT_VISFLAGMASK & MNT_CMDFLAGS, 0);
    assert_ne!(MNT_VISFLAGMASK & MNT_CPROTECT, 0);
    assert_ne!(MNT_VISFLAGMASK & MNT_SNAPSHOT, 0);
    assert_ne!(MNT_VISFLAGMASK & MNT_NOATIME, 0);
    assert_ne!(MNT_VISFLAGMASK & MNT_STRICTATIME, 0);

    assert_eq!(MNT_WAIT, 1);
    assert_eq!(MNT_NOWAIT, 2);
    assert_eq!(MNT_DWAIT, 4);

    assert_eq!(STATFS64_WIRE_LEN, 2168);
    assert_eq!(STATFS64_F_FLAGS_OFFSET, 64);
    assert_eq!(STATFS64_F_FLAGS_EXT_OFFSET, 2136);
    assert_eq!(STATFS64_F_RESERVED_OFFSET, 2140);
    assert_eq!(STATFS64_F_RESERVED_LEN, 28);
    assert_eq!(STATFS64_F_RESERVED_OFFSET + STATFS64_F_RESERVED_LEN, STATFS64_WIRE_LEN);
}

#[test]
fn test_compute_mount_extflags_and_wait_flag_validation() {
    assert_eq!(compute_mount_extflags("/", b"apfs", 0), 0);
    assert_eq!(
        compute_mount_extflags("/System/Volumes/Data", b"apfs", 0),
        MNT_EXT_ROOT_DATA_VOL
    );
    assert_eq!(
        compute_mount_extflags("/Volumes/MyFS", b"fskit", 0),
        MNT_EXT_FSKIT
    );
    assert_eq!(
        compute_mount_extflags("/System/Volumes/Data", b"apfs", MNT_EXT_FSKIT),
        MNT_EXT_ROOT_DATA_VOL | MNT_EXT_FSKIT
    );
    assert_eq!(compute_mount_extflags("/", b"apfs", 0xFFFF_0000), 0);

    assert!(is_valid_getfsstat_flags(0));
    assert!(is_valid_getfsstat_flags(MNT_WAIT));
    assert!(is_valid_getfsstat_flags(MNT_NOWAIT));
    assert!(is_valid_getfsstat_flags(MNT_DWAIT));
    assert!(!is_valid_getfsstat_flags(3));
    assert!(!is_valid_getfsstat_flags(8));
    assert!(!is_valid_getfsstat_flags(-1));
}

#[test]
fn test_statfs64_and_fstatfs64_extflags_dual_volume_wire_layout() {
    let (router, proc, mut st, sc) = setup_env();
    let _ = proc.vfs.mkdir("/System");
    let _ = proc.vfs.mkdir("/System/Volumes");
    let _ = proc.vfs.mkdir("/System/Volumes/Data");
    let _ = proc.vfs.mkdir("/System/Volumes/Data/testdir");
    let path_va = sc;
    let out_va = sc + 0x400;

    // 1. Root mount `/` must have f_flags_ext == 0 and f_reserved == 0.
    write_cstr(&proc, path_va, "/");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, path_va, out_va, 0, 0, 0, 0), &mut st), 0);
    let root_buf = proc.task.vm.lock().read_user_bytes(out_va, STATFS64_WIRE_LEN).unwrap();
    assert_eq!(read_cstr(&root_buf, 88, 1024), "/");
    assert_ne!(read_u32_le(&root_buf, STATFS64_F_FLAGS_OFFSET) & MNT_ROOTFS, 0);
    assert_ne!(read_u32_le(&root_buf, STATFS64_F_FLAGS_OFFSET) & MNT_LOCAL, 0);
    assert_eq!(read_u32_le(&root_buf, STATFS64_F_FLAGS_EXT_OFFSET), 0);
    assert!(root_buf[STATFS64_F_RESERVED_OFFSET..STATFS64_WIRE_LEN].iter().all(|&b| b == 0));

    // 2. Data volume `/System/Volumes/Data` must carry MNT_EXT_ROOT_DATA_VOL (0x1).
    let data_file = "/System/Volumes/Data/testdir/hello.txt";
    write_cstr(&proc, path_va, data_file);
    let fd = call_ok(
        &router,
        &proc,
        bsd(SYS_OPEN, path_va, (O_CREAT | O_RDWR | O_TRUNC) as u64, 0o644, 0, 0, 0),
        &mut st,
    ) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, path_va, out_va, 0, 0, 0, 0), &mut st), 0);
    let data_buf = proc.task.vm.lock().read_user_bytes(out_va, STATFS64_WIRE_LEN).unwrap();
    assert_eq!(read_cstr(&data_buf, 88, 1024), "/System/Volumes/Data");
    assert_eq!(read_u32_le(&data_buf, STATFS64_F_FLAGS_EXT_OFFSET), MNT_EXT_ROOT_DATA_VOL);
    assert!(data_buf[STATFS64_F_RESERVED_OFFSET..STATFS64_WIRE_LEN].iter().all(|&b| b == 0));

    // 3. `fstatfs64` on open FD on `/System/Volumes/Data` reports identical `f_flags_ext`.
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FSTATFS64, fd as u64, out_va, 0, 0, 0, 0), &mut st), 0);
    let fbuf = proc.task.vm.lock().read_user_bytes(out_va, STATFS64_WIRE_LEN).unwrap();
    assert_eq!(read_u32_le(&fbuf, STATFS64_F_FLAGS_EXT_OFFSET), MNT_EXT_ROOT_DATA_VOL);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    // 4. `fstatfs64` on `/` reports `f_flags_ext == 0`.
    write_cstr(&proc, path_va, "/");
    let rfd = call_ok(&router, &proc, bsd(SYS_OPEN, path_va, O_RDONLY as u64, 0, 0, 0, 0), &mut st) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FSTATFS64, rfd as u64, out_va, 0, 0, 0, 0), &mut st), 0);
    let rfbuf = proc.task.vm.lock().read_user_bytes(out_va, STATFS64_WIRE_LEN).unwrap();
    assert_eq!(read_u32_le(&rfbuf, STATFS64_F_FLAGS_EXT_OFFSET), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, rfd as u64, 0, 0, 0, 0, 0), &mut st), 0);
}

#[test]
fn test_getfsstat64_wait_flags_and_extflags_entries() {
    let (router, proc, mut st, sc) = setup_env();
    let arr_va = sc + 0x1000;

    // Accept 0, MNT_WAIT(1), MNT_NOWAIT(2), MNT_DWAIT(4).
    let n0 = call_ok(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, 0, 0, 0, 0), &mut st);
    let n1 = call_ok(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, MNT_WAIT as u64, 0, 0, 0), &mut st);
    let n2 = call_ok(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, MNT_NOWAIT as u64, 0, 0, 0), &mut st);
    let n4 = call_ok(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, MNT_DWAIT as u64, 0, 0, 0), &mut st);
    assert!(n0 >= 2);
    assert_eq!(n0, n1);
    assert_eq!(n1, n2);
    assert_eq!(n2, n4);

    // Reject invalid wait flags with EINVAL.
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, 0xFF, 0, 0, 0), &mut st),
        Errno::Einval as i32
    );
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, 3, 0, 0, 0), &mut st),
        Errno::Einval as i32
    );

    // Verify wire entries written by getfsstat64.
    let bufsize = (n1 as usize) * STATFS64_WIRE_LEN;
    let got = call_ok(
        &router,
        &proc,
        bsd(SYS_GETFSSTAT64, arr_va, bufsize as u64, MNT_NOWAIT as u64, 0, 0, 0),
        &mut st,
    ) as usize;
    assert_eq!(got, n1 as usize);

    let all = proc.task.vm.lock().read_user_bytes(arr_va, bufsize).unwrap();
    let mut saw_root = false;
    let mut saw_data = false;
    for i in 0..got {
        let s = &all[i * STATFS64_WIRE_LEN..(i + 1) * STATFS64_WIRE_LEN];
        let mnton = read_cstr(s, 88, 1024);
        let ext = read_u32_le(s, STATFS64_F_FLAGS_EXT_OFFSET);
        if mnton == "/" {
            saw_root = true;
            assert_eq!(ext & MNT_EXT_ROOT_DATA_VOL, 0);
        } else if mnton == "/System/Volumes/Data" {
            saw_data = true;
            assert_ne!(ext & MNT_EXT_ROOT_DATA_VOL, 0);
        }
    }
    assert!(saw_root);
    assert!(saw_data);
}

#[test]
fn test_fh_mac_mount_extflags_fskit_tracking_and_mac_getfsstat() {
    let (router, proc, mut st, sc) = setup_env();
    let _ = proc.vfs.mkdir("/System");
    let _ = proc.vfs.mkdir("/System/Volumes");
    let _ = proc.vfs.mkdir("/System/Volumes/Data");
    let mac_sub = &proc.vfs.phase22.fh_mac_mount;

    // Non-root denied with Eperm; unknown bits rejected with Einval.
    assert_eq!(
        mac_sub.set_mount_extflags_raw(501, "/", MNT_EXT_FSKIT),
        Err(Errno::Eperm)
    );
    assert_eq!(
        mac_sub.set_mount_extflags_raw(0, "/", 0x8000_0000),
        Err(Errno::Einval)
    );

    // Mark /System/Volumes/Data with MNT_EXT_FSKIT override temporarily.
    mac_sub
        .set_mount_extflags_raw(0, "/System/Volumes/Data", MNT_EXT_FSKIT)
        .unwrap();
    assert_eq!(mac_sub.get_mount_extflags_raw("/System/Volumes/Data"), MNT_EXT_FSKIT);

    // `#426 __mac_getfsstat` rejects invalid wait flag.
    assert_eq!(
        mac_sub.handle_sys_mac_getfsstat(
            &proc,
            &bsd(SYS_MAC_GETFSSTAT, 0, 0, 0, 0, 0x10, 0)
        ),
        Err(Errno::Einval)
    );

    // `#426 __mac_getfsstat` emits MNT_EXT_ROOT_DATA_VOL | MNT_EXT_FSKIT for Data volume.
    let arr_va = sc + 0x2000;
    let cnt = mac_sub
        .handle_sys_mac_getfsstat(
            &proc,
            &bsd(
                SYS_MAC_GETFSSTAT,
                arr_va,
                (6 * STATFS64_WIRE_LEN) as u64,
                0,
                0,
                MNT_DWAIT as u64,
                0,
            ),
        )
        .unwrap() as usize;
    assert!(cnt >= 2);
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arr_va, cnt * STATFS64_WIRE_LEN)
        .unwrap();
    let mut verified_data = false;
    for i in 0..cnt {
        let s = &raw[i * STATFS64_WIRE_LEN..(i + 1) * STATFS64_WIRE_LEN];
        if read_cstr(s, 88, 1024) == "/System/Volumes/Data" {
            assert_eq!(
                read_u32_le(s, STATFS64_F_FLAGS_EXT_OFFSET),
                MNT_EXT_ROOT_DATA_VOL | MNT_EXT_FSKIT
            );
            verified_data = true;
        }
    }
    assert!(verified_data);

    // Clear override so other tests see clean state.
    mac_sub
        .set_mount_extflags_raw(0, "/System/Volumes/Data", 0)
        .unwrap();
    assert_eq!(mac_sub.get_mount_extflags_raw("/System/Volumes/Data"), 0);

    // Confirm syscall statfs64 also returns clean MNT_EXT_ROOT_DATA_VOL.
    let p_va = sc;
    let o_va = sc + 0x400;
    write_cstr(&proc, p_va, "/System/Volumes/Data");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, p_va, o_va, 0, 0, 0, 0), &mut st), 0);
    let buf = proc.task.vm.lock().read_user_bytes(o_va, STATFS64_WIRE_LEN).unwrap();
    assert_eq!(read_u32_le(&buf, STATFS64_F_FLAGS_EXT_OFFSET), MNT_EXT_ROOT_DATA_VOL);
}
