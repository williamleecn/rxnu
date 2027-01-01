//! Wave 17 Track 3 — Darwin 25 (`xnu-12377.121.6/bsd/sys/disk.h`) `DKIOC*` Parity Tests:
//! - Exact LP64 command encodings for `DKIOCFORMAT`, `DKIOCCORESTORAGE`,
//!   `DKIOCGETPROVISIONSTATUS`, `DKIOCGETERRORDESCRIPTION`, `DKIOCLOCKPHYSICALEXTENTS`,
//!   `DKIOCGETPHYSICALEXTENT`, `DKIOCUNLOCKPHYSICALEXTENTS`, `DKIOCSETTIER`.
//! - `DKIOCLOCKPHYSICALEXTENTS` / `DKIOCUNLOCKPHYSICALEXTENTS` nested lock depth & unmatched `EINVAL`.
//! - `DKIOCGETPHYSICALEXTENT` 1:1 extent resolution, alignment/bounds validation & `EFAULT` check.
//! - `DKIOCGETPROVISIONSTATUS` probe mode, whole-disk query, sub-range query & validation.
//! - `DKIOCGETERRORDESCRIPTION` zero-error response & buffer NUL-termination.
//! - `DKIOCCORESTORAGE` zeroed 64-byte info struct.
//! - `DKIOCSETTIER` / `DKIOCFORMAT` `EROFS` enforcement on read-only disk vs writable ramdisk roundtrip.

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN};
use rxnu_bsd::vfs::disk_consts::{
    DKIOCCORESTORAGE, DKIOCFORMAT, DKIOCGETERRORDESCRIPTION, DKIOCGETPHYSICALEXTENT,
    DKIOCGETPROVISIONSTATUS, DKIOCLOCKPHYSICALEXTENTS, DKIOCSETTIER, DKIOCUNLOCKPHYSICALEXTENTS,
    DK_CORESTORAGE_INFO_SIZE, DK_ERROR_DESCRIPTION_SIZE, DK_FORMAT_CAPACITY_SIZE,
    DK_PHYSICAL_EXTENT_SIZE, DK_PROVISION_EXTENT_SIZE, DK_PROVISION_STATUS_SIZE,
    DK_PROVISION_TYPE_MAPPED, DK_SET_TIER_SIZE,
};
use rxnu_bsd::vfs::disk_dev::VirtualDiskDevice;
use rxnu_bsd::vfs::{provision_dynamic_ramdisk_in_vfs, RamFs, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0400,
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

fn setup_env() -> (
    Arc<XnuSyscallRouter>,
    Arc<BsdProcess>,
    Arc<RamFs>,
    Arc<VirtualDiskDevice>,
    String,
    u64,
) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    vfs.provision_disk_devices(None, 256);
    let (_unit, bsd_name, rw_dev) =
        provision_dynamic_ramdisk_in_vfs(&vfs, 256, 512).expect("ramdisk provision");
    let rw_path = format!("/dev/{}", bsd_name);
    let proc = BsdProcess::spawn_new(17, 0, vfs.clone(), false);
    let base_va = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x4000)
        .expect("alloc scratch");
    (router, proc, vfs, rw_dev, rw_path, base_va)
}

fn dispatch(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, frame: SyscallFrame) -> i64 {
    let mut stats = SyscallStats::default();
    match router.dispatch(proc, &frame, &mut stats) {
        SyscallAction::ReturnToUser(v) => v,
        SyscallAction::ReturnBsdError(e) => -(e as i64),
        other => panic!("unexpected syscall action: {:?}", other),
    }
}

fn open_path(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    scratch_va: u64,
    path: &str,
    flags: u64,
) -> i32 {
    let mut bytes = path.as_bytes().to_vec();
    bytes.push(0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch_va, &bytes)
        .expect("write path");
    let fd = dispatch(router, proc, bsd_frame(SYS_OPEN, scratch_va, flags, 0));
    assert!(fd >= 0, "open({}) failed with {}", path, fd);
    fd as i32
}

fn ioctl_call(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: u64,
    arg: u64,
) -> i64 {
    dispatch(router, proc, bsd_frame(SYS_IOCTL, fd as u64, cmd, arg))
}

#[test]
fn darwin25_disk_h_ioctl_encodings_exact() {
    // Derived from xnu-12377.121.6/bsd/sys/disk.h LP64 _IO/_IOR/_IOW/_IOWR('d', num, type)
    assert_eq!(DKIOCFORMAT, 0x8010_641A); // _IOW('d', 26, dk_format_capacity_t[16])
    assert_eq!(DKIOCCORESTORAGE, 0x4040_6420); // _IOR('d', 32, dk_corestorage_info_t[64])
    assert_eq!(DKIOCGETPROVISIONSTATUS, 0xC028_644F); // _IOWR('d', 79, dk_provision_status_t[40])
    assert_eq!(DKIOCGETERRORDESCRIPTION, 0x4020_6450); // _IOR('d', 80, dk_error_description_t[32])
    assert_eq!(DKIOCLOCKPHYSICALEXTENTS, 0x2000_6451); // _IO('d', 81)
    assert_eq!(DKIOCGETPHYSICALEXTENT, 0xC020_6452); // _IOWR('d', 82, dk_physical_extent_t[32])
    assert_eq!(DKIOCUNLOCKPHYSICALEXTENTS, 0x2000_6453); // _IO('d', 83)
    assert_eq!(DKIOCSETTIER, 0x8010_6455); // _IOW('d', 85, dk_set_tier_t[16])
}

#[test]
fn lock_unlock_physical_extents_lifecycle_and_underflow() {
    let (router, proc, _vfs, rw_dev, rw_path, va) = setup_env();
    let fd = open_path(&router, &proc, va, &rw_path, O_RDWR as u64);

    assert_eq!(rw_dev.physical_extents_lock_depth(), 0);
    // Unmatched unlock must return -EINVAL
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCUNLOCKPHYSICALEXTENTS, 0),
        -(Errno::Einval as i64)
    );
    assert_eq!(rw_dev.physical_extents_lock_depth(), 0);

    // Nested locks increment depth
    assert_eq!(ioctl_call(&router, &proc, fd, DKIOCLOCKPHYSICALEXTENTS, 0), 0);
    assert_eq!(rw_dev.physical_extents_lock_depth(), 1);
    assert_eq!(ioctl_call(&router, &proc, fd, DKIOCLOCKPHYSICALEXTENTS, 0), 0);
    assert_eq!(rw_dev.physical_extents_lock_depth(), 2);

    // Matching unlocks bring depth back to 0
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCUNLOCKPHYSICALEXTENTS, 0),
        0
    );
    assert_eq!(rw_dev.physical_extents_lock_depth(), 1);
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCUNLOCKPHYSICALEXTENTS, 0),
        0
    );
    assert_eq!(rw_dev.physical_extents_lock_depth(), 0);

    // Extra unlock after 0 fails again
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCUNLOCKPHYSICALEXTENTS, 0),
        -(Errno::Einval as i64)
    );

    assert_eq!(
        dispatch(&router, &proc, bsd_frame(SYS_CLOSE, fd as u64, 0, 0)),
        0
    );
}

#[test]
fn get_physical_extent_mapping_and_validation() {
    let (router, proc, _vfs, rw_dev, rw_path, va) = setup_env();
    let fd = open_path(&router, &proc, va, &rw_path, O_RDWR as u64);
    let arg_va = va + 0x200;
    let cap = rw_dev.total_bytes();
    assert_eq!(cap, 256 * 512);

    // Null pointer -> EFAULT
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPHYSICALEXTENT, 0),
        -(Errno::Efault as i64)
    );

    // Valid aligned extent -> 1:1 mapping with rdev
    let mut req = [0u8; DK_PHYSICAL_EXTENT_SIZE];
    req[0..8].copy_from_slice(&4096u64.to_le_bytes());
    req[8..16].copy_from_slice(&8192u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPHYSICALEXTENT, arg_va),
        0
    );
    let out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_va, DK_PHYSICAL_EXTENT_SIZE)
        .unwrap();
    assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), 4096);
    assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 8192);
    assert_eq!(
        u32::from_le_bytes(out[28..32].try_into().unwrap()),
        rw_dev.rdev()
    );

    // Unaligned offset -> EINVAL
    req.fill(0);
    req[0..8].copy_from_slice(&123u64.to_le_bytes());
    req[8..16].copy_from_slice(&512u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPHYSICALEXTENT, arg_va),
        -(Errno::Einval as i64)
    );

    // Zero length -> EINVAL
    req.fill(0);
    req[0..8].copy_from_slice(&512u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPHYSICALEXTENT, arg_va),
        -(Errno::Einval as i64)
    );

    // Out-of-bounds -> EINVAL
    req.fill(0);
    req[0..8].copy_from_slice(&(cap - 512).to_le_bytes());
    req[8..16].copy_from_slice(&1024u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPHYSICALEXTENT, arg_va),
        -(Errno::Einval as i64)
    );
}

#[test]
fn get_provision_status_probe_full_and_subrange() {
    let (router, proc, _vfs, rw_dev, rw_path, va) = setup_env();
    let fd = open_path(&router, &proc, va, &rw_path, O_RDWR as u64);
    let arg_va = va + 0x200;
    let ext_va = va + 0x400;
    let cap = rw_dev.total_bytes();

    // Probe mode: extentsCount = 0 -> returns 1
    let mut req = [0u8; DK_PROVISION_STATUS_SIZE];
    req[0..8].copy_from_slice(&0u64.to_le_bytes());
    req[8..16].copy_from_slice(&0u64.to_le_bytes()); // whole disk
    req[28..32].copy_from_slice(&0u32.to_le_bytes());
    req[32..40].copy_from_slice(&0u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPROVISIONSTATUS, arg_va),
        0
    );
    let out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_va, DK_PROVISION_STATUS_SIZE)
        .unwrap();
    assert_eq!(u32::from_le_bytes(out[28..32].try_into().unwrap()), 1);

    // Sub-range query with output buffer
    req.fill(0);
    req[0..8].copy_from_slice(&4096u64.to_le_bytes());
    req[8..16].copy_from_slice(&16384u64.to_le_bytes());
    req[28..32].copy_from_slice(&2u32.to_le_bytes());
    req[32..40].copy_from_slice(&ext_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPROVISIONSTATUS, arg_va),
        0
    );
    let out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_va, DK_PROVISION_STATUS_SIZE)
        .unwrap();
    assert_eq!(u32::from_le_bytes(out[28..32].try_into().unwrap()), 1);
    let ext = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ext_va, DK_PROVISION_EXTENT_SIZE)
        .unwrap();
    assert_eq!(u64::from_le_bytes(ext[0..8].try_into().unwrap()), 4096);
    assert_eq!(u64::from_le_bytes(ext[8..16].try_into().unwrap()), 16384);
    assert_eq!(ext[16], DK_PROVISION_TYPE_MAPPED);

    // Out-of-bounds -> EINVAL
    req.fill(0);
    req[0..8].copy_from_slice(&(cap + 512).to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPROVISIONSTATUS, arg_va),
        -(Errno::Einval as i64)
    );

    // Non-zero options -> EINVAL
    req.fill(0);
    req[16..24].copy_from_slice(&1u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETPROVISIONSTATUS, arg_va),
        -(Errno::Einval as i64)
    );
}

#[test]
fn get_error_description_and_corestorage_are_clean_zero() {
    let (router, proc, _vfs, _rw_dev, rw_path, va) = setup_env();
    let fd = open_path(&router, &proc, va, &rw_path, O_RDWR as u64);
    let arg_va = va + 0x200;
    let buf_va = va + 0x400;

    // Seed buffer with non-zero byte to confirm NUL termination
    proc.task
        .vm
        .lock()
        .write_user_bytes(buf_va, b"ERR!")
        .unwrap();
    let mut err_req = [0u8; DK_ERROR_DESCRIPTION_SIZE];
    err_req[0..8].copy_from_slice(&99u64.to_le_bytes());
    err_req[16..24].copy_from_slice(&64u64.to_le_bytes());
    err_req[24..32].copy_from_slice(&buf_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &err_req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, fd, DKIOCGETERRORDESCRIPTION, arg_va),
        0
    );
    let out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_va, DK_ERROR_DESCRIPTION_SIZE)
        .unwrap();
    assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(out[16..24].try_into().unwrap()), 0);
    let first_byte = proc.task.vm.lock().read_user_bytes(buf_va, 1).unwrap();
    assert_eq!(first_byte[0], 0);

    // DKIOCCORESTORAGE fills 64 zero bytes
    let cs_va = va + 0x600;
    proc.task
        .vm
        .lock()
        .write_user_bytes(cs_va, &[0xAAu8; DK_CORESTORAGE_INFO_SIZE])
        .unwrap();
    assert_eq!(ioctl_call(&router, &proc, fd, DKIOCCORESTORAGE, cs_va), 0);
    let cs_out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(cs_va, DK_CORESTORAGE_INFO_SIZE)
        .unwrap();
    assert!(cs_out.iter().all(|&b| b == 0));
}

#[test]
fn set_tier_and_format_enforce_erofs_and_bounds() {
    let (router, proc, _vfs, rw_dev, rw_path, va) = setup_env();
    let ro_fd = open_path(&router, &proc, va, "/dev/disk0", O_RDONLY as u64);
    let rw_fd = open_path(&router, &proc, va + 0x80, &rw_path, O_RDWR as u64);
    let arg_va = va + 0x200;
    let ext_va = va + 0x400;

    // Valid dk_set_tier_t with 1 extent
    let mut ext = [0u8; 16];
    ext[0..8].copy_from_slice(&0u64.to_le_bytes());
    ext[8..16].copy_from_slice(&4096u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(ext_va, &ext).unwrap();

    let mut tier = [0u8; DK_SET_TIER_SIZE];
    tier[0..8].copy_from_slice(&ext_va.to_le_bytes());
    tier[8..12].copy_from_slice(&1u32.to_le_bytes());
    tier[12] = 2; // valid tier 0..=3
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &tier)
        .unwrap();

    // Read-only disk -> EROFS
    assert_eq!(
        ioctl_call(&router, &proc, ro_fd, DKIOCSETTIER, arg_va),
        -(Errno::Erofs as i64)
    );
    // Writable ramdisk -> OK
    assert_eq!(ioctl_call(&router, &proc, rw_fd, DKIOCSETTIER, arg_va), 0);

    // Invalid tier (> 3) -> EINVAL
    tier[12] = 4;
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &tier)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, rw_fd, DKIOCSETTIER, arg_va),
        -(Errno::Einval as i64)
    );

    // Out-of-bounds extent -> EINVAL
    tier[12] = 1;
    ext[0..8].copy_from_slice(&(rw_dev.total_bytes()).to_le_bytes());
    ext[8..16].copy_from_slice(&4096u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(ext_va, &ext).unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &tier)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, rw_fd, DKIOCSETTIER, arg_va),
        -(Errno::Einval as i64)
    );

    // DKIOCFORMAT: read-only disk -> EROFS
    let mut fmt_req = [0u8; DK_FORMAT_CAPACITY_SIZE];
    fmt_req[0..8].copy_from_slice(&128u64.to_le_bytes());
    fmt_req[8..12].copy_from_slice(&512u32.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &fmt_req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, ro_fd, DKIOCFORMAT, arg_va),
        -(Errno::Erofs as i64)
    );
    // Writable ramdisk -> OK
    assert_eq!(ioctl_call(&router, &proc, rw_fd, DKIOCFORMAT, arg_va), 0);
    // Oversized format capacity -> EINVAL
    fmt_req[0..8].copy_from_slice(&1024u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_va, &fmt_req)
        .unwrap();
    assert_eq!(
        ioctl_call(&router, &proc, rw_fd, DKIOCFORMAT, arg_va),
        -(Errno::Einval as i64)
    );
}
