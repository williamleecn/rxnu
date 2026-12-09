#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_fat::{
    build_universal_fat_macho, select_x86_64_fat_slice, CPU_SUBTYPE_ARM64_ALL,
    CPU_SUBTYPE_X86_64_ALL, CPU_SUBTYPE_X86_64_H, CPU_TYPE_ARM64,
};
use rxnu_bsd::macho::CPU_TYPE_X86_64;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::psynch_consts::{KWQ_CV_WOKE_THREAD, PTH_RWL_KBIT, WQOPS_QUEUE_REQTHREADS};
use rxnu_bsd::user_images::{build_iokit_diag_macho_image, populate_standard_system_ramfs};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDWR, O_TRUNC};
use rxnu_fat32::{format_fat32_volume, Fat32Volume};
use rxnu_storage::RamBlockDevice;

#[test]
fn test_m28_universal_fat_macho_32_and_64_slice_selection_and_execve() {
    let vfs = RamFs::new(false);
    populate_standard_system_ramfs(&vfs).expect("populate standard ramfs");

    let thin_x86 = build_iokit_diag_macho_image();
    let fake_arm64 = [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0, 0, 0, 0, 2, 0, 0, 0,
                      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    // 1. 32-bit `0xCAFEBABE` Universal Binary (`arm64` + `x86_64` + `x86_64h`) -> prefers `x86_64h`!
    let fat32_bin = build_universal_fat_macho(
        &[
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &fake_arm64),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &thin_x86),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, &thin_x86),
        ],
        false,
    );
    let sel32 = select_x86_64_fat_slice(&fat32_bin, fat32_bin.len() as u64)
        .unwrap()
        .unwrap();
    assert_eq!(sel32.cpusubtype, CPU_SUBTYPE_X86_64_H);

    // 2. 64-bit `0xCAFEBABF` Universal Binary -> `execve` transparently maps the `x86_64` slice!
    let fat64_bin = build_universal_fat_macho(
        &[
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &fake_arm64),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &thin_x86),
        ],
        true,
    );
    vfs.insert_file("/usr/local/bin/fat_tool", fat64_bin)
        .expect("insert fat64 binary");

    let proc = BsdProcess::spawn_new(801, 501, Arc::clone(&vfs), false);
    let launch = proc
        .execve_from_vfs("/usr/local/bin/fat_tool", &["fat_tool", "--version"], &["PATH=/bin"])
        .expect("execve Universal Fat64 Mach-O");
    assert!(launch.entry_rip > 0x1_0000_0000);

    // 3. Arm64-only Fat Mach-O cleanly returns `EBADARCH (86)` per `xnu/bsd/kern/mach_fat.c`!
    let arm_only = build_universal_fat_macho(
        &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &fake_arm64)],
        false,
    );
    assert_eq!(
        select_x86_64_fat_slice(&arm_only, arm_only.len() as u64),
        Err(Errno::Ebadarch)
    );
}

#[test]
fn test_m28_psynch_ksyn_wait_queue_and_vfs_fat32_write_through_mount() {
    let vfs = RamFs::new(false);
    let raw_disk = vec![0u8; 4096 * 512]; // 2 MiB FAT32 disk
    let dev = RamBlockDevice::from_bytes(raw_disk);
    format_fat32_volume(dev.as_ref(), "TOOLCHAIN").expect("format FAT32");

    let vol = Fat32Volume::mount(Arc::clone(&dev) as Arc<_>).expect("mount FAT32");
    vol.write_file("/initial_seed.txt", b"SEED_FROM_HOST_DISK")
        .expect("seed file");

    let imported = vfs
        .mount_fat32_volume("/Volumes/Data", Arc::clone(&vol))
        .expect("mount into VFS");
    assert_eq!(imported, 1);
    assert_eq!(
        vfs.read_file_bytes("/Volumes/Data/initial_seed.txt")
            .unwrap()
            .as_slice(),
        b"SEED_FROM_HOST_DISK"
    );

    // Mutate through BSD `FdTable` (`open(O_CREAT|O_TRUNC)` + `write` + `fsync`) and verify disk persistence!
    let proc = BsdProcess::spawn_new(802, 501, Arc::clone(&vfs), false);
    vfs.mkdir("/Volumes/Data/build_out").expect("vfs mkdir -> fat32");
    let fd = proc
        .fds
        .lock()
        .open("/Volumes/Data/build_out/artifact_v5.bin", O_RDWR | O_CREAT | O_TRUNC)
        .expect("open on FAT32 mount");
    proc.fds
        .lock()
        .write(fd, b"PERSISTED_THROUGH_BSD_FDTABLE_TO_FAT32")
        .expect("write through FdTable");
    proc.fds.lock().close(fd).expect("close fd");
    vfs.flush_mounted_volumes().expect("flush mounted volumes");

    // Mount a completely fresh `Fat32Volume` over `dev` to confirm sector-level write-through!
    let fresh_vol = Fat32Volume::mount(Arc::clone(&dev) as Arc<_>).expect("remount raw disk");
    assert_eq!(
        fresh_vol.read_file("/build_out/artifact_v5.bin").unwrap(),
        b"PERSISTED_THROUGH_BSD_FDTABLE_TO_FAT32"
    );

    // Exercise `psynch_*` mutex, condvar & `workq_kernreturn` sequence protocol
    let bits = proc.psynch.mutex_wait(0x7000_1000, 0x0200, 0x0100, 10);
    assert_ne!(bits & PTH_RWL_KBIT, 0);
    let (drop_bits, _) = proc.psynch.mutex_drop(0x7000_1000, 0x0200, 0x0200);
    assert_eq!(drop_bits & !0xFF, 0x0200);

    assert!(!proc.psynch.cv_wait(0x7000_2000, 11));
    assert!(!proc.psynch.cv_wait(0x7000_2000, 12));
    let (sig_ret, woken1) = proc.psynch.cv_wake(0x7000_2000, false);
    assert_eq!((sig_ret, woken1), (KWQ_CV_WOKE_THREAD, 1));
    let (brd_ret, woken2) = proc.psynch.cv_wake(0x7000_2000, true);
    assert_eq!((brd_ret, woken2), (KWQ_CV_WOKE_THREAD, 1));

    proc.psynch
        .workq_kernreturn(WQOPS_QUEUE_REQTHREADS, 0, 4, 0)
        .expect("workq reqthreads");
    let m = proc.psynch.snapshot_metrics();
    assert_eq!(m.workq_requested_threads, 4);
}
