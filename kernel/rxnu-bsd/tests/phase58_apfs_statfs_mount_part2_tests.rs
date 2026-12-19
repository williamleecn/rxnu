#![forbid(unsafe_code)]

//! RXNU Phase LVIII (`M287c` — macOS 26.7.3 Tahoe `25G342`) — Firmlink-Folded `#167 mount` /
//! `#159 unmount`, Chronological `mount_seq`, and `MNT_UPDATE` `EROFS` Integration Tests (Part 2).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_NONE};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mount_privexec::{
    ApfsMountArgsWire, MNT_RDONLY, MNT_UPDATE, SYS_MOUNT, SYS_UNMOUNT,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_GETFSSTAT64, SYS_OPEN, SYS_STATFS64,
};
use rxnu_bsd::vfs::{provision_dynamic_ramdisk_in_vfs, RamFs, O_CREAT, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{BlockDevice, RamBlockDevice};

const STATFS64_WIRE_LEN: usize = 2168;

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

fn call_ok(
    router: &XnuSyscallRouter,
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
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i32 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnBsdError(code) => code as i32,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn vm_write(proc: &Arc<BsdProcess>, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).expect("vm_write");
}

fn vm_read(proc: &Arc<BsdProcess>, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).expect("vm_read")
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    vm_write(proc, va, &bytes);
}

fn trim_cstr(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).expect("valid utf8 cstr")
}

#[derive(Debug)]
struct ParsedStatfs64 {
    flags: u32,
    fssubtype: u32,
    mntfrom: String,
}

fn parse_statfs64(raw: &[u8]) -> ParsedStatfs64 {
    assert_eq!(raw.len(), STATFS64_WIRE_LEN);
    ParsedStatfs64 {
        flags: u32::from_le_bytes(raw[64..68].try_into().unwrap()),
        fssubtype: u32::from_le_bytes(raw[68..72].try_into().unwrap()),
        mntfrom: String::from(trim_cstr(&raw[1112..2136])),
    }
}

#[test]
fn test_p58_02_firmlink_cross_mount_unmount_chronological_mount_seq_and_mnt_update_erofs() {
    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();

    // Format a read-only APFS image for `/dev/disk0s2` (`writable == false`).
    let ro_ram: Arc<dyn BlockDevice> = RamBlockDevice::new_zeroed(16_384);
    {
        let ro_vol = NativeApfsVolume::format_on_device(
            Arc::clone(&ro_ram),
            0,
            2048,
            "RoSnapVol",
            APFS_VOL_ROLE_NONE,
            true,
        )
        .expect("format RoSnapVol");
        ro_vol.flush().unwrap();
    }
    vfs.provision_disk_devices_for_root(Some(ro_ram), 16_384, None, 65_536, true);

    let _ = vfs.mkdir("/private/var/tmp");
    let _ = vfs.mkdir("/private/var/tmp/mnt_short");
    let _ = vfs.mkdir("/private/var/tmp/ro_mnt");

    // Format writable `/dev/disk5` (case-insensitive `fssubtype = 1`) & `/dev/disk6` (case-sensitive `fssubtype = 0`).
    let (_, _, disk5) = provision_dynamic_ramdisk_in_vfs(&vfs, 32_768, 512).unwrap();
    let (_, _, disk6) = provision_dynamic_ramdisk_in_vfs(&vfs, 32_768, 512).unwrap();
    {
        let (d5, _) = disk5.backing_block_device_and_start_lba().unwrap();
        let mut v5 = NativeApfsVolume::format_on_device(d5, 0, 4096, "VolFirst", APFS_VOL_ROLE_NONE, true).unwrap();
        v5.mkdir_all_cow("/nested_cs", 0o755).unwrap();
        v5.flush().unwrap();

        let (d6, _) = disk6.backing_block_device_and_start_lba().unwrap();
        let v6 = NativeApfsVolume::format_on_device(d6, 0, 4096, "VolSecondCS", APFS_VOL_ROLE_NONE, false).unwrap();
        v6.flush().unwrap();
    }

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(5802, 0, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();

    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5600_0000, false, true, 128 * 1024, 0, VmProt::RW)
        .unwrap();
    let (
        fstype_va,
        dir_firm_va,
        dir_canon_va,
        dir_nested_va,
        dir_ro_va,
        fspec5_va,
        fspec6_va,
        fspec_ro_va,
        args_va,
        probe_file_va,
        statfs_va,
        fsstat_va,
    ) = (
        sc,
        sc + 0x40,
        sc + 0xC0,
        sc + 0x140,
        sc + 0x1C0,
        sc + 0x220,
        sc + 0x260,
        sc + 0x2A0,
        sc + 0x300,
        sc + 0x500,
        sc + 0x1000,
        sc + 0x2000,
    );

    write_cstr(&proc, fstype_va, "apfs");
    write_cstr(&proc, dir_firm_va, "/System/Volumes/Data/private/var/tmp/mnt_short");
    write_cstr(&proc, dir_canon_va, "/private/var/tmp/mnt_short");
    write_cstr(&proc, dir_nested_va, "/private/var/tmp/mnt_short/nested_cs");
    write_cstr(&proc, dir_ro_va, "/private/var/tmp/ro_mnt");
    write_cstr(&proc, fspec5_va, "/dev/disk5");
    write_cstr(&proc, fspec6_va, "/dev/disk6");
    write_cstr(&proc, fspec_ro_va, "/dev/disk0s2");
    write_cstr(&proc, probe_file_va, "/private/var/tmp/mnt_short/ro_guard.txt");

    // 1. Mount `/dev/disk5` via `/System/Volumes/Data/private/...` first, then `/dev/disk6` on nested child second.
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(fspec5_va, 0).encode());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_firm_va, 0, args_va, 0, 0), &mut st), 0);
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(fspec6_va, 0).encode());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_nested_va, 0, args_va, 0, 0), &mut st), 0);

    // 2. `getfsstat64` emits `disk5` before `disk6` (`mount_seq` order), while `statfs64` routes longest-prefix-first!
    let cnt = call_ok(&router, &proc, bsd(SYS_GETFSSTAT64, fsstat_va, (8 * STATFS64_WIRE_LEN) as u64, 1, 0, 0, 0), &mut st) as usize;
    let mnts: Vec<ParsedStatfs64> = (0..cnt)
        .map(|i| parse_statfs64(&vm_read(&proc, fsstat_va + (i * STATFS64_WIRE_LEN) as u64, STATFS64_WIRE_LEN)))
        .collect();
    let idx5 = mnts.iter().position(|e| e.mntfrom == "/dev/disk5").unwrap();
    let idx6 = mnts.iter().position(|e| e.mntfrom == "/dev/disk6").unwrap();
    assert!(idx5 < idx6, "getfsstat64 must preserve chronological mount_seq order");
    assert_eq!((mnts[idx5].fssubtype, mnts[idx6].fssubtype), (1, 0));

    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, dir_nested_va, statfs_va, 0, 0, 0, 0), &mut st), 0);
    let nested_st = parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN));
    assert_eq!((nested_st.mntfrom.as_str(), nested_st.fssubtype), ("/dev/disk6", 0));

    // 3. `MNT_UPDATE` via `apfs_mount_args.apfs_flags = MNT_RDONLY` toggles `disk5` to RDONLY and back to RW.
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(0, MNT_RDONLY as u64).encode());
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_canon_va, MNT_UPDATE as u64, args_va, 0, 0), &mut st),
        0
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, dir_canon_va, statfs_va, 0, 0, 0, 0), &mut st), 0);
    assert_ne!(parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN)).flags & (MNT_RDONLY as u32), 0);
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_OPEN, probe_file_va, (O_CREAT | O_RDWR) as u64, 0o644, 0, 0, 0), &mut st),
        Errno::Erofs.code() as i32
    );

    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(0, 0).encode());
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_canon_va, MNT_UPDATE as u64, args_va, 0, 0), &mut st),
        0
    );
    let pfd = call_ok(&router, &proc, bsd(SYS_OPEN, probe_file_va, (O_CREAT | O_RDWR) as u64, 0o644, 0, 0, 0), &mut st);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, pfd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    // 4. Cross-firmlink unmount (`/System/Volumes/Data/private/...` <-> `/private/...`) leaves zero zombie `Ebusy` entries!
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, dir_nested_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, dir_canon_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 0);

    // Remount via `/private/...` and unmount via `/System/Volumes/Data/private/...`!
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(fspec5_va, 0).encode());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_canon_va, 0, args_va, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, dir_firm_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 0);

    // 5. Read-only `DiskDevice` (`/dev/disk0s2`) rejects RW mount & rejects `MNT_UPDATE` `RDONLY -> RW` with `EROFS`!
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(fspec_ro_va, 0).encode());
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_ro_va, 0, args_va, 0, 0), &mut st),
        Errno::Erofs.code() as i32
    );
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 0);

    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_ro_va, MNT_RDONLY as u64, args_va, 0, 0), &mut st),
        0
    );
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(0, 0).encode());
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_MOUNT, fstype_va, dir_ro_va, MNT_UPDATE as u64, args_va, 0, 0), &mut st),
        Errno::Erofs.code() as i32
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, dir_ro_va, statfs_va, 0, 0, 0, 0), &mut st), 0);
    assert_ne!(parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN)).flags & (MNT_RDONLY as u32), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, dir_ro_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 0);
}
