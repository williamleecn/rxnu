//! RXNU Phase LVIII (`M287c` — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) — Externalized
//! Integration Test Suite for Dynamic Writable APFS Mount Table Introspection (`#347 getfsstat64`,
//! `#345 statfs64`, `#346 fstatfs64`, `#338 stat64`, `#220 getattrlist` `ATTR_VOL_NAME` /
//! `ATTR_VOL_UUID`, `/var -> private/var` Symlink Resolution, Live `/bin/df` `f_bfree` & `iused`,
//! Firmlink-Folded `#167 mount` / `#159 unmount`, Chronological `mount_seq`, & `MNT_UPDATE` `EROFS`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_NONE};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mount_privexec::{
    ApfsMountArgsWire, APFS_MOUNT_ARGS_WIRE_LEN, MNT_RDONLY, MNT_UPDATE, SYS_MOUNT, SYS_UNMOUNT,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_FSTATFS64, SYS_GETATTRLIST, SYS_GETFSSTAT64,
    SYS_OPEN, SYS_STAT64, SYS_STATFS64, SYS_WRITE,
};
use rxnu_bsd::vfs::attrlist_consts::{
    ATTR_BIT_MAP_COUNT, ATTR_CMN_NAME, ATTR_CMN_RETURNED_ATTRS, ATTR_VOL_FSSUBTYPE, ATTR_VOL_INFO,
    ATTR_VOL_NAME, ATTR_VOL_UUID,
};
use rxnu_bsd::vfs::{
    provision_dynamic_ramdisk_in_vfs, RamFs, O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR, O_TRUNC,
};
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

fn encode_attrlist_24b(cmn: u32, vol: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    b[4..8].copy_from_slice(&cmn.to_le_bytes());
    b[8..12].copy_from_slice(&vol.to_le_bytes());
    b
}

#[derive(Debug)]
struct ParsedStatfs64 {
    bsize: u32,
    iosize: i32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid0: i32,
    owner: u32,
    flags: u32,
    fssubtype: u32,
    fstype: String,
    mnton: String,
    mntfrom: String,
}

fn parse_statfs64(raw: &[u8]) -> ParsedStatfs64 {
    assert_eq!(raw.len(), STATFS64_WIRE_LEN);
    ParsedStatfs64 {
        bsize: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        iosize: i32::from_le_bytes(raw[4..8].try_into().unwrap()),
        blocks: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        bfree: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        bavail: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
        files: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
        ffree: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
        fsid0: i32::from_le_bytes(raw[48..52].try_into().unwrap()),
        owner: u32::from_le_bytes(raw[56..60].try_into().unwrap()),
        flags: u32::from_le_bytes(raw[64..68].try_into().unwrap()),
        fssubtype: u32::from_le_bytes(raw[68..72].try_into().unwrap()),
        fstype: String::from(trim_cstr(&raw[72..88])),
        mnton: String::from(trim_cstr(&raw[88..1112])),
        mntfrom: String::from(trim_cstr(&raw[1112..2136])),
    }
}

#[test]
fn test_p58_01_dynamic_apfs_getfsstat64_statfs64_fstatfs64_symlink_getattrlist_df_live_cow_and_unmount() {
    assert_eq!(APFS_MOUNT_ARGS_WIRE_LEN, 332);

    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();
    vfs.insert_symlink("/var", "private/var").expect("/var -> private/var symlink");
    let _ = vfs.mkdir("/private/var/tmp");
    let _ = vfs.mkdir("/private/var/tmp/rx26_apfs_mnt");

    let (unit, bsd_name, disk5) =
        provision_dynamic_ramdisk_in_vfs(&vfs, 65_536, 512).expect("provision 32 MiB /dev/disk5");
    assert_eq!((unit, bsd_name.as_str()), (5, "disk5"));
    let (ram_blk_dev, _) = disk5.backing_block_device_and_start_lba().unwrap();
    let expected_vol_uuid = {
        let formatted = NativeApfsVolume::format_on_device(
            Arc::clone(&ram_blk_dev),
            0,
            8192,
            "RxnuRam",
            APFS_VOL_ROLE_NONE,
            true,
        )
        .expect("format RxnuRam on /dev/disk5");
        let uuid = formatted.apsb().vol_uuid;
        formatted.flush().unwrap();
        uuid
    };

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(5801, 0, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();

    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5400_0000, false, true, 128 * 1024, 0, VmProt::RW)
        .expect("map test user VM");
    let (
        fstype_va,
        mnt_canon_va,
        mnt_sym_va,
        file_sym_va,
        fspec_va,
        args_va,
        alist_va,
        abuf_va,
        stat64_va,
        statfs_va,
        fsstat_arr_va,
        wbuf_va,
    ) = (
        sc,
        sc + 0x40,
        sc + 0xC0,
        sc + 0x140,
        sc + 0x1C0,
        sc + 0x200,
        sc + 0x380,
        sc + 0x400,
        sc + 0x600,
        sc + 0x1000,
        sc + 0x2000,
        sc + 0x10000,
    );

    // 1. Negative `bufsize` in `#347 getfsstat64` returns `EINVAL`.
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_GETFSSTAT64, fsstat_arr_va, (-1i32 as u32) as u64, 1, 0, 0, 0), &mut st),
        Errno::Einval.code() as i32
    );
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_GETFSSTAT64, 0, (-2168i32) as u64, 1, 0, 0, 0), &mut st),
        Errno::Einval.code() as i32
    );

    // 2. Mount `"RxnuRam"` (`/dev/rdisk5`) on `/private/var/tmp/rx26_apfs_mnt`.
    write_cstr(&proc, fstype_va, "apfs");
    write_cstr(&proc, mnt_canon_va, "/private/var/tmp/rx26_apfs_mnt");
    write_cstr(&proc, mnt_sym_va, "/var/tmp/rx26_apfs_mnt");
    write_cstr(&proc, file_sym_va, "/var/tmp/rx26_apfs_mnt/payload.bin");
    write_cstr(&proc, fspec_va, "/dev/rdisk5");
    vm_write(&proc, args_va, &ApfsMountArgsWire::new_filesystem(fspec_va, 0).encode());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, mnt_canon_va, 0, args_va, 0, 0), &mut st), 0);
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 1);

    // 3. `#347 getfsstat64` lists `/dev/disk5` on `/private/var/tmp/rx26_apfs_mnt` (`apfs`).
    let total_mnts = call_ok(&router, &proc, bsd(SYS_GETFSSTAT64, 0, 0, 1, 0, 0, 0), &mut st) as usize;
    assert!(total_mnts >= 4);
    let got_mnts = call_ok(
        &router,
        &proc,
        bsd(SYS_GETFSSTAT64, fsstat_arr_va, (total_mnts * STATFS64_WIRE_LEN) as u64, 1, 0, 0, 0),
        &mut st,
    ) as usize;
    assert_eq!(got_mnts, total_mnts);
    let entries: Vec<ParsedStatfs64> = (0..got_mnts)
        .map(|i| parse_statfs64(&vm_read(&proc, fsstat_arr_va + (i * STATFS64_WIRE_LEN) as u64, STATFS64_WIRE_LEN)))
        .collect();
    let dyn_ent = entries
        .iter()
        .find(|e| e.mnton == "/private/var/tmp/rx26_apfs_mnt")
        .expect("dynamic APFS mount present in getfsstat64");
    assert_eq!((dyn_ent.fstype.as_str(), dyn_ent.mntfrom.as_str()), ("apfs", "/dev/disk5"));
    assert_eq!((dyn_ent.bsize, dyn_ent.blocks, dyn_ent.fssubtype, dyn_ent.owner), (4096, 8192, 1, 0));
    assert!(dyn_ent.iosize >= 4096 && dyn_ent.bfree > 0 && dyn_ent.bfree == dyn_ent.bavail);
    assert_eq!(dyn_ent.ffree, dyn_ent.bavail * 4);

    // 4. Symlink-aware `#345 statfs64("/var/tmp/rx26_apfs_mnt")`, `#346 fstatfs64`, and `#338 stat64` (`st_dev`).
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, mnt_sym_va, statfs_va, 0, 0, 0, 0), &mut st), 0);
    let st_sym0 = parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN));
    assert_eq!((st_sym0.mntfrom.as_str(), st_sym0.mnton.as_str()), ("/dev/disk5", "/private/var/tmp/rx26_apfs_mnt"));
    assert_eq!(st_sym0.fsid0, dyn_ent.fsid0);

    let dir_fd = call_ok(
        &router,
        &proc,
        bsd(SYS_OPEN, mnt_sym_va, (O_RDONLY | O_DIRECTORY) as u64, 0, 0, 0, 0),
        &mut st,
    ) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FSTATFS64, dir_fd as u64, statfs_va, 0, 0, 0, 0), &mut st), 0);
    let st_fd0 = parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN));
    assert_eq!((st_fd0.mntfrom.as_str(), st_fd0.fsid0), ("/dev/disk5", dyn_ent.fsid0));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, dir_fd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    assert_eq!(call_ok(&router, &proc, bsd(SYS_STAT64, mnt_sym_va, stat64_va, 0, 0, 0, 0), &mut st), 0);
    let st_dev = i32::from_le_bytes(vm_read(&proc, stat64_va, 4).try_into().unwrap());
    assert_eq!(st_dev, dyn_ent.fsid0);

    // 5. `#220 getattrlist` reports on-disk `"RxnuRam"` and `expected_vol_uuid` (NOT `"RXNU Volume"`!).
    let al_req = encode_attrlist_24b(
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME,
        ATTR_VOL_INFO | ATTR_VOL_NAME | ATTR_VOL_UUID | ATTR_VOL_FSSUBTYPE,
    );
    vm_write(&proc, alist_va, &al_req);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_GETATTRLIST, mnt_sym_va, alist_va, abuf_va, 256, 0, 0), &mut st),
        0
    );
    let out = vm_read(&proc, abuf_va, 128);
    let cmn_off = (24i64 + i32::from_le_bytes(out[24..28].try_into().unwrap()) as i64) as usize;
    let cmn_len = u32::from_le_bytes(out[28..32].try_into().unwrap()) as usize;
    let vol_off = (32i64 + i32::from_le_bytes(out[32..36].try_into().unwrap()) as i64) as usize;
    let vol_len = u32::from_le_bytes(out[36..40].try_into().unwrap()) as usize;
    assert_eq!(&out[cmn_off..cmn_off + cmn_len - 1], b"RxnuRam");
    assert_eq!(&out[vol_off..vol_off + vol_len - 1], b"RxnuRam");
    assert_eq!(&out[40..56], &expected_vol_uuid);
    assert_eq!(u32::from_le_bytes(out[56..60].try_into().unwrap()), 1);

    // 6. Write a 16 KiB file and verify live `f_bfree` decreases and `iused = f_files - f_ffree` increases!
    let iused0 = st_sym0.files - st_sym0.ffree;
    let payload = vec![0xA5u8; 16 * 1024];
    vm_write(&proc, wbuf_va, &payload);
    let ffd = call_ok(
        &router,
        &proc,
        bsd(SYS_OPEN, file_sym_va, (O_CREAT | O_RDWR | O_TRUNC) as u64, 0o644, 0, 0, 0),
        &mut st,
    ) as i32;
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_WRITE, ffd as u64, wbuf_va, payload.len() as u64, 0, 0, 0), &mut st),
        payload.len() as i64
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FSTATFS64, ffd as u64, statfs_va, 0, 0, 0, 0), &mut st), 0);
    let st_after = parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, ffd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    let iused1 = st_after.files - st_after.ffree;
    assert!(st_after.bfree < st_sym0.bfree, "bfree must drop after CoW 16 KiB file write");
    assert_eq!(st_after.bavail, st_after.bfree);
    assert_eq!(st_after.ffree, st_after.bavail * 4);
    assert_eq!(iused1, iused0 + 1, "iused must increment by 1 newly allocated APFS inode");

    // Child path inside the mount also reports `"RxnuRam"` via `getattrlist`.
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_GETATTRLIST, file_sym_va, alist_va, abuf_va, 256, 0, 0), &mut st),
        0
    );
    let out_child = vm_read(&proc, abuf_va, 128);
    let child_vol_off = (32i64 + i32::from_le_bytes(out_child[32..36].try_into().unwrap()) as i64) as usize;
    let child_vol_len = u32::from_le_bytes(out_child[36..40].try_into().unwrap()) as usize;
    assert_eq!(&out_child[child_vol_off..child_vol_off + child_vol_len - 1], b"RxnuRam");

    // 7. `#159 unmount` via `/var/tmp/rx26_apfs_mnt` leaves zero zombie records and allows clean remount!
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, mnt_sym_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, mnt_sym_va, statfs_va, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(parse_statfs64(&vm_read(&proc, statfs_va, STATFS64_WIRE_LEN)).mnton, "/System/Volumes/Data");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, mnt_canon_va, 0, args_va, 0, 0), &mut st), 0);
    assert_eq!(vfs.read_file_bytes("/var/tmp/rx26_apfs_mnt/payload.bin").unwrap().len(), 16 * 1024);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, mnt_canon_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(vfs.phase23.mount_privexec.active_mounts_count(), 0);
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
