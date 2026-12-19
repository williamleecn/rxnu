#![forbid(unsafe_code)]

//! Phase LX (`M296`, Part 1) — Safe-Rust Darwin 25 `volfs` (`/.vol/<fsid>/<ino>[/<rel>...]`) Path
//! Resolution, `#427 fsgetpath` Round-Trip, and Wire Codecs Integration Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    F_GETPATH, SYS_ACCESS, SYS_CLOSE, SYS_FCNTL, SYS_FSGETPATH, SYS_GETATTRLIST, SYS_OPEN,
    SYS_READ, SYS_STAT64, SYS_WRITE, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::attrlist_consts::{
    ATTR_BIT_MAP_COUNT, ATTR_CMN_FILEID, ATTR_CMN_FULLPATH, ATTR_FILE_DATALENGTH,
};
use rxnu_bsd::vfs::consts::{O_CREAT, O_RDONLY, O_RDWR};
use rxnu_bsd::vfs_volfs_punchhole::{
    DarwinFPunchHole, DarwinFStore, DarwinFTrimActiveFile, FPUNCHHOLE_WIRE_SIZE, FSTORE_WIRE_SIZE,
    FTRIMACTIVEFILE_WIRE_SIZE, F_ALLOCATEALL, F_ALLOCATECONTIG, F_PEOFPOSMODE, align_up_4k,
};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn frame5(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: 0,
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

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    frame5(num, a0, a1, a2, 0, 0)
}

fn new_test_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    (vfs, router, proc, base)
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    proc.task.vm.lock().write_user_bytes(va, &bytes).unwrap();
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_err(act: SyscallAction, want: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, want.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

#[test]
fn test_p60_01_volfs_root_and_data_firmlink_ino2_decimal_and_hex() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.try_resolve_volfs_path("/.vol/16777217/2").as_deref(), Some("/"));
    assert_eq!(vfs.try_resolve_volfs_path("/.vol/0x01000001/2").as_deref(), Some("/"));
    assert_eq!(vfs.try_resolve_volfs_path("/.vol/0x01000001/2/tmp/x").as_deref(), Some("/tmp/x"));
    assert_eq!(vfs.try_resolve_volfs_path("/.vol/0x01000010/2").as_deref(), Some("/"));

    vfs.enable_data_volume_firmlinks();
    assert_eq!(vfs.try_resolve_volfs_path("/.vol/0x01000010/2").as_deref(), Some("/System/Volumes/Data"));
    assert_eq!(vfs.try_resolve_volfs_path("/.vol/16777232/2").as_deref(), Some("/System/Volumes/Data"));
    assert_eq!(
        vfs.try_resolve_volfs_path("/.vol/0x01000010/2/Users/tahoe/cfg.plist").as_deref(),
        Some("/System/Volumes/Data/Users/tahoe/cfg.plist")
    );
}

#[test]
fn test_p60_02_volfs_malformed_and_nonexistent_paths_rejected() {
    let (vfs, router, proc, base) = new_test_env(6002);
    for bad in [
        "/tmp/normal.txt", "/.vol", "/.vol/", "/.volume/16777217/2", "/.vol/16777217",
        "/.vol/16777217/", "/.vol/0x/2", "/.vol/nothex/2", "/.vol/16777217/notino",
        "/.vol/16777217/0", "/.vol/16777217/999999999999",
    ] {
        assert_eq!(vfs.try_resolve_volfs_path(bad), None, "expected None for {bad}");
    }
    let mut stats = SyscallStats::default();
    write_cstr(&proc, base, "/.vol/16777217/999999999999");
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_STAT64, base, base + 0x200, 0), &mut stats), Errno::Enoent);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_OPEN, base, O_RDONLY as u64, 0), &mut stats), Errno::Enoent);
}

#[test]
fn test_p60_03_volfs_direct_file_and_nested_child_subpath_resolution() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/p60_app").unwrap();
    vfs.mkdir("/tmp/p60_app/Contents").unwrap();
    vfs.insert_file_with_mode("/tmp/p60_app/Contents/Info.plist", 0o100644, b"<plist/>".to_vec()).unwrap();
    let dir_ino = vfs.stat_path_ex("/tmp/p60_app", true).unwrap().ino;
    let file_ino = vfs.stat_path_ex("/tmp/p60_app/Contents/Info.plist", true).unwrap().ino;
    let fsid = vfs.fast_fsid0_for_path("/tmp/p60_app") as u32;

    assert_eq!(vfs.try_resolve_volfs_path(&format!("/.vol/{fsid}/{file_ino}")).as_deref(), Some("/tmp/p60_app/Contents/Info.plist"));
    assert_eq!(vfs.try_resolve_volfs_path(&format!("/.vol/{fsid:#x}/{dir_ino}/Contents/Info.plist")).as_deref(), Some("/tmp/p60_app/Contents/Info.plist"));
    assert_eq!(vfs.try_resolve_volfs_path(&format!("/.vol/{fsid}/{dir_ino}/Contents/MacOS/../Info.plist")).as_deref(), Some("/tmp/p60_app/Contents/Info.plist"));
}

#[test]
fn test_p60_04_stat64_fsgetpath_and_volfs_open_roundtrip() {
    let (vfs, router, proc, base) = new_test_env(6004);
    vfs.mkdir("/tmp/p60_rt").unwrap();
    let payload = b"CarbonCore-volfs-tahoe-26.7.3";
    vfs.insert_file_with_mode("/tmp/p60_rt/carbon.dat", 0o100644, payload.to_vec()).unwrap();

    let mut stats = SyscallStats::default();
    let (path_va, stat_va, fsid_va, out_va) = (base, base + 0x200, base + 0x400, base + 0x500);
    write_cstr(&proc, path_va, "/tmp/p60_rt/carbon.dat");
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_STAT64, path_va, stat_va, 0), &mut stats)), 0);

    let raw_st = proc.task.vm.lock().read_user_bytes(stat_va, 144).unwrap();
    let st_dev = i32::from_le_bytes(raw_st[0..4].try_into().unwrap());
    let st_ino = u64::from_le_bytes(raw_st[8..16].try_into().unwrap());

    let mut fsid_wire = [0u8; 8];
    fsid_wire[0..4].copy_from_slice(&st_dev.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(fsid_va, &fsid_wire).unwrap();
    let n = expect_ok(router.dispatch(&proc, &frame5(SYS_FSGETPATH, out_va, 256, fsid_va, st_ino, 0), &mut stats));
    let got_cstr = proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
    assert_eq!(got_cstr, "/tmp/p60_rt/carbon.dat");
    assert_eq!(n as usize, got_cstr.len() + 1);

    write_cstr(&proc, path_va, &format!("/.vol/{}/{st_ino}", st_dev as u32));
    let fd = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_OPEN, path_va, O_RDONLY as u64, 0), &mut stats));
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd as u64, F_GETPATH as u64, out_va), &mut stats)), 0);
    assert_eq!(proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap(), "/tmp/p60_rt/carbon.dat");

    let nread = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_READ, fd as u64, out_va, 64), &mut stats));
    assert_eq!(nread as usize, payload.len());
    assert_eq!(proc.task.vm.lock().read_user_bytes(out_va, payload.len()).unwrap(), payload);
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd as u64, 0, 0), &mut stats)), 0);
}

#[test]
fn test_p60_05_volfs_syscall_stat64_getattrlist_and_access_transparency() {
    let (vfs, router, proc, base) = new_test_env(6005);
    vfs.mkdir("/tmp/p60_attr").unwrap();
    vfs.insert_file_with_mode("/tmp/p60_attr/data.bin", 0o100644, vec![0x77; 1234]).unwrap();
    vfs.insert_file_with_mode("/tmp/p60_attr/run.sh", 0o100755, b"#!/bin/sh\n".to_vec()).unwrap();

    let dir_ino = vfs.stat_path_ex("/tmp/p60_attr", true).unwrap().ino;
    let file_ino = vfs.stat_path_ex("/tmp/p60_attr/data.bin", true).unwrap().ino;
    let dev = vfs.fast_fsid0_for_path("/tmp/p60_attr") as u32;
    let mut stats = SyscallStats::default();

    write_cstr(&proc, base, &format!("/.vol/{dev}/{file_ino}"));
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_STAT64, base, base + 0x200, 0), &mut stats)), 0);
    let raw_st = proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap();
    assert_eq!(u64::from_le_bytes(raw_st[8..16].try_into().unwrap()), file_ino);
    assert_eq!(i64::from_le_bytes(raw_st[96..104].try_into().unwrap()), 1234);

    let (al_va, abuf_va) = (base + 0x300, base + 0x400);
    let mut al = [0u8; 24];
    al[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    al[4..8].copy_from_slice(&(ATTR_CMN_FILEID | ATTR_CMN_FULLPATH).to_le_bytes());
    al[16..20].copy_from_slice(&ATTR_FILE_DATALENGTH.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(al_va, &al).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &frame5(SYS_GETATTRLIST, base, al_va, abuf_va, 256, 0), &mut stats)), 0);
    let abuf = proc.task.vm.lock().read_user_bytes(abuf_va, 128).unwrap();
    assert_eq!(u64::from_le_bytes(abuf[4..12].try_into().unwrap()), file_ino);
    assert_eq!(i64::from_le_bytes(abuf[20..28].try_into().unwrap()), 1234);
    let path_rel = i32::from_le_bytes(abuf[12..16].try_into().unwrap()) as usize;
    assert_eq!(proc.task.vm.lock().read_user_cstring(abuf_va + 12 + path_rel as u64, 128).unwrap(), "/tmp/p60_attr/data.bin");

    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_ACCESS, base, 0, 0), &mut stats)), 0);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_ACCESS, base, 1, 0), &mut stats), Errno::Eacces);
    write_cstr(&proc, base, &format!("/.vol/{dev}/{dir_ino}/run.sh"));
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_ACCESS, base, 1, 0), &mut stats)), 0);
}

#[test]
fn test_p60_06_volfs_open_creat_and_write_via_directory_inode() {
    let (vfs, router, proc, base) = new_test_env(6006);
    vfs.mkdir("/tmp/p60_creat").unwrap();
    let dir_ino = vfs.stat_path_ex("/tmp/p60_creat", true).unwrap().ino;
    let dev = vfs.fast_fsid0_for_path("/tmp/p60_creat") as u32;
    let mut stats = SyscallStats::default();

    write_cstr(&proc, base, &format!("/.vol/{dev}/{dir_ino}/minted.txt"));
    proc.task.vm.lock().write_user_bytes(base + 0x200, b"volfs-created!").unwrap();
    let fd = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_OPEN, base, (O_CREAT | O_RDWR) as u64, 0o644), &mut stats));
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_WRITE, fd as u64, base + 0x200, 14), &mut stats)), 14);
    assert_eq!(&*vfs.read_file_bytes("/tmp/p60_creat/minted.txt").unwrap(), b"volfs-created!");
}

#[test]
fn test_p60_07_fstore_fpunchhole_ftrim_wire_codecs_and_align_up_4k() {
    for (inp, want) in [(0, 0), (1, 4096), (4095, 4096), (4096, 4096), (4097, 8192), (100_000, 102_400)] {
        assert_eq!(align_up_4k(inp), want);
    }
    let fs = DarwinFStore {
        fst_flags: F_ALLOCATECONTIG | F_ALLOCATEALL,
        fst_posmode: F_PEOFPOSMODE,
        fst_offset: 4096,
        fst_length: 9000,
        fst_bytesalloc: 12288,
    };
    let enc_fs = fs.encode_le();
    assert_eq!(enc_fs.len(), FSTORE_WIRE_SIZE);
    assert_eq!(DarwinFStore::decode_le(&enc_fs), fs);

    let fp = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 8192, fp_length: 4096 };
    assert_eq!(fp.encode_le().len(), FPUNCHHOLE_WIRE_SIZE);
    assert_eq!(DarwinFPunchHole::decode_le(&fp.encode_le()), fp);

    let ft = DarwinFTrimActiveFile { fta_offset: 0, fta_length: 65536 };
    assert_eq!(ft.encode_le().len(), FTRIMACTIVEFILE_WIRE_SIZE);
    assert_eq!(DarwinFTrimActiveFile::decode_le(&ft.encode_le()), ft);
}
