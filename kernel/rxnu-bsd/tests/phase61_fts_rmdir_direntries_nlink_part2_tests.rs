#![forbid(unsafe_code)]

//! Phase LXI (`M301`, `v60.0.0` GA) — `RamFs::rmdir` `Errno::Enotempty` (`66`), `fts_safe_changedir`
//! Symlink Parity, Recursive `/bin/rm -rf` Walk, `fsevents`/`EVFILT_VNODE`, and
//! `AT_REMOVEDIR_DATALESS` Tests (Part 2: `10..17`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_apfs::{APFS_VOL_ROLE_SYSTEM, NativeApfsVolume};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{EV_ADD, EVFILT_VNODE, KeventWire};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    AT_FDCWD_DARWIN, AT_SYMLINK_NOFOLLOW_DARWIN, SYS_CLOSE, SYS_FSTAT64, SYS_FSTATAT64,
    SYS_GETDIRENTRIES64, SYS_KEVENT, SYS_KQUEUE, SYS_LSTAT64, SYS_OPEN, SYS_RMDIR, SYS_STAT64,
    SYS_UNLINK, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::{O_DIRECTORY, O_RDONLY, O_RDWR, O_SYMLINK};
use rxnu_bsd::vfs::fsevents_consts::{FSE_DELETE, FSE_REPORT, NOTE_DELETE, NOTE_LINK};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::RamBlockDevice;

fn frame5(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: 0,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    frame5(num, a0, a1, a2, 0, 0)
}

fn new_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3900_0000, false, true, 0x10000, 0, VmProt::RW).unwrap();
    (vfs, router, proc, base)
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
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

fn decode_stat64(raw: &[u8]) -> (i32, u16, u16, u64, i64) {
    (
        i32::from_le_bytes(raw[0..4].try_into().unwrap()),
        u16::from_le_bytes(raw[4..6].try_into().unwrap()),
        u16::from_le_bytes(raw[6..8].try_into().unwrap()),
        u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        i64::from_le_bytes(raw[96..104].try_into().unwrap()),
    )
}

fn stat_via_sys(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, base: u64, sysno: u32, path: &str) -> (i32, u16, u16, u64, i64) {
    let mut st = SyscallStats::default();
    write_cstr(proc, base, path);
    assert_eq!(expect_ok(router.dispatch(proc, &bsd_frame(sysno, base, base + 0x200, 0), &mut st)), 0);
    decode_stat64(&proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap())
}

fn parse_direntries64(buf: &[u8]) -> Vec<(String, u8, u64, u64)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 21 <= buf.len() {
        let ino = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        let seekoff = u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().unwrap());
        let reclen = u16::from_le_bytes(buf[pos + 16..pos + 18].try_into().unwrap()) as usize;
        let namlen = u16::from_le_bytes(buf[pos + 18..pos + 20].try_into().unwrap()) as usize;
        assert!(reclen >= 24 && (reclen & 7) == 0 && pos + reclen <= buf.len());
        let dtype = buf[pos + 20];
        let name = std::str::from_utf8(&buf[pos + 21..pos + 21 + namlen]).unwrap().to_string();
        out.push((name, dtype, ino, seekoff));
        pos += reclen;
    }
    out
}

#[test]
fn test_p61_10_rmdir_nonempty_returns_enotempty_66_via_vfs_and_syscall() {
    let (vfs, router, proc, base) = new_env(6110);
    vfs.mkdir("/tmp/p61_rm").unwrap();
    vfs.insert_file("/tmp/p61_rm/keep.txt", b"busy".to_vec()).unwrap();
    assert_eq!(Errno::Enotempty.code(), 66);
    assert_eq!(vfs.rmdir("/tmp/p61_rm"), Err(Errno::Enotempty));

    let mut st = SyscallStats::default();
    write_cstr(&proc, base, "/tmp/p61_rm");
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_RMDIR, base, 0, 0), &mut st), Errno::Enotempty);

    vfs.unlink("/tmp/p61_rm/keep.txt").unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_RMDIR, base, 0, 0), &mut st)), 0);
    assert!(vfs.stat_path_ex("/tmp/p61_rm", false).is_err());
}

#[test]
fn test_p61_11_rmdir_root_eperm_missing_enoent_and_file_or_symlink_enotdir() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.rmdir("/"), Err(Errno::Eperm));
    assert_eq!(vfs.rmdir("/tmp/no_such_dir_p61"), Err(Errno::Enoent));

    vfs.insert_file("/tmp/p61_plain_file", b"data".to_vec()).unwrap();
    assert_eq!(vfs.rmdir("/tmp/p61_plain_file"), Err(Errno::Enotdir));

    vfs.mkdir("/tmp/p61_real_dir").unwrap();
    vfs.insert_symlink("/tmp/p61_sym_dir", "/tmp/p61_real_dir").unwrap();
    assert_eq!(vfs.rmdir("/tmp/p61_sym_dir"), Err(Errno::Enotdir));
}

#[test]
fn test_p61_12_rmdir_apfs_root_fallback_nonempty_enotempty_and_empty_whiteout() {
    let dev = RamBlockDevice::from_bytes(vec![0u8; 256 * 4096]);
    let mut vol = NativeApfsVolume::format_on_device(dev, 0, 256, "Macintosh HD", APFS_VOL_ROLE_SYSTEM, false).unwrap();
    vol.mkdir_all_cow("/Library/FallbackNonEmpty", 0o755).unwrap();
    vol.write_file_cow("/Library/FallbackNonEmpty/seed.plist", b"seed", 0o644).unwrap();
    vol.mkdir_all_cow("/Library/FallbackEmpty", 0o755).unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();

    assert_eq!(vfs.rmdir("/Library/FallbackNonEmpty"), Err(Errno::Enotempty));
    vfs.rmdir("/Library/FallbackEmpty").unwrap();
    assert_eq!(vfs.stat_path_ex("/Library/FallbackEmpty", false), Err(Errno::Enoent));
}

#[test]
fn test_p61_13_fts_safe_changedir_symlink_prefix_stat_lstat_fstatat_fstat_parity() {
    let (vfs, router, proc, base) = new_env(6113);
    vfs.enable_data_volume_firmlinks();
    vfs.mkdir("/private/tmp/work").unwrap();
    vfs.mkdir("/private/tmp/work/sub").unwrap();
    vfs.mkdir("/private/tmp/work/sub/leaf_d").unwrap();
    // Cross-mount symlink from `/` (0x0100_0001) into `/private/tmp/work` (Data 0x0100_0010)
    vfs.insert_symlink("/root_work_alias", "/private/tmp/work").unwrap();

    let s_stat = stat_via_sys(&router, &proc, base, SYS_STAT64, "/root_work_alias/sub");
    let s_lstat = stat_via_sys(&router, &proc, base, SYS_LSTAT64, "/root_work_alias/sub");

    let mut st = SyscallStats::default();
    write_cstr(&proc, base, "/root_work_alias/sub");
    let f_at = frame5(SYS_FSTATAT64, AT_FDCWD_DARWIN as i64 as u64, base, base + 0x200, AT_SYMLINK_NOFOLLOW_DARWIN as u64, 0);
    assert_eq!(expect_ok(router.dispatch(&proc, &f_at, &mut st)), 0);
    let s_fstatat = decode_stat64(&proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap());

    let fd = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_OPEN, base, (O_RDONLY | O_DIRECTORY) as u64, 0), &mut st)) as u64;
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FSTAT64, fd, base + 0x200, 0), &mut st)), 0);
    let s_fstat = decode_stat64(&proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap());
    proc.fds.lock().close(fd as i32).unwrap();

    // Exact (st_dev, st_ino, st_nlink) match required by BSD `fts_safe_changedir`!
    assert_eq!(s_stat.0, 0x0100_0010);
    assert_eq!((s_stat.0, s_stat.2, s_stat.3), (s_lstat.0, s_lstat.2, s_lstat.3));
    assert_eq!((s_stat.0, s_stat.2, s_stat.3), (s_fstatat.0, s_fstatat.2, s_fstatat.3));
    assert_eq!((s_stat.0, s_stat.2, s_stat.3), (s_fstat.0, s_fstat.2, s_fstat.3));
    assert_eq!(s_stat.2, 3);
}

#[test]
fn test_p61_14_fts_open_rm_rf_full_recursive_tree_walk_and_bottom_up_removal() {
    let (vfs, router, proc, base) = new_env(6114);
    vfs.enable_data_volume_firmlinks();
    vfs.insert_symlink("/tmp_lnk", "/private/tmp").unwrap();
    vfs.mkdir("/private/tmp/rm_tree").unwrap();
    vfs.mkdir("/private/tmp/rm_tree/a").unwrap();
    vfs.mkdir("/private/tmp/rm_tree/a/deep").unwrap();
    vfs.insert_file("/private/tmp/rm_tree/a/deep/leaf.bin", b"payload".to_vec()).unwrap();
    vfs.insert_file("/private/tmp/rm_tree/top.txt", b"top".to_vec()).unwrap();

    fn rm_rf_sim(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, base: u64, dir: &str) {
        let mut st = SyscallStats::default();
        let (l_dev, _, l_nlink, l_ino, _) = stat_via_sys(router, proc, base, SYS_LSTAT64, dir);
        assert!(l_nlink >= 2);
        write_cstr(proc, base, dir);
        let fd = expect_ok(router.dispatch(proc, &bsd_frame(SYS_OPEN, base, (O_RDONLY | O_DIRECTORY) as u64, 0), &mut st)) as u64;
        assert_eq!(expect_ok(router.dispatch(proc, &bsd_frame(SYS_FSTAT64, fd, base + 0x200, 0), &mut st)), 0);
        let (f_dev, _, _, f_ino, _) = decode_stat64(&proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap());
        assert_eq!((l_dev, l_ino), (f_dev, f_ino), "fts_safe_changedir dev/ino mismatch on {dir}");

        let n = expect_ok(router.dispatch(proc, &frame5(SYS_GETDIRENTRIES64, fd, base + 0x800, 2048, base + 0x7F0, 0), &mut st)) as usize;
        let entries = parse_direntries64(&proc.task.vm.lock().read_user_bytes(base + 0x800, n).unwrap());
        assert_eq!(expect_ok(router.dispatch(proc, &bsd_frame(SYS_CLOSE, fd, 0, 0), &mut st)), 0);
        assert_eq!((entries[0].0.as_str(), entries[1].0.as_str()), (".", ".."));

        for (name, dtype, d_ino, _) in entries.into_iter().skip(2) {
            let child = format!("{dir}/{name}");
            let (_, _, _, c_ino, _) = stat_via_sys(router, proc, base, SYS_LSTAT64, &child);
            assert_eq!(d_ino, c_ino);
            if dtype == 4 {
                rm_rf_sim(router, proc, base, &child);
            } else {
                write_cstr(proc, base, &child);
                assert_eq!(expect_ok(router.dispatch(proc, &bsd_frame(SYS_UNLINK, base, 0, 0), &mut st)), 0);
            }
        }
        write_cstr(proc, base, dir);
        assert_eq!(expect_ok(router.dispatch(proc, &bsd_frame(SYS_RMDIR, base, 0, 0), &mut st)), 0);
    }

    rm_rf_sim(&router, &proc, base, "/tmp_lnk/rm_tree");
    assert_eq!(vfs.stat_path_ex("/private/tmp/rm_tree", false), Err(Errno::Enoent));
}

#[test]
fn test_p61_15_fsevents_and_evfilt_vnode_preserved_after_split_on_rmdir() {
    let (vfs, router, proc, base) = new_env(6115);
    vfs.mkdir("/tmp/p61_fse").unwrap();
    vfs.mkdir("/tmp/p61_fse/victim").unwrap();
    let vfd = proc.fds.lock().open("/tmp/p61_fse/victim", O_RDONLY).unwrap() as u64;
    let mut st = SyscallStats::default();
    let kq_fd = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0), &mut st)) as u64;
    let mut ch = Vec::new();
    KeventWire { ident: vfd, filter: EVFILT_VNODE, flags: EV_ADD, fflags: NOTE_DELETE | NOTE_LINK, data: 0, udata: 0xABCD }.encode(&mut ch);
    proc.task.vm.lock().write_user_bytes(base, &ch).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &frame5(SYS_KEVENT, kq_fd, base, 1, 0, 0), &mut st)), 0);

    let mut mask = [0i8; 16];
    mask[FSE_DELETE as usize] = FSE_REPORT;
    let watcher = vfs.fsevents.create_clone_watcher(&mask, 16);

    vfs.rmdir("/tmp/p61_fse/victim").unwrap();
    let mut pkt = [0u8; 256];
    let (n, cnt) = watcher.read_wire_packets(&mut pkt).unwrap();
    assert!(n > 8 && cnt == 1);
    assert_eq!(i32::from_le_bytes(pkt[0..4].try_into().unwrap()) & 0x0FFF, FSE_DELETE);

    proc.task.vm.lock().write_user_bytes(base + 0x400, &[0u8; 16]).unwrap();
    let mut f = frame5(SYS_KEVENT, kq_fd, 0, 0, base + 0x200, 1);
    f.arg5_r9 = base + 0x400;
    assert_eq!(expect_ok(router.dispatch(&proc, &f, &mut st)), 1);
}

#[test]
fn test_p61_16_fstat64_open_unlinked_regular_file_and_o_symlink_fd_consistency() {
    let (vfs, router, proc, base) = new_env(6116);
    vfs.insert_file("/tmp/p61_eph.bin", vec![0x55; 777]).unwrap();
    let fd = proc.fds.lock().open("/tmp/p61_eph.bin", O_RDWR).unwrap() as u64;
    vfs.unlink("/tmp/p61_eph.bin").unwrap();

    let mut st = SyscallStats::default();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FSTAT64, fd, base + 0x200, 0), &mut st)), 0);
    assert_eq!(decode_stat64(&proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap()).4, 777);
    proc.fds.lock().close(fd as i32).unwrap();

    vfs.insert_symlink("/tmp/p61_osym", "/tmp").unwrap();
    let l_st = stat_via_sys(&router, &proc, base, SYS_LSTAT64, "/tmp/p61_osym");
    let sfd = proc.fds.lock().open("/tmp/p61_osym", O_RDONLY | O_SYMLINK).unwrap() as u64;
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FSTAT64, sfd, base + 0x200, 0), &mut st)), 0);
    let f_st = decode_stat64(&proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap());
    assert_eq!((l_st.0, l_st.1, l_st.2, l_st.3), (f_st.0, f_st.1, f_st.2, f_st.3));
}

#[test]
fn test_p61_17_unlinkat_at_removedir_dataless_0x100_darwin25_rm_rf() {
    let (vfs, router, proc, base) = new_env(6117);
    vfs.mkdir("/tmp/p61_dl").unwrap();
    vfs.mkdir("/tmp/p61_dl/sub").unwrap();
    vfs.insert_file("/tmp/p61_dl/sub/item.txt", b"dataless".to_vec()).unwrap();

    let mut path_sub = b"/tmp/p61_dl/sub\0".to_vec();
    proc.task.vm.lock().write_user_bytes(base + 0x100, &path_sub).unwrap();
    let mut st = SyscallStats::default();
    // Non-empty directory with AT_REMOVEDIR_DATALESS (0x0100) must return ENOTEMPTY (66), NOT EPERM (1)!
    let res_ne = router.dispatch(&proc, &bsd_frame(472, (-2i32) as u64, base + 0x100, 0x0100), &mut st);
    assert!(matches!(res_ne, SyscallAction::ReturnBsdError(c) if c == Errno::Enotempty.code()));

    vfs.unlink("/tmp/p61_dl/sub/item.txt").unwrap();
    // Empty directory with AT_REMOVEDIR_DATALESS (0x0100) must succeed (0)!
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(472, (-2i32) as u64, base + 0x100, 0x0100), &mut st)), 0);
    path_sub = b"/tmp/p61_dl\0".to_vec();
    proc.task.vm.lock().write_user_bytes(base + 0x100, &path_sub).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(472, (-2i32) as u64, base + 0x100, 0x0100), &mut st)), 0);
}
