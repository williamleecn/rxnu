//! Darwin 25 (`macOS 26.7.3`) `dirhelper` & VFS Parity Integration Tests (`tests/` only):
//! - `SYS_RENAMEATX_NP` (`#488`) with `RENAME_NOFOLLOW_ANY_DARWIN` (`0x10`), including directory
//!   atomic temp->suffix rename (`_makeDirectoryWithUIDAndGID`), metadata relocation (`bsd_flags`,
//!   `owner_overrides`, `dir_mode_overrides`), and `ELOOP` rejection on symlink intermediates/leaves.
//! - Persistent VFS `owner_overrides` across `SYS_FCHOWN`, `SYS_CHOWN`, `SYS_LCHOWN`, `SYS_FCHOWNAT`
//!   (`AT_SYMLINK_NOFOLLOW`), and non-root creator credentials (`root` `euid=0` vs `_trustd` `euid=282`).
//! - `UF_NOUNLINK_DARWIN` (`0x0010_0000`) persistence via `SYS_FCHFLAGS` and `RXNUOVL1` overlay seeding
//!   for `/private/var/folders/zz/zyxvpxvq*`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{sync::Arc, vec, vec::Vec};
use core::sync::atomic::Ordering;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rootfs_overlay::{
    apply_rxnu_overlay_partition, fnv1a64, ENTRY_KIND_DIR, PROFILE_COMMON, RXNU_OVERLAY_MAGIC,
    RXNU_OVERLAY_VERSION_V1,
};
use rxnu_bsd::syscall::consts::{
    AT_FDCWD_DARWIN, AT_REMOVEDIR_DARWIN, AT_SYMLINK_NOFOLLOW_DARWIN, SYS_CHOWN, SYS_CLOSE,
    SYS_FCHFLAGS, SYS_FCHMOD, SYS_FCHOWN, SYS_FCHOWNAT, SYS_FSTAT64, SYS_FSTATAT64, SYS_LCHOWN,
    SYS_LSTAT64, SYS_MKDIR, SYS_MKDIRAT, SYS_MMAP, SYS_OPEN, SYS_OPENAT, SYS_RENAMEATX_NP,
    SYS_STAT64, SYS_SYMLINK, SYS_UNLINKAT,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{
    O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR, RENAME_EXCL_DARWIN, RENAME_NOFOLLOW_ANY_DARWIN,
    RENAME_RESERVED1_DARWIN, RENAME_SWAP_DARWIN, UF_NOUNLINK_DARWIN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{RamBlockDevice, SECTOR_SIZE};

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
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    f: SyscallFrame,
    st: &mut SyscallStats,
) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(
    r: &XnuSyscallRouter,
    p: &Arc<BsdProcess>,
    f: SyscallFrame,
    st: &mut SyscallStats,
) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(c) => c,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn new_router_and_vfs() -> (Arc<RamFs>, Arc<XnuSyscallRouter>) {
    let vfs = RamFs::new(false);
    let router = XnuSyscallRouter::new(IokitMigServer::new(
        IoRegistry::new(),
        Arc::new(KernelExecutor::new()),
    ));
    (vfs, router)
}

fn alloc_scratch(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats) -> u64 {
    let neg1 = (-1i64) as u64;
    call_ok(r, p, bsd(SYS_MMAP, 0, 16384, 0x3, 0x1002, neg1, 0), st) as u64
}

fn write_cstr(p: &Arc<BsdProcess>, va: u64, s: &str) -> u64 {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    p.task.vm.lock().write_user_bytes(va, &b).unwrap();
    va
}

fn decode_stat64(p: &Arc<BsdProcess>, stat_va: u64) -> (u16, u32, u32, u32) {
    let raw = p.task.vm.lock().read_user_bytes(stat_va, 144).unwrap();
    let mode = u16::from_le_bytes(raw[4..6].try_into().unwrap());
    let uid = u32::from_le_bytes(raw[16..20].try_into().unwrap());
    let gid = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let flags = u32::from_le_bytes(raw[116..120].try_into().unwrap());
    (mode, uid, gid, flags)
}

fn build_dir_overlay_image(dirs: &[(&str, u16)]) -> Vec<u8> {
    let mut table = Vec::new();
    for &(path, mode) in dirs {
        table.push(ENTRY_KIND_DIR);
        table.push(PROFILE_COMMON);
        table.extend_from_slice(&mode.to_le_bytes());
        table.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&(path.len() as u16).to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes());
        table.extend_from_slice(&fnv1a64(b"").to_le_bytes());
        table.extend_from_slice(path.as_bytes());
        while (table.len() & 3) != 0 {
            table.push(0);
        }
    }
    let table_sectors = table.len().div_ceil(SECTOR_SIZE).max(1);
    let total_sectors = (1 + table_sectors).max(4) as u64;
    let mut out = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];
    out[0..8].copy_from_slice(RXNU_OVERLAY_MAGIC);
    out[8..12].copy_from_slice(&RXNU_OVERLAY_VERSION_V1.to_le_bytes());
    out[12..16].copy_from_slice(&(dirs.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&1u32.to_le_bytes());
    out[20..24].copy_from_slice(&(table.len() as u32).to_le_bytes());
    out[24..32].copy_from_slice(&fnv1a64(&table).to_le_bytes());
    out[32..40].copy_from_slice(&total_sectors.to_le_bytes());
    out[SECTOR_SIZE..SECTOR_SIZE + table.len()].copy_from_slice(&table);
    out
}

#[test]
fn test_macos26_dirhelper_renameatx_nofollow_any_fchown_and_uf_nounlink_across_root_and_trustd() {
    assert_eq!(RENAME_RESERVED1_DARWIN, 0x0000_0008);
    assert_eq!(RENAME_NOFOLLOW_ANY_DARWIN, 0x0000_0010);
    assert_eq!(UF_NOUNLINK_DARWIN, 0x0010_0000);

    let (vfs, router) = new_router_and_vfs();
    let ovl_img = build_dir_overlay_image(&[
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000", 0o0755),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/0", 0o0755),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/C", 0o0700),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T", 0o0700),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n000003k000072/C", 0o0700),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n000003k000072/T", 0o0700),
    ]);
    let dev = RamBlockDevice::from_bytes(ovl_img);
    let stats = apply_rxnu_overlay_partition(&vfs, dev, PROFILE_COMMON).unwrap();
    assert_eq!(stats.dirs, 6);
    vfs.insert_symlink("/var", "private/var").unwrap();

    // Spawn `dirhelper` as root (`uid=0, euid=0, egid=0`) and `trustd` as `_trustd` (`uid=282, euid=282, egid=282`).
    let dirhelper = BsdProcess::spawn_new(16, 0, Arc::clone(&vfs), false);
    let trustd = BsdProcess::spawn_new(204, 282, Arc::clone(&vfs), false);
    trustd.gid.store(282, Ordering::Release);
    trustd.egid.store(282, Ordering::Release);
    trustd.sgid.store(282, Ordering::Release);

    let mut st = SyscallStats::default();
    let dh_va = alloc_scratch(&router, &dirhelper, &mut st);
    let td_va = alloc_scratch(&router, &trustd, &mut st);

    // 1. Verify overlay pre-seeded `UF_NOUNLINK_DARWIN` (`0x0010_0000`) & mode `0700` on `C` and `T`.
    let root_t_va = write_cstr(
        &dirhelper,
        dh_va,
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T",
    );
    let stat_buf_va = dh_va + 2048;
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_LSTAT64, root_t_va, stat_buf_va, 0, 0, 0, 0), &mut st),
        0
    );
    let (t_mode, t_uid, _t_gid, t_flags) = decode_stat64(&dirhelper, stat_buf_va);
    assert_eq!(t_mode, 0o040700);
    assert_eq!(t_uid, 0);
    assert_eq!(t_flags & UF_NOUNLINK_DARWIN, UF_NOUNLINK_DARWIN);

    // 2. Simulate Darwin 25 `dirhelper` `_makeDirectoryWithUIDAndGID` for `_trustd` (`UID 282, GID 282`):
    //    open("/var/folders/zz/.../C", O_DIRECTORY) -> mkdirat("dirhelper.temp.A1B2C3D4", 0700)
    //    -> openat(O_DIRECTORY) -> fchown(282, 282) -> fchmod(0700) -> fchflags(UF_NOUNLINK)
    //    -> renameatx_np(dirfd, "dirhelper.temp.A1B2C3D4", dirfd, "com.apple.trustd", RENAME_NOFOLLOW_ANY=0x10).
    let trust_c_via_var = write_cstr(
        &dirhelper,
        dh_va + 256,
        "/var/folders/zz/zyxvpxvq6csfxvn_n000003k000072/C",
    );
    let parent_fd = call_ok(
        &router,
        &dirhelper,
        bsd(SYS_OPEN, trust_c_via_var, (O_RDONLY | O_DIRECTORY) as u64, 0, 0, 0, 0),
        &mut st,
    ) as i32;
    assert!(parent_fd >= 0);

    let tmp_name_va = write_cstr(&dirhelper, dh_va + 512, "dirhelper.temp.A1B2C3D4");
    let dst_name_va = write_cstr(&dirhelper, dh_va + 640, "com.apple.trustd");
    assert_eq!(
        call_ok(
            &router,
            &dirhelper,
            bsd(SYS_MKDIRAT, parent_fd as u64, tmp_name_va, 0o0700, 0, 0, 0),
            &mut st,
        ),
        0
    );

    let tmp_fd = call_ok(
        &router,
        &dirhelper,
        bsd(
            SYS_OPENAT,
            parent_fd as u64,
            tmp_name_va,
            (O_RDONLY | O_DIRECTORY | 0x2000_0000) as u64,
            0,
            0,
            0,
        ),
        &mut st,
    ) as i32;
    assert!(tmp_fd >= 0);

    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_FCHOWN, tmp_fd as u64, 282, 282, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_FCHMOD, tmp_fd as u64, 0o0700, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &dirhelper,
            bsd(SYS_FCHFLAGS, tmp_fd as u64, UF_NOUNLINK_DARWIN as u64, 0, 0, 0, 0),
            &mut st,
        ),
        0
    );
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_CLOSE, tmp_fd as u64, 0, 0, 0, 0, 0), &mut st),
        0
    );

    assert_eq!(
        call_ok(
            &router,
            &dirhelper,
            bsd(
                SYS_RENAMEATX_NP,
                parent_fd as u64,
                tmp_name_va,
                parent_fd as u64,
                dst_name_va,
                RENAME_NOFOLLOW_ANY_DARWIN as u64,
                0,
            ),
            &mut st,
        ),
        0
    );

    // 3. Verify BOTH `dirhelper` (`euid=0`) and `trustd` (`euid=282`) observe `uid=282, gid=282`,
    //    `mode=040700`, and `UF_NOUNLINK_DARWIN` on the renamed directory!
    assert_eq!(
        call_ok(
            &router,
            &dirhelper,
            bsd(SYS_FSTATAT64, parent_fd as u64, dst_name_va, stat_buf_va, 0, 0, 0),
            &mut st,
        ),
        0
    );
    assert_eq!(
        decode_stat64(&dirhelper, stat_buf_va),
        (0o040700, 282, 282, UF_NOUNLINK_DARWIN)
    );

    let td_suffix_va = write_cstr(
        &trustd,
        td_va,
        "/var/folders/zz/zyxvpxvq6csfxvn_n000003k000072/C/com.apple.trustd",
    );
    let td_stat_va = td_va + 2048;
    assert_eq!(
        call_ok(&router, &trustd, bsd(SYS_STAT64, td_suffix_va, td_stat_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        decode_stat64(&trustd, td_stat_va),
        (0o040700, 282, 282, UF_NOUNLINK_DARWIN)
    );

    let td_dir_fd = call_ok(
        &router,
        &trustd,
        bsd(SYS_OPEN, td_suffix_va, (O_RDONLY | O_DIRECTORY) as u64, 0, 0, 0, 0),
        &mut st,
    ) as i32;
    assert_eq!(
        call_ok(&router, &trustd, bsd(SYS_FSTAT64, td_dir_fd as u64, td_stat_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        decode_stat64(&trustd, td_stat_va),
        (0o040700, 282, 282, UF_NOUNLINK_DARWIN)
    );
    let _ = call_ok(&router, &trustd, bsd(SYS_CLOSE, td_dir_fd as u64, 0, 0, 0, 0, 0), &mut st);
    let _ = call_ok(&router, &dirhelper, bsd(SYS_CLOSE, parent_fd as u64, 0, 0, 0, 0, 0), &mut st);

    // 4. Verify non-root creator (`_trustd`, `euid=282, egid=282`) records persistent ownership on
    //    `mkdir` and `open(O_CREAT)` visible to root (`euid=0`), and `chown(-1, gid)` preserves `uid`.
    let td_created_dir = write_cstr(&trustd, td_va + 256, "/tmp/trustd_owned_dir");
    assert_eq!(
        call_ok(&router, &trustd, bsd(SYS_MKDIR, td_created_dir, 0o0700, 0, 0, 0, 0), &mut st),
        0
    );
    let td_created_file = write_cstr(&trustd, td_va + 512, "/tmp/trustd_owned_dir/cache.db");
    let cf_fd = call_ok(
        &router,
        &trustd,
        bsd(SYS_OPEN, td_created_file, (O_RDWR | O_CREAT) as u64, 0o0600, 0, 0, 0),
        &mut st,
    ) as i32;
    assert!(cf_fd >= 0);
    let _ = call_ok(&router, &trustd, bsd(SYS_CLOSE, cf_fd as u64, 0, 0, 0, 0, 0), &mut st);

    let dh_check_dir = write_cstr(&dirhelper, dh_va + 768, "/tmp/trustd_owned_dir");
    let dh_check_file = write_cstr(&dirhelper, dh_va + 896, "/tmp/trustd_owned_dir/cache.db");
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_STAT64, dh_check_dir, stat_buf_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(decode_stat64(&dirhelper, stat_buf_va), (0o040700, 282, 282, 0));

    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_STAT64, dh_check_file, stat_buf_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(decode_stat64(&dirhelper, stat_buf_va), (0o100600, 282, 282, 0));

    // Partial `chown(path, u32::MAX, 20)` keeps `uid = 282` and updates `gid = 20`.
    assert_eq!(
        call_ok(
            &router,
            &dirhelper,
            bsd(SYS_CHOWN, dh_check_file, u32::MAX as u64, 20, 0, 0, 0),
            &mut st,
        ),
        0
    );
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_STAT64, dh_check_file, stat_buf_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(decode_stat64(&dirhelper, stat_buf_va), (0o100600, 282, 20, 0));

    // `lchown` / `fchownat(..., AT_SYMLINK_NOFOLLOW)` updates symlink owner without mutating target!
    let sym_va = write_cstr(&dirhelper, dh_va + 1024, "/tmp/trustd_owned_dir/cache_link");
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_SYMLINK, dh_check_file, sym_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_LCHOWN, sym_va, 501, 501, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &dirhelper,
            bsd(
                SYS_FCHOWNAT,
                AT_FDCWD_DARWIN as i64 as u64,
                sym_va,
                u32::MAX as u64,
                80,
                AT_SYMLINK_NOFOLLOW_DARWIN as u64,
                0,
            ),
            &mut st,
        ),
        0
    );
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_LSTAT64, sym_va, stat_buf_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(decode_stat64(&dirhelper, stat_buf_va), (0o120777, 501, 80, 0));
    assert_eq!(
        call_ok(&router, &dirhelper, bsd(SYS_STAT64, dh_check_file, stat_buf_va, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(decode_stat64(&dirhelper, stat_buf_va), (0o100600, 282, 20, 0));
}

#[test]
fn test_macos26_renameatx_nofollow_any_rejects_symlinks_with_eloop_and_preserves_swap_excl() {
    let (_vfs, router) = new_router_and_vfs();
    let proc = BsdProcess::spawn_new(300, 0, Arc::clone(&_vfs), false);
    let mut st = SyscallStats::default();
    let base_va = alloc_scratch(&router, &proc, &mut st);
    let stat_va = base_va + 4096;
    let cwd_fd = AT_FDCWD_DARWIN as i64 as u64;

    let real_dir = write_cstr(&proc, base_va, "/tmp/rn_real");
    let sym_dir = write_cstr(&proc, base_va + 128, "/tmp/rn_sym_dir");
    let src_in_real = write_cstr(&proc, base_va + 256, "/tmp/rn_real/item_a");
    let src_via_sym = write_cstr(&proc, base_va + 384, "/tmp/rn_sym_dir/item_a");
    let dst_via_sym = write_cstr(&proc, base_va + 512, "/tmp/rn_sym_dir/item_b");
    let dst_in_real = write_cstr(&proc, base_va + 640, "/tmp/rn_real/item_b");
    let sym_leaf = write_cstr(&proc, base_va + 768, "/tmp/rn_real/leaf_link");
    let dotdot_via_sym = write_cstr(&proc, base_va + 896, "/tmp/rn_sym_dir/../rn_real/item_a");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, real_dir, 0o0755, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYMLINK, real_dir, sym_dir, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, src_in_real, 0o0700, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYMLINK, src_in_real, sym_leaf, 0, 0, 0, 0), &mut st), 0);

    // 1. Intermediate symlink in source, destination, or `..` traversal -> `ELOOP`.
    assert_eq!(
        call_err(
            &router,
            &proc,
            bsd(SYS_RENAMEATX_NP, cwd_fd, src_via_sym, cwd_fd, dst_in_real, RENAME_NOFOLLOW_ANY_DARWIN as u64, 0),
            &mut st,
        ),
        Errno::Eloop.code()
    );
    assert_eq!(
        call_err(
            &router,
            &proc,
            bsd(SYS_RENAMEATX_NP, cwd_fd, src_in_real, cwd_fd, dst_via_sym, RENAME_NOFOLLOW_ANY_DARWIN as u64, 0),
            &mut st,
        ),
        Errno::Eloop.code()
    );
    assert_eq!(
        call_err(
            &router,
            &proc,
            bsd(SYS_RENAMEATX_NP, cwd_fd, dotdot_via_sym, cwd_fd, dst_in_real, RENAME_NOFOLLOW_ANY_DARWIN as u64, 0),
            &mut st,
        ),
        Errno::Eloop.code()
    );

    // 2. Symlink at source leaf or existing destination leaf -> `ELOOP`.
    assert_eq!(
        call_err(
            &router,
            &proc,
            bsd(SYS_RENAMEATX_NP, cwd_fd, sym_leaf, cwd_fd, dst_in_real, RENAME_NOFOLLOW_ANY_DARWIN as u64, 0),
            &mut st,
        ),
        Errno::Eloop.code()
    );
    assert_eq!(
        call_err(
            &router,
            &proc,
            bsd(SYS_RENAMEATX_NP, cwd_fd, src_in_real, cwd_fd, sym_leaf, RENAME_NOFOLLOW_ANY_DARWIN as u64, 0),
            &mut st,
        ),
        Errno::Eloop.code()
    );

    // 3. Direct symlink-free rename with `RENAME_NOFOLLOW_ANY | RENAME_EXCL` succeeds, and `RENAME_SWAP`
    //    cleanly swaps `owner_overrides` and `bsd_flags`.
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_CHOWN, src_in_real, 282, 282, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd(
                SYS_RENAMEATX_NP,
                cwd_fd,
                src_in_real,
                cwd_fd,
                dst_in_real,
                (RENAME_NOFOLLOW_ANY_DARWIN | RENAME_EXCL_DARWIN) as u64,
                0,
            ),
            &mut st,
        ),
        0
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, src_in_real, 0o0755, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_CHOWN, src_in_real, 501, 20, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd(
                SYS_RENAMEATX_NP,
                cwd_fd,
                src_in_real,
                cwd_fd,
                dst_in_real,
                (RENAME_NOFOLLOW_ANY_DARWIN | RENAME_SWAP_DARWIN) as u64,
                0,
            ),
            &mut st,
        ),
        0
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STAT64, src_in_real, stat_va, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(decode_stat64(&proc, stat_va), (0o040700, 282, 282, 0));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STAT64, dst_in_real, stat_va, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(decode_stat64(&proc, stat_va), (0o040755, 501, 20, 0));

    // 4. `unlinkat(..., AT_REMOVEDIR)` clears metadata overrides so recreated directory starts clean.
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd(SYS_UNLINKAT, cwd_fd, src_in_real, AT_REMOVEDIR_DARWIN as u64, 0, 0, 0),
            &mut st,
        ),
        0
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, src_in_real, 0o0755, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STAT64, src_in_real, stat_va, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(decode_stat64(&proc, stat_va), (0o040755, 0, 0, 0));
}
