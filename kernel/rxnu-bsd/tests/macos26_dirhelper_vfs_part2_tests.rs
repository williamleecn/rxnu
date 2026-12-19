#![forbid(unsafe_code)]

//! Darwin 25 (`macOS 26.7.3`) `SYS_RENAMEATX_NP` `RENAME_NOFOLLOW_ANY_DARWIN` `ELOOP`,
//! `RENAME_EXCL`, `RENAME_SWAP`, and `AT_REMOVEDIR` Override Cleanup Tests (Part 2).

extern crate alloc;
use alloc::{sync::Arc, vec::Vec};
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    AT_FDCWD_DARWIN, AT_REMOVEDIR_DARWIN, SYS_CHOWN, SYS_MKDIR, SYS_MMAP, SYS_RENAMEATX_NP,
    SYS_STAT64, SYS_SYMLINK, SYS_UNLINKAT,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{
    RENAME_EXCL_DARWIN, RENAME_NOFOLLOW_ANY_DARWIN, RENAME_SWAP_DARWIN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;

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
