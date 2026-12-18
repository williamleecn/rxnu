#![forbid(unsafe_code)]

//! Stage M52 (`v9.2.0`) Host Integration & Syscall Tests (Part 1 — `EVFILT_VNODE`):
//! `kqueue` `EVFILT_VNODE` (`-4`): `NOTE_DELETE`, `NOTE_WRITE`, `NOTE_EXTEND`, `NOTE_ATTRIB`,
//! `NOTE_LINK`, `NOTE_RENAME` (post-rename open-fd vnode tracking), `NOTE_REVOKE`, `NOTE_FUNLOCK`
//! (`flock` + close unlock), parent-directory `NOTE_WRITE | NOTE_LINK`, Firmlink equivalence, and `EBADF`.

use rio_kit::IoRegistry;
use rxnu_bsd::kqueue::{
    KeventWire, EVFILT_VNODE, EV_ADD, EV_CLEAR, EV_ERROR, NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND,
    NOTE_FUNLOCK, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_VNODE_ALL_MASK, NOTE_WRITE,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_FLOCK, SYS_KEVENT, SYS_KQUEUE, SYS_LINK, SYS_OPEN,
    SYS_RENAME, SYS_REVOKE, SYS_UNLINK, SYS_WRITE,
};
use rxnu_bsd::vfs::fsevents_consts::{LOCK_EX_DARWIN, LOCK_UN_DARWIN};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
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

fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn new_test_router_and_proc() -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();
    let proc = BsdProcess::spawn_new(42, 0, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x8000)
        .expect("alloc scratch");
    (router, proc, scratch)
}

#[test]
fn evfilt_vnode_tracks_write_extend_attrib_link_rename_delete_revoke_and_funlock() {
    let (router, proc, base) = new_test_router_and_proc();
    let mut stats = SyscallStats::default();

    proc.vfs.mkdir("/Users/watchdir").expect("mkdir watchdir");

    let kq_fd = match router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut stats)
    {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("kqueue failed: {:?}", other),
    };

    // Watching an invalid FD returns EV_ERROR with EBADF
    let bad_kev = KeventWire {
        ident: 999,
        filter: EVFILT_VNODE,
        flags: EV_ADD,
        fflags: NOTE_VNODE_ALL_MASK,
        data: 0,
        udata: 0,
    };
    let mut ch_bytes = Vec::new();
    bad_kev.encode(&mut ch_bytes);
    proc.task
        .vm
        .lock()
        .write_user_bytes(base, &ch_bytes)
        .unwrap();
    let zero_ts_va = base + 0x400;
    proc.task
        .vm
        .lock()
        .write_user_bytes(zero_ts_va, &[0u8; 16])
        .unwrap();
    let ev_out_va = base + 0x200;
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_KEVENT, kq_fd as u64, base, 1, ev_out_va, 1, zero_ts_va),
            &mut stats,
        ),
        1,
    );
    let raw_err = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ev_out_va, KeventWire::SIZE)
        .unwrap();
    let decoded_err = KeventWire::decode(&raw_err).unwrap();
    assert_ne!(decoded_err.flags & EV_ERROR, 0);
    assert_eq!(decoded_err.data, 9); // EBADF

    // Open parent dir and target file via Firmlink path `/System/Volumes/Data/Users/watchdir/item.txt`
    proc.task
        .vm
        .lock()
        .write_user_bytes(base + 0x600, b"/Users/watchdir\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            base + 0x700,
            b"/System/Volumes/Data/Users/watchdir/item.txt\0",
        )
        .unwrap();
    let dir_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, base + 0x600, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("open dir failed: {:?}", other),
    };
    let file_fd = match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_OPEN,
            base + 0x700,
            (O_RDWR | O_CREAT) as u64,
            0o644,
            0,
            0,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("open file failed: {:?}", other),
    };

    let mut reg_bytes = Vec::new();
    KeventWire {
        ident: file_fd as u64,
        filter: EVFILT_VNODE,
        flags: EV_ADD | EV_CLEAR,
        fflags: NOTE_VNODE_ALL_MASK,
        data: 0,
        udata: 0xAA,
    }
    .encode(&mut reg_bytes);
    KeventWire {
        ident: dir_fd as u64,
        filter: EVFILT_VNODE,
        flags: EV_ADD | EV_CLEAR,
        fflags: NOTE_WRITE | NOTE_LINK,
        data: 0,
        udata: 0xBB,
    }
    .encode(&mut reg_bytes);
    proc.task
        .vm
        .lock()
        .write_user_bytes(base, &reg_bytes)
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_KEVENT, kq_fd as u64, base, 2, 0, 0, zero_ts_va),
            &mut stats,
        ),
        0,
    );

    // 1. Write + extend, chmod + xattr, link, flock + funlock, revoke, rename, and post-rename unlink!
    proc.task
        .vm
        .lock()
        .write_user_bytes(base + 0x800, b"HELLO_EVFILT_VNODE")
        .unwrap();
    let _ = router.dispatch(
        &proc,
        &bsd_frame(SYS_WRITE, file_fd as u64, base + 0x800, 18, 0, 0, 0),
        &mut stats,
    );
    proc.vfs
        .chmod_path("/Users/watchdir/item.txt", 0o600, true)
        .unwrap();
    proc.vfs
        .set_xattr(
            "/Users/watchdir/item.txt",
            "com.rxnu.test",
            b"1".to_vec(),
            0,
        )
        .unwrap();

    proc.task
        .vm
        .lock()
        .write_user_bytes(base + 0x900, b"/Users/watchdir/item.txt\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(base + 0xA00, b"/Users/watchdir/item_hardlink.txt\0")
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_LINK, base + 0x900, base + 0xA00, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FLOCK, file_fd as u64, LOCK_EX_DARWIN as u64, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FLOCK, file_fd as u64, LOCK_UN_DARWIN as u64, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_REVOKE, base + 0x900, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );

    proc.task
        .vm
        .lock()
        .write_user_bytes(base + 0xB00, b"/Users/watchdir/item_renamed.txt\0")
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_RENAME, base + 0x900, base + 0xB00, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_UNLINK, base + 0xB00, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );

    let nev = match router.dispatch(
        &proc,
        &bsd_frame(SYS_KEVENT, kq_fd as u64, 0, 0, ev_out_va, 4, zero_ts_va),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) => n as usize,
        other => panic!("kevent poll failed: {:?}", other),
    };
    assert_eq!(nev, 2);
    let raw_evs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ev_out_va, 2 * KeventWire::SIZE)
        .unwrap();
    let ev0 = KeventWire::decode(&raw_evs[0..32]).unwrap();
    let ev1 = KeventWire::decode(&raw_evs[32..64]).unwrap();
    let file_ev = if ev0.ident == (file_fd as u64) {
        ev0
    } else {
        ev1
    };
    let dir_ev = if ev0.ident == (dir_fd as u64) {
        ev0
    } else {
        ev1
    };

    let expected_file = NOTE_WRITE
        | NOTE_EXTEND
        | NOTE_ATTRIB
        | NOTE_LINK
        | NOTE_FUNLOCK
        | NOTE_REVOKE
        | NOTE_RENAME
        | NOTE_DELETE;
    assert_eq!(file_ev.fflags & expected_file, expected_file);
    assert_eq!(
        dir_ev.fflags & (NOTE_WRITE | NOTE_LINK),
        NOTE_WRITE | NOTE_LINK
    );
}
