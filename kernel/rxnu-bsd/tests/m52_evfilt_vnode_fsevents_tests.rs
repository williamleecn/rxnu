//! Stage M52 (`v9.2.0`) Host Integration & Syscall Tests:
//! - `kqueue` `EVFILT_VNODE` (`-4`): `NOTE_DELETE`, `NOTE_WRITE`, `NOTE_EXTEND`, `NOTE_ATTRIB`,
//!   `NOTE_LINK`, `NOTE_RENAME` (post-rename open-fd vnode tracking), `NOTE_REVOKE`, `NOTE_FUNLOCK`
//!   (`flock` + close unlock), parent-directory `NOTE_WRITE | NOTE_LINK`, Firmlink equivalence, and `EBADF`.
//! - `/dev/fsevents` pseudo-device: `FSEVENTS_CLONE`, `FSEVENTS_GET_CURRENT_ID`,
//!   `FSEVENTS_WANT_COMPACT_EVENTS`, `FSEVENTS_WANT_EXTENDED_INFO`, `FSEVENTS_DEVICE_FILTER_PACKED`,
//!   queue overflow `FSE_EVENTS_DROPPED` (`999`), binary `kfs_event` + `FSE_ARG_DONE` (`0xB33F`) TLV framing,
//!   and `sysctl kern.fsevents_summary` (`[1, 133]`).

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::kqueue::{
    KeventWire, EVFILT_READ, EVFILT_VNODE, EV_ADD, EV_CLEAR, EV_ERROR, NOTE_ATTRIB, NOTE_DELETE,
    NOTE_EXTEND, NOTE_FUNLOCK, NOTE_LINK, NOTE_RENAME, NOTE_REVOKE, NOTE_VNODE_ALL_MASK,
    NOTE_WRITE,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_FLOCK, SYS_IOCTL, SYS_KEVENT, SYS_KQUEUE,
    SYS_LINK, SYS_OPEN, SYS_READ, SYS_RENAME, SYS_REVOKE, SYS_SYSCTLBYNAME, SYS_UNLINK, SYS_WRITE,
};
use rxnu_bsd::vfs::fsevents_consts::{
    FSEVENTS_CLONE, FSEVENTS_DEVICE_FILTER_PACKED, FSEVENTS_GET_CURRENT_ID,
    FSEVENTS_WANT_COMPACT_EVENTS, FSEVENTS_WANT_EXTENDED_INFO, FSE_ARG_DONE, FSE_ARG_STRING,
    FSE_CONTENT_MODIFIED, FSE_CREATE_DIR, FSE_CREATE_FILE, FSE_DELETE, FSE_EVENTS_DROPPED,
    FSE_IGNORE, FSE_MAX_EVENTS, FSE_RENAME, FSE_REPORT, FSE_XATTR_MODIFIED, FSE_XATTR_REMOVED,
    LOCK_EX_DARWIN, LOCK_UN_DARWIN,
};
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

    let kq_fd = match router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut stats) {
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
        .set_xattr("/Users/watchdir/item.txt", "com.rxnu.test", b"1".to_vec(), 0)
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
    let file_ev = if ev0.ident == (file_fd as u64) { ev0 } else { ev1 };
    let dir_ev = if ev0.ident == (dir_fd as u64) { ev0 } else { ev1 };

    let expected_file = NOTE_WRITE
        | NOTE_EXTEND
        | NOTE_ATTRIB
        | NOTE_LINK
        | NOTE_FUNLOCK
        | NOTE_REVOKE
        | NOTE_RENAME
        | NOTE_DELETE;
    assert_eq!(file_ev.fflags & expected_file, expected_file);
    assert_eq!(dir_ev.fflags & (NOTE_WRITE | NOTE_LINK), NOTE_WRITE | NOTE_LINK);
}

#[test]
fn dev_fsevents_clone_ioctl_binary_tlv_stream_overflow_and_sysctl_summary() {
    let (router, proc, base) = new_test_router_and_proc();
    let mut stats = SyscallStats::default();

    proc.task
        .vm
        .lock()
        .write_user_bytes(base, b"/dev/fsevents\0")
        .unwrap();
    let ctrl_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, base, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("open /dev/fsevents failed: {:?}", other),
    };

    // Subscribe to CREATE_FILE, DELETE, RENAME, CONTENT_MODIFIED, CREATE_DIR, XATTR_MODIFIED, XATTR_REMOVED
    let mut mask = [FSE_IGNORE as u8; FSE_MAX_EVENTS];
    for idx in [
        FSE_CREATE_FILE,
        FSE_DELETE,
        FSE_RENAME,
        FSE_CONTENT_MODIFIED,
        FSE_CREATE_DIR,
        FSE_XATTR_MODIFIED,
        FSE_XATTR_REMOVED,
    ] {
        mask[idx as usize] = FSE_REPORT as u8;
    }
    let mask_va = base + 0x100;
    let out_fd_va = base + 0x140;
    let clone_args_va = base + 0x180;
    proc.task.vm.lock().write_user_bytes(mask_va, &mask).unwrap();
    let mut clone_args = [0u8; 24];
    clone_args[0..8].copy_from_slice(&mask_va.to_le_bytes());
    clone_args[8..12].copy_from_slice(&(FSE_MAX_EVENTS as i32).to_le_bytes());
    clone_args[12..16].copy_from_slice(&16i32.to_le_bytes()); // queue depth = 16
    clone_args[16..24].copy_from_slice(&out_fd_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(clone_args_va, &clone_args)
        .unwrap();

    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, ctrl_fd as u64, FSEVENTS_CLONE, clone_args_va, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let clone_fd_bytes = proc.task.vm.lock().read_user_bytes(out_fd_va, 4).unwrap();
    let clone_fd = i32::from_le_bytes(clone_fd_bytes.try_into().unwrap());
    assert!(clone_fd >= 3);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, ctrl_fd as u64, 0, 0, 0, 0, 0), &mut stats);

    // Watch `clone_fd` via kqueue EVFILT_READ!
    let kq_fd = match router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut stats) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("kqueue failed: {:?}", other),
    };
    let mut kev_ch = Vec::new();
    KeventWire {
        ident: clone_fd as u64,
        filter: EVFILT_READ,
        flags: EV_ADD,
        fflags: 0,
        data: 0,
        udata: 0,
    }
    .encode(&mut kev_ch);
    proc.task
        .vm
        .lock()
        .write_user_bytes(base + 0x200, &kev_ch)
        .unwrap();
    let zero_ts = base + 0x240;
    proc.task
        .vm
        .lock()
        .write_user_bytes(zero_ts, &[0u8; 16])
        .unwrap();
    let _ = router.dispatch(
        &proc,
        &bsd_frame(SYS_KEVENT, kq_fd as u64, base + 0x200, 1, 0, 0, zero_ts),
        &mut stats,
    );

    // Trigger mutations on `/Users/fse_dir` (Firmlink Data dev_id = 0x0100_0010)
    proc.vfs.mkdir("/Users/fse_dir").unwrap();
    proc.vfs
        .insert_file("/Users/fse_dir/a.txt", b"abc".to_vec())
        .unwrap();
    proc.vfs
        .set_xattr("/Users/fse_dir/a.txt", "user.tag", b"v1".to_vec(), 0)
        .unwrap();
    proc.vfs
        .remove_xattr("/Users/fse_dir/a.txt", "user.tag", 0)
        .unwrap();
    proc.vfs
        .rename("/Users/fse_dir/a.txt", "/Users/fse_dir/b.txt")
        .unwrap();
    proc.vfs.unlink("/Users/fse_dir/b.txt").unwrap();

    // EVFILT_READ on `clone_fd` must report queued readable wire bytes!
    let ev_va = base + 0x300;
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_KEVENT, kq_fd as u64, 0, 0, ev_va, 1, zero_ts),
            &mut stats,
        ),
        1,
    );

    // Read binary `kfs_event` stream from `clone_fd`
    let read_buf_va = base + 0x1000;
    let nread = match router.dispatch(
        &proc,
        &bsd_frame(SYS_READ, clone_fd as u64, read_buf_va, 4096, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) => n as usize,
        other => panic!("read clone_fd failed: {:?}", other),
    };
    assert!(nread > 64);
    let wire = proc
        .task
        .vm
        .lock()
        .read_user_bytes(read_buf_va, nread)
        .unwrap();

    // Parse binary records and verify event types + `vn_getpath_no_firmlink` `/System/Volumes/Data/Users/...` paths!
    let mut off = 0usize;
    let mut types = Vec::new();
    let mut paths = Vec::new();
    while off < wire.len() {
        let et = i32::from_le_bytes(wire[off..off + 4].try_into().unwrap());
        let pid = i32::from_le_bytes(wire[off + 4..off + 8].try_into().unwrap());
        assert_eq!(pid, 42);
        types.push(et);
        off += 8;
        loop {
            let tag = u16::from_le_bytes([wire[off], wire[off + 1]]);
            if tag == FSE_ARG_DONE {
                off += 2;
                break;
            }
            let alen = u16::from_le_bytes([wire[off + 2], wire[off + 3]]) as usize;
            off += 4;
            if tag == FSE_ARG_STRING {
                let s = core::str::from_utf8(&wire[off..off + alen - 1])
                    .unwrap()
                    .to_string();
                paths.push(s);
            }
            off += alen;
        }
    }
    assert_eq!(
        types,
        vec![
            FSE_CREATE_DIR,
            FSE_CREATE_FILE,
            FSE_XATTR_MODIFIED,
            FSE_XATTR_REMOVED,
            FSE_RENAME,
            FSE_DELETE
        ]
    );
    assert!(paths
        .iter()
        .any(|p| p == "/System/Volumes/Data/Users/fse_dir/a.txt"));
    assert!(paths
        .iter()
        .any(|p| p == "/System/Volumes/Data/Users/fse_dir/b.txt"));

    // Test compact + extended info + device filter + overflow FSE_EVENTS_DROPPED
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, clone_fd as u64, FSEVENTS_WANT_COMPACT_EVENTS, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, clone_fd as u64, FSEVENTS_WANT_EXTENDED_INFO, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let dev_list_va = base + 0x500;
    let filt_args_va = base + 0x520;
    proc.task
        .vm
        .lock()
        .write_user_bytes(dev_list_va, &0x0100_0010i32.to_le_bytes())
        .unwrap();
    let mut filt_args = [0u8; 12];
    filt_args[0..4].copy_from_slice(&1u32.to_le_bytes());
    filt_args[4..12].copy_from_slice(&dev_list_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(filt_args_va, &filt_args)
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_IOCTL,
                clone_fd as u64,
                FSEVENTS_DEVICE_FILTER_PACKED,
                filt_args_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );

    // Overflow queue depth (16) -> must enqueue `FSE_EVENTS_DROPPED` (999)
    for i in 0..22 {
        let p = format!("/Users/fse_dir/overflow_{}.txt", i);
        proc.vfs.insert_file(&p, b"x".to_vec()).unwrap();
    }
    let nread2 = match router.dispatch(
        &proc,
        &bsd_frame(SYS_READ, clone_fd as u64, read_buf_va, 8192, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) => n as usize,
        other => panic!("read2 failed: {:?}", other),
    };
    let wire2 = proc
        .task
        .vm
        .lock()
        .read_user_bytes(read_buf_va, nread2)
        .unwrap();
    let mut off2 = 0usize;
    let mut saw_dropped = false;
    while off2 < wire2.len() {
        let et = i32::from_le_bytes(wire2[off2..off2 + 4].try_into().unwrap());
        off2 += 16; // extended_info adds 8B event_id!
        if et == FSE_EVENTS_DROPPED {
            saw_dropped = true;
            assert_eq!(u16::from_le_bytes([wire2[off2], wire2[off2 + 1]]), FSE_ARG_DONE);
            off2 += 2;
            continue;
        }
        loop {
            let tag = u16::from_le_bytes([wire2[off2], wire2[off2 + 1]]);
            if tag == FSE_ARG_DONE {
                off2 += 2;
                break;
            }
            let alen = u16::from_le_bytes([wire2[off2 + 2], wire2[off2 + 3]]) as usize;
            off2 += 4 + alen;
        }
    }
    assert!(saw_dropped, "expected FSE_EVENTS_DROPPED on queue overflow");

    let cur_id_va = base + 0x580;
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, clone_fd as u64, FSEVENTS_GET_CURRENT_ID, cur_id_va, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let cur_id = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(cur_id_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!(cur_id >= 28);
    let _ = FSE_CONTENT_MODIFIED;

    // Query `sysctl kern.fsevents_summary`
    let name_va = base + 0x600;
    let out_va = base + 0x680;
    let len_va = base + 0x670;
    proc.task
        .vm
        .lock()
        .write_user_bytes(name_va, b"kern.fsevents_summary\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &256u64.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTLBYNAME, name_va, out_va, len_va, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let summary = proc
        .task
        .vm
        .lock()
        .read_user_cstring(out_va, 256)
        .unwrap();
    assert!(
        summary.contains("clones_created=1") && summary.contains("fsevents_delivered="),
        "unexpected kern.fsevents_summary: {}",
        summary
    );
}
