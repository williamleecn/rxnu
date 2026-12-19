#![forbid(unsafe_code)]

//! Stage M52 (`v9.2.0`) Host Integration & Syscall Tests (Part 2 — `/dev/fsevents`):
//! `FSEVENTS_CLONE`, `FSEVENTS_GET_CURRENT_ID`, `FSEVENTS_WANT_COMPACT_EVENTS`,
//! `FSEVENTS_WANT_EXTENDED_INFO`, `FSEVENTS_DEVICE_FILTER_PACKED`, queue overflow
//! `FSE_EVENTS_DROPPED` (`999`), binary `kfs_event` + `FSE_ARG_DONE` (`0xB33F`) TLV framing,
//! and `sysctl kern.fsevents_summary` (`[1, 133]`).

mod m52_evfilt_vnode_fsevents_part2_tests_p65;
use m52_evfilt_vnode_fsevents_part2_tests_p65::{bsd_frame, expect_ret, new_test_router_and_proc, open_and_clone_fsevents};
use rxnu_bsd::kqueue::{EVFILT_READ, EV_ADD, KeventWire};
use rxnu_bsd::syscall::{SyscallStats, SYS_IOCTL, SYS_KEVENT, SYS_KQUEUE, SYS_READ, SYS_SYSCTLBYNAME};
use rxnu_bsd::vfs::fsevents_consts::{
    FSEVENTS_DEVICE_FILTER_PACKED, FSEVENTS_GET_CURRENT_ID, FSEVENTS_WANT_COMPACT_EVENTS,
    FSEVENTS_WANT_EXTENDED_INFO, FSE_ARG_DONE, FSE_ARG_STRING, FSE_CONTENT_MODIFIED,
    FSE_CREATE_DIR, FSE_CREATE_FILE, FSE_DELETE, FSE_EVENTS_DROPPED, FSE_RENAME,
    FSE_XATTR_MODIFIED, FSE_XATTR_REMOVED,
};
use rxnu_hal::arch::SyscallAction;

#[test]
fn dev_fsevents_clone_ioctl_binary_tlv_stream_overflow_and_sysctl_summary() {
    let (router, proc, base) = new_test_router_and_proc();
    let mut stats = SyscallStats::default();
    let clone_fd = open_and_clone_fsevents(&router, &proc, base, &mut stats);

    // Watch `clone_fd` via kqueue EVFILT_READ!
    let kq_fd = match router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut stats)
    {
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
            &bsd_frame(
                SYS_IOCTL,
                clone_fd as u64,
                FSEVENTS_WANT_COMPACT_EVENTS,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_IOCTL,
                clone_fd as u64,
                FSEVENTS_WANT_EXTENDED_INFO,
                0,
                0,
                0,
                0,
            ),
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
            assert_eq!(
                u16::from_le_bytes([wire2[off2], wire2[off2 + 1]]),
                FSE_ARG_DONE
            );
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
            &bsd_frame(
                SYS_IOCTL,
                clone_fd as u64,
                FSEVENTS_GET_CURRENT_ID,
                cur_id_va,
                0,
                0,
                0,
            ),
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
