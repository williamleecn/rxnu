//! Stage M32 / Wave 10 Integration Tests — `EVFILT_WORKLOOP` `NOTE_WL_DISCOVER_OWNER` /
//! `ESTALE` / `NOTE_WL_SYNC_WAIT` Ownership Handoff, `select()` `1024`-FD Bitsets, PTY
//! `FIONREAD` + `EV_EOF` + `POLLHUP` Slot Recycling, and `#243 initgroups` GID Set Decoding.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{KeventWire, EV_ADD, EV_ENABLE};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_mach::IpcSpace;

#[test]
fn test_workloop_sync_wait_never_inherits_stale_wake_when_dq_state_unchanged_or_estale() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, ESTALE_ERRNO, EVFILT_WORKLOOP, EV_ADD, EV_DISABLE,
        EV_ERROR, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT, NOTE_WL_SYNC_WAKE,
    };

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(9);
    let waiter_port = 0x200bu64;
    let dq_addr = 0x7fff_1000_2028u64;
    let owner_a_state = 0x001f_fe20_0000_1004u64;
    let owner_b_state = 0x001f_fe20_0000_2008u64;
    let owner_mask = 0x0000_0000_ffff_fffcu64;

    // 1. Pre-posted NOTE_WL_SYNC_WAKE followed by ESTALE on NOTE_WL_SYNC_WAIT (no DISCOVER_OWNER)
    //    must clear the stale wake so the next genuine NOTE_WL_SYNC_WAIT cannot wake early.
    let stale_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_b_state)), &[stale_wake], 4, true);

    let estale_wait = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let out = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_b_state)), &[estale_wait], 4, true);
    assert_eq!(out.len(), 1);
    assert_ne!(out[0].flags & EV_ERROR, 0);
    assert_eq!(out[0].data, ESTALE_ERRNO);

    // 2. Even if an orphaned NOTE_WL_SYNC_WAKE somehow existed, a NOTE_WL_SYNC_WAIT whose
    //    *WL_ADDR check proves owner_a still holds the queue MUST block until a fresh wake arrives.
    let orphan_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x1111,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[orphan_wake], 4, true);

    let real_wait = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x1111,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, owner_mask, owner_a_state],
    };
    let wait_out = kq.process_qos_full(&ipc, None, Some(&|_| Some(owner_a_state)), &[real_wait], 4, true);
    assert!(wait_out.is_empty());
    assert!(
        !kq.try_consume_workloop_sync_wake(waiter_port),
        "Verified active-owner NOTE_WL_SYNC_WAIT must NOT wake early from stale NOTE_WL_SYNC_WAKE!"
    );

    // 3. Fresh NOTE_WL_SYNC_WAKE (even with different udata) wakes the waiter and leaves zero residue.
    let fresh_wake = KeventQosWire {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0x2222,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[fresh_wake], 4, true);
    assert!(kq.try_consume_workloop_sync_wake(waiter_port));
    assert!(!kq.has_active_workloop_sync_owner(0xdead_beef, None));
}

#[test]
fn test_waiter_discover_owner_batch_never_poisons_owner_or_skips_blocking() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DELETE, EV_DISABLE, EV_ENABLE,
        NOTE_WL_DISCOVER_OWNER, NOTE_WL_END_OWNERSHIP, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT,
        NOTE_WL_SYNC_WAKE,
    };

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(9);
    let port_a = 0x2407u64;
    let port_b = 0x200bu64;
    let dq_addr = 0x6000_0154_c1a8u64;
    let mask = 0x0000_0000_ffff_fffcu64;
    let dq_a = 0x0060_00a8_0000_2406u64;
    let dq_b = 0x0060_0020_0000_2008u64;

    let handoff_a_to_b = [
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_b],
        },
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_DELETE | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_END_OWNERSHIP | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &handoff_a_to_b, 4, true);

    // Late waiter B arrives: ch0 discovers A (ESTALE because actual=dq_b), ch1 waits for B (wl_addr=0)
    let late_wait_b = [
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_a],
        },
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_SYNC_WAIT,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let out_b = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &late_wait_b, 4, true);
    assert!(out_b.is_empty());
    assert!(
        kq.try_consume_workloop_sync_wake(port_b),
        "Late waiter B must immediately consume A->B handoff wake when actual owner is already B"
    );

    // Now B owns dq_b and A waits on B: ch0 discovers B (!ESTALE), ch1 waits for A (wl_addr=0).
    let wait_a_on_b = [
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_b],
        },
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_SYNC_WAIT,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let out_a = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_b)), &wait_a_on_b, 4, true);
    assert!(out_a.is_empty());
    assert!(
        !kq.try_consume_workloop_sync_wake(port_a),
        "Waiter A MUST block while B still owns dq_state (must not inherit poisoned wake on port_a!)"
    );

    // Now B hands off to A -> A wakes cleanly.
    let handoff_b_to_a = [
        KeventQosWire {
            ident: port_a,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_DISABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0, dq_addr, mask, dq_a],
        },
        KeventQosWire {
            ident: port_b,
            filter: EVFILT_WORKLOOP,
            flags: EV_DELETE | EV_ENABLE,
            qos: 0,
            udata: 0,
            fflags: NOTE_WL_END_OWNERSHIP | NOTE_WL_SYNC_WAKE,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(dq_a)), &handoff_b_to_a, 4, true);
    assert!(kq.try_consume_workloop_sync_wake(port_a));
}

fn wave10_ctx(pid: u32) -> (Arc<rxnu_bsd::syscall::XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = rxnu_mig_iokit::IokitMigServer::new(
        rio_kit::IoRegistry::new(),
        Arc::new(rxnu_hal::executor::KernelExecutor::new()),
    );
    let router = rxnu_bsd::syscall::XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0xFFF, rxnu_mach::vm::VmProt::RW)
        .expect("alloc user scratch VM");
    (router, proc, scratch)
}

fn wave10_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> rxnu_hal::arch::SyscallFrame {
    use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0000_2000,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn wave10_ok(
    router: &rxnu_bsd::syscall::XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    num: u32,
    args: [u64; 6],
) -> i64 {
    let mut stats = rxnu_bsd::syscall::SyscallStats::default();
    let f = wave10_frame(num, args[0], args[1], args[2], args[3], args[4], args[5]);
    match router.dispatch(proc, &f, &mut stats) {
        rxnu_hal::arch::SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser for syscall #{}, got {:?}", num, other),
    }
}

#[test]
fn test_wave10_select_1024_fdset_and_negative_nfds_einval() {
    use rxnu_bsd::syscall::{SyscallStats, SYS_SELECT};
    use rxnu_hal::arch::SyscallAction;

    let (router, proc, scratch) = wave10_ctx(1001);
    let (rfds_va, wfds_va, tv_va) = (scratch, scratch + 128, scratch + 256);

    let (r_low, w_low) = proc.fds.lock().alloc_pipe_pair().unwrap();
    let (r_empty, _w_empty) = proc.fds.lock().alloc_pipe_pair().unwrap();
    let r_hi = proc.fds.lock().dup2(r_low, 300).unwrap() as usize;
    let w_hi = proc.fds.lock().dup2(w_low, 900).unwrap() as usize;
    let empty_hi = proc.fds.lock().dup2(r_empty, 700).unwrap() as usize;
    assert_eq!(proc.fds.lock().write(w_low, b"ok").unwrap(), 2);

    let mut rfds = [0u8; 128];
    let mut wfds = [0u8; 128];
    for fd in [r_low as usize, r_hi, empty_hi] {
        rfds[fd / 8] |= 1u8 << (fd % 8);
    }
    for fd in [w_low as usize, w_hi, empty_hi] {
        wfds[fd / 8] |= 1u8 << (fd % 8);
    }
    proc.task.vm.lock().write_user_bytes(rfds_va, &rfds).unwrap();
    proc.task.vm.lock().write_user_bytes(wfds_va, &wfds).unwrap();
    proc.task.vm.lock().write_user_bytes(tv_va, &[0u8; 16]).unwrap();

    assert_eq!(wave10_ok(&router, &proc, SYS_SELECT, [1024, rfds_va, wfds_va, 0, tv_va, 0]), 4);
    let out_r = proc.task.vm.lock().read_user_bytes(rfds_va, 128).unwrap();
    let out_w = proc.task.vm.lock().read_user_bytes(wfds_va, 128).unwrap();
    let mut exp_r = [0u8; 128];
    let mut exp_w = [0u8; 128];
    for fd in [r_low as usize, r_hi] {
        exp_r[fd / 8] |= 1u8 << (fd % 8);
    }
    for fd in [w_low as usize, w_hi] {
        exp_w[fd / 8] |= 1u8 << (fd % 8);
    }
    assert_eq!(out_r.as_slice(), &exp_r);
    assert_eq!(out_w.as_slice(), &exp_w);

    let mut idle_set = [0u8; 128];
    idle_set[empty_hi / 8] |= 1u8 << (empty_hi % 8);
    proc.task.vm.lock().write_user_bytes(rfds_va, &idle_set).unwrap();
    proc.task.vm.lock().write_user_bytes(wfds_va, &idle_set).unwrap();
    assert_eq!(wave10_ok(&router, &proc, SYS_SELECT, [1024, rfds_va, wfds_va, 0, tv_va, 0]), 0);
    assert_eq!(proc.task.vm.lock().read_user_bytes(rfds_va, 128).unwrap(), [0u8; 128]);
    assert_eq!(proc.task.vm.lock().read_user_bytes(wfds_va, 128).unwrap(), [0u8; 128]);

    let mut stats = SyscallStats::default();
    let bad = wave10_frame(SYS_SELECT, (-1i32) as u64, rfds_va, wfds_va, 0, tv_va, 0);
    assert!(matches!(
        router.dispatch(&proc, &bad, &mut stats),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));
}

#[test]
fn test_wave10_pty_fionread_eof_evfilt_read_ev_eof_pollhup_and_slot_recycle() {
    use rxnu_bsd::kqueue_consts::{EVFILT_READ, EV_EOF};
    use rxnu_bsd::syscall::{
        FIONREAD, POLLHUP, POLLIN, SYS_CLOSE, SYS_IOCTL, SYS_KEVENT, SYS_KQUEUE, SYS_OPEN,
        SYS_POLL, SYS_READ, SYS_WRITE,
    };
    use rxnu_bsd::tty_consts::{TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK};

    assert_eq!(FIONREAD, 0x4004_667F);
    assert_eq!(EV_EOF, 0x8000);
    assert_eq!(POLLHUP, 0x0010);

    let (router, proc, scratch) = wave10_ctx(1002);
    let (ptmx_va, gname_va, io_va) = (scratch, scratch + 64, scratch + 256);
    let (ch_va, ev_va, ts_va) = (scratch + 512, scratch + 576, scratch + 640);

    proc.task.vm.lock().write_user_bytes(ptmx_va, b"/dev/ptmx\0").unwrap();
    let mfd = wave10_ok(&router, &proc, SYS_OPEN, [ptmx_va, O_RDWR as u64, 0, 0, 0, 0]);
    assert!(mfd >= 3);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, TIOCPTYGRANT, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, TIOCPTYUNLK, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, TIOCPTYGNAME, gname_va, 0, 0, 0]), 0);
    let sfd = wave10_ok(&router, &proc, SYS_OPEN, [gname_va, O_RDWR as u64, 0, 0, 0, 0]);
    assert!(sfd >= 3);

    proc.task.vm.lock().write_user_bytes(io_va, b"hello").unwrap();
    assert_eq!(wave10_ok(&router, &proc, SYS_WRITE, [sfd as u64, io_va, 5, 0, 0, 0]), 5);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, FIONREAD, io_va + 32, 0, 0, 0]), 0);
    let nread_5 = i32::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va + 32, 4).unwrap().try_into().unwrap());
    assert_eq!(nread_5, 5);

    assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [sfd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_READ, [mfd as u64, io_va + 64, 16, 0, 0, 0]), 5);
    assert_eq!(wave10_ok(&router, &proc, SYS_IOCTL, [mfd as u64, FIONREAD, io_va + 32, 0, 0, 0]), 0);
    let nread_0 = i32::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va + 32, 4).unwrap().try_into().unwrap());
    assert_eq!(nread_0, 0);

    let kq_fd = wave10_ok(&router, &proc, SYS_KQUEUE, [0; 6]);
    let mut ch_bytes = alloc::vec::Vec::with_capacity(KeventWire::SIZE);
    KeventWire {
        ident: mfd as u64,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_ENABLE,
        fflags: 0,
        data: 0,
        udata: 0x55AA,
    }
    .encode(&mut ch_bytes);
    proc.task.vm.lock().write_user_bytes(ch_va, &ch_bytes).unwrap();
    proc.task.vm.lock().write_user_bytes(ts_va, &[0u8; 16]).unwrap();
    assert_eq!(wave10_ok(&router, &proc, SYS_KEVENT, [kq_fd as u64, ch_va, 1, ev_va, 1, ts_va]), 1);
    let ev = KeventWire::decode(&proc.task.vm.lock().read_user_bytes(ev_va, KeventWire::SIZE).unwrap()).unwrap();
    assert_eq!(ev.ident, mfd as u64);
    assert_eq!(ev.filter, EVFILT_READ);
    assert_ne!(ev.flags & EV_EOF, 0);
    assert_eq!(ev.data, 0);

    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(mfd as i32).to_le_bytes());
    pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(io_va + 96, &pfd).unwrap();
    assert!(wave10_ok(&router, &proc, SYS_POLL, [io_va + 96, 1, 0, 0, 0, 0]) >= 1);
    let pfd_out = proc.task.vm.lock().read_user_bytes(io_va + 96, 8).unwrap();
    assert_ne!(i16::from_le_bytes([pfd_out[6], pfd_out[7]]) & POLLHUP, 0);

    assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [mfd as u64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [kq_fd as u64, 0, 0, 0, 0, 0]), 0);
    for _ in 0..70 {
        let fd = wave10_ok(&router, &proc, SYS_OPEN, [ptmx_va, O_RDWR as u64, 0, 0, 0, 0]);
        assert!(fd >= 3);
        assert_eq!(wave10_ok(&router, &proc, SYS_CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }
}

#[test]
fn test_wave10_sys_initgroups_decodes_gidset_without_negative_gmuid_clobber() {
    use rxnu_bsd::syscall::{SYS_GETGROUPS, SYS_INITGROUPS};

    assert_eq!(SYS_INITGROUPS, 243);
    let (router, proc, scratch) = wave10_ctx(1003);
    let (in_va, out_va) = (scratch, scratch + 64);

    let want = [20u32, 80u32, 250u32];
    let mut raw_in = [0u8; 12];
    for (i, g) in want.iter().enumerate() {
        raw_in[i * 4..(i + 1) * 4].copy_from_slice(&g.to_le_bytes());
    }
    proc.task.vm.lock().write_user_bytes(in_va, &raw_in).unwrap();

    assert_eq!(wave10_ok(&router, &proc, SYS_INITGROUPS, [3, in_va, (-1i32) as u64, 0, 0, 0]), 0);
    assert_eq!(wave10_ok(&router, &proc, SYS_GETGROUPS, [16, out_va, 0, 0, 0, 0]), 3);
    let raw_out = proc.task.vm.lock().read_user_bytes(out_va, 12).unwrap();
    let got = [
        u32::from_le_bytes(raw_out[0..4].try_into().unwrap()),
        u32::from_le_bytes(raw_out[4..8].try_into().unwrap()),
        u32::from_le_bytes(raw_out[8..12].try_into().unwrap()),
    ];
    assert_eq!(got, want);
}
