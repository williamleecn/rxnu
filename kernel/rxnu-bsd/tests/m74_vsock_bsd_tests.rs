//! Stage M74 (`v13.4.0`) — Host Integration Tests for Darwin `AF_VSOCK` (`domain = 40`,
//! `SOCK_STREAM = 1`) BSD Sockets, `/dev/vsock` `ioctl(0x7B9)`, 44-Byte `VirtioVsockHdr`
//! Credit-Window Bidirectional Stream Transport, and `sysctl kern.virtio_vsock_summary` (`[1, 155]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_IOCTL,
    SYS_LISTEN, SYS_OPEN, SYS_READ, SYS_SOCKET, SYS_SYSCTL, SYS_WRITE,
};
use rxnu_bsd::vfs::{RamFs, O_RDONLY};
use rxnu_bsd::vsock_consts::{
    peer_free_credit, SockAddrVm, VirtioVsockHdr, AF_VSOCK_DARWIN, CTL_KERN_VIRTIO_VSOCK_SUMMARY,
    IOCTL_VM_SOCKETS_GET_LOCAL_CID, SOCKADDR_VM_SIZE, SOCK_STREAM_VSOCK,
    VIRTIO_VSOCK_DEFAULT_GUEST_CID, VIRTIO_VSOCK_HDR_LEN, VIRTIO_VSOCK_OP_RW,
    VIRTIO_VSOCK_TYPE_STREAM, VSOCK_DEFAULT_BUF_ALLOC,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

#[test]
fn test_m74_dev_vsock_cid_ioctl_af_vsock_stream_handshake_hdr44_credit_io_and_sysctl() {
    // 0. Verify 44-byte `VirtioVsockHdr` wire codec & wrap-safe credit window arithmetic
    let sample_hdr = VirtioVsockHdr {
        src_cid: 3,
        dst_cid: 3,
        src_port: 49_152,
        dst_port: 9040,
        len: 18,
        type_: VIRTIO_VSOCK_TYPE_STREAM,
        op: VIRTIO_VSOCK_OP_RW,
        flags: 0,
        buf_alloc: VSOCK_DEFAULT_BUF_ALLOC,
        fwd_cnt: 18,
    };
    let wire44 = sample_hdr.encode_44b();
    assert_eq!(wire44.len(), VIRTIO_VSOCK_HDR_LEN);
    assert_eq!(VirtioVsockHdr::decode_44b(&wire44), Some(sample_hdr));
    assert_eq!(
        peer_free_credit(VSOCK_DEFAULT_BUF_ALLOC, 0, 18),
        VSOCK_DEFAULT_BUF_ALLOC - 18
    );

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(7401, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3580_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. `open("/dev/vsock")` + `ioctl(0x7B9)` returning `guest_cid == 3`
    let dev_path_va = va;
    let cid_out_va = va + 0x40;
    proc.task
        .vm
        .lock()
        .write_user_bytes(dev_path_va, b"/dev/vsock\0")
        .unwrap();

    let dev_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, dev_path_va, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/vsock) failed: {:?}", other),
    };
    assert!(matches!(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dev_fd, IOCTL_VM_SOCKETS_GET_LOCAL_CID, cid_out_va, 0, 0, 0),
            &mut stats,
        ), SyscallAction::ReturnToUser(0)));
    let guest_cid = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(cid_out_va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(guest_cid, VIRTIO_VSOCK_DEFAULT_GUEST_CID);
    assert_eq!(guest_cid, 3);
    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_CLOSE, dev_fd, 0, 0, 0, 0, 0), &mut stats), SyscallAction::ReturnToUser(0)));

    // 2. `socket(40, 1, 0)` server `bind(CID=3, port=9040)` + `listen`
    let srv_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, AF_VSOCK_DARWIN as u64, SOCK_STREAM_VSOCK as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("server socket(40, 1, 0) failed: {:?}", other),
    };

    let srv_sa_va = va + 0x80;
    let srv_sa = SockAddrVm::new(3, 9040).encode_darwin();
    assert_eq!(srv_sa.len(), 16);
    proc.task.vm.lock().write_user_bytes(srv_sa_va, &srv_sa).unwrap();

    assert!(matches!(router.dispatch(
            &proc,
            &bsd_frame(SYS_BIND, srv_fd, srv_sa_va, SOCKADDR_VM_SIZE as u64, 0, 0, 0),
            &mut stats,
        ), SyscallAction::ReturnToUser(0)));
    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_LISTEN, srv_fd, 8, 0, 0, 0, 0), &mut stats), SyscallAction::ReturnToUser(0)));

    // 3. Client `socket(40, 1, 0)` + `connect` (16B `sockaddr_vm` on CID 3, port 9040) + `accept`
    let cli_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, AF_VSOCK_DARWIN as u64, SOCK_STREAM_VSOCK as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("client socket(40, 1, 0) failed: {:?}", other),
    };
    assert!(matches!(router.dispatch(
            &proc,
            &bsd_frame(SYS_CONNECT, cli_fd, srv_sa_va, SOCKADDR_VM_SIZE as u64, 0, 0, 0),
            &mut stats,
        ), SyscallAction::ReturnToUser(0)));

    let peer_sa_va = va + 0xC0;
    let peer_len_va = va + 0xE0;
    proc.task
        .vm
        .lock()
        .write_user_bytes(peer_len_va, &(SOCKADDR_VM_SIZE as u32).to_le_bytes())
        .unwrap();
    let acc_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_ACCEPT, srv_fd, peer_sa_va, peer_len_va, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("accept failed: {:?}", other),
    };
    let peer_sa = SockAddrVm::decode(
        &proc.task.vm.lock().read_user_bytes(peer_sa_va, SOCKADDR_VM_SIZE).unwrap(),
    )
    .unwrap();
    assert_eq!(peer_sa.svm_cid, 3);
    assert!(peer_sa.svm_port >= 49_152);

    // 4. Bidirectional `write`/`read` over 44-byte `VirtioVsockHdr` credit-window stream
    let (tx1_va, rx1_va, tx2_va, rx2_va) = (va + 0x100, va + 0x140, va + 0x180, va + 0x1C0);
    proc.task.vm.lock().write_user_bytes(tx1_va, b"CLIENT_TO_SRV_9040").unwrap();
    proc.task.vm.lock().write_user_bytes(tx2_va, b"SRV_TO_CLIENT_ACK!").unwrap();

    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_WRITE, cli_fd, tx1_va, 18, 0, 0, 0), &mut stats), SyscallAction::ReturnToUser(18)));
    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_READ, acc_fd, rx1_va, 64, 0, 0, 0), &mut stats), SyscallAction::ReturnToUser(18)));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(rx1_va, 18).unwrap(),
        b"CLIENT_TO_SRV_9040"
    );

    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_WRITE, acc_fd, tx2_va, 18, 0, 0, 0), &mut stats), SyscallAction::ReturnToUser(18)));
    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_READ, cli_fd, rx2_va, 64, 0, 0, 0), &mut stats), SyscallAction::ReturnToUser(18)));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(rx2_va, 18).unwrap(),
        b"SRV_TO_CLIENT_ACK!"
    );

    // 5. `sysctl kern.virtio_vsock_summary` (`[1, 155]`)
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    proc.task
        .vm
        .lock()
        .write_user_bytes(mib_va, &[1i32.to_le_bytes(), CTL_KERN_VIRTIO_VSOCK_SUMMARY.to_le_bytes()].concat())
        .unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    assert!(matches!(router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats), SyscallAction::ReturnToUser(0)));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen.saturating_sub(1)).unwrap();
    let summary = core::str::from_utf8(&sraw).unwrap();
    assert!(summary.contains("guest_cid=3"), "summary: {}", summary);
    assert!(summary.contains("active_conns=1") && summary.contains("total_accepts=1"), "{}", summary);
    assert!(summary.contains("payload_bytes_tx=36") && summary.contains("payload_bytes_rx=36"), "{}", summary);
    assert!(summary.contains("credit_updates=2"), "summary: {}", summary);

    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0), &mut stats);
}
