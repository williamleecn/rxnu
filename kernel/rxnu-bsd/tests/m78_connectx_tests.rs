//! Stage M78 (`v14.3.0`) — Host Integration Tests for Darwin `connectx` (`#447`),
//! `disconnectx` (`#448`), `peeloff` (`#449`), Zero-RTT `CONNECT_DATA_IDEMPOTENT` (`0x2`)
//! Scatter-Gather `iovec` Fast-Open Transport, and `sysctl kern.connectx_summary` (`[1, 159]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECTX, SYS_DISCONNECTX,
    SYS_LISTEN, SYS_READ, SYS_SOCKET, SYS_SYSCTL,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{AF_INET, SOCK_STREAM};

const SYS_PEELOFF_CMD: u32 = 449;
const CONNECT_DATA_IDEMPOTENT: u64 = 0x2;
const SAE_ASSOCID_ANY: u64 = 0;
const KERN_CONNECTX_SUMMARY_OID: i32 = 159;
const USER_STACK_BASE_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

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
        user_rsp: USER_RSP_VA,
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
fn test_m78_connectx_zero_rtt_idempotent_iovec_peeloff_disconnectx_and_sysctl() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(7801, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3680_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // Map user stack page (`0x7FFF_5FBF_E000`, 8192 bytes) so `[user_rsp + 8]` & `[user_rsp + 16]`
    // supply the 7th (`len_out_va`) and 8th (`connid_out_va`) LP64 syscall arguments.
    let stack_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(USER_STACK_BASE_VA, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    assert_eq!(stack_va, USER_STACK_BASE_VA);

    // 1. Create `AF_INET` (`2`, `SOCK_STREAM = 1`) loopback listener bound to `127.0.0.1:42780`
    let srv_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("listener socket(AF_INET, SOCK_STREAM, 0) failed: {:?}", other),
    };

    let dst_sa_va = va;
    let mut dst_sa = [0u8; 16];
    dst_sa[0] = 16;
    dst_sa[1] = AF_INET;
    dst_sa[2..4].copy_from_slice(&42_780u16.to_be_bytes());
    dst_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    proc.task
        .vm
        .lock()
        .write_user_bytes(dst_sa_va, &dst_sa)
        .unwrap();

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_BIND, srv_fd, dst_sa_va, 16, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_LISTEN, srv_fd, 8, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 2. Create client TCP socket + build 40-byte `sa_endpoints_t`, 2 `iovec`s, and stack args
    let cli_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("client socket(AF_INET, SOCK_STREAM, 0) failed: {:?}", other),
    };

    let endpoints_va = va + 0x40;
    let iov0_va = va + 0x80;
    let iov1_va = va + 0xA0;
    let iov_arr_va = va + 0xC0;
    let len_out_va = va + 0x100;
    let connid_out_va = va + 0x110;
    let peer_sa_va = va + 0x140;
    let peer_len_va = va + 0x160;
    let rx_buf_va = va + 0x180;

    {
        let mut vm = proc.task.vm.lock();

        // 40-byte LP64 `sa_endpoints_t`:
        // [0..4]   sae_srcif      = 3
        // [8..16]  sae_srcaddr    = 0
        // [16..20] sae_srcaddrlen = 0
        // [24..32] sae_dstaddr    = dst_sa_va
        // [32..36] sae_dstaddrlen = 16
        let mut ep_raw = [0u8; 40];
        ep_raw[0..4].copy_from_slice(&3u32.to_le_bytes());
        ep_raw[24..32].copy_from_slice(&dst_sa_va.to_le_bytes());
        ep_raw[32..36].copy_from_slice(&16u32.to_le_bytes());
        vm.write_user_bytes(endpoints_va, &ep_raw).unwrap();

        vm.write_user_bytes(iov0_va, b"ZERO_RTT_").unwrap();
        vm.write_user_bytes(iov1_va, b"CONNECTX").unwrap();

        let mut iov_raw = [0u8; 32];
        iov_raw[0..8].copy_from_slice(&iov0_va.to_le_bytes());
        iov_raw[8..16].copy_from_slice(&9u64.to_le_bytes());
        iov_raw[16..24].copy_from_slice(&iov1_va.to_le_bytes());
        iov_raw[24..32].copy_from_slice(&8u64.to_le_bytes());
        vm.write_user_bytes(iov_arr_va, &iov_raw).unwrap();

        vm.write_user_bytes(len_out_va, &0u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(connid_out_va, &0u32.to_le_bytes()).unwrap();
        vm.write_user_bytes(USER_RSP_VA + 8, &len_out_va.to_le_bytes())
            .unwrap();
        vm.write_user_bytes(USER_RSP_VA + 16, &connid_out_va.to_le_bytes())
            .unwrap();
        vm.write_user_bytes(peer_len_va, &16u32.to_le_bytes()).unwrap();
    }

    // 3. Dispatch `#447` (`SYS_CONNECTX`) with `CONNECT_DATA_IDEMPOTENT (0x2)`
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_CONNECTX,
                cli_fd,
                endpoints_va,
                SAE_ASSOCID_ANY,
                CONNECT_DATA_IDEMPOTENT,
                iov_arr_va,
                2,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let sent_len = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_out_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let conn_id = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(connid_out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(sent_len, 17);
    assert!(conn_id >= 1, "expected conn_id >= 1, got {}", conn_id);

    // 4. Accept on listener (`SYS_ACCEPT`) and read `"ZERO_RTT_CONNECTX"` (`SYS_READ`)
    let acc_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_ACCEPT, srv_fd, peer_sa_va, peer_len_va, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("accept on listener failed: {:?}", other),
    };

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_READ, acc_fd, rx_buf_va, 64, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(17)
    ));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(rx_buf_va, 17).unwrap(),
        b"ZERO_RTT_CONNECTX"
    );

    // 5. `#449` (`peeloff`) with `aid = 0 -> EINVAL` + `#448` (`SYS_DISCONNECTX`)
    let einval_code = Errno::Einval.code();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_PEELOFF_CMD, cli_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(c) if c == einval_code
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_DISCONNECTX, cli_fd, SAE_ASSOCID_ANY, conn_id as u64, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 6. `sysctl kern.connectx_summary` (`[1, 159]`)
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_CONNECTX_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &512u64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let summary = core::str::from_utf8(&sraw).unwrap();
    for needle in [
        "connectx_ops=1",
        "tfo_conns=1",
        "tfo_bytes=17",
        "disconnectx_ops=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0), &mut stats);
}
