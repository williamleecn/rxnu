//! Stage M87 (`v16.2.0`) — Host Integration Tests for Darwin Batched Socket/Pipe I/O
//! (`#480` `recvmsg_x`, `#481` `sendmsg_x` 56-byte LP64 `user64_msghdr_x` + `MSG_TRUNC`),
//! `#490` `netagent_trigger` UUID Validation, and `sysctl` `[1, 168]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_PIPE, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_RECVMSG_X: u32 = 480;
const SYS_SENDMSG_X: u32 = 481;
const SYS_NETAGENT_TRIGGER: u32 = 490;

const USER64_MSGHDR_X_LEN: usize = 56;
const USER64_IOVEC_LEN: usize = 16;
const MSG_TRUNC: i32 = 0x10;
const NETAGENT_UUID_LEN: usize = 16;
const KERN_SOCK_BATCH_SUMMARY_OID: i32 = 168;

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

fn encode_iovec64(base_va: u64, len: u64) -> [u8; USER64_IOVEC_LEN] {
    let mut b = [0u8; USER64_IOVEC_LEN];
    b[0..8].copy_from_slice(&base_va.to_le_bytes());
    b[8..16].copy_from_slice(&len.to_le_bytes());
    b
}

fn encode_msghdr_x64(iov_va: u64, iov_len: i32) -> [u8; USER64_MSGHDR_X_LEN] {
    let mut b = [0u8; USER64_MSGHDR_X_LEN];
    // [0..8] msg_name = 0, [8..12] msg_namelen = 0, [16..24] msg_iov, [24..28] msg_iovlen,
    // [32..40] msg_control = 0, [40..44] msg_controllen = 0, [44..48] msg_flags = 0,
    // [48..56] msg_datalen = 0.
    b[16..24].copy_from_slice(&iov_va.to_le_bytes());
    b[24..28].copy_from_slice(&iov_len.to_le_bytes());
    b
}

fn decode_msghdr_x_flags_and_datalen(raw: &[u8]) -> (i32, u64) {
    assert_eq!(raw.len(), USER64_MSGHDR_X_LEN);
    let flags = i32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]);
    let datalen = u64::from_le_bytes([
        raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
    ]);
    (flags, datalen)
}

#[test]
fn test_m87_sendmsg_x_recvmsg_x_msg_trunc_netagent_trigger_and_sysctl() {
    assert_eq!(SYS_PIPE, 42);
    assert_eq!(SYS_RECVMSG_X, 480);
    assert_eq!(SYS_SENDMSG_X, 481);
    assert_eq!(SYS_NETAGENT_TRIGGER, 490);
    assert_eq!(USER64_MSGHDR_X_LEN, 56);
    assert_eq!(USER64_IOVEC_LEN, 16);
    assert_eq!(MSG_TRUNC, 0x10);
    assert_eq!(NETAGENT_UUID_LEN, 16);
    assert_eq!(KERN_SOCK_BATCH_SUMMARY_OID, 168);
    assert_eq!(Errno::Einval.code(), 22);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(8701, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3D00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. Create a pipe (`SYS_PIPE = 42`) and encode 3 56-byte LP64 `user64_msghdr_x` records
    //    pointing to 16-byte `iovec` entries (`"pkt-one"`, `"pkt-two-22"`, `"pkt-three-long-payload"`).
    let (rfd, wfd) = match router.dispatch(
        &proc,
        &bsd_frame(SYS_PIPE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnDualToUser(r, w) if r >= 0 => (r as u64, w),
        other => panic!("SYS_PIPE (#42) failed: {:?}", other),
    };
    assert_ne!(rfd, wfd);

    let payloads: [&[u8]; 3] = [b"pkt-one", b"pkt-two-22", b"pkt-three-long-payload"];
    let tx_buf_vas = [va + 0x100, va + 0x140, va + 0x180];
    let tx_iov_va = va + 0x200;
    let tx_msgp_va = va + 0x280;

    {
        let mut vm = proc.task.vm.lock();
        for i in 0..3 {
            vm.write_user_bytes(tx_buf_vas[i], payloads[i]).unwrap();
            let iov_addr = tx_iov_va + (i * USER64_IOVEC_LEN) as u64;
            let iov = encode_iovec64(tx_buf_vas[i], payloads[i].len() as u64);
            vm.write_user_bytes(iov_addr, &iov).unwrap();
            let hdr_addr = tx_msgp_va + (i * USER64_MSGHDR_X_LEN) as u64;
            let hdr = encode_msghdr_x64(iov_addr, 1);
            vm.write_user_bytes(hdr_addr, &hdr).unwrap();
        }
    }

    // 2. Dispatch `#481` (`SYS_SENDMSG_X = 481`, `wfd, msgp_va, 3, 0`) asserting `ReturnToUser(3)`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SENDMSG_X, wfd, tx_msgp_va, 3, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(3)
    ));

    // 3. Prepare 3 receive `msghdr_x` headers on `rfd` where msg 3's receive `iovec` buffer is
    //    only 9 bytes (`< 22` bytes) to trigger `MSG_TRUNC (0x10)`; dispatch `#480` (`SYS_RECVMSG_X`).
    let rx_buf_vas = [va + 0x400, va + 0x440, va + 0x480];
    let rx_caps: [usize; 3] = [32, 32, 9];
    let rx_iov_va = va + 0x500;
    let rx_msgp_va = va + 0x580;

    {
        let mut vm = proc.task.vm.lock();
        for i in 0..3 {
            vm.write_user_bytes(rx_buf_vas[i], &vec![0u8; rx_caps[i]]).unwrap();
            let iov_addr = rx_iov_va + (i * USER64_IOVEC_LEN) as u64;
            let iov = encode_iovec64(rx_buf_vas[i], rx_caps[i] as u64);
            vm.write_user_bytes(iov_addr, &iov).unwrap();
            let hdr_addr = rx_msgp_va + (i * USER64_MSGHDR_X_LEN) as u64;
            let hdr = encode_msghdr_x64(iov_addr, 1);
            vm.write_user_bytes(hdr_addr, &hdr).unwrap();
        }
    }

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_RECVMSG_X, rfd, rx_msgp_va, 3, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(3)
    ));

    {
        let mut vm = proc.task.vm.lock();
        let h0 = vm.read_user_bytes(rx_msgp_va, USER64_MSGHDR_X_LEN).unwrap();
        let (f0, len0) = decode_msghdr_x_flags_and_datalen(&h0);
        assert_eq!(f0 & MSG_TRUNC, 0);
        assert_eq!(len0, 7);
        assert_eq!(vm.read_user_bytes(rx_buf_vas[0], 7).unwrap(), b"pkt-one");

        let h1 = vm
            .read_user_bytes(rx_msgp_va + USER64_MSGHDR_X_LEN as u64, USER64_MSGHDR_X_LEN)
            .unwrap();
        let (f1, len1) = decode_msghdr_x_flags_and_datalen(&h1);
        assert_eq!(f1 & MSG_TRUNC, 0);
        assert_eq!(len1, 10);
        assert_eq!(vm.read_user_bytes(rx_buf_vas[1], 10).unwrap(), b"pkt-two-22");

        let h2 = vm
            .read_user_bytes(rx_msgp_va + (2 * USER64_MSGHDR_X_LEN) as u64, USER64_MSGHDR_X_LEN)
            .unwrap();
        let (f2, len2) = decode_msghdr_x_flags_and_datalen(&h2);
        assert_eq!(f2, MSG_TRUNC);
        assert_eq!(len2, 9);
        assert_eq!(vm.read_user_bytes(rx_buf_vas[2], 9).unwrap(), b"pkt-three");
    }

    // 4. Dispatch `#490` (`SYS_NETAGENT_TRIGGER = 490`) with a non-zero 16-byte UUID (`0`)
    //    and an all-zero 16-byte UUID (`EINVAL = 22`).
    let (uuid_ok_va, uuid_zero_va) = (va + 0x700, va + 0x720);
    let valid_uuid: [u8; NETAGENT_UUID_LEN] = [
        0x87, 0x16, 0x20, 0x01, 0xAA, 0xBB, 0x4C, 0xDD, 0x8E, 0xFF, 0x10, 0x20, 0x30, 0x40, 0x50,
        0x60,
    ];
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(uuid_ok_va, &valid_uuid).unwrap();
        vm.write_user_bytes(uuid_zero_va, &[0u8; NETAGENT_UUID_LEN]).unwrap();
    }

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_NETAGENT_TRIGGER, uuid_ok_va, NETAGENT_UUID_LEN as u64, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_NETAGENT_TRIGGER, uuid_zero_va, NETAGENT_UUID_LEN as u64, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // 5. Query `sysctl [1, 168]` asserting exact Stage M87 telemetry counters.
    let (mib_va, len_va, sum_va) = (va + 0x800, va + 0x810, va + 0x840);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_SOCK_BATCH_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "send_x_calls=1",
        "recv_x_calls=1",
        "tx_msgs=3",
        "rx_msgs=3",
        "trunc_msgs=1",
        "netagent_triggers=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    for fd in [rfd, wfd] {
        assert!(matches!(
            router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut stats),
            SyscallAction::ReturnToUser(0)
        ));
    }
}
