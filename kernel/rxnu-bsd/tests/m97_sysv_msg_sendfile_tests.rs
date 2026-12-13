//! Stage M97 (`v18.2.0`) — Host Integration Tests for Darwin System V Message Queues
//! (`#258 msgctl`, `#259 msgget`, `#260 msgsnd`, `#261 msgrcv` negative-`msgtyp` priority
//! dequeue & `ENOMSG = 91`), `#337 sendfile` Zero-Copy Socket Transmit with 32-byte LP64
//! `sf_hdtr` Headers/Trailers, and `sysctl` `[1, 178]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_OPEN, SYS_READ, SYS_SOCKETPAIR, SYS_SYSCTL,
    SYS_WRITE,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_MSGCTL: u32 = 258;
const SYS_MSGGET: u32 = 259;
const SYS_MSGSND: u32 = 260;
const SYS_MSGRCV: u32 = 261;
const SYS_SENDFILE: u32 = 337;

const IPC_PRIVATE: u64 = 0;
const IPC_CREAT_0600: u64 = 0o1600;
const IPC_NOWAIT: u64 = 0o4000;
const IPC_RMID: u64 = 0;
const IPC_STAT: u64 = 2;

const MSQID_DS_WIRE_LEN: usize = 120;
const MSQID_DS_QNUM_OFF: usize = 48;
const ENOMSG_DARWIN: u32 = 91;

const O_CREAT_RDWR_TRUNC: u64 = 0x0602;
const O_RDONLY_DARWIN: u64 = 0;
const FILE_MODE_0644: u64 = 0o644;

const AF_UNIX_DARWIN: u64 = 1;
const SOCK_STREAM_DARWIN: u64 = 1;
const USER64_IOVEC_LEN: usize = 16;
const USER64_SF_HDTR_LEN: usize = 32;

const PAYLOAD_PATH_CSTR: &[u8] = b"/tmp/m97_payload.txt\0";
const CTL_KERN: i32 = 1;
const KERN_SYSV_MSG_SENDFILE_SUMMARY_OID: i32 = 178;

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

fn encode_msgbuf64(mtype: i64, mtext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + mtext.len());
    out.extend_from_slice(&mtype.to_le_bytes());
    out.extend_from_slice(mtext);
    out
}

fn encode_iovec64(base_va: u64, len: u64) -> [u8; USER64_IOVEC_LEN] {
    let mut out = [0u8; USER64_IOVEC_LEN];
    out[0..8].copy_from_slice(&base_va.to_le_bytes());
    out[8..16].copy_from_slice(&len.to_le_bytes());
    out
}

fn encode_sf_hdtr64(hdr_iov: u64, hdr_cnt: i32, trl_iov: u64, trl_cnt: i32) -> [u8; USER64_SF_HDTR_LEN] {
    let mut out = [0u8; USER64_SF_HDTR_LEN];
    out[0..8].copy_from_slice(&hdr_iov.to_le_bytes());
    out[8..12].copy_from_slice(&hdr_cnt.to_le_bytes());
    out[16..24].copy_from_slice(&trl_iov.to_le_bytes());
    out[24..28].copy_from_slice(&trl_cnt.to_le_bytes());
    out
}

#[test]
fn test_m97_sysv_msg_priority_queue_sendfile_hdtr_and_sysctl() {
    assert_eq!(
        (SYS_READ, SYS_WRITE, SYS_OPEN, SYS_SOCKETPAIR),
        (3, 4, 5, 135)
    );
    assert_eq!(
        (SYS_MSGCTL, SYS_MSGGET, SYS_MSGSND, SYS_MSGRCV, SYS_SENDFILE),
        (258, 259, 260, 261, 337)
    );

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(9701, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4500_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. Dispatch #259 (msgget, IPC_PRIVATE = 0, IPC_CREAT | 0o600 = 0o1600) -> msqid >= 100.
    let msqid = match router.dispatch(
        &proc,
        &bsd_frame(SYS_MSGGET, IPC_PRIVATE, IPC_CREAT_0600, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(id) if id >= 100 => id as u64,
        other => panic!("msgget(#259) expected msqid >= 100, got {:?}", other),
    };

    // 2. Dispatch #260 (msgsnd) with mtype = 30 (b"LOW") and mtype = 10 (b"HIGH"),
    //    then check #258 (msgctl, IPC_STAT = 2, 120-byte msqid_ds) msg_qnum ([48..56]) == 2.
    let (msg_low_va, msg_high_va, ds_va, rcv_va) = (va, va + 0x40, va + 0x80, va + 0x120);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(msg_low_va, &encode_msgbuf64(30, b"LOW")).unwrap();
        vm.write_user_bytes(msg_high_va, &encode_msgbuf64(10, b"HIGH")).unwrap();
        vm.write_user_bytes(ds_va, &[0u8; MSQID_DS_WIRE_LEN]).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGSND, msqid, msg_low_va, 3, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGSND, msqid, msg_high_va, 4, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGCTL, msqid, IPC_STAT, ds_va, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let ds_raw = proc.task.vm.lock().read_user_bytes(ds_va, MSQID_DS_WIRE_LEN).unwrap();
    let msg_qnum = u64::from_le_bytes(ds_raw[MSQID_DS_QNUM_OFF..MSQID_DS_QNUM_OFF + 8].try_into().unwrap());
    assert_eq!(msg_qnum, 2);

    // 3. Dispatch #261 (msgrcv) with msgtyp = -20 -> mtype == 10 (b"HIGH", ReturnToUser(4)),
    //    receive mtype = 30 (ReturnToUser(3)), empty queue -> ENOMSG (91), destroy via IPC_RMID.
    proc.task.vm.lock().write_user_bytes(rcv_va, &[0u8; 64]).unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGRCV, msqid, rcv_va, 32, (-20i64) as u64, IPC_NOWAIT, 0), &mut stats),
        SyscallAction::ReturnToUser(4)
    ));
    let rcv_first = proc.task.vm.lock().read_user_bytes(rcv_va, 12).unwrap();
    assert_eq!(i64::from_le_bytes(rcv_first[0..8].try_into().unwrap()), 10);
    assert_eq!(&rcv_first[8..12], b"HIGH");

    proc.task.vm.lock().write_user_bytes(rcv_va, &[0u8; 64]).unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGRCV, msqid, rcv_va, 32, 30, IPC_NOWAIT, 0), &mut stats),
        SyscallAction::ReturnToUser(3)
    ));
    let rcv_second = proc.task.vm.lock().read_user_bytes(rcv_va, 11).unwrap();
    assert_eq!(i64::from_le_bytes(rcv_second[0..8].try_into().unwrap()), 30);
    assert_eq!(&rcv_second[8..11], b"LOW");

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGRCV, msqid, rcv_va, 32, 0, IPC_NOWAIT, 0), &mut stats),
        SyscallAction::ReturnBsdError(ENOMSG_DARWIN)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 4. Create "/tmp/m97_payload.txt" (b"0123456789", 10 bytes), open file_fd, create
    //    socketpair(AF_UNIX = 1, SOCK_STREAM = 1, 0, sv_va), prepare 32-byte sf_hdtr ("HDR-" / "-TRL"),
    //    dispatch #337 sendfile(file_fd, sv0, 2, nbytes_va(=5), hdtr_va, 0) -> *nbytes_va == 13.
    let (path_va, file_data_va, sv_va) = (va + 0x200, va + 0x240, va + 0x260);
    let (hdr_buf_va, trl_buf_va, hdr_iov_va, trl_iov_va) = (va + 0x280, va + 0x2A0, va + 0x2C0, va + 0x2E0);
    let (hdtr_va, nbytes_va, sock_rx_va) = (va + 0x300, va + 0x340, va + 0x380);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(path_va, PAYLOAD_PATH_CSTR).unwrap();
        vm.write_user_bytes(file_data_va, b"0123456789").unwrap();
        vm.write_user_bytes(hdr_buf_va, b"HDR-").unwrap();
        vm.write_user_bytes(trl_buf_va, b"-TRL").unwrap();
        vm.write_user_bytes(hdr_iov_va, &encode_iovec64(hdr_buf_va, 4)).unwrap();
        vm.write_user_bytes(trl_iov_va, &encode_iovec64(trl_buf_va, 4)).unwrap();
        vm.write_user_bytes(hdtr_va, &encode_sf_hdtr64(hdr_iov_va, 1, trl_iov_va, 1)).unwrap();
        vm.write_user_bytes(nbytes_va, &5i64.to_le_bytes()).unwrap();
    }

    let create_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_CREAT_RDWR_TRUNC, FILE_MODE_0644, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(f) if f >= 3 => f as u64,
        other => panic!("open(O_CREAT) failed: {:?}", other),
    };
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_WRITE, create_fd, file_data_va, 10, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(10)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, create_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let file_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_RDONLY_DARWIN, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(f) if f >= 3 => f as u64,
        other => panic!("open(O_RDONLY) failed: {:?}", other),
    };

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SOCKETPAIR, AF_UNIX_DARWIN, SOCK_STREAM_DARWIN, 0, sv_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let sv_raw = proc.task.vm.lock().read_user_bytes(sv_va, 8).unwrap();
    let sv0 = i32::from_le_bytes(sv_raw[0..4].try_into().unwrap()) as u64;
    let sv1 = i32::from_le_bytes(sv_raw[4..8].try_into().unwrap()) as u64;

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SENDFILE, file_fd, sv0, 2, nbytes_va, hdtr_va, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let sent_total = i64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(nbytes_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(sent_total, 13);

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_READ, sv1, sock_rx_va, 32, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(13)
    ));
    assert_eq!(
        proc.task.vm.lock().read_user_bytes(sock_rx_va, 13).unwrap().as_slice(),
        b"HDR-23456-TRL"
    );

    // 5. Query sysctl [1, 178] asserting msgs_sent=2, msgs_rcvd=2, sendfile_calls=1, sendfile_bytes=13.
    let (mib_va, len_va, sum_va) = (va + 0x500, va + 0x510, va + 0x540);
    {
        let mut vm = proc.task.vm.lock();
        let mib = [CTL_KERN.to_le_bytes(), KERN_SYSV_MSG_SENDFILE_SUMMARY_OID.to_le_bytes()].concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    assert!(slen > 0);
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in ["msgs_sent=2", "msgs_rcvd=2", "sendfile_calls=1", "sendfile_bytes=13"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    for fd in [file_fd, sv0, sv1] {
        assert!(matches!(
            router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut stats),
            SyscallAction::ReturnToUser(0)
        ));
    }
}
