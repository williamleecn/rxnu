#![no_std]
#![no_main]

//! `/usr/bin/sendfilectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M97 (`v18.2.0`) System V Message Queues (`#258 msgctl`, `#259 msgget`,
//! `#260 msgsnd`, `#261 msgrcv`) & Zero-Copy `#337 sendfile` (`sf_hdtr` header/trailer framing) +
//! `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`):
//! 1. Creates a private SysV queue via `#259 msgget(IPC_PRIVATE, IPC_CREAT | 0o600)`.
//! 2. Enqueues `mtype = 20` (`"SECOND"`) then `mtype = 10` (`"FIRST"`) via `#260 msgsnd`.
//! 3. Dequeues with negative priority selector `msgtyp = -15` via `#261 msgrcv`, verifying the
//!    lowest-`mtype` (`10 <= 15`, `"FIRST"`) message is returned ahead of `mtype = 20`.
//! 4. Queries `#258 msgctl(IPC_STAT)` (`120`-byte LP64 `msqid_ds`), verifying `msg_qnum == 1`,
//!    dequeues remaining `mtype = 20` (`"SECOND"`), and removes the queue via `IPC_RMID`.
//! 5. Writes `"/tmp/m97_sf.txt"` (`"BODY1234"`, `8` bytes), creates a UNIX stream `socketpair`
//!    (`#135`), calls `#337 sendfile(file_fd, sv[0], 2, &mut nbytes(=4), &hdtr("H:", ":T"), 0)`,
//!    and verifies `nbytes == 8` and `read(sv[1]) == b"H:DY12:T"`.
//! 6. Queries `sysctl [1, 178]` and prints:
//!    `sendfilectl: sysv_prio_rx=OK sendfile_hdtr=H:DY12:T <summary> status=OK`.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call sendfilectl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn sendfilectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create SysV message queue via `#259 msgget(IPC_PRIVATE, IPC_CREAT | 0o600)`
    let Ok((msqid, _)) = bsd_syscall6(SYS_MSGGET, IPC_PRIVATE, IPC_CREAT | 0o600, 0, 0, 0, 0)
    else {
        write_all(2, b"sendfilectl: msgget() failed\n");
        return 1;
    };
    if (msqid as i64) < 100 {
        write_all(2, b"sendfilectl: invalid msqid\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 2;
    }

    // 2. Send `mtype = 20` ("SECOND") then `mtype = 10` ("FIRST") via `#260 msgsnd`
    let tx_second = SysvMsgBuf16::from_payload(20, b"SECOND");
    let tx_first = SysvMsgBuf16::from_payload(10, b"FIRST");

    if bsd_syscall6(
        SYS_MSGSND,
        msqid,
        (&tx_second as *const SysvMsgBuf16) as u64,
        6,
        IPC_NOWAIT,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_MSGSND,
            msqid,
            (&tx_first as *const SysvMsgBuf16) as u64,
            5,
            IPC_NOWAIT,
            0,
            0,
        )
        .is_err()
    {
        write_all(2, b"sendfilectl: msgsnd() failed\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 3;
    }

    // 3. Receive with `msgtyp = -15` via `#261 msgrcv` -> priority-lowest `mtype = 10` ("FIRST")
    let mut rx_prio = SysvMsgBuf16 {
        mtype: 0,
        mtext: [0u8; 16],
    };
    let Ok((rx1_len, _)) = bsd_syscall6(
        SYS_MSGRCV,
        msqid,
        (&mut rx_prio as *mut SysvMsgBuf16) as u64,
        rx_prio.mtext.len() as u64,
        (-15i64) as u64,
        IPC_NOWAIT,
        0,
    ) else {
        write_all(2, b"sendfilectl: priority msgrcv(-15) failed\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 4;
    };
    if rx1_len != 5 || rx_prio.mtype != 10 || &rx_prio.mtext[..5] != b"FIRST" {
        write_all(2, b"sendfilectl: priority msgrcv(-15) payload mismatch\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 5;
    }

    // 4. Verify `#258 msgctl(IPC_STAT)` reports `msg_qnum == 1`, receive remaining `mtype = 20`, & `IPC_RMID`
    let mut ds_raw = [0u8; MSQID_DS64_LEN];
    if bsd_syscall6(
        SYS_MSGCTL,
        msqid,
        IPC_STAT,
        ds_raw.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sendfilectl: msgctl(IPC_STAT) failed\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 6;
    }
    let msg_qnum = u64::from_le_bytes([
        ds_raw[MSQID_DS64_OFF_QNUM],
        ds_raw[MSQID_DS64_OFF_QNUM + 1],
        ds_raw[MSQID_DS64_OFF_QNUM + 2],
        ds_raw[MSQID_DS64_OFF_QNUM + 3],
        ds_raw[MSQID_DS64_OFF_QNUM + 4],
        ds_raw[MSQID_DS64_OFF_QNUM + 5],
        ds_raw[MSQID_DS64_OFF_QNUM + 6],
        ds_raw[MSQID_DS64_OFF_QNUM + 7],
    ]);
    if msg_qnum != 1 {
        write_all(2, b"sendfilectl: unexpected msg_qnum after first dequeue\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 7;
    }

    let mut rx_rem = SysvMsgBuf16 {
        mtype: 0,
        mtext: [0u8; 16],
    };
    let Ok((rx2_len, _)) = bsd_syscall6(
        SYS_MSGRCV,
        msqid,
        (&mut rx_rem as *mut SysvMsgBuf16) as u64,
        rx_rem.mtext.len() as u64,
        20,
        IPC_NOWAIT,
        0,
    ) else {
        write_all(2, b"sendfilectl: second msgrcv(20) failed\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 8;
    };
    if rx2_len != 6 || rx_rem.mtype != 20 || &rx_rem.mtext[..6] != b"SECOND" {
        write_all(2, b"sendfilectl: second msgrcv(20) payload mismatch\n");
        let _ = bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0);
        return 9;
    }

    if bsd_syscall6(SYS_MSGCTL, msqid, IPC_RMID, 0, 0, 0, 0).is_err() {
        write_all(2, b"sendfilectl: msgctl(IPC_RMID) failed\n");
        return 10;
    }

    // 5. Stage `"/tmp/m97_sf.txt"` ("BODY1234", 8 bytes) & run `#337 sendfile` over UNIX `socketpair`
    let sf_path = b"/tmp/m97_sf.txt\0";
    let Ok((file_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        sf_path.as_ptr() as u64,
        O_RDWR | O_CREAT | O_TRUNC,
        0o644,
        0,
        0,
        0,
    ) else {
        write_all(2, b"sendfilectl: open(/tmp/m97_sf.txt) failed\n");
        return 11;
    };

    let body = b"BODY1234";
    let Ok((wr_n, _)) = bsd_syscall6(
        SYS_WRITE,
        file_fd,
        body.as_ptr() as u64,
        body.len() as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"sendfilectl: write(/tmp/m97_sf.txt) failed\n");
        close_fd(file_fd);
        let _ = bsd_syscall6(SYS_UNLINK, sf_path.as_ptr() as u64, 0, 0, 0, 0, 0);
        return 12;
    };
    if wr_n != 8 {
        write_all(2, b"sendfilectl: short write(/tmp/m97_sf.txt)\n");
        close_fd(file_fd);
        let _ = bsd_syscall6(SYS_UNLINK, sf_path.as_ptr() as u64, 0, 0, 0, 0, 0);
        return 13;
    }

    let mut sv: [i32; 2] = [-1, -1];
    if bsd_syscall6(
        SYS_SOCKETPAIR,
        AF_UNIX,
        SOCK_STREAM,
        0,
        sv.as_mut_ptr() as u64,
        0,
        0,
    )
    .is_err()
        || sv[0] < 0
        || sv[1] < 0
    {
        write_all(2, b"sendfilectl: socketpair() failed\n");
        close_fd(file_fd);
        let _ = bsd_syscall6(SYS_UNLINK, sf_path.as_ptr() as u64, 0, 0, 0, 0, 0);
        return 14;
    }

    let hdr_bytes = b"H:";
    let trl_bytes = b":T";
    let hdr_iov = [IoVec64 {
        iov_base: hdr_bytes.as_ptr() as u64,
        iov_len: hdr_bytes.len() as u64,
    }];
    let trl_iov = [IoVec64 {
        iov_base: trl_bytes.as_ptr() as u64,
        iov_len: trl_bytes.len() as u64,
    }];
    let hdtr = SfHdtr64 {
        headers: hdr_iov.as_ptr() as u64,
        hdr_cnt: 1,
        _pad0: 0,
        trailers: trl_iov.as_ptr() as u64,
        trl_cnt: 1,
        _pad1: 0,
    };

    let mut nbytes: i64 = 4;
    let sf_res = bsd_syscall6(
        SYS_SENDFILE,
        file_fd,
        sv[0] as u64,
        2,
        (&mut nbytes as *mut i64) as u64,
        (&hdtr as *const SfHdtr64) as u64,
        0,
    );
    if sf_res.is_err() || nbytes != 8 {
        write_all(2, b"sendfilectl: sendfile() failed or unexpected nbytes\n");
        close_fd(sv[0] as u64);
        close_fd(sv[1] as u64);
        close_fd(file_fd);
        let _ = bsd_syscall6(SYS_UNLINK, sf_path.as_ptr() as u64, 0, 0, 0, 0, 0);
        return 15;
    }

    let mut rx_sf = [0u8; 32];
    let Ok((sf_rd, _)) = bsd_syscall6(
        SYS_READ,
        sv[1] as u64,
        rx_sf.as_mut_ptr() as u64,
        rx_sf.len() as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"sendfilectl: read(sv[1]) failed\n");
        close_fd(sv[0] as u64);
        close_fd(sv[1] as u64);
        close_fd(file_fd);
        let _ = bsd_syscall6(SYS_UNLINK, sf_path.as_ptr() as u64, 0, 0, 0, 0, 0);
        return 16;
    };

    close_fd(sv[0] as u64);
    close_fd(sv[1] as u64);
    close_fd(file_fd);
    let _ = bsd_syscall6(SYS_UNLINK, sf_path.as_ptr() as u64, 0, 0, 0, 0, 0);

    if sf_rd != 8 || &rx_sf[..8] != b"H:DY12:T" {
        write_all(2, b"sendfilectl: framed sendfile output mismatch\n");
        return 17;
    }

    // 6. Query `sysctl [1, 178]` (`kern.sysv_msg_sendfile_summary`) & print verification banner
    let mib: [i32; 2] = [CTL_KERN, KERN_SYSV_MSG_SENDFILE_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sendfilectl: sysctl [1, 178] failed\n");
        return 18;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"msqs_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"msgs_sent=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"msgs_rcvd=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"sendfile_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sendfile_bytes=").unwrap_or(0) < 8
    {
        write_all(2, b"sendfilectl: unexpected sysctl [1, 178] telemetry\n");
        return 19;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"sendfilectl: sysv_prio_rx=OK sendfile_hdtr=");
    append_bytes(&mut out, &mut pos, &rx_sf[..8]);
    append_bytes(&mut out, &mut pos, b" ");
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
