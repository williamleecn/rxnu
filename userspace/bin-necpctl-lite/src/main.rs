#![no_std]
#![no_main]

//! `/usr/bin/necpctl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M71 (`v13.1.0`) Darwin `necp` (`#460`/`#501`/`#502`/`#522`/`#523`):
//! 1. Opens NECP policy session (`#522`), stages Policy 1 (`order=10`, `UID==0` + `DOMAIN=="en1.rxnu.local"`
//!    -> `SOCKET_SCOPED` `en1`/`3`) and Policy 2 (`order=20`, `UDP` + `10.99.99.99` -> `DROP`/`2`),
//!    and commits via `POLICY_APPLY_ALL` (`#523`).
//! 2. Opens NECP client FD (`#501`), registers client (`ADD=1`), verifies `COPY_RESULT` (`routed_ifindex==3`),
//!    adds flow (`ADD_FLOW=17`), and removes client (`REMOVE=2`).
//! 3. Verifies `#460 necp_match_policy` for `(UDP, 10.99.99.99) -> DROP(2)` and `(TCP, "en1.rxnu.local") -> en1(3)`.
//! 4. Closes both FDs (`#6`), reads `sysctl [1, 152]` (`kern.necp_summary`), and prints telemetry line.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_SYSCTL: u32 = 202;
const SYS_NECP_MATCH_POLICY: u32 = 460;
const SYS_NECP_OPEN: u32 = 501;
const SYS_NECP_CLIENT_ACTION: u32 = 502;
const SYS_NECP_SESSION_OPEN: u32 = 522;
const SYS_NECP_SESSION_ACTION: u32 = 523;

const NECP_CLIENT_ACTION_ADD: u64 = 1;
const NECP_CLIENT_ACTION_REMOVE: u64 = 2;
const NECP_CLIENT_ACTION_COPY_RESULT: u64 = 4;
const NECP_CLIENT_ACTION_ADD_FLOW: u64 = 17;

const NECP_SESSION_ACTION_POLICY_ADD: u64 = 1;
const NECP_SESSION_ACTION_POLICY_APPLY_ALL: u64 = 4;

const NECP_TLV_POLICY_ORDER: u8 = 2;
const NECP_TLV_POLICY_CONDITION: u8 = 3;
const NECP_TLV_POLICY_RESULT: u8 = 4;

const NECP_POLICY_CONDITION_DOMAIN: u8 = 3;
const NECP_POLICY_CONDITION_UID: u8 = 7;
const NECP_POLICY_CONDITION_IP_PROTOCOL: u8 = 11;
const NECP_POLICY_CONDITION_REMOTE_ADDR: u8 = 13;

const NECP_KERNEL_POLICY_RESULT_DROP: u32 = 2;
const NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED: u32 = 6;
const NECP_IFINDEX_EN1: u32 = 3;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call necpctl_lite_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok((rax, rdx))
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn push_tlv(buf: &mut [u8], pos: &mut usize, tlv_type: u8, val: &[u8]) {
    if *pos + 5 + val.len() > buf.len() {
        return;
    }
    buf[*pos] = tlv_type;
    let len_bytes = (val.len() as u32).to_le_bytes();
    buf[*pos + 1..*pos + 5].copy_from_slice(&len_bytes);
    buf[*pos + 5..*pos + 5 + val.len()].copy_from_slice(val);
    *pos += 5 + val.len();
}

fn write_u32_dec(buf: &mut [u8], pos: &mut usize, mut u: u32) {
    if u == 0 {
        if *pos < buf.len() {
            buf[*pos] = b'0';
            *pos += 1;
        }
        return;
    }
    let mut tmp = [0u8; 12];
    let mut n = 0usize;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        if *pos < buf.len() {
            buf[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn necpctl_lite_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open NECP session (`#522`), add Policy 1 (order 10 -> en1) & Policy 2 (order 20 -> DROP), apply all.
    let Ok((sfd, _)) = bsd_syscall6(SYS_NECP_SESSION_OPEN, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"necpctl_lite: necp_session_open failed\n");
        return 1;
    };

    let mut cond1 = [0u8; 64];
    let mut c1_len = 0usize;
    push_tlv(&mut cond1, &mut c1_len, NECP_POLICY_CONDITION_UID, &0u32.to_le_bytes());
    push_tlv(&mut cond1, &mut c1_len, NECP_POLICY_CONDITION_DOMAIN, b"en1.rxnu.local");

    let mut res1_payload = [0u8; 11];
    res1_payload[0..4].copy_from_slice(&NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED.to_le_bytes());
    res1_payload[4..8].copy_from_slice(&NECP_IFINDEX_EN1.to_le_bytes());
    res1_payload[8..11].copy_from_slice(b"en1");

    let mut pol1 = [0u8; 128];
    let mut p1_len = 0usize;
    push_tlv(&mut pol1, &mut p1_len, NECP_TLV_POLICY_ORDER, &10u32.to_le_bytes());
    push_tlv(&mut pol1, &mut p1_len, NECP_TLV_POLICY_RESULT, &res1_payload);
    push_tlv(&mut pol1, &mut p1_len, NECP_TLV_POLICY_CONDITION, &cond1[..c1_len]);

    let mut pol1_id: u32 = 0;
    if bsd_syscall6(
        SYS_NECP_SESSION_ACTION,
        sfd,
        NECP_SESSION_ACTION_POLICY_ADD,
        pol1.as_ptr() as u64,
        p1_len as u64,
        (&mut pol1_id as *mut u32) as u64,
        4,
    )
    .is_err()
        || pol1_id == 0
    {
        write_all(2, b"necpctl_lite: policy 1 add failed\n");
        return 2;
    }

    let mut cond2 = [0u8; 64];
    let mut c2_len = 0usize;
    push_tlv(
        &mut cond2,
        &mut c2_len,
        NECP_POLICY_CONDITION_IP_PROTOCOL,
        &17u16.to_le_bytes(),
    );
    push_tlv(
        &mut cond2,
        &mut c2_len,
        NECP_POLICY_CONDITION_REMOTE_ADDR,
        &[10, 99, 99, 99],
    );

    let mut pol2 = [0u8; 128];
    let mut p2_len = 0usize;
    push_tlv(&mut pol2, &mut p2_len, NECP_TLV_POLICY_ORDER, &20u32.to_le_bytes());
    push_tlv(
        &mut pol2,
        &mut p2_len,
        NECP_TLV_POLICY_RESULT,
        &NECP_KERNEL_POLICY_RESULT_DROP.to_le_bytes(),
    );
    push_tlv(&mut pol2, &mut p2_len, NECP_TLV_POLICY_CONDITION, &cond2[..c2_len]);

    let mut pol2_id: u32 = 0;
    if bsd_syscall6(
        SYS_NECP_SESSION_ACTION,
        sfd,
        NECP_SESSION_ACTION_POLICY_ADD,
        pol2.as_ptr() as u64,
        p2_len as u64,
        (&mut pol2_id as *mut u32) as u64,
        4,
    )
    .is_err()
        || pol2_id == 0
    {
        write_all(2, b"necpctl_lite: policy 2 add failed\n");
        return 3;
    }

    if bsd_syscall6(
        SYS_NECP_SESSION_ACTION,
        sfd,
        NECP_SESSION_ACTION_POLICY_APPLY_ALL,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"necpctl_lite: policy apply_all failed\n");
        return 4;
    }

    // 2. Open NECP client FD (`#501`), ADD client, COPY_RESULT (`ifindex == 3`), ADD_FLOW, REMOVE client.
    let Ok((cfd, _)) = bsd_syscall6(SYS_NECP_OPEN, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"necpctl_lite: necp_open failed\n");
        return 5;
    };

    let mut client_params = [0u8; 64];
    let mut cp_len = 0usize;
    push_tlv(
        &mut client_params,
        &mut cp_len,
        NECP_POLICY_CONDITION_DOMAIN,
        b"en1.rxnu.local",
    );

    let mut client_id = [0u8; 16];
    if bsd_syscall6(
        SYS_NECP_CLIENT_ACTION,
        cfd,
        NECP_CLIENT_ACTION_ADD,
        client_id.as_mut_ptr() as u64,
        16,
        client_params.as_ptr() as u64,
        cp_len as u64,
    )
    .is_err()
        || client_id == [0u8; 16]
    {
        write_all(2, b"necpctl_lite: client add failed\n");
        return 6;
    }

    let mut client_res = [0u8; 24];
    if bsd_syscall6(
        SYS_NECP_CLIENT_ACTION,
        cfd,
        NECP_CLIENT_ACTION_COPY_RESULT,
        client_id.as_ptr() as u64,
        16,
        client_res.as_mut_ptr() as u64,
        24,
    )
    .is_err()
    {
        write_all(2, b"necpctl_lite: client copy_result failed\n");
        return 7;
    }
    let client_if = u32::from_le_bytes([client_res[8], client_res[9], client_res[10], client_res[11]]);
    if client_if != NECP_IFINDEX_EN1 {
        write_all(2, b"necpctl_lite: unexpected client routed_ifindex\n");
        return 8;
    }

    let mut flow_id = [0u8; 16];
    if bsd_syscall6(
        SYS_NECP_CLIENT_ACTION,
        cfd,
        NECP_CLIENT_ACTION_ADD_FLOW,
        client_id.as_ptr() as u64,
        16,
        flow_id.as_mut_ptr() as u64,
        16,
    )
    .is_err()
        || flow_id == [0u8; 16]
    {
        write_all(2, b"necpctl_lite: client add_flow failed\n");
        return 9;
    }

    if bsd_syscall6(
        SYS_NECP_CLIENT_ACTION,
        cfd,
        NECP_CLIENT_ACTION_REMOVE,
        client_id.as_ptr() as u64,
        16,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"necpctl_lite: client remove failed\n");
        return 10;
    }

    // 3. `#460 necp_match_policy` for `(UDP, 10.99.99.99)` -> DROP(2) and `(TCP, "en1.rxnu.local")` -> en1(3).
    let mut drop_q = [0u8; 64];
    let mut dq_len = 0usize;
    push_tlv(
        &mut drop_q,
        &mut dq_len,
        NECP_POLICY_CONDITION_IP_PROTOCOL,
        &17u16.to_le_bytes(),
    );
    push_tlv(
        &mut drop_q,
        &mut dq_len,
        NECP_POLICY_CONDITION_REMOTE_ADDR,
        &[10, 99, 99, 99],
    );
    let mut drop_agg = [0u8; 24];
    if bsd_syscall6(
        SYS_NECP_MATCH_POLICY,
        drop_q.as_ptr() as u64,
        dq_len as u64,
        drop_agg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"necpctl_lite: match_policy drop failed\n");
        return 11;
    }
    let drop_code = u32::from_le_bytes([drop_agg[0], drop_agg[1], drop_agg[2], drop_agg[3]]);
    if drop_code != NECP_KERNEL_POLICY_RESULT_DROP {
        write_all(2, b"necpctl_lite: expected DROP(2)\n");
        return 12;
    }

    let mut tcp_q = [0u8; 64];
    let mut tq_len = 0usize;
    push_tlv(
        &mut tcp_q,
        &mut tq_len,
        NECP_POLICY_CONDITION_IP_PROTOCOL,
        &6u16.to_le_bytes(),
    );
    push_tlv(
        &mut tcp_q,
        &mut tq_len,
        NECP_POLICY_CONDITION_DOMAIN,
        b"en1.rxnu.local",
    );
    let mut tcp_agg = [0u8; 24];
    if bsd_syscall6(
        SYS_NECP_MATCH_POLICY,
        tcp_q.as_ptr() as u64,
        tq_len as u64,
        tcp_agg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"necpctl_lite: match_policy tcp failed\n");
        return 13;
    }
    let tcp_res = u32::from_le_bytes([tcp_agg[0], tcp_agg[1], tcp_agg[2], tcp_agg[3]]);
    let tcp_if = u32::from_le_bytes([tcp_agg[8], tcp_agg[9], tcp_agg[10], tcp_agg[11]]);
    if tcp_res != NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED || tcp_if != NECP_IFINDEX_EN1 {
        write_all(2, b"necpctl_lite: expected SOCKET_SCOPED en1(3)\n");
        return 14;
    }

    // 4. Close both FDs (`#6 close`), read `sysctl [1, 152]` (`kern.necp_summary`), and print result!
    if bsd_syscall6(SYS_CLOSE, cfd, 0, 0, 0, 0, 0).is_err()
        || bsd_syscall6(SYS_CLOSE, sfd, 0, 0, 0, 0, 0).is_err()
    {
        write_all(2, b"necpctl_lite: close failed\n");
        return 15;
    }

    let mib: [i32; 2] = [1, 152];
    let mut sbuf = [0u8; 320];
    let mut slen = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"necpctl_lite: sysctl [1, 152] failed\n");
        return 16;
    }

    let max_s = slen.min(sbuf.len());
    let mut s_end = 0usize;
    while s_end < max_s && sbuf[s_end] != 0 && sbuf[s_end] != b'\n' {
        s_end += 1;
    }

    let mut line = [0u8; 448];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"necpctl_lite: routed_if=en1(");
    write_u32_dec(&mut line, &mut p, tcp_if);
    append_bytes(&mut line, &mut p, b") drop_rule=OK(");
    write_u32_dec(&mut line, &mut p, drop_code);
    append_bytes(&mut line, &mut p, b") ");
    append_bytes(&mut line, &mut p, &sbuf[..s_end]);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
