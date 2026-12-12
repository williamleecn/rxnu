#![no_std]
#![no_main]

//! `/usr/bin/pfctl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising `/dev/pf` (`DIOCSTART`, `DIOCSTOP`, `DIOCGETSTATUS`, `DIOCBEGINRULES_LITE`,
//! `DIOCADDRULE_LITE`, `DIOCCOMMITRULES_LITE`, `DIOCGETRULES_LITE`, `DIOCGETRULE_LITE`,
//! `DIOCGETSTATES_LITE`, `DIOCCLRSTATES_LITE`) and live dual-stack IPv4/IPv6 + `keep state`
//! stateful packet filtering (`Stage M58` — `v10.3.0`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_RECVFROM: u32 = 29;
const SYS_IOCTL: u32 = 54;
const SYS_SOCKET: u32 = 97;
const SYS_BIND: u32 = 104;
const SYS_SENDTO: u32 = 133;

const O_RDWR: u64 = 0x0002;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 30;
const SOCK_DGRAM: u64 = 2;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

const PF_PASS: u8 = 0;
const PF_DROP: u8 = 1;
const PF_IN: u8 = 1;
const PF_OUT: u8 = 2;
const PF_STATE_NONE: u8 = 0;
const PF_STATE_NORMAL: u8 = 1;
const PFRULE_QUICK: u8 = 0x01;

const DIOCSTART: u64 = 0x2000_4401;
const DIOCSTOP: u64 = 0x2000_4402;
const DIOCGETSTATUS: u64 = 0xC1B8_4415;
const DIOCADDRULE_LITE: u64 = 0xC060_4404;
const DIOCGETRULES_LITE: u64 = 0xC060_4406;
const DIOCGETRULE_LITE: u64 = 0xC060_4407;
const DIOCCLRSTATES_LITE: u64 = 0xC008_4412;
const DIOCGETSTATES_LITE: u64 = 0xC010_4419;
const DIOCBEGINRULES_LITE: u64 = 0xC008_4451;
const DIOCCOMMITRULES_LITE: u64 = 0x8008_4452;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call pfctl_lite_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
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
        Ok(rax)
    }
}

#[inline(always)]
unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + ((val % 10) as u8);
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

unsafe fn cstr_eq(mut p: *const u8, lit: &[u8]) -> bool {
    if p.is_null() {
        return false;
    }
    for &b in lit {
        if *p != b {
            return false;
        }
        p = p.add(1);
    }
    *p == 0
}

#[allow(clippy::too_many_arguments)]
fn build_rule_wire(
    ticket: u32,
    action: u8,
    direction: u8,
    af: u8,
    proto: u8,
    keep_state: u8,
    dst_prefix_len: u8,
    flags: u8,
    dst_port: u16,
    dst_addr: [u8; 16],
) -> [u8; 96] {
    let mut r = [0u8; 96];
    r[0..4].copy_from_slice(&ticket.to_le_bytes());
    r[8] = action;
    r[9] = direction;
    r[10] = af;
    r[11] = proto;
    r[12] = keep_state;
    r[14] = dst_prefix_len;
    r[15] = flags;
    r[20..22].copy_from_slice(&dst_port.to_le_bytes());
    r[22..24].copy_from_slice(&dst_port.to_le_bytes());
    r[40..56].copy_from_slice(&dst_addr);
    r
}

fn encode_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET;
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

fn encode_sockaddr_in6_loopback() -> [u8; 28] {
    let mut sa6 = [0u8; 28];
    sa6[0] = 28;
    sa6[1] = AF_INET6;
    sa6[23] = 1; // ::1
    sa6
}

#[no_mangle]
pub unsafe extern "C" fn pfctl_lite_entry(argc: usize, argv: *const *const u8) -> i32 {
    let pf_fd = match bsd_syscall6(SYS_OPEN, b"/dev/pf\0".as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"pfctl_lite: open /dev/pf failed\n");
            return 1;
        }
    };

    if argc >= 2 && !argv.is_null() {
        let arg1 = *argv.add(1);
        if cstr_eq(arg1, b"-e") {
            let _ = bsd_syscall6(SYS_IOCTL, pf_fd as u64, DIOCSTART, 0, 0, 0, 0);
            bsd_write(1, b"pf enabled\n");
            let _ = bsd_syscall6(SYS_CLOSE, pf_fd as u64, 0, 0, 0, 0, 0);
            return 0;
        }
        if cstr_eq(arg1, b"-d") {
            let _ = bsd_syscall6(SYS_IOCTL, pf_fd as u64, DIOCSTOP, 0, 0, 0, 0);
            bsd_write(1, b"pf disabled\n");
            let _ = bsd_syscall6(SYS_CLOSE, pf_fd as u64, 0, 0, 0, 0, 0);
            return 0;
        }
        if cstr_eq(arg1, b"-s") {
            let mut st = [0u8; 440];
            if bsd_syscall6(
                SYS_IOCTL,
                pf_fd as u64,
                DIOCGETSTATUS,
                st.as_mut_ptr() as u64,
                0,
                0,
                0,
            )
            .is_err()
            {
                let _ = bsd_syscall6(SYS_CLOSE, pf_fd as u64, 0, 0, 0, 0, 0);
                return 1;
            }
            let running = u32::from_le_bytes([st[376], st[377], st[378], st[379]]);
            let states = u32::from_le_bytes([st[380], st[381], st[382], st[383]]);
            bsd_write(
                1,
                if running != 0 {
                    b"Status: Enabled  States: "
                } else {
                    b"Status: Disabled States: "
                },
            );
            write_u64_dec(1, states as u64);
            bsd_write(1, b"\n");
            let _ = bsd_syscall6(SYS_CLOSE, pf_fd as u64, 0, 0, 0, 0, 0);
            return 0;
        }
    }

    // Full Stage M58 live dual-stack IPv4/IPv6 + `keep state` verification suite:
    let _ = bsd_syscall6(SYS_IOCTL, pf_fd as u64, DIOCSTOP, 0, 0, 0, 0);
    if bsd_syscall6(SYS_IOCTL, pf_fd as u64, DIOCSTART, 0, 0, 0, 0).is_err() {
        bsd_write(2, b"pfctl_lite: DIOCSTART failed\n");
        return 2;
    }
    let eexist_code = match bsd_syscall6(SYS_IOCTL, pf_fd as u64, DIOCSTART, 0, 0, 0, 0) {
        Err(e) => e,
        Ok(_) => 0,
    };
    if eexist_code != 17 {
        bsd_write(2, b"pfctl_lite: expected EEXIST(17) on duplicate DIOCSTART\n");
        return 3;
    }

    let mut ticket64: u64 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCBEGINRULES_LITE,
        (&mut ticket64 as *mut u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 4;
    }
    let ticket = ticket64 as u32;

    let mut lo4 = [0u8; 16];
    lo4[0..4].copy_from_slice(&[127, 0, 0, 1]);
    let mut lo6 = [0u8; 16];
    lo6[15] = 1;

    // 4-rule dual-stack stateful ruleset:
    // 0: block drop out quick inet proto udp to 127.0.0.1 port 19958
    // 1: block drop out quick inet6 proto ipv6-icmp to ::1
    // 2: block drop in all
    // 3: pass out quick inet proto udp to 127.0.0.1 port 19959 keep state
    let mut rules = [
        build_rule_wire(
            ticket,
            PF_DROP,
            PF_OUT,
            AF_INET,
            IPPROTO_UDP,
            PF_STATE_NONE,
            32,
            PFRULE_QUICK,
            19958,
            lo4,
        ),
        build_rule_wire(
            ticket,
            PF_DROP,
            PF_OUT,
            AF_INET6,
            IPPROTO_ICMPV6,
            PF_STATE_NONE,
            128,
            PFRULE_QUICK,
            0,
            lo6,
        ),
        build_rule_wire(
            ticket,
            PF_DROP,
            PF_IN,
            0,
            0,
            PF_STATE_NONE,
            0,
            0,
            0,
            [0u8; 16],
        ),
        build_rule_wire(
            ticket,
            PF_PASS,
            PF_OUT,
            AF_INET,
            IPPROTO_UDP,
            PF_STATE_NORMAL,
            32,
            PFRULE_QUICK,
            19959,
            lo4,
        ),
    ];

    for r in &mut rules {
        if bsd_syscall6(
            SYS_IOCTL,
            pf_fd as u64,
            DIOCADDRULE_LITE,
            r.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
        .is_err()
        {
            return 5;
        }
    }
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCCOMMITRULES_LITE,
        (&ticket64 as *const u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 6;
    }

    let mut qrule = [0u8; 96];
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCGETRULES_LITE,
        qrule.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 7;
    }
    let rule_cnt = u32::from_le_bytes([qrule[4], qrule[5], qrule[6], qrule[7]]);
    qrule[4..8].copy_from_slice(&3u32.to_le_bytes());
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCGETRULE_LITE,
        qrule.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || rule_cnt != 4
        || qrule[12] != PF_STATE_NORMAL
    {
        return 8;
    }

    // 1. Live IPv4 UDP block test (`127.0.0.1:19958` -> `EPERM = 1`)
    let u4_cli = bsd_syscall6(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM, 0, 0, 0, 0).unwrap_or(u64::MAX) as i32;
    let dst_blk = encode_sockaddr_in([127, 0, 0, 1], 19958);
    let msg = b"PF_TEST";
    let v4_blk_err = match bsd_syscall6(
        SYS_SENDTO,
        u4_cli as u64,
        msg.as_ptr() as u64,
        msg.len() as u64,
        0,
        dst_blk.as_ptr() as u64,
        16,
    ) {
        Err(e) => e,
        Ok(_) => 0,
    };

    // 2. Live IPv6 ICMPv6 block test (`::1` -> `EPERM = 1`)
    let v6_sock = bsd_syscall6(
        SYS_SOCKET,
        AF_INET6 as u64,
        SOCK_DGRAM,
        IPPROTO_ICMPV6 as u64,
        0,
        0,
        0,
    )
    .unwrap_or(u64::MAX) as i32;
    let dst_v6 = encode_sockaddr_in6_loopback();
    let icmp6_req: [u8; 8] = [128, 0, 0, 0, 0x12, 0x34, 0, 1];
    let v6_blk_err = match bsd_syscall6(
        SYS_SENDTO,
        v6_sock as u64,
        icmp6_req.as_ptr() as u64,
        8,
        0,
        dst_v6.as_ptr() as u64,
        28,
    ) {
        Err(e) => e,
        Ok(_) => 0,
    };

    // 3. Live `keep state` bidirectional UDP echo (`127.0.0.1:19959`) under `block drop in all`!
    let u4_srv = bsd_syscall6(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM, 0, 0, 0, 0).unwrap_or(u64::MAX) as i32;
    let srv_addr = encode_sockaddr_in([127, 0, 0, 1], 19959);
    if bsd_syscall6(SYS_BIND, u4_srv as u64, srv_addr.as_ptr() as u64, 16, 0, 0, 0).is_err() {
        return 9;
    }
    if bsd_syscall6(
        SYS_SENDTO,
        u4_cli as u64,
        b"PING_PF".as_ptr() as u64,
        7,
        0,
        srv_addr.as_ptr() as u64,
        16,
    )
    .is_err()
    {
        return 10;
    }
    let mut rx_buf = [0u8; 32];
    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    if bsd_syscall6(
        SYS_RECVFROM,
        u4_srv as u64,
        rx_buf.as_mut_ptr() as u64,
        rx_buf.len() as u64,
        0,
        peer_sa.as_mut_ptr() as u64,
        (&mut peer_len as *mut u32) as u64,
    )
    .is_err()
    {
        return 11;
    }
    if bsd_syscall6(
        SYS_SENDTO,
        u4_srv as u64,
        b"PF_STATE_OK".as_ptr() as u64,
        11,
        0,
        peer_sa.as_ptr() as u64,
        16,
    )
    .is_err()
    {
        return 12;
    }
    let mut reply_buf = [0u8; 32];
    let got_reply = bsd_syscall6(
        SYS_RECVFROM,
        u4_cli as u64,
        reply_buf.as_mut_ptr() as u64,
        reply_buf.len() as u64,
        0,
        0,
        0,
    )
    .unwrap_or(0) as usize;
    let stateful_ok = got_reply == 11 && &reply_buf[..11] == b"PF_STATE_OK";

    // 4. Inspect `DIOCGETSTATUS`, `DIOCGETSTATES_LITE`, flush states & disable PF cleanly!
    let mut st = [0u8; 440];
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCGETSTATUS,
        st.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 13;
    }
    let matches = u64::from_le_bytes([st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7]]);
    let active_states = u32::from_le_bytes([st[380], st[381], st[382], st[383]]);

    let mut state_buf = [0u8; 128];
    let mut ps_hdr = [0u8; 16];
    ps_hdr[0..4].copy_from_slice(&128u32.to_le_bytes());
    ps_hdr[8..16].copy_from_slice(&(state_buf.as_mut_ptr() as u64).to_le_bytes());
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCGETSTATES_LITE,
        ps_hdr.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 14;
    }
    let snap_cnt = u32::from_le_bytes([ps_hdr[4], ps_hdr[5], ps_hdr[6], ps_hdr[7]]);

    let mut killed: u64 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCCLRSTATES_LITE,
        (&mut killed as *mut u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 15;
    }

    // Clear active rules and stop PF so subsequent checks run unhindered
    let mut empty_ticket: u64 = 0;
    let _ = bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCBEGINRULES_LITE,
        (&mut empty_ticket as *mut u64) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(
        SYS_IOCTL,
        pf_fd as u64,
        DIOCCOMMITRULES_LITE,
        (&empty_ticket as *const u64) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_IOCTL, pf_fd as u64, DIOCSTOP, 0, 0, 0, 0);

    let _ = bsd_syscall6(SYS_CLOSE, u4_cli as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, u4_srv as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, v6_sock as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, pf_fd as u64, 0, 0, 0, 0, 0);

    if v4_blk_err != 1 || v6_blk_err != 1 || !stateful_ok || active_states == 0 || snap_cnt == 0 || killed == 0 {
        bsd_write(2, b"pfctl_lite: verification assertion failed\n");
        return 16;
    }

    bsd_write(1, b"pfctl_lite: running_eexist=");
    write_u64_dec(1, eexist_code);
    bsd_write(1, b" rules=");
    write_u64_dec(1, rule_cnt as u64);
    bsd_write(1, b" v4_block_eperm=");
    write_u64_dec(1, v4_blk_err);
    bsd_write(1, b" v6_block_eperm=");
    write_u64_dec(1, v6_blk_err);
    bsd_write(1, b" stateful_echo=OK states=");
    write_u64_dec(1, active_states as u64);
    bsd_write(1, b" killed=");
    write_u64_dec(1, killed);
    bsd_write(1, b" matches=");
    write_u64_dec(1, matches);
    bsd_write(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        bsd_write(2, b"pfctl_lite: panic\n");
        let _ = bsd_syscall6(1, 99, 0, 0, 0, 0, 0);
    }
    loop {}
}
