#![no_std]
#![no_main]

//! `/usr/bin/pfctl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising `/dev/pf` (`DIOCSTART`, `DIOCSTOP`, `DIOCGETSTATUS`, `DIOCBEGINRULES_LITE`,
//! `DIOCADDRULE_LITE`, `DIOCCOMMITRULES_LITE`, `DIOCGETRULES_LITE`, `DIOCGETRULE_LITE`,
//! `DIOCGETSTATES_LITE`, `DIOCCLRSTATES_LITE`) and live dual-stack IPv4/IPv6 + `keep state`
//! stateful packet filtering (`Stage M58` — `v10.3.0`).

mod helpers;

use core::arch::global_asm;
use core::panic::PanicInfo;
use helpers::*;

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
