#![no_std]
#![no_main]

//! `/usr/bin/skywalkctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M72 (`v13.2.0`) Darwin Skywalk `nexus` & `os_channel` (`#503..#514`):
//! 1. `NEXUS_TYPE_USER_PIPE` (`0`): `#503 __nexus_open`, `#504 __nexus_register`, `#506 __nexus_create`,
//!    `#510 __channel_open` (`port 0` & `port 1`), `#511 __channel_get_info` (`16 KiB` zero-copy shared
//!    ring `cinfo_arena_vaddr`), direct user-memory TX ring writes (`0x1000` & `0x1200`) without `write(2)`,
//!    `#512 __channel_sync(CHANNEL_SYNC_TX)` + `__channel_sync(CHANNEL_SYNC_RX)`, and byte-exact RX ring
//!    verification at `0x2000` & `0x2200`.
//! 2. `NEXUS_TYPE_NET_IF` (`2`, `en1` `VirtIO-Net` bridge): 42-byte Ethernet ARP request
//!    (`10.0.4.15 -> 10.0.4.2`) placed in TX slot 0, synced via `#512`, and verified (`en1_bridged_pkts >= 1`).
//! 3. Descriptor/nexus cleanup (`close`, `#507 __nexus_destroy`, `#505 __nexus_deregister`) and
//!    `sysctl kern.skywalk_summary` (`[1, 153]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_SYSCTL: u32 = 202;

const SYS_NEXUS_OPEN: u32 = 503;
const SYS_NEXUS_REGISTER: u32 = 504;
const SYS_NEXUS_DEREGISTER: u32 = 505;
const SYS_NEXUS_CREATE: u32 = 506;
const SYS_NEXUS_DESTROY: u32 = 507;
const SYS_NEXUS_GET_OPT: u32 = 508;
const SYS_NEXUS_SET_OPT: u32 = 509;
const SYS_CHANNEL_OPEN: u32 = 510;
const SYS_CHANNEL_GET_INFO: u32 = 511;
const SYS_CHANNEL_SYNC: u32 = 512;
const SYS_CHANNEL_GET_OPT: u32 = 513;
const SYS_CHANNEL_SET_OPT: u32 = 514;

const NEXUS_TYPE_USER_PIPE: u32 = 0;
const NEXUS_TYPE_NET_IF: u32 = 2;

const CHANNEL_SYNC_TX: u64 = 0;
const CHANNEL_SYNC_RX: u64 = 1;

const CHOPT_TX_LOWAT_THRESH: u64 = 1;
const NXOPT_ENABLE_EN1_BRIDGE: u64 = 100;

const SKYWALK_ARENA_BYTES: u64 = 16_384;
const TX_RING_TAIL_OFF: usize = 0x0004;
const RX_RING_TAIL_OFF: usize = 0x0044;
const TX_SLOT_META_OFF: usize = 0x0080;
const RX_SLOT_META_OFF: usize = 0x0090;
const TX_SLOT0_OFF: usize = 0x1000;
const TX_SLOT1_OFF: usize = 0x1200;
const RX_SLOT0_OFF: usize = 0x2000;
const RX_SLOT1_OFF: usize = 0x2200;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call skywalkctl_entry",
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

fn build_nxprov_reg(name: &[u8], nx_type: u32) -> [u8; 96] {
    let mut reg = [0u8; 96];
    reg[0..4].copy_from_slice(&1u32.to_le_bytes());
    let copy_n = name.len().min(63);
    reg[4..4 + copy_n].copy_from_slice(&name[..copy_n]);
    reg[68..72].copy_from_slice(&nx_type.to_le_bytes());
    reg[76..80].copy_from_slice(&1u32.to_le_bytes());
    reg[80..84].copy_from_slice(&1u32.to_le_bytes());
    reg[84..88].copy_from_slice(&8u32.to_le_bytes());
    reg[88..92].copy_from_slice(&8u32.to_le_bytes());
    reg[92..96].copy_from_slice(&512u32.to_le_bytes());
    reg
}

fn build_ch_init(nx_uuid: &[u8; 16], port: u32) -> [u8; 64] {
    let mut ci = [0u8; 64];
    ci[0..4].copy_from_slice(&1u32.to_le_bytes());
    ci[8..24].copy_from_slice(nx_uuid);
    ci[24..28].copy_from_slice(&port.to_le_bytes());
    ci
}

fn build_arp_request_en1() -> [u8; 42] {
    let src_mac: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
    let src_ip: [u8; 4] = [10, 0, 4, 15];
    let dst_ip: [u8; 4] = [10, 0, 4, 2];
    let mut pkt = [0u8; 42];
    pkt[0..6].copy_from_slice(&[0xFF; 6]);
    pkt[6..12].copy_from_slice(&src_mac);
    pkt[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    pkt[14..16].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[18] = 6;
    pkt[19] = 4;
    pkt[20..22].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[22..28].copy_from_slice(&src_mac);
    pkt[28..32].copy_from_slice(&src_ip);
    pkt[38..42].copy_from_slice(&dst_ip);
    pkt
}

#[inline(always)]
unsafe fn ring_write_bytes(base_va: u64, off: usize, src: &[u8]) {
    let dst = (base_va as usize + off) as *mut u8;
    for (i, &b) in src.iter().enumerate() {
        write_volatile(dst.add(i), b);
    }
}

#[inline(always)]
unsafe fn ring_matches_bytes(base_va: u64, off: usize, expected: &[u8]) -> bool {
    let src = (base_va as usize + off) as *const u8;
    for (i, &exp) in expected.iter().enumerate() {
        if read_volatile(src.add(i)) != exp {
            return false;
        }
    }
    true
}

#[inline(always)]
unsafe fn ring_write_u16(base_va: u64, off: usize, val: u16) {
    let p = (base_va as usize + off) as *mut u16;
    write_volatile(p, val.to_le());
}

#[inline(always)]
unsafe fn ring_read_u16(base_va: u64, off: usize) -> u16 {
    let p = (base_va as usize + off) as *const u16;
    u16::from_le(read_volatile(p))
}

#[inline(always)]
unsafe fn ring_write_u32(base_va: u64, off: usize, val: u32) {
    let p = (base_va as usize + off) as *mut u32;
    write_volatile(p, val.to_le());
}

#[inline(always)]
unsafe fn ring_read_u32(base_va: u64, off: usize) -> u32 {
    let p = (base_va as usize + off) as *const u32;
    u32::from_le(read_volatile(p))
}

fn read_cinfo_u64(cinfo: &[u8; 80], off: usize) -> u64 {
    u64::from_le_bytes([
        cinfo[off],
        cinfo[off + 1],
        cinfo[off + 2],
        cinfo[off + 3],
        cinfo[off + 4],
        cinfo[off + 5],
        cinfo[off + 6],
        cinfo[off + 7],
    ])
}

#[no_mangle]
pub unsafe extern "C" fn skywalkctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open Skywalk nexus controller (`#503 __nexus_open`)
    let mut ctl_init = [0u8; 24];
    ctl_init[0..4].copy_from_slice(&1u32.to_le_bytes());
    let Ok((ctl_fd, _)) = bsd_syscall6(
        SYS_NEXUS_OPEN,
        ctl_init.as_mut_ptr() as u64,
        ctl_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: __nexus_open failed\n");
        return 1;
    };

    // Register `NEXUS_TYPE_USER_PIPE` provider (`#504`) and create `upipe` nexus (`#506`)
    let upipe_reg = build_nxprov_reg(b"com.rxnu.skywalk.upipe", NEXUS_TYPE_USER_PIPE);
    let mut upipe_prov_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NEXUS_REGISTER,
        ctl_fd,
        upipe_reg.as_ptr() as u64,
        upipe_reg.len() as u64,
        upipe_prov_uuid.as_mut_ptr() as u64,
        16,
        0,
    )
    .is_err()
    {
        write_all(2, b"skywalkctl: upipe __nexus_register failed\n");
        return 2;
    }

    let mut upipe_nx_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NEXUS_CREATE,
        ctl_fd,
        upipe_prov_uuid.as_ptr() as u64,
        16,
        upipe_nx_uuid.as_mut_ptr() as u64,
        16,
        0,
    )
    .is_err()
    {
        write_all(2, b"skywalkctl: upipe __nexus_create failed\n");
        return 3;
    }

    // Open `port 0` and `port 1` channels (`#510 __channel_open`)
    let mut ch0_init = build_ch_init(&upipe_nx_uuid, 0);
    let Ok((ch0_fd, _)) = bsd_syscall6(
        SYS_CHANNEL_OPEN,
        ch0_init.as_mut_ptr() as u64,
        ch0_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: ch0 __channel_open failed\n");
        return 4;
    };

    let mut ch1_init = build_ch_init(&upipe_nx_uuid, 1);
    let Ok((ch1_fd, _)) = bsd_syscall6(
        SYS_CHANNEL_OPEN,
        ch1_init.as_mut_ptr() as u64,
        ch1_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: ch1 __channel_open failed\n");
        return 5;
    };

    // Exercise `#514 __channel_set_opt` and `#513 __channel_get_opt`
    let lowat_in: u32 = 2;
    let mut lowat_out: u32 = 0;
    let mut lowat_len: u32 = 4;
    if bsd_syscall6(
        SYS_CHANNEL_SET_OPT,
        ch0_fd,
        CHOPT_TX_LOWAT_THRESH,
        (&lowat_in as *const u32) as u64,
        4,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_CHANNEL_GET_OPT,
            ch0_fd,
            CHOPT_TX_LOWAT_THRESH,
            (&mut lowat_out as *mut u32) as u64,
            (&mut lowat_len as *mut u32) as u64,
            0,
            0,
        )
        .is_err()
        || lowat_out != 2
    {
        write_all(2, b"skywalkctl: channel opt mismatch\n");
        return 6;
    }

    // Query `#511 __channel_get_info` for `ch0` and `ch1` shared-ring arena VAs
    let mut cinfo0 = [0u8; 80];
    let mut cinfo1 = [0u8; 80];
    if bsd_syscall6(
        SYS_CHANNEL_GET_INFO,
        ch0_fd,
        cinfo0.as_mut_ptr() as u64,
        80,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_CHANNEL_GET_INFO,
            ch1_fd,
            cinfo1.as_mut_ptr() as u64,
            80,
            0,
            0,
            0,
        )
        .is_err()
    {
        write_all(2, b"skywalkctl: __channel_get_info failed\n");
        return 7;
    }

    let ch0_arena = read_cinfo_u64(&cinfo0, 40);
    let ch0_bytes = read_cinfo_u64(&cinfo0, 48);
    let ch1_arena = read_cinfo_u64(&cinfo1, 40);
    let ch1_bytes = read_cinfo_u64(&cinfo1, 48);
    if ch0_arena == 0
        || ch1_arena == 0
        || ch0_bytes != SKYWALK_ARENA_BYTES
        || ch1_bytes != SKYWALK_ARENA_BYTES
    {
        write_all(2, b"skywalkctl: invalid ring arena geometry\n");
        return 8;
    }

    // Write 2 packets directly into `ch0` zero-copy TX ring (`0x1000` & `0x1200`) without `write(2)`!
    let pkt0 = b"RXNU-M72-SKYWALK-UPIPE-ZEROCOPY-SLOT0";
    let pkt1 = b"RXNU-M72-SKYWALK-UPIPE-ZEROCOPY-SLOT1";
    ring_write_bytes(ch0_arena, TX_SLOT0_OFF, pkt0);
    ring_write_bytes(ch0_arena, TX_SLOT1_OFF, pkt1);
    ring_write_u16(ch0_arena, TX_SLOT_META_OFF, pkt0.len() as u16);
    ring_write_u16(ch0_arena, TX_SLOT_META_OFF + 2, pkt1.len() as u16);
    fence(Ordering::Release);
    ring_write_u32(ch0_arena, TX_RING_TAIL_OFF, 2);
    fence(Ordering::SeqCst);

    if bsd_syscall6(SYS_CHANNEL_SYNC, ch0_fd, CHANNEL_SYNC_TX, 0, 0, 0, 0).is_err() {
        write_all(2, b"skywalkctl: ch0 CHANNEL_SYNC_TX failed\n");
        return 9;
    }
    let Ok((rx_avail, _)) = bsd_syscall6(SYS_CHANNEL_SYNC, ch1_fd, CHANNEL_SYNC_RX, 0, 0, 0, 0)
    else {
        write_all(2, b"skywalkctl: ch1 CHANNEL_SYNC_RX failed\n");
        return 10;
    };

    fence(Ordering::Acquire);
    let rx_tail = ring_read_u32(ch1_arena, RX_RING_TAIL_OFF);
    let rx_len0 = ring_read_u16(ch1_arena, RX_SLOT_META_OFF) as usize;
    let rx_len1 = ring_read_u16(ch1_arena, RX_SLOT_META_OFF + 2) as usize;
    if rx_avail != 2
        || rx_tail != 2
        || rx_len0 != pkt0.len()
        || rx_len1 != pkt1.len()
        || !ring_matches_bytes(ch1_arena, RX_SLOT0_OFF, pkt0)
        || !ring_matches_bytes(ch1_arena, RX_SLOT1_OFF, pkt1)
    {
        write_all(2, b"skywalkctl: ch1 zero-copy RX payload mismatch\n");
        return 11;
    }

    // 2. Register `NEXUS_TYPE_NET_IF` (`en1` bridge), transmit 42B Ethernet ARP (`10.0.4.15 -> 10.0.4.2`)
    let en1_reg = build_nxprov_reg(b"com.rxnu.skywalk.en1", NEXUS_TYPE_NET_IF);
    let mut en1_prov_uuid = [0u8; 16];
    let mut en1_nx_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NEXUS_REGISTER,
        ctl_fd,
        en1_reg.as_ptr() as u64,
        en1_reg.len() as u64,
        en1_prov_uuid.as_mut_ptr() as u64,
        16,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_NEXUS_CREATE,
            ctl_fd,
            en1_prov_uuid.as_ptr() as u64,
            16,
            en1_nx_uuid.as_mut_ptr() as u64,
            16,
            0,
        )
        .is_err()
    {
        write_all(2, b"skywalkctl: en1 nexus setup failed\n");
        return 12;
    }

    let bridge_on: u32 = 1;
    let mut bridge_got: u32 = 0;
    let mut bridge_len: u32 = 4;
    if bsd_syscall6(
        SYS_NEXUS_SET_OPT,
        ctl_fd,
        NXOPT_ENABLE_EN1_BRIDGE,
        (&bridge_on as *const u32) as u64,
        4,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_NEXUS_GET_OPT,
            ctl_fd,
            NXOPT_ENABLE_EN1_BRIDGE,
            (&mut bridge_got as *mut u32) as u64,
            (&mut bridge_len as *mut u32) as u64,
            0,
            0,
        )
        .is_err()
        || bridge_got != 1
    {
        write_all(2, b"skywalkctl: en1 nexus opt failed\n");
        return 13;
    }

    let mut en1_ch_init = build_ch_init(&en1_nx_uuid, 0);
    let Ok((en1_ch_fd, _)) = bsd_syscall6(
        SYS_CHANNEL_OPEN,
        en1_ch_init.as_mut_ptr() as u64,
        en1_ch_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: en1 __channel_open failed\n");
        return 14;
    };

    let mut en1_cinfo = [0u8; 80];
    if bsd_syscall6(
        SYS_CHANNEL_GET_INFO,
        en1_ch_fd,
        en1_cinfo.as_mut_ptr() as u64,
        80,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 15;
    }
    let en1_arena = read_cinfo_u64(&en1_cinfo, 40);
    if en1_arena == 0 {
        return 15;
    }

    let arp_req = build_arp_request_en1();
    ring_write_bytes(en1_arena, TX_SLOT0_OFF, &arp_req);
    ring_write_u16(en1_arena, TX_SLOT_META_OFF, arp_req.len() as u16);
    fence(Ordering::Release);
    ring_write_u32(en1_arena, TX_RING_TAIL_OFF, 1);
    fence(Ordering::SeqCst);

    if bsd_syscall6(SYS_CHANNEL_SYNC, en1_ch_fd, CHANNEL_SYNC_TX, 0, 0, 0, 0).is_err()
        || bsd_syscall6(SYS_CHANNEL_SYNC, en1_ch_fd, CHANNEL_SYNC_RX, 0, 0, 0, 0).is_err()
    {
        write_all(2, b"skywalkctl: en1 __channel_sync failed\n");
        return 16;
    }

    if bsd_syscall6(
        SYS_CHANNEL_GET_INFO,
        en1_ch_fd,
        en1_cinfo.as_mut_ptr() as u64,
        80,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 17;
    }
    let en1_bridged = read_cinfo_u64(&en1_cinfo, 72);
    if en1_bridged < 1 {
        write_all(2, b"skywalkctl: en1_bridged_pkts < 1\n");
        return 18;
    }

    // 3. Clean up FDs, nexuses, and providers
    let _ = bsd_syscall6(SYS_CLOSE, ch0_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, ch1_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, en1_ch_fd, 0, 0, 0, 0, 0);

    if bsd_syscall6(
        SYS_NEXUS_DESTROY,
        ctl_fd,
        upipe_nx_uuid.as_ptr() as u64,
        16,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_NEXUS_DESTROY,
            ctl_fd,
            en1_nx_uuid.as_ptr() as u64,
            16,
            0,
            0,
            0,
        )
        .is_err()
        || bsd_syscall6(
            SYS_NEXUS_DEREGISTER,
            ctl_fd,
            upipe_prov_uuid.as_ptr() as u64,
            16,
            0,
            0,
            0,
        )
        .is_err()
        || bsd_syscall6(
            SYS_NEXUS_DEREGISTER,
            ctl_fd,
            en1_prov_uuid.as_ptr() as u64,
            16,
            0,
            0,
            0,
        )
        .is_err()
    {
        write_all(2, b"skywalkctl: nexus cleanup failed\n");
        return 19;
    }
    let _ = bsd_syscall6(SYS_CLOSE, ctl_fd, 0, 0, 0, 0, 0);

    // Read `sysctl [1, 153]` (`kern.skywalk_summary`)
    let mib: [i32; 2] = [1, 153];
    let mut sbuf = [0u8; 384];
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
        write_all(2, b"skywalkctl: sysctl [1, 153] failed\n");
        return 20;
    }

    let mut clean_len = slen.min(sbuf.len());
    while clean_len > 0 && (sbuf[clean_len - 1] == 0 || sbuf[clean_len - 1] == b'\n') {
        clean_len -= 1;
    }

    let mut out = [0u8; 512];
    let mut p = 0usize;
    append_bytes(&mut out, &mut p, b"skywalkctl: upipe_zerocopy=OK(2) ");
    append_bytes(&mut out, &mut p, &sbuf[..clean_len]);
    append_bytes(&mut out, &mut p, b" status=OK\n");
    write_all(1, &out[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
