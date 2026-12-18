//! Low-level Darwin `x86_64` BSD syscall wrappers, Skywalk `#503..#514` constants,
//! zero-copy shared ring volatile accessors, and Ethernet ARP builders for `bin-skywalkctl`.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

pub(crate) const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const SYS_NEXUS_OPEN: u32 = 503;
pub(crate) const SYS_NEXUS_REGISTER: u32 = 504;
pub(crate) const SYS_NEXUS_DEREGISTER: u32 = 505;
pub(crate) const SYS_NEXUS_CREATE: u32 = 506;
pub(crate) const SYS_NEXUS_DESTROY: u32 = 507;
pub(crate) const SYS_NEXUS_GET_OPT: u32 = 508;
pub(crate) const SYS_NEXUS_SET_OPT: u32 = 509;
pub(crate) const SYS_CHANNEL_OPEN: u32 = 510;
pub(crate) const SYS_CHANNEL_GET_INFO: u32 = 511;
pub(crate) const SYS_CHANNEL_SYNC: u32 = 512;
pub(crate) const SYS_CHANNEL_GET_OPT: u32 = 513;
pub(crate) const SYS_CHANNEL_SET_OPT: u32 = 514;

pub(crate) const NEXUS_TYPE_USER_PIPE: u32 = 0;
pub(crate) const NEXUS_TYPE_NET_IF: u32 = 2;

pub(crate) const CHANNEL_SYNC_TX: u64 = 0;
pub(crate) const CHANNEL_SYNC_RX: u64 = 1;

pub(crate) const CHOPT_TX_LOWAT_THRESH: u64 = 1;
pub(crate) const NXOPT_ENABLE_EN1_BRIDGE: u64 = 100;

pub(crate) const SKYWALK_ARENA_BYTES: u64 = 16_384;
pub(crate) const TX_RING_TAIL_OFF: usize = 0x0004;
pub(crate) const RX_RING_TAIL_OFF: usize = 0x0044;
pub(crate) const TX_SLOT_META_OFF: usize = 0x0080;
pub(crate) const RX_SLOT_META_OFF: usize = 0x0090;
pub(crate) const TX_SLOT0_OFF: usize = 0x1000;
pub(crate) const TX_SLOT1_OFF: usize = 0x1200;
pub(crate) const RX_SLOT0_OFF: usize = 0x2000;
pub(crate) const RX_SLOT1_OFF: usize = 0x2200;

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn build_nxprov_reg(name: &[u8], nx_type: u32) -> [u8; 96] {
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

pub(crate) fn build_ch_init(nx_uuid: &[u8; 16], port: u32) -> [u8; 64] {
    let mut ci = [0u8; 64];
    ci[0..4].copy_from_slice(&1u32.to_le_bytes());
    ci[8..24].copy_from_slice(nx_uuid);
    ci[24..28].copy_from_slice(&port.to_le_bytes());
    ci
}

pub(crate) fn build_arp_request_en1() -> [u8; 42] {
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
pub(crate) unsafe fn ring_write_bytes(base_va: u64, off: usize, src: &[u8]) {
    let dst = (base_va as usize + off) as *mut u8;
    for (i, &b) in src.iter().enumerate() {
        write_volatile(dst.add(i), b);
    }
}

#[inline(always)]
pub(crate) unsafe fn ring_matches_bytes(base_va: u64, off: usize, expected: &[u8]) -> bool {
    let src = (base_va as usize + off) as *const u8;
    for (i, &exp) in expected.iter().enumerate() {
        if read_volatile(src.add(i)) != exp {
            return false;
        }
    }
    true
}

#[inline(always)]
pub(crate) unsafe fn ring_write_u16(base_va: u64, off: usize, val: u16) {
    let p = (base_va as usize + off) as *mut u16;
    write_volatile(p, val.to_le());
}

#[inline(always)]
pub(crate) unsafe fn ring_read_u16(base_va: u64, off: usize) -> u16 {
    let p = (base_va as usize + off) as *const u16;
    u16::from_le(read_volatile(p))
}

#[inline(always)]
pub(crate) unsafe fn ring_write_u32(base_va: u64, off: usize, val: u32) {
    let p = (base_va as usize + off) as *mut u32;
    write_volatile(p, val.to_le());
}

#[inline(always)]
pub(crate) unsafe fn ring_read_u32(base_va: u64, off: usize) -> u32 {
    let p = (base_va as usize + off) as *const u32;
    u32::from_le(read_volatile(p))
}

pub(crate) fn read_cinfo_u64(cinfo: &[u8; 80], off: usize) -> u64 {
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
