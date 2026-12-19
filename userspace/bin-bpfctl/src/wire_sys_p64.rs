//! Wire descriptors, synthetic Ethernet frames, `SYSCALL` helpers, and panic handler for `bpfctl`.

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
pub(super) const SYS_READ: u32 = 3;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const BIOCSETF_CMD: u64 = 0x8010_4267;
pub(super) const BIOCGDLT_CMD: u64 = 0x4004_426A;
pub(super) const BIOCSETIF_CMD: u64 = 0x8020_426C;
pub(super) const BIOCGSTATS_CMD: u64 = 0x4008_426F;
pub(super) const BIOCIMMEDIATE_CMD: u64 = 0x8004_4270;

pub(super) const DLT_EN10MB: u32 = 1;

pub(super) const BPF_LD_H_ABS: u16 = 0x28;
pub(super) const BPF_JMP_JEQ_K: u16 = 0x15;
pub(super) const BPF_RET_K: u16 = 0x06;

pub(super) const BPF_HDR_WIRE_LEN: usize = 20;
pub(super) const BPF_IFREQ_WIRE_LEN: usize = 32;
pub(super) const ETH_IPV4_FRAME_LEN: usize = 34;
pub(super) const ETH_ARP_FRAME_LEN: usize = 42;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const KERN_BPF_CAPTURE_SUMMARY_OID: i32 = 208;

pub(super) const DEV_BPF0_CSTR: &[u8] = b"/dev/bpf0\0";
pub(super) const IFNAME_EN0_CSTR: &[u8] = b"en0\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BpfInsnWire {
    pub(super) code: u16,
    pub(super) jt: u8,
    pub(super) jf: u8,
    pub(super) k: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BpfProgramWire {
    pub(super) bf_len: u32,
    pub(super) pad: u32,
    pub(super) bf_insns_va: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BpfStatWire {
    pub(super) bs_recv: u32,
    pub(super) bs_drop: u32,
}

#[inline(always)]
pub(super) unsafe fn bsd_syscall6(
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
        tmp[..n].reverse();
    }
    append_bytes(buf, pos, &tmp[..n]);
}

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0usize;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

pub(super) fn build_eth_ipv4_34b_frame() -> [u8; ETH_IPV4_FRAME_LEN] {
    let mut frame = [0u8; ETH_IPV4_FRAME_LEN];
    // 14-byte Ethernet II header (`dst`, `src`, `EtherType = 0x0800` IPv4 at `[12..14]`)
    frame[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x24, 0x02, 0x01]);
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    // 20-byte RFC 791 IPv4 header (`10.24.2.1 -> 10.24.2.2`, `tot_len = 20`, `TTL = 64`, `proto = 1`)
    let mut ipv4 = [
        0x45, 0x00, 0x00, 0x14, 0x24, 0x20, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 24, 2, 1, 10,
        24, 2, 2,
    ];
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i < 20 {
        sum += u16::from_be_bytes([ipv4[i], ipv4[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    ipv4[10..12].copy_from_slice(&csum.to_be_bytes());
    frame[14..34].copy_from_slice(&ipv4);
    frame
}

pub(super) fn build_eth_arp_42b_frame() -> [u8; ETH_ARP_FRAME_LEN] {
    let mut frame = [0u8; ETH_ARP_FRAME_LEN];
    // 14-byte Ethernet II broadcast header with `EtherType = 0x0806` (ARP) at `[12..14]`
    frame[0..6].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x24, 0x02, 0x01]);
    frame[12..14].copy_from_slice(&[0x08, 0x06]);
    // 28-byte Ethernet/IPv4 ARP request payload
    frame[14..22].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01]);
    frame[22..28].copy_from_slice(&[0x52, 0x54, 0x00, 0x24, 0x02, 0x01]);
    frame[28..32].copy_from_slice(&[10, 24, 2, 1]);
    frame[38..42].copy_from_slice(&[10, 24, 2, 2]);
    frame
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
