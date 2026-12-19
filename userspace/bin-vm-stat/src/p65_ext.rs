//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::asm;

pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_SEMWAIT_SIGNAL: u32 = 334;

pub(super) const MACH_TRAP_REPLY_PORT: u64 = 0x0100_001B;
pub(super) const MACH_TRAP_HOST_SELF: u64 = 0x0100_001D;
pub(super) const MACH_TRAP_MACH_MSG: u64 = 0x0100_001F;

pub(super) const MIG_HOST_PAGE_SIZE: u32 = 202;
pub(super) const MIG_HOST_STATISTICS64: u32 = 219;
pub(super) const HOST_VM_INFO64: u32 = 4;
pub(super) const HOST_VM_INFO64_COUNT: u32 = 40;

#[inline(always)]
pub(super) unsafe fn mach_trap0(trap_rax: u64) -> u64 {
    let mut rax = trap_rax;
    asm!(
        "syscall",
        inout("rax") rax,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax
}

#[inline(always)]
pub(super) unsafe fn mach_msg_rpc(buf: *mut u8, send_sz: u32, rcv_cap: u32, reply_port: u32) -> i32 {
    let mut rax: u64 = MACH_TRAP_MACH_MSG;
    let r9_zero: u64 = 0;
    // 7th argument (`notify = MACH_PORT_NULL`) sits at `[rsp + 8]` per Darwin x86_64 Mach trap ABI.
    asm!(
        "sub rsp, 16",
        "mov qword ptr [rsp + 8], 0",
        "syscall",
        "add rsp, 16",
        inout("rax") rax,
        in("rdi") buf as u64,
        in("rsi") 0x3u64, // MACH_SEND_MSG | MACH_RCV_MSG
        in("rdx") send_sz as u64,
        in("r10") rcv_cap as u64,
        in("r8") reply_port as u64,
        in("r9") r9_zero,
        out("rcx") _,
        out("r11") _,
    );
    rax as i32
}

#[inline(always)]
pub(super) unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    asm!(
        "syscall",
        inout("rax") (0x0200_0000u64 | (SYS_WRITE as u64)) => _,
        in("rdi") fd as u64,
        in("rsi") bytes.as_ptr() as u64,
        in("rdx") bytes.len() as u64,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
}

#[inline(always)]
pub(super) unsafe fn sleep_seconds(sec: u64) {
    asm!(
        "syscall",
        inout("rax") (0x0200_0000u64 | (SYS_SEMWAIT_SIGNAL as u64)) => _,
        in("rdi") 0u64,
        in("rsi") 0u64,
        in("rdx") 1u64,
        in("r10") 1u64,
        in("r8") sec,
        in("r9") 0u64,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
}

pub(super) fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub(super) fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

pub(super) struct OutBuf {
    pub(super) data: [u8; 2048],
    pub(super) len: usize,
}

impl OutBuf {
    pub(super) const fn new() -> Self {
        Self {
            data: [0u8; 2048],
            len: 0,
        }
    }

    pub(super) fn push_bytes(&mut self, s: &[u8]) {
        let rem = self.data.len().saturating_sub(self.len);
        let take = s.len().min(rem);
        self.data[self.len..self.len + take].copy_from_slice(&s[..take]);
        self.len += take;
    }

    pub(super) fn push_u64(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        if v == 0 {
            self.push_bytes(b"0");
            return;
        }
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            self.push_bytes(&tmp[n..n + 1]);
        }
    }

    pub(super) fn push_pstat_row(&mut self, label: &[u8], val: u64) {
        self.push_bytes(label);
        if label.len() < 31 {
            let pad = 31 - label.len();
            for _ in 0..pad {
                self.push_bytes(b" ");
            }
        }
        self.push_bytes(b" ");

        let mut digits = [0u8; 20];
        let mut dlen = 0usize;
        let mut v = val;
        if v == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while v > 0 {
                digits[dlen] = b'0' + (v % 10) as u8;
                v /= 10;
                dlen += 1;
            }
        }
        if dlen < 16 {
            for _ in 0..(16 - dlen) {
                self.push_bytes(b" ");
            }
        }
        while dlen > 0 {
            dlen -= 1;
            self.push_bytes(&digits[dlen..dlen + 1]);
        }
        self.push_bytes(b".\n");
    }
}

pub(super) unsafe fn query_host_page_size(host_port: u32, reply_port: u32) -> Result<u64, i32> {
    let mut msg = [0u8; 64];
    let bits: u32 = 19u32 | (21u32 << 8); // COPY_SEND | MAKE_SEND_ONCE
    msg[0..4].copy_from_slice(&bits.to_le_bytes());
    msg[4..8].copy_from_slice(&24u32.to_le_bytes());
    msg[8..12].copy_from_slice(&host_port.to_le_bytes());
    msg[12..16].copy_from_slice(&reply_port.to_le_bytes());
    msg[16..20].copy_from_slice(&0u32.to_le_bytes());
    msg[20..24].copy_from_slice(&MIG_HOST_PAGE_SIZE.to_le_bytes());

    let kr = mach_msg_rpc(msg.as_mut_ptr(), 24, msg.len() as u32, reply_port);
    if kr != 0 {
        return Err(kr);
    }
    if read_u32_le(&msg, 20) != MIG_HOST_PAGE_SIZE + 100 || read_u32_le(&msg, 32) != 0 {
        return Err(-301);
    }
    Ok(read_u32_le(&msg, 36) as u64)
}

pub(super) unsafe fn query_host_vm_info64(
    host_port: u32,
    reply_port: u32,
    out_vm64: &mut [u8; 160],
) -> Result<(), i32> {
    let mut msg = [0u8; 256];
    let bits: u32 = 19u32 | (21u32 << 8);
    msg[0..4].copy_from_slice(&bits.to_le_bytes());
    msg[4..8].copy_from_slice(&40u32.to_le_bytes());
    msg[8..12].copy_from_slice(&host_port.to_le_bytes());
    msg[12..16].copy_from_slice(&reply_port.to_le_bytes());
    msg[16..20].copy_from_slice(&0u32.to_le_bytes());
    msg[20..24].copy_from_slice(&MIG_HOST_STATISTICS64.to_le_bytes());
    msg[28] = 1; // NDR_RECORD_X86_64 int_rep = little-endian
    msg[32..36].copy_from_slice(&HOST_VM_INFO64.to_le_bytes());
    msg[36..40].copy_from_slice(&HOST_VM_INFO64_COUNT.to_le_bytes());

    let kr = mach_msg_rpc(msg.as_mut_ptr(), 40, msg.len() as u32, reply_port);
    if kr != 0 {
        return Err(kr);
    }
    if read_u32_le(&msg, 20) != MIG_HOST_STATISTICS64 + 100
        || read_u32_le(&msg, 32) != 0
        || read_u32_le(&msg, 36) < HOST_VM_INFO64_COUNT
    {
        return Err(-302);
    }
    out_vm64.copy_from_slice(&msg[40..200]);
    Ok(())
}

pub(super) unsafe fn parse_u64_cstr(mut p: *const u8) -> Option<u64> {
    if p.is_null() || *p == 0 {
        return None;
    }
    let mut val = 0u64;
    let mut any = false;
    while *p != 0 {
        let c = *p;
        if !(b'0'..=b'9').contains(&c) {
            return None;
        }
        val = val.saturating_mul(10).saturating_add((c - b'0') as u64);
        any = true;
        p = p.add(1);
    }
    if any { Some(val) } else { None }
}

pub(super) unsafe fn cstr_eq(mut p: *const u8, lit: &[u8]) -> bool {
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

