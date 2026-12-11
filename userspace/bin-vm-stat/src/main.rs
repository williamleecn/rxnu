#![no_std]
#![no_main]

//! `/usr/bin/vm_stat` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O client
//! querying live `MIG 202` (`host_page_size`) & `MIG 219` (`host_statistics64(HOST_VM_INFO64)`)
//! over Ring-3 Mach traps (`#27`, `#29`, `#31`) and formatting exact Apple `vm_stat(1)` output.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_SEMWAIT_SIGNAL: u32 = 334;

const MACH_TRAP_REPLY_PORT: u64 = 0x0100_001B;
const MACH_TRAP_HOST_SELF: u64 = 0x0100_001D;
const MACH_TRAP_MACH_MSG: u64 = 0x0100_001F;

const MIG_HOST_PAGE_SIZE: u32 = 202;
const MIG_HOST_STATISTICS64: u32 = 219;
const HOST_VM_INFO64: u32 = 4;
const HOST_VM_INFO64_COUNT: u32 = 40;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vm_stat_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn mach_trap0(trap_rax: u64) -> u64 {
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
unsafe fn mach_msg_rpc(buf: *mut u8, send_sz: u32, rcv_cap: u32, reply_port: u32) -> i32 {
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
unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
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
unsafe fn sleep_seconds(sec: u64) {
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

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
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

struct OutBuf {
    data: [u8; 2048],
    len: usize,
}

impl OutBuf {
    const fn new() -> Self {
        Self {
            data: [0u8; 2048],
            len: 0,
        }
    }

    fn push_bytes(&mut self, s: &[u8]) {
        let rem = self.data.len().saturating_sub(self.len);
        let take = s.len().min(rem);
        self.data[self.len..self.len + take].copy_from_slice(&s[..take]);
        self.len += take;
    }

    fn push_u64(&mut self, mut v: u64) {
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

    fn push_pstat_row(&mut self, label: &[u8], val: u64) {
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

unsafe fn query_host_page_size(host_port: u32, reply_port: u32) -> Result<u64, i32> {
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

unsafe fn query_host_vm_info64(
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

unsafe fn parse_u64_cstr(mut p: *const u8) -> Option<u64> {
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

#[no_mangle]
pub unsafe extern "C" fn vm_stat_entry(argc: usize, argv: *const *const u8) -> i32 {
    let mut count: u64 = 1;
    let mut interval: u64 = 0;
    let mut has_count_flag = false;

    let mut idx = 1usize;
    while idx < argc {
        let arg = *argv.add(idx);
        if cstr_eq(arg, b"-c") {
            if idx + 1 >= argc {
                bsd_write(2, b"usage: vm_stat [[-c count] interval]\n");
                return 1;
            }
            let Some(c) = parse_u64_cstr(*argv.add(idx + 1)) else {
                bsd_write(2, b"vm_stat: invalid count\n");
                return 1;
            };
            count = c.max(1);
            has_count_flag = true;
            idx += 2;
        } else if let Some(iv) = parse_u64_cstr(arg) {
            interval = iv;
            if !has_count_flag && interval > 0 {
                count = u64::MAX;
            }
            idx += 1;
        } else {
            bsd_write(2, b"usage: vm_stat [[-c count] interval]\n");
            return 1;
        }
    }

    let host_port = mach_trap0(MACH_TRAP_HOST_SELF) as u32;
    let reply_port = mach_trap0(MACH_TRAP_REPLY_PORT) as u32;
    if host_port == 0 || reply_port == 0 {
        bsd_write(2, b"vm_stat: failed to acquire Mach host/reply ports\n");
        return 1;
    }

    let page_size = match query_host_page_size(host_port, reply_port) {
        Ok(ps) => ps,
        Err(_) => {
            bsd_write(2, b"vm_stat: host_page_size failed\n");
            return 1;
        }
    };

    if interval == 0 {
        let mut vm64 = [0u8; 160];
        if query_host_vm_info64(host_port, reply_port, &mut vm64).is_err() {
            bsd_write(2, b"vm_stat: host_statistics64(HOST_VM_INFO64) failed\n");
            return 1;
        }
        let free_raw = read_u32_le(&vm64, 0) as u64;
        let active = read_u32_le(&vm64, 4) as u64;
        let inactive = read_u32_le(&vm64, 8) as u64;
        let wired = read_u32_le(&vm64, 12) as u64;
        let zero_fill = read_u64_le(&vm64, 16);
        let reactivations = read_u64_le(&vm64, 24);
        let pageins = read_u64_le(&vm64, 32);
        let pageouts = read_u64_le(&vm64, 40);
        let faults = read_u64_le(&vm64, 48);
        let cow_faults = read_u64_le(&vm64, 56);
        let lookups = read_u64_le(&vm64, 64);
        let hits = read_u64_le(&vm64, 72);
        let purges = read_u64_le(&vm64, 80);
        let purgeable = read_u32_le(&vm64, 88) as u64;
        let speculative = read_u32_le(&vm64, 92) as u64;
        let decompressions = read_u64_le(&vm64, 96);
        let compressions = read_u64_le(&vm64, 104);
        let swapins = read_u64_le(&vm64, 112);
        let swapouts = read_u64_le(&vm64, 120);
        let compressor_pages = read_u32_le(&vm64, 128) as u64;
        let throttled = read_u32_le(&vm64, 132) as u64;
        let external = read_u32_le(&vm64, 136) as u64;
        let internal = read_u32_le(&vm64, 140) as u64;
        let uncompressed_in_comp = read_u64_le(&vm64, 144);
        let free_net = free_raw.saturating_sub(speculative);

        let mut out = OutBuf::new();
        out.push_bytes(b"Mach Virtual Memory Statistics: (page size of ");
        out.push_u64(page_size);
        out.push_bytes(b" bytes)\n");
        out.push_pstat_row(b"Pages free:", free_net);
        out.push_pstat_row(b"Pages active:", active);
        out.push_pstat_row(b"Pages inactive:", inactive);
        out.push_pstat_row(b"Pages speculative:", speculative);
        out.push_pstat_row(b"Pages throttled:", throttled);
        out.push_pstat_row(b"Pages wired down:", wired);
        out.push_pstat_row(b"Pages purgeable:", purgeable);
        out.push_pstat_row(b"\"Translation faults\":", faults);
        out.push_pstat_row(b"Pages copy-on-write:", cow_faults);
        out.push_pstat_row(b"Pages zero filled:", zero_fill);
        out.push_pstat_row(b"Pages reactivated:", reactivations);
        out.push_pstat_row(b"Pages purged:", purges);
        out.push_pstat_row(b"File-backed pages:", external);
        out.push_pstat_row(b"Anonymous pages:", internal);
        out.push_pstat_row(b"Pages stored in compressor:", uncompressed_in_comp);
        out.push_pstat_row(b"Pages occupied by compressor:", compressor_pages);
        out.push_pstat_row(b"Decompressions:", decompressions);
        out.push_pstat_row(b"Compressions:", compressions);
        out.push_pstat_row(b"Pageins:", pageins);
        out.push_pstat_row(b"Pageouts:", pageouts);
        out.push_pstat_row(b"Swapins:", swapins);
        out.push_pstat_row(b"Swapouts:", swapouts);
        let _ = (lookups, hits);
        bsd_write(1, &out.data[..out.len]);
        return 0;
    }

    let mut iter = 0u64;
    while iter < count {
        let mut vm64 = [0u8; 160];
        if query_host_vm_info64(host_port, reply_port, &mut vm64).is_err() {
            return 1;
        }
        if iter == 0 {
            let mut hdr = OutBuf::new();
            hdr.push_bytes(b"Mach Virtual Memory Statistics: (page size of ");
            hdr.push_u64(page_size);
            hdr.push_bytes(b" bytes)\n");
            hdr.push_bytes(b"    free   active   specul inactive throttle    wired  prgable   faults     copy    0fill reactive   pageins  pageout\n");
            bsd_write(1, &hdr.data[..hdr.len]);
        }
        let mut row = OutBuf::new();
        for &val in &[
            (read_u32_le(&vm64, 0) as u64).saturating_sub(read_u32_le(&vm64, 92) as u64),
            read_u32_le(&vm64, 4) as u64,
            read_u32_le(&vm64, 92) as u64,
            read_u32_le(&vm64, 8) as u64,
            read_u32_le(&vm64, 132) as u64,
            read_u32_le(&vm64, 12) as u64,
            read_u32_le(&vm64, 88) as u64,
            read_u64_le(&vm64, 48),
            read_u64_le(&vm64, 56),
            read_u64_le(&vm64, 16),
            read_u64_le(&vm64, 24),
            read_u64_le(&vm64, 32),
            read_u64_le(&vm64, 40),
        ] {
            row.push_bytes(b" ");
            row.push_u64(val);
        }
        row.push_bytes(b"\n");
        bsd_write(1, &row.data[..row.len]);
        iter += 1;
        if iter < count {
            sleep_seconds(interval);
        }
    }
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        asm!(
            "mov edi, 2",
            "mov eax, 0x02000001",
            "syscall",
            "ud2",
            options(noreturn)
        );
    }
}
