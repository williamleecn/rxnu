#![no_std]
#![no_main]

//! `/usr/bin/vm_stat` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O client
//! querying live `MIG 202` (`host_page_size`) & `MIG 219` (`host_statistics64(HOST_VM_INFO64)`)
//! over Ring-3 Mach traps (`#27`, `#29`, `#31`) and formatting exact Apple `vm_stat(1)` output.

mod p65_ext;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use p65_ext::*;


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
