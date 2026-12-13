#![no_std]
#![no_main]

//! `/usr/bin/dyldsharedctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M138 (`v26.3.0`, Phase XXVIII) Darwin `dyld`
//! Cross-Process Image Load Notification (`MIG 3434`, `Trap #90`), Mach Named Memory Entries
//! (`IKOT_NAMED_ENTRY` `MIG 4815` `mach_make_memory_entry_64` Zero-Copy Cross-Task W^X Sharing),
//! `MIG 4813` `mach_vm_region_recurse`, and `sysctl kern.dyld_named_entry_summary` (`[1, 219]`):
//! 1. Submits `DYLDMEM_OP_REGISTER_IMAGE_INFOS` (`1`) registering a canonical `dyld_all_image_infos`
//!    descriptor (`va = 0x0000_0001_0000_4000`, `size = 256`).
//! 2. Submits `DYLDMEM_OP_CREATE_NAMED_ENTRY` (`2`) creating a 16 KiB `IKOT_NAMED_ENTRY` object
//!    with `MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE`.
//! 3. Submits `DYLDMEM_OP_MAP_AND_WX_CHECK` (`3`) verifying Framekernel W^X rejects `W|X` with
//!    `EACCES`, mapping `VM_PROT_READ | VM_PROT_WRITE`, and querying `mach_vm_region_recurse`.
//! 4. Submits `DYLDMEM_OP_RELEASE_ENTRY` (`4`) releasing the active `IKOT_NAMED_ENTRY` handle.
//! 5. Queries `sysctl [1, 219]`, verifies `entries_created >= 1 && cross_maps >= 1 &&
//!    wx_rejects >= 1 && recurse_queries >= 1`, prints
//!    `dyldsharedctl: dyld_infos=OK ikot_named_entry=OK wx_guard=EACCES <summary> status=OK\n`,
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const CTL_KERN: i32 = 1;
const KERN_DYLD_NAMED_ENTRY_SUMMARY_OID: i32 = 219;

const DYLD_NAMED_CTL_WIRE_LEN: usize = 24;
const DYLDMEM_OP_REGISTER_IMAGE_INFOS: u32 = 1;
const DYLDMEM_OP_CREATE_NAMED_ENTRY: u32 = 2;
const DYLDMEM_OP_MAP_AND_WX_CHECK: u32 = 3;
const DYLDMEM_OP_RELEASE_ENTRY: u32 = 4;

const MAP_MEM_NAMED_CREATE: i32 = 0x0200_0000;
const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;

const DEFAULT_DYLD_ALL_IMAGE_INFOS_VA: u64 = 0x0000_0001_0000_4000;
const DEFAULT_DYLD_ALL_IMAGE_INFOS_SIZE: u32 = 256;
const DEFAULT_NAMED_ENTRY_BYTES: u64 = 0x4000;

#[repr(C)]
#[derive(Copy, Clone)]
struct DyldNamedCtlWireUser {
    op: u32,
    entry_id: u32,
    prot_flags: i32,
    pad: u32,
    size_or_va: u64,
}

impl DyldNamedCtlWireUser {
    const fn new(
        op: u32,
        entry_id: u32,
        prot_flags: i32,
        pad: u32,
        size_or_va: u64,
    ) -> Self {
        Self {
            op,
            entry_id,
            prot_flags,
            pad,
            size_or_va,
        }
    }

    fn encode(&self) -> [u8; DYLD_NAMED_CTL_WIRE_LEN] {
        let mut out = [0u8; DYLD_NAMED_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.entry_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.prot_flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.size_or_va.to_le_bytes());
        out
    }
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call dyldsharedctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    nr: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (nr as u64);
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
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

unsafe fn submit_dyld_named_ctl(wire: &DyldNamedCtlWireUser) -> Result<(), u64> {
    let mib: [i32; 2] = [CTL_KERN, KERN_DYLD_NAMED_ENTRY_SUMMARY_OID];
    let raw = wire.encode();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        0,
        0,
        raw.as_ptr() as u64,
        DYLD_NAMED_CTL_WIRE_LEN as u64,
    )
    .map(|_| ())
}

unsafe fn query_dyld_named_entry_summary(buf: &mut [u8; 384]) -> Option<&[u8]> {
    let mib: [i32; 2] = [CTL_KERN, KERN_DYLD_NAMED_ENTRY_SUMMARY_OID];
    let mut len: usize = buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return None;
    }
    let mut valid_len = len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    Some(&buf[..valid_len])
}

#[no_mangle]
pub unsafe extern "C" fn dyldsharedctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let mut pre_buf = [0u8; 384];
    let next_entry_id = match query_dyld_named_entry_summary(&mut pre_buf) {
        Some(s) => (parse_kv_u64(s, b"entries_created=")
            .unwrap_or(0)
            .saturating_add(1)) as u32,
        None => 1,
    };

    // 1. Register task dyld_all_image_infos (`MIG 3434`)
    let reg_wire = DyldNamedCtlWireUser::new(
        DYLDMEM_OP_REGISTER_IMAGE_INFOS,
        0,
        0,
        DEFAULT_DYLD_ALL_IMAGE_INFOS_SIZE,
        DEFAULT_DYLD_ALL_IMAGE_INFOS_VA,
    );
    if submit_dyld_named_ctl(&reg_wire).is_err() {
        write_all(2, b"dyldsharedctl: DYLDMEM_OP_REGISTER_IMAGE_INFOS failed\n");
        return 1;
    }

    // 2. Create 16 KiB IKOT_NAMED_ENTRY shared object (`MIG 4815`)
    let create_wire = DyldNamedCtlWireUser::new(
        DYLDMEM_OP_CREATE_NAMED_ENTRY,
        0,
        MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE,
        0,
        DEFAULT_NAMED_ENTRY_BYTES,
    );
    if submit_dyld_named_ctl(&create_wire).is_err() {
        write_all(2, b"dyldsharedctl: DYLDMEM_OP_CREATE_NAMED_ENTRY failed\n");
        return 2;
    }

    // 3. Verify W^X EACCES guard, map valid R|W named entry (`MIG 4811`), & recurse query (`MIG 4813`)
    let map_check_wire = DyldNamedCtlWireUser::new(
        DYLDMEM_OP_MAP_AND_WX_CHECK,
        next_entry_id,
        VM_PROT_READ | VM_PROT_WRITE,
        1,
        0,
    );
    if submit_dyld_named_ctl(&map_check_wire).is_err() {
        write_all(2, b"dyldsharedctl: DYLDMEM_OP_MAP_AND_WX_CHECK failed\n");
        return 3;
    }

    // 4. Release active IKOT_NAMED_ENTRY handle
    let release_wire =
        DyldNamedCtlWireUser::new(DYLDMEM_OP_RELEASE_ENTRY, next_entry_id, 0, 0, 0);
    if submit_dyld_named_ctl(&release_wire).is_err() {
        write_all(2, b"dyldsharedctl: DYLDMEM_OP_RELEASE_ENTRY failed\n");
        return 4;
    }

    // 5. Query sysctl [1, 219] & verify dyld / named entry / W^X / recurse telemetry counters
    let mut sum_buf = [0u8; 384];
    let Some(summary) = query_dyld_named_entry_summary(&mut sum_buf) else {
        write_all(2, b"dyldsharedctl: sysctl [1, 219] query failed\n");
        return 5;
    };

    if parse_kv_u64(summary, b"entries_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"cross_maps=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"wx_rejects=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"recurse_queries=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"dyldsharedctl: unexpected dyld_named_entry_summary telemetry\n",
        );
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"dyldsharedctl: dyld_infos=OK ikot_named_entry=OK wx_guard=EACCES ",
    );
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
