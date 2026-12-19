#![no_std]
#![no_main]

//! `/usr/bin/shmregionctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! verifying Stage M60 (`v11.0.0` GA):
//! 1. Darwin System V Shared Memory (`#262 shmat`, `#263 shmctl`, `#264 shmdt`, `#265 shmget`) with
//!    76-byte `#pragma pack(4)` `struct shmid_ds`, cross-`CR3` physical page sharing across `fork()`,
//!    `shm_nattch` inheritance/detach, and deferred `IPC_RMID` reclamation.
//! 2. Darwin `dyld` Shared Region Multi-Mapping Slide v2 + Slide v3 Engine (`#294 shared_region_check_np`
//!    & `#536 shared_region_map_and_slide_2_np`) with `dyld_v1  x86_64h` header validation, `VM_PROT_ZF`,
//!    `VM_PROT_COW`, and live Ring 3 execution of slid `__TEXT` code dereferencing Slide v2 & Slide v3 pointers.

mod helpers;

use core::arch::global_asm;
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call shmregionctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

static mut CACHE_FILE_IMAGE: [u8; 12288] = [0u8; 12288];

unsafe fn verify_shared_region_v2_v3() -> Result<(u64, u64), i32> {
    let mut probe_base: u64 = 0;
    match bsd_syscall6(
        SYS_SHARED_REGION_CHECK_NP,
        (&mut probe_base as *mut u64) as u64,
        0,
        0,
        0,
        0,
        0,
    ) {
        Err(e) if e == EINVAL => {}
        _ => return Err(30),
    }

    let img_ptr = core::ptr::addr_of_mut!(CACHE_FILE_IMAGE) as *mut u8;
    let img = core::slice::from_raw_parts_mut(img_ptr, 12288);
    img.fill(0);

    // Page 0 (0x0000..0x1000): dyld_cache_header ("dyld_v1  x86_64h") + Ring 3 PIC x86_64 function at +0x200
    img[0..16].copy_from_slice(b"dyld_v1  x86_64h");
    img[16..20].copy_from_slice(&96u32.to_le_bytes()); // mappingOffset
    img[20..24].copy_from_slice(&4u32.to_le_bytes()); // mappingCount
    for i in 0..16 {
        img[80 + i] = (0xA0 + i) as u8; // UUID
    }

    // Ring 3 function at __TEXT + 0x200:
    //   mov rax, [rip + 0xdf9]   -> loads Slide v2 ptr at __DATA + 0x000
    //   mov rax, [rax]           -> derefs __DATA + 0x100 (0x1000_0000_0000_0005)
    //   mov rcx, [rip + 0x1def]  -> loads Slide v3 ptr at __DATA_CONST + 0x000
    //   add rax, [rcx]           -> derefs __DATA_CONST + 0x100 (0x2000_0000_0000_000A)
    //   add rax, rdi             -> adds arg0
    //   ret
    let code: [u8; 24] = [
        0x48, 0x8B, 0x05, 0xF9, 0x0D, 0x00, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x0D, 0xEF, 0x1D,
        0x00, 0x00, 0x48, 0x03, 0x01, 0x48, 0x01, 0xF8, 0xC3,
    ];
    img[0x200..0x200 + code.len()].copy_from_slice(&code);

    // Page 1 (0x1000..0x2000): __DATA (Slide v2 chain: offset 0x000 -> delta 2*4=8 -> offset 0x008 -> delta 0)
    let v2_ptr0: u64 = (2u64 << 48) | (SHARED_REGION_BASE_X86_64 + 0x1100);
    let v2_ptr1: u64 = SHARED_REGION_BASE_X86_64 + 0x0200;
    img[0x1000..0x1008].copy_from_slice(&v2_ptr0.to_le_bytes());
    img[0x1008..0x1010].copy_from_slice(&v2_ptr1.to_le_bytes());
    img[0x1100..0x1108].copy_from_slice(&0x1000_0000_0000_0005u64.to_le_bytes());

    // Page 2 (0x2000..0x3000): __DATA_CONST (Slide v3 chain: offset 0x000 [auth] -> delta 1*8=8 -> offset 0x008 [51b])
    let v3_ptr0: u64 = (1u64 << 63) | (1u64 << 51) | 0x0000_2100;
    let v3_ptr1: u64 = 0x0000_0200;
    img[0x2000..0x2008].copy_from_slice(&v3_ptr0.to_le_bytes());
    img[0x2008..0x2010].copy_from_slice(&v3_ptr1.to_le_bytes());
    img[0x2100..0x2108].copy_from_slice(&0x2000_0000_0000_000Au64.to_le_bytes());

    let cache_path = b"/tmp/m60_dyld_cache_x86_64h\0";
    let (wfd, _) = bsd_syscall6(
        SYS_OPEN,
        cache_path.as_ptr() as u64,
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
        0,
        0,
        0,
    )
    .map_err(|_| 31)?;
    let (written, _) = bsd_syscall6(SYS_WRITE, wfd, img.as_ptr() as u64, img.len() as u64, 0, 0, 0)
        .map_err(|_| 32)?;
    let _ = bsd_syscall6(SYS_CLOSE, wfd, 0, 0, 0, 0, 0);
    if written != img.len() as u64 {
        return Err(33);
    }

    let (rfd, _) = bsd_syscall6(SYS_OPEN, cache_path.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0)
        .map_err(|_| 34)?;

    // Build Slide Info v2 (42 bytes: 40-byte header + 1 u16 page_starts[0] = 0)
    let mut slide_v2 = [0u8; 42];
    slide_v2[0..4].copy_from_slice(&2u32.to_le_bytes()); // version = 2
    slide_v2[4..8].copy_from_slice(&4096u32.to_le_bytes()); // page_size = 4096
    slide_v2[8..12].copy_from_slice(&40u32.to_le_bytes()); // page_starts_offset = 40
    slide_v2[12..16].copy_from_slice(&1u32.to_le_bytes()); // page_starts_count = 1
    slide_v2[24..32].copy_from_slice(&0x00FF_0000_0000_0000u64.to_le_bytes()); // delta_mask

    // Build Slide Info v3 (26 bytes: 24-byte header + 1 u16 page_starts[0] = 0)
    let mut slide_v3 = [0u8; 26];
    slide_v3[0..4].copy_from_slice(&3u32.to_le_bytes()); // version = 3
    slide_v3[4..8].copy_from_slice(&4096u32.to_le_bytes()); // page_size = 4096
    slide_v3[8..12].copy_from_slice(&1u32.to_le_bytes()); // page_starts_count = 1
    slide_v3[16..24].copy_from_slice(&SHARED_REGION_BASE_X86_64.to_le_bytes()); // value_add

    let sf = SharedFileNpWire {
        sf_fd: rfd as i32,
        sf_mappings_count: 4,
        sf_slide: TEST_SLIDE,
    };
    let mappings = [
        SharedFileMappingSlideNpWire {
            sms_address: SHARED_REGION_BASE_X86_64,
            sms_size: 4096,
            sms_file_offset: 0,
            sms_slide_size: 0,
            sms_slide_start: 0,
            sms_max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
            sms_init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
        },
        SharedFileMappingSlideNpWire {
            sms_address: SHARED_REGION_BASE_X86_64 + 0x1000,
            sms_size: 4096,
            sms_file_offset: 0x1000,
            sms_slide_size: slide_v2.len() as u64,
            sms_slide_start: slide_v2.as_ptr() as u64,
            sms_max_prot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COW | VM_PROT_SLIDE,
            sms_init_prot: VM_PROT_READ | VM_PROT_WRITE,
        },
        SharedFileMappingSlideNpWire {
            sms_address: SHARED_REGION_BASE_X86_64 + 0x2000,
            sms_size: 4096,
            sms_file_offset: 0x2000,
            sms_slide_size: slide_v3.len() as u64,
            sms_slide_start: slide_v3.as_ptr() as u64,
            sms_max_prot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COW | VM_PROT_SLIDE | VM_PROT_NOAUTH,
            sms_init_prot: VM_PROT_READ,
        },
        SharedFileMappingSlideNpWire {
            sms_address: SHARED_REGION_BASE_X86_64 + 0x3000,
            sms_size: 4096,
            sms_file_offset: 0,
            sms_slide_size: 0,
            sms_slide_start: 0,
            sms_max_prot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COW | VM_PROT_ZF,
            sms_init_prot: VM_PROT_READ | VM_PROT_WRITE,
        },
    ];

    bsd_syscall6(
        SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP,
        1,
        (&sf as *const SharedFileNpWire) as u64,
        4,
        mappings.as_ptr() as u64,
        0,
        0,
    )
    .map_err(|_| 35)?;
    let _ = bsd_syscall6(SYS_CLOSE, rfd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_UNLINK, cache_path.as_ptr() as u64, 0, 0, 0, 0, 0);

    let mut sr_base: u64 = 0;
    bsd_syscall6(
        SYS_SHARED_REGION_CHECK_NP,
        (&mut sr_base as *mut u64) as u64,
        0,
        0,
        0,
        0,
        0,
    )
    .map_err(|_| 36)?;
    let expected_base = SHARED_REGION_BASE_X86_64 + (TEST_SLIDE as u64);
    if sr_base != expected_base {
        return Err(37);
    }

    // Verify second pointer in both Slide v2 and Slide v3 chains + VM_PROT_ZF zero-fill segment
    let slid_v2_fn_ptr = read_volatile((expected_base + 0x1008) as *const u64);
    let slid_v3_fn_ptr = read_volatile((expected_base + 0x2008) as *const u64);
    let zf_qword = read_volatile((expected_base + 0x3000) as *const u64);
    if slid_v2_fn_ptr != expected_base + 0x200
        || slid_v3_fn_ptr != expected_base + 0x200
        || zf_qword != 0
    {
        return Err(38);
    }

    // Call the live slid Ring 3 function inside Shared Region __TEXT!
    let sr_fn: extern "C" fn(u64) -> u64 = core::mem::transmute(slid_v2_fn_ptr as usize);
    let exec_res = sr_fn(0x30);
    if exec_res != 0x3000_0000_0000_003F {
        return Err(39);
    }

    // Verify fork() child inherits shared_region_check_np, executes __TEXT, and isolates VM_PROT_COW writes!
    let (f_rax, f_rdx) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0).map_err(|_| 40)?;
    if f_rdx == 1 {
        let mut child_sr: u64 = 0;
        if bsd_syscall6(
            SYS_SHARED_REGION_CHECK_NP,
            (&mut child_sr as *mut u64) as u64,
            0,
            0,
            0,
            0,
            0,
        )
        .is_err()
            || child_sr != expected_base
        {
            bsd_exit(41);
        }
        write_volatile(
            (expected_base + 0x1100) as *mut u64,
            0x4000_0000_0000_0005u64,
        );
        if sr_fn(0x01) != 0x6000_0000_0000_0010 {
            bsd_exit(42);
        }
        bsd_exit(0);
    }
    let mut cstatus: i32 = -1;
    bsd_syscall6(
        SYS_WAIT4,
        f_rax,
        (&mut cstatus as *mut i32) as u64,
        0,
        0,
        0,
        0,
    )
    .map_err(|_| 43)?;
    if cstatus != 0 {
        bsd_write(2, b"shmregionctl: fork child wstatus=");
        write_u64_hex(2, cstatus as u32 as u64);
        bsd_write(2, b"\n");
        return Err(44);
    }
    let parent_after = sr_fn(0x30);
    if parent_after != 0x3000_0000_0000_003F {
        bsd_write(2, b"shmregionctl: parent_after=");
        write_u64_hex(2, parent_after);
        bsd_write(2, b"\n");
        return Err(45);
    }

    Ok((sr_base, exec_res))
}

#[no_mangle]
pub extern "C" fn shmregionctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    unsafe {
        let (shmid, fork_nattch) = match verify_sysv_shm() {
            Ok(v) => v,
            Err(code) => {
                bsd_write(2, b"shmregionctl: sysv_shm failed code=");
                write_u64_dec(2, code as u64);
                bsd_write(2, b"\n");
                return code;
            }
        };
        let (sr_base, exec_res) = match verify_shared_region_v2_v3() {
            Ok(v) => v,
            Err(code) => {
                bsd_write(2, b"shmregionctl: shared_region failed code=");
                write_u64_dec(2, code as u64);
                bsd_write(2, b"\n");
                return code;
            }
        };

        bsd_write(1, b"shmregionctl: shmid=");
        write_u64_dec(1, shmid);
        bsd_write(1, b" nattch_fork=");
        write_u64_dec(1, fork_nattch as u64);
        bsd_write(1, b" shm_sync=OK rmid_reclaim=OK sr_base=");
        write_u64_hex(1, sr_base);
        bsd_write(1, b" slide=");
        write_u64_hex(1, TEST_SLIDE as u64);
        bsd_write(1, b" v2_v3_exec=");
        write_u64_hex(1, exec_res);
        bsd_write(1, b" fork_cow_sr=OK status=OK\n");
        0
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { bsd_exit(99) }
}
