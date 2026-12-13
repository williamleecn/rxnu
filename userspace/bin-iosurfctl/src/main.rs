#![no_std]
#![no_main]

//! `/usr/bin/iosurfctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M126 (`v24.1.0`) IOKit `IOUserClient` External Selector
//! Extensions (`MIG 2862..2875`), `IOSurfaceRootUserClient` Shared Surface Lock / Seed / Purgeable
//! Aperture Engine via `/dev/iosurface`, and `sysctl kern.iosurface_mig_summary` (`[1, 207]`):
//! 1. Opens `/dev/iosurface` (`O_RDWR = 2`) and creates a `1920x1080` `BGRA8888` (`4` B/px,
//!    `2025` 4 KiB pages) shared surface via `IOSURF_IOC_CREATE` (`0xC018_5301`).
//! 2. Write-locks (`out_seed == 1`) and write-unlocks (`out_seed == 2`) via
//!    `IOSURF_IOC_LOCK_UNLOCK` (`0xC010_5302`), verifying `IOSurfaceUnlock` mutation seed increment.
//! 3. Transitions 4-state purgeable status `NONVOLATILE (0) -> VOLATILE (1) -> NONVOLATILE (0)`
//!    via `IOSURF_IOC_SET_PURGEABLE` (`0xC00C_5303`).
//! 4. Releases the surface via `IOSURF_IOC_RELEASE` (`0x8004_5304`), closes `fd`, queries
//!    `sysctl [1, 207]`, prints:
//!    `iosurfctl: surf_1080p=OK seed_inc=1->2 purgeable=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const IOSURF_IOC_CREATE: u64 = 0xC018_5301;
const IOSURF_IOC_LOCK_UNLOCK: u64 = 0xC010_5302;
const IOSURF_IOC_SET_PURGEABLE: u64 = 0xC00C_5303;
const IOSURF_IOC_RELEASE: u64 = 0x8004_5304;

const IOSURFACE_PIXEL_BGRA8888: u32 = 0x4247_5241;
const IOSURFACE_PURGEABLE_NONVOLATILE: i32 = 0;
const IOSURFACE_PURGEABLE_VOLATILE: i32 = 1;

const SURF_WIDTH_1080P: u32 = 1920;
const SURF_HEIGHT_1080P: u32 = 1080;
const SURF_BPE_BGRA8888: u32 = 4;
const EXPECTED_1080P_ALLOC_PAGES: u32 = 2025;

const KERN_IOSURFACE_MIG_SUMMARY_OID: i32 = 207;

#[repr(C)]
#[derive(Clone, Copy)]
struct IosurfCreateWire {
    width: u32,
    height: u32,
    bytes_per_elem: u32,
    pixel_format: u32,
    out_surface_id: u32,
    out_alloc_pages: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IosurfLockWire {
    surface_id: u32,
    is_unlock: u32,
    options: u32,
    out_seed: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IosurfPurgeableWire {
    surface_id: u32,
    new_state: i32,
    out_old_state: i32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iosurfctl_entry",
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

unsafe fn query_iosurface_mig_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_IOSURFACE_MIG_SUMMARY_OID];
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
pub unsafe extern "C" fn iosurfctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/iosurface` (`O_RDWR = 2`).
    let Ok((fd, _)) = bsd_syscall6(
        SYS_OPEN,
        b"/dev/iosurface\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"iosurfctl: open /dev/iosurface failed\n");
        return 1;
    };

    // 2. Create `1920x1080` `BGRA8888` (`4` B/px) surface via `IOSURF_IOC_CREATE`.
    let mut create_req = IosurfCreateWire {
        width: SURF_WIDTH_1080P,
        height: SURF_HEIGHT_1080P,
        bytes_per_elem: SURF_BPE_BGRA8888,
        pixel_format: IOSURFACE_PIXEL_BGRA8888,
        out_surface_id: 0,
        out_alloc_pages: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOSURF_IOC_CREATE,
        (&mut create_req as *mut IosurfCreateWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || create_req.width != SURF_WIDTH_1080P
        || create_req.height != SURF_HEIGHT_1080P
        || create_req.bytes_per_elem != SURF_BPE_BGRA8888
        || create_req.pixel_format != IOSURFACE_PIXEL_BGRA8888
        || create_req.out_surface_id == 0
        || create_req.out_alloc_pages != EXPECTED_1080P_ALLOC_PAGES
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iosurfctl: IOSURF_IOC_CREATE(1920x1080 BGRA8888) failed\n");
        return 2;
    }
    let surface_id = create_req.out_surface_id;

    // 3. Write-lock (`out_seed == 1`) via `IOSURF_IOC_LOCK_UNLOCK`.
    let mut lock_req = IosurfLockWire {
        surface_id,
        is_unlock: 0,
        options: 0,
        out_seed: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOSURF_IOC_LOCK_UNLOCK,
        (&mut lock_req as *mut IosurfLockWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || lock_req.surface_id != surface_id
        || lock_req.is_unlock != 0
        || lock_req.options != 0
        || lock_req.out_seed != 1
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, IOSURF_IOC_RELEASE, (&surface_id as *const u32) as u64, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iosurfctl: IOSURF_IOC_LOCK_UNLOCK(write-lock) seed!=1\n");
        return 3;
    }

    // 4. Write-unlock (`out_seed == 2`) via `IOSURF_IOC_LOCK_UNLOCK`.
    let mut unlock_req = IosurfLockWire {
        surface_id,
        is_unlock: 1,
        options: 0,
        out_seed: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOSURF_IOC_LOCK_UNLOCK,
        (&mut unlock_req as *mut IosurfLockWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || unlock_req.surface_id != surface_id
        || unlock_req.is_unlock != 1
        || unlock_req.options != 0
        || unlock_req.out_seed != 2
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, IOSURF_IOC_RELEASE, (&surface_id as *const u32) as u64, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iosurfctl: IOSURF_IOC_LOCK_UNLOCK(write-unlock) seed!=2\n");
        return 4;
    }

    // 5. Transition purgeable state `NONVOLATILE -> VOLATILE -> NONVOLATILE` via `IOSURF_IOC_SET_PURGEABLE`.
    let mut purg_vol = IosurfPurgeableWire {
        surface_id,
        new_state: IOSURFACE_PURGEABLE_VOLATILE,
        out_old_state: -1,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOSURF_IOC_SET_PURGEABLE,
        (&mut purg_vol as *mut IosurfPurgeableWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || purg_vol.surface_id != surface_id
        || purg_vol.new_state != IOSURFACE_PURGEABLE_VOLATILE
        || purg_vol.out_old_state != IOSURFACE_PURGEABLE_NONVOLATILE
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, IOSURF_IOC_RELEASE, (&surface_id as *const u32) as u64, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iosurfctl: IOSURF_IOC_SET_PURGEABLE(NONVOL->VOL) failed\n");
        return 5;
    }

    let mut purg_nonvol = IosurfPurgeableWire {
        surface_id,
        new_state: IOSURFACE_PURGEABLE_NONVOLATILE,
        out_old_state: -1,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOSURF_IOC_SET_PURGEABLE,
        (&mut purg_nonvol as *mut IosurfPurgeableWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || purg_nonvol.surface_id != surface_id
        || purg_nonvol.new_state != IOSURFACE_PURGEABLE_NONVOLATILE
        || purg_nonvol.out_old_state != IOSURFACE_PURGEABLE_VOLATILE
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, IOSURF_IOC_RELEASE, (&surface_id as *const u32) as u64, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iosurfctl: IOSURF_IOC_SET_PURGEABLE(VOL->NONVOL) failed\n");
        return 6;
    }

    // 6. Release surface via `IOSURF_IOC_RELEASE` and close `fd`.
    let rel_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOSURF_IOC_RELEASE,
        (&surface_id as *const u32) as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if rel_res.is_err() || close_res.is_err() {
        write_all(2, b"iosurfctl: IOSURF_IOC_RELEASE or close failed\n");
        return 7;
    }

    // 7. Query `sysctl [1, 207]` (`kern.iosurface_mig_summary`) and emit verification status line.
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_iosurface_mig_summary(&mut sum_buf) else {
        write_all(2, b"iosurfctl: sysctl [1, 207] query failed\n");
        return 8;
    };

    if parse_kv_u64(summary, b"active_surfaces=").is_none()
        || parse_kv_u64(summary, b"create_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"lookup_ops=").is_none()
        || parse_kv_u64(summary, b"lock_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"unlock_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"purgeable_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"aperture_maps=").is_none()
    {
        write_all(2, b"iosurfctl: unexpected iosurface_mig_summary telemetry\n");
        return 9;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"iosurfctl: surf_1080p=OK seed_inc=1->2 purgeable=OK ",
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
