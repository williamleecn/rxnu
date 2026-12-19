//! BSD syscall wrappers, numeric output formatters, and System V shared-memory
//! (`#262..#265`) verification helper for `/usr/bin/shmregionctl`.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_SHMAT: u32 = 262;
pub(crate) const SYS_SHMCTL: u32 = 263;
pub(crate) const SYS_SHMDT: u32 = 264;
pub(crate) const SYS_SHMGET: u32 = 265;
pub(crate) const SYS_SHARED_REGION_CHECK_NP: u32 = 294;
pub(crate) const SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP: u32 = 536;

pub(crate) const O_RDONLY: u64 = 0x0000;
pub(crate) const O_WRONLY: u64 = 0x0001;
pub(crate) const O_CREAT: u64 = 0x0200;
pub(crate) const O_TRUNC: u64 = 0x0400;

pub(crate) const IPC_CREAT: u64 = 0o01000;
pub(crate) const IPC_EXCL: u64 = 0o02000;
pub(crate) const IPC_RMID: u64 = 0;
pub(crate) const IPC_STAT: u64 = 2;

pub(crate) const EEXIST: u64 = 17;
pub(crate) const EINVAL: u64 = 22;

pub(crate) const SHARED_REGION_BASE_X86_64: u64 = 0x0000_7FF8_0000_0000;
pub(crate) const TEST_SLIDE: u32 = 0x0040_0000;

pub(crate) const VM_PROT_READ: i32 = 0x01;
pub(crate) const VM_PROT_WRITE: i32 = 0x02;
pub(crate) const VM_PROT_EXECUTE: i32 = 0x04;
pub(crate) const VM_PROT_COW: i32 = 0x08;
pub(crate) const VM_PROT_ZF: i32 = 0x10;
pub(crate) const VM_PROT_SLIDE: i32 = 0x20;
pub(crate) const VM_PROT_NOAUTH: i32 = 0x40;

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
        options(),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok((rax, rdx))
    }
}

#[inline(always)]
pub(crate) unsafe fn bsd_exit(code: i32) -> ! {
    let _ = bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0);
    loop {
        asm!("ud2", options(nomem, nostack));
    }
}

#[inline(always)]
pub(crate) unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

pub(crate) fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + ((val % 10) as u8);
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

pub(crate) fn write_u64_hex(fd: i32, val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 18];
    out[0] = b'0';
    out[1] = b'x';
    let mut started = false;
    let mut pos = 2usize;
    for i in 0..16 {
        let nib = ((val >> ((15 - i) * 4)) & 0xF) as usize;
        if nib != 0 || started || i == 15 {
            started = true;
            out[pos] = HEX[nib];
            pos += 1;
        }
    }
    unsafe { bsd_write(fd, &out[..pos]) };
}

#[repr(C)]
pub(crate) struct SharedFileNpWire {
    pub(crate) sf_fd: i32,
    pub(crate) sf_mappings_count: u32,
    pub(crate) sf_slide: u32,
}

#[repr(C)]
pub(crate) struct SharedFileMappingSlideNpWire {
    pub(crate) sms_address: u64,
    pub(crate) sms_size: u64,
    pub(crate) sms_file_offset: u64,
    pub(crate) sms_slide_size: u64,
    pub(crate) sms_slide_start: u64,
    pub(crate) sms_max_prot: i32,
    pub(crate) sms_init_prot: i32,
}

pub(crate) unsafe fn verify_sysv_shm() -> Result<(u64, u16), i32> {
    let key: u64 = 0x5258_4E60;
    let (shmid, _) = bsd_syscall6(SYS_SHMGET, key, 8192, IPC_CREAT | IPC_EXCL | 0o600, 0, 0, 0)
        .map_err(|_| 10)?;

    match bsd_syscall6(SYS_SHMGET, key, 8192, IPC_CREAT | IPC_EXCL | 0o600, 0, 0, 0) {
        Err(e) if e == EEXIST => {}
        _ => return Err(11),
    }

    let (shm_va, _) = bsd_syscall6(SYS_SHMAT, shmid, 0, 0, 0, 0, 0).map_err(|_| 12)?;
    if shm_va == 0 || (shm_va & 0xFFF) != 0 {
        return Err(13);
    }

    let p0 = shm_va as *mut u64;
    let p1 = (shm_va + 4096) as *mut u64;
    write_volatile(p0, 0x1122_3344_5566_7788);
    write_volatile(p1, 0xCAFE_F00D_0000_0001);

    let mut ds = [0u8; 76];
    bsd_syscall6(SYS_SHMCTL, shmid, IPC_STAT, ds.as_mut_ptr() as u64, 0, 0, 0).map_err(|_| 14)?;
    let segsz = u64::from_le_bytes([
        ds[24], ds[25], ds[26], ds[27], ds[28], ds[29], ds[30], ds[31],
    ]);
    let nattch_init = u16::from_le_bytes([ds[40], ds[41]]);
    if segsz != 8192 || nattch_init != 1 {
        return Err(15);
    }

    // Mark IPC_RMID while still attached so deferred reclamation is tested across fork & detach!
    bsd_syscall6(SYS_SHMCTL, shmid, IPC_RMID, 0, 0, 0, 0).map_err(|_| 16)?;

    let (f_rax, f_rdx) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0).map_err(|_| 17)?;
    if f_rdx == 1 {
        if read_volatile(p0) != 0x1122_3344_5566_7788
            || read_volatile(p1) != 0xCAFE_F00D_0000_0001
        {
            bsd_exit(21);
        }
        let mut child_ds = [0u8; 76];
        if bsd_syscall6(
            SYS_SHMCTL,
            shmid,
            IPC_STAT,
            child_ds.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
        .is_err()
        {
            bsd_exit(22);
        }
        let child_nattch = u16::from_le_bytes([child_ds[40], child_ds[41]]);
        write_volatile(p0.add(2), child_nattch as u64);
        write_volatile(p0.add(1), 0x5258_4E55_5348_4D31);
        write_volatile(p1.add(1), 0xDEC0_DED0_2026_1100);
        bsd_exit(0);
    }

    let mut wstatus: i32 = -1;
    bsd_syscall6(
        SYS_WAIT4,
        f_rax,
        (&mut wstatus as *mut i32) as u64,
        0,
        0,
        0,
        0,
    )
    .map_err(|_| 18)?;
    if wstatus != 0 {
        return Err(19);
    }

    let fork_nattch = read_volatile(p0.add(2)) as u16;
    if fork_nattch != 2
        || read_volatile(p0.add(1)) != 0x5258_4E55_5348_4D31
        || read_volatile(p1.add(1)) != 0xDEC0_DED0_2026_1100
    {
        return Err(20);
    }

    let mut post_ds = [0u8; 76];
    bsd_syscall6(
        SYS_SHMCTL,
        shmid,
        IPC_STAT,
        post_ds.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .map_err(|_| 23)?;
    if u16::from_le_bytes([post_ds[40], post_ds[41]]) != 1 {
        return Err(24);
    }

    bsd_syscall6(SYS_SHMDT, shm_va, 0, 0, 0, 0, 0).map_err(|_| 25)?;
    match bsd_syscall6(
        SYS_SHMCTL,
        shmid,
        IPC_STAT,
        post_ds.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Err(e) if e == EINVAL => {}
        _ => return Err(26),
    }

    Ok((shmid, fork_nattch))
}
