#![no_std]
#![no_main]

//! `/usr/bin/rxnu26ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v26.0.0` Major Architecture GA (`135` Milestones & `27` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M135):
//! 1. Opens `/dev/hv` (`O_RDWR = 2`) and creates an isolated per-PID VM (`HV_IOC_VM_CREATE`).
//! 2. Maps a 16 KiB (`4` pages) `HV_MEMORY_READ | HV_MEMORY_WRITE` GPA region at `0x1000_0000`
//!    (`HV_IOC_VM_MAP`) and verifies `HV_MEMORY_WRITE | HV_MEMORY_EXEC` (`W+X`) is strictly
//!    rejected with `EACCES` (`errno == 13`, `wx_rejects >= 1`).
//! 3. Creates `vcpu 0` (`HV_IOC_VCPU_CREATE`), writes & reads back `HV_X86_RIP = 0x1000_0040`
//!    (`HV_IOC_VCPU_REG_RW`), destroys the VM (`HV_IOC_VM_DESTROY`), and closes `fd`.
//! 4. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 216]` (`kern.hypervisor_hv_v26_summary`), prints:
//!    `rxnu26ctl: release=v26.0.0 milestones=135 hv_ept_wx=EACCES vcpu_rip=0x10000040 smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EACCES: u64 = 13;

const HV_MEMORY_READ: u64 = 1 << 0;
const HV_MEMORY_WRITE: u64 = 1 << 1;
const HV_MEMORY_EXEC: u64 = 1 << 2;

const HV_X86_RIP: u32 = 0;

const HV_IOC_VM_CREATE: u64 = 0x8008_4801;
const HV_IOC_VM_MAP: u64 = 0x8020_4802;
const HV_IOC_VCPU_CREATE: u64 = 0xC008_4803;
const HV_IOC_VCPU_REG_RW: u64 = 0xC018_4804;
const HV_IOC_VM_DESTROY: u64 = 0x2000_4805;

const HV_VM_MAP_WIRE_LEN: usize = 32;
const HV_VCPU_CREATE_WIRE_LEN: usize = 8;
const HV_VCPU_REG_WIRE_LEN: usize = 24;

const GUEST_RAM_GPA: u64 = 0x1000_0000;
const GUEST_RAM_SIZE: u64 = 16 * 1024;
const GUEST_WX_TEST_GPA: u64 = 0x2000_0000;
const GUEST_WX_TEST_SIZE: u64 = 4096;
const GUEST_TEST_RIP: u64 = 0x1000_0040;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_HYPERVISOR_HV_V26_SUMMARY_OID: i32 = 216;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 135;
const EXPECTED_VTD_DOMAINS: u64 = 27;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_HV_CSTR: &[u8] = b"/dev/hv\0";

#[repr(C, align(4096))]
struct PageAlignedGuestRam([u8; GUEST_RAM_SIZE as usize]);

static GUEST_RAM_BACKING: PageAlignedGuestRam = PageAlignedGuestRam([0u8; GUEST_RAM_SIZE as usize]);

fn encode_vm_map_wire(uva: u64, gpa: u64, size: u64, flags: u64) -> [u8; HV_VM_MAP_WIRE_LEN] {
    let mut out = [0u8; HV_VM_MAP_WIRE_LEN];
    out[0..8].copy_from_slice(&uva.to_le_bytes());
    out[8..16].copy_from_slice(&gpa.to_le_bytes());
    out[16..24].copy_from_slice(&size.to_le_bytes());
    out[24..32].copy_from_slice(&flags.to_le_bytes());
    out
}

fn encode_vcpu_create_wire(flags: u32, out_vcpu_id: u32) -> [u8; HV_VCPU_CREATE_WIRE_LEN] {
    let mut out = [0u8; HV_VCPU_CREATE_WIRE_LEN];
    out[0..4].copy_from_slice(&flags.to_le_bytes());
    out[4..8].copy_from_slice(&out_vcpu_id.to_le_bytes());
    out
}

fn decode_vcpu_create_id(raw: &[u8; HV_VCPU_CREATE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

fn encode_vcpu_reg_wire(
    vcpu_id: u32,
    reg_id: u32,
    is_write: u32,
    value: u64,
) -> [u8; HV_VCPU_REG_WIRE_LEN] {
    let mut out = [0u8; HV_VCPU_REG_WIRE_LEN];
    out[0..4].copy_from_slice(&vcpu_id.to_le_bytes());
    out[4..8].copy_from_slice(&reg_id.to_le_bytes());
    out[8..12].copy_from_slice(&is_write.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out[16..24].copy_from_slice(&value.to_le_bytes());
    out
}

fn decode_vcpu_reg_value(raw: &[u8; HV_VCPU_REG_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu26ctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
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

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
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

#[no_mangle]
pub unsafe extern "C" fn rxnu26ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/hv (O_RDWR = 2).
    let fd = match bsd_syscall6(SYS_OPEN, DEV_HV_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu26ctl: open /dev/hv failed\n");
            return 1;
        }
    };

    // 2. Create an isolated per-PID VM sandbox (HV_IOC_VM_CREATE).
    let vm_flags: u64 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        HV_IOC_VM_CREATE,
        (&vm_flags as *const u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu26ctl: HV_IOC_VM_CREATE failed\n");
        return 2;
    }

    // 3. Map a 16 KiB (4 pages) HV_MEMORY_READ | HV_MEMORY_WRITE GPA region at 0x1000_0000.
    let guest_uva = GUEST_RAM_BACKING.0.as_ptr() as u64;
    let rw_map = encode_vm_map_wire(
        guest_uva,
        GUEST_RAM_GPA,
        GUEST_RAM_SIZE,
        HV_MEMORY_READ | HV_MEMORY_WRITE,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        HV_IOC_VM_MAP,
        rw_map.as_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, HV_IOC_VM_DESTROY, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu26ctl: HV_IOC_VM_MAP RW 16KiB failed\n");
        return 3;
    }

    // 4. Verify HV_MEMORY_WRITE | HV_MEMORY_EXEC (W+X) is strictly rejected with EACCES (13).
    let wx_map = encode_vm_map_wire(
        guest_uva,
        GUEST_WX_TEST_GPA,
        GUEST_WX_TEST_SIZE,
        HV_MEMORY_WRITE | HV_MEMORY_EXEC,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        HV_IOC_VM_MAP,
        wx_map.as_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EACCES)
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, HV_IOC_VM_DESTROY, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu26ctl: W+X EPT mapping did not fail with EACCES\n");
        return 4;
    }

    // 5. Create vcpu 0 (HV_IOC_VCPU_CREATE).
    let mut vcpu_wire = encode_vcpu_create_wire(0, u32::MAX);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        HV_IOC_VCPU_CREATE,
        vcpu_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_vcpu_create_id(&vcpu_wire) != 0
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, HV_IOC_VM_DESTROY, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu26ctl: HV_IOC_VCPU_CREATE failed\n");
        return 5;
    }

    // 6. Write & read back HV_X86_RIP = 0x1000_0040 (HV_IOC_VCPU_REG_RW).
    let mut rip_wr = encode_vcpu_reg_wire(0, HV_X86_RIP, 1, GUEST_TEST_RIP);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        HV_IOC_VCPU_REG_RW,
        rip_wr.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, HV_IOC_VM_DESTROY, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu26ctl: HV_IOC_VCPU_REG_RW write RIP failed\n");
        return 6;
    }

    let mut rip_rd = encode_vcpu_reg_wire(0, HV_X86_RIP, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        HV_IOC_VCPU_REG_RW,
        rip_rd.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_vcpu_reg_value(&rip_rd) != GUEST_TEST_RIP
    {
        let _ = bsd_syscall6(SYS_IOCTL, fd, HV_IOC_VM_DESTROY, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu26ctl: HV_IOC_VCPU_REG_RW readback RIP mismatch\n");
        return 7;
    }

    // 7. Destroy VM (HV_IOC_VM_DESTROY) and close fd.
    let destroy_res = bsd_syscall6(SYS_IOCTL, fd, HV_IOC_VM_DESTROY, 0, 0, 0, 0);
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if destroy_res.is_err() || close_res.is_err() {
        write_all(2, b"rxnu26ctl: HV_IOC_VM_DESTROY or close failed\n");
        return 8;
    }

    // 8. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        write_all(2, b"rxnu26ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 9;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu26ctl: Commpage v14 version/active_cpus mismatch\n");
        return 10;
    }

    // 9. Query sysctl [1, 216] (kern.hypervisor_hv_v26_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_HYPERVISOR_HV_V26_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(
            2,
            b"rxnu26ctl: sysctl kern.hypervisor_hv_v26_summary [1, 216] failed\n",
        );
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"vm_creates=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ept_maps=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"wx_rejects=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"vcpu_creates=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"vcpu_reg_ops=").unwrap_or(0) < 2
    {
        write_all(2, b"rxnu26ctl: unexpected hypervisor_hv_v26_summary telemetry\n");
        return 12;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu26ctl: release=v26.0.0 milestones=135 hv_ept_wx=EACCES vcpu_rip=0x10000040 smp_cpus=4 ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
