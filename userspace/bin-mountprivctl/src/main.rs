#![no_std]
#![no_main]

//! `/usr/bin/mountprivctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v22.0.0` Major Milestone GA Verification Utility (Stage M115):
//! 1. Creates `/tmp/m115_mnt`, mounts `"tmpfs"` at `/tmp/m115_mnt` (`MNT_RDONLY | MNT_NOSUID`)
//!    via `#167 mount`, verifies `#159 unmount("/")` returns `EBUSY (16)`, unmounts `/tmp/m115_mnt`
//!    via `#159 unmount`, and removes `/tmp/m115_mnt` via `#137 rmdir`.
//! 2. Toggles `#152 setprivexec(1)` -> `0` and `#152 setprivexec(0)` -> `1`.
//! 3. Configures `#535 objc_bp_assist_cfg_np(&cfg_24b)` (`version = 1, isa_mask = 0x0000_7FFF_FFFF_FFF8,
//!    bp_table_va = 0x1000_4000`).
//! 4. Exercises `#252 msgsys(MSGSYS_WHICH_MSGGET = 2, IPC_PRIVATE = 0, 0o1600)` and removes the
//!    message queue via `#252 msgsys(MSGSYS_WHICH_MSGCTL = 0, msqid, IPC_RMID = 0, 0)`.
//! 5. Verifies `hw.activecpu` (`[6, 25] == 4`) and `sysctl [1, 196]`, prints:
//!    `mountprivctl: release=v22.0.0 mount_cycle=OK root_guard=EBUSY privexec=OK msgsys_mux=OK smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_MKDIR: u32 = 136;
const SYS_RMDIR: u32 = 137;
const SYS_SETPRIVEXEC: u32 = 152;
const SYS_UNMOUNT: u32 = 159;
const SYS_MOUNT: u32 = 167;
const SYS_SYSCTL: u32 = 202;
const SYS_MSGSYS: u32 = 252;
const SYS_OBJC_BP_ASSIST_CFG_NP: u32 = 535;

const EBUSY: u64 = 16;
const EEXIST: u64 = 17;

const MNT_RDONLY: u64 = 0x0000_0001;
const MNT_NOSUID: u64 = 0x0000_0008;
const DIR_MODE_0755: u64 = 0o755;

const MSGSYS_WHICH_MSGCTL: u64 = 0;
const MSGSYS_WHICH_MSGGET: u64 = 2;
const IPC_PRIVATE: u64 = 0;
const IPC_RMID: u64 = 0;
const MSGGET_CREAT_0600: u64 = 0o1600;

const OBJC_BP_VERSION_V1: u32 = 1;
const OBJC_BP_FLAGS_ENABLE: u32 = 1;
const OBJC_BP_ISA_MASK: u64 = 0x0000_7FFF_FFFF_FFF8;
const OBJC_BP_TABLE_VA: u64 = 0x1000_4000;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_MOUNT_PRIVEXEC_SUMMARY_OID: i32 = 196;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 115;
const EXPECTED_VTD_DOMAINS: u64 = 23;

const FSTYPE_TMPFS: &[u8] = b"tmpfs\0";
const MNT_TARGET_DIR: &[u8] = b"/tmp/m115_mnt\0";
const ROOT_DIR: &[u8] = b"/\0";

#[repr(C)]
struct ObjcBpAssistCfgUser {
    version: u32,
    flags: u32,
    isa_mask: u64,
    bp_table_va: u64,
}

const _: () = assert!(core::mem::size_of::<ObjcBpAssistCfgUser>() == 24);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call mountprivctl_entry",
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
pub unsafe extern "C" fn mountprivctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create `/tmp/m115_mnt`, mount `"tmpfs"` (`MNT_RDONLY | MNT_NOSUID`), guard `"/"`, unmount & rmdir.
    if !matches!(
        bsd_syscall6(
            SYS_MKDIR,
            MNT_TARGET_DIR.as_ptr() as u64,
            DIR_MODE_0755,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _)) | Err(EEXIST)
    ) {
        write_all(2, b"mountprivctl: #136 mkdir(/tmp/m115_mnt) failed\n");
        return 1;
    }

    if !matches!(
        bsd_syscall6(
            SYS_MOUNT,
            FSTYPE_TMPFS.as_ptr() as u64,
            MNT_TARGET_DIR.as_ptr() as u64,
            MNT_RDONLY | MNT_NOSUID,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"mountprivctl: #167 mount(tmpfs, /tmp/m115_mnt) failed\n");
        return 2;
    }

    if !matches!(
        bsd_syscall6(SYS_UNMOUNT, ROOT_DIR.as_ptr() as u64, 0, 0, 0, 0, 0),
        Err(EBUSY)
    ) {
        write_all(2, b"mountprivctl: #159 unmount(/) did not return EBUSY (16)\n");
        return 3;
    }

    if !matches!(
        bsd_syscall6(SYS_UNMOUNT, MNT_TARGET_DIR.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"mountprivctl: #159 unmount(/tmp/m115_mnt) failed\n");
        return 4;
    }

    if !matches!(
        bsd_syscall6(SYS_RMDIR, MNT_TARGET_DIR.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"mountprivctl: #137 rmdir(/tmp/m115_mnt) failed\n");
        return 5;
    }

    // 2. Toggle `#152 setprivexec(1)` -> `0` and `#152 setprivexec(0)` -> `1`.
    if !matches!(bsd_syscall6(SYS_SETPRIVEXEC, 1, 0, 0, 0, 0, 0), Ok((0, _))) {
        write_all(2, b"mountprivctl: #152 setprivexec(1) did not return 0\n");
        return 6;
    }
    if !matches!(bsd_syscall6(SYS_SETPRIVEXEC, 0, 0, 0, 0, 0, 0), Ok((1, _))) {
        write_all(2, b"mountprivctl: #152 setprivexec(0) did not return 1\n");
        return 7;
    }

    // 3. Configure `#535 objc_bp_assist_cfg_np(&cfg_24b)`.
    let cfg_24b = ObjcBpAssistCfgUser {
        version: OBJC_BP_VERSION_V1,
        flags: OBJC_BP_FLAGS_ENABLE,
        isa_mask: OBJC_BP_ISA_MASK,
        bp_table_va: OBJC_BP_TABLE_VA,
    };
    if !matches!(
        bsd_syscall6(
            SYS_OBJC_BP_ASSIST_CFG_NP,
            (&cfg_24b as *const ObjcBpAssistCfgUser) as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"mountprivctl: #535 objc_bp_assist_cfg_np failed\n");
        return 8;
    }

    // 4. Exercise `#252 msgsys(MSGGET = 2)` and `#252 msgsys(MSGCTL = 0, IPC_RMID = 0)`.
    let Ok((msqid, _)) = bsd_syscall6(
        SYS_MSGSYS,
        MSGSYS_WHICH_MSGGET,
        IPC_PRIVATE,
        MSGGET_CREAT_0600,
        0,
        0,
        0,
    ) else {
        write_all(2, b"mountprivctl: #252 msgsys(MSGSYS_WHICH_MSGGET) failed\n");
        return 9;
    };
    if !matches!(
        bsd_syscall6(
            SYS_MSGSYS,
            MSGSYS_WHICH_MSGCTL,
            msqid,
            IPC_RMID,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"mountprivctl: #252 msgsys(MSGSYS_WHICH_MSGCTL, IPC_RMID) failed\n");
        return 10;
    }

    // 5. Verify `hw.activecpu` (`[6, 25] == 4`) and `sysctl [1, 196]`.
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
        write_all(2, b"mountprivctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 11;
    }

    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MOUNT_PRIVEXEC_SUMMARY_OID];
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
        write_all(2, b"mountprivctl: sysctl kern.mount_privexec_summary [1, 196] failed\n");
        return 12;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"active_mounts=").is_none()
        || parse_kv_u64(summary, b"mount_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"unmount_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"privexec_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"objc_bp_cfgs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sysv_mux_calls=").unwrap_or(0) < 2
    {
        write_all(2, b"mountprivctl: unexpected mount_privexec_summary telemetry\n");
        return 13;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"mountprivctl: release=v22.0.0 mount_cycle=OK root_guard=EBUSY privexec=OK msgsys_mux=OK smp_cpus=4 ",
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
