#![no_std]
#![no_main]

//! `/usr/bin/iodmasgctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin IOKit `IODMACommand` Scatter-Gather Coalescer, `4 GiB` Boundary Splitter & Zero-Bounce
//! Alignment Auditor (`/dev/iodmasg`) Verification Utility (Stage M203, `v39.3.0`):
//! 1. Opens `/dev/iodmasg` (`O_RDWR = 2`).
//! 2. `CREATE_SPEC` (`IODMASG_IOC_PREPARE_SPEC = 0xC030_4401`, `op = 1`, `cmd_id = 203`,
//!    `addr_bits = 64`, `max_sg_entries = 16`, `flags = 3 (NO_4G_CROSS | ZERO_BOUNCE_STRICT)`,
//!    `alignment_bytes = 4096`, `max_segment_size = 65536`).
//! 3. Submits two adjacent 16 KiB runs straddling `4 GiB` (`IODMASG_IOC_GEN_SEGMENTS = 0xC028_4402`,
//!    `run0_iova_base = 0xFFFF_C000`, `run0_byte_len = 0x4000`,
//!    `run1_iova_base = 0x1_0000_0000`, `run1_byte_len = 0x4000`) -> `ioctl == 0`, verifies
//!    `out_coalesced_merges >= 1` and `out_emitted_segments == 2`.
//! 4. Submits unaligned zero-bounce run (`run0_iova_base = 0x5200_0040`, `run0_byte_len = 0x1000`,
//!    `run1_iova_base = 0`, `run1_byte_len = 0`) -> `ioctl < 0` (`EINVAL`).
//! 5. `COMPLETE_RELEASE` (`op = 2`, `cmd_id = 203`), queries
//!    `sysctlbyname("kern.iokit_dma_sg_mapper_summary")` (`[1, 284]` fallback), closes `fd`,
//!    prints:
//!    `iodmasgctl: sg_coalesce_4g_split=OK zero_bounce_guard=EINVAL <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_OID: i32 = 284;
const SYSCTL_IOKIT_DMA_SG_MAPPER_SUMMARY: &[u8] = b"kern.iokit_dma_sg_mapper_summary";

const DEV_IODMASG_CSTR: &[u8] = b"/dev/iodmasg\0";

const IODMASG_IOC_PREPARE_SPEC: u64 = 0xC030_4401;
const IODMASG_IOC_GEN_SEGMENTS: u64 = 0xC028_4402;

const IODMASG_PREPARE_WIRE_LEN: usize = 48;
const IODMASG_GEN_WIRE_LEN: usize = 40;

const IODMASG_OP_CREATE_SPEC: u32 = 1;
const IODMASG_OP_COMPLETE_RELEASE: u32 = 2;

const IODMASG_FLAGS_NO4G_ZEROBOUNCE: u16 = 3;

const TEST_CMD_ID: u32 = 203;
const TEST_ADDR_BITS: u8 = 64;
const TEST_MAX_SG_ENTRIES: u8 = 16;
const TEST_ALIGNMENT_BYTES: u32 = 4_096;
const TEST_MAX_SEGMENT_SIZE: u64 = 65_536;
const TEST_DMA_TAG_COOKIE: u64 = 0xCAFE_0203;

const STRADDLE_RUN0_IOVA: u64 = 0xFFFF_C000;
const STRADDLE_RUN0_LEN: u32 = 0x4000;
const STRADDLE_RUN1_IOVA: u64 = 0x1_0000_0000;
const STRADDLE_RUN1_LEN: u32 = 0x4000;
const EXPECTED_SPLIT_SEGMENTS: u32 = 2;

const UNALIGNED_RUN0_IOVA: u64 = 0x5200_0040;
const UNALIGNED_RUN0_LEN: u32 = 0x1000;

#[allow(clippy::too_many_arguments)]
fn encode_prepare_spec_wire(
    op: u32,
    cmd_id: u32,
    addr_bits: u8,
    max_sg_entries: u8,
    flags: u16,
    alignment_bytes: u32,
    max_segment_size: u64,
    dma_tag_cookie: u64,
) -> [u8; IODMASG_PREPARE_WIRE_LEN] {
    let mut out = [0u8; IODMASG_PREPARE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&cmd_id.to_le_bytes());
    out[8] = addr_bits;
    out[9] = max_sg_entries;
    out[10..12].copy_from_slice(&flags.to_le_bytes());
    out[12..16].copy_from_slice(&alignment_bytes.to_le_bytes());
    out[16..24].copy_from_slice(&max_segment_size.to_le_bytes());
    out[24..32].copy_from_slice(&dma_tag_cookie.to_le_bytes());
    out
}

fn encode_gen_segments_wire(
    cmd_id: u32,
    run0_byte_len: u32,
    run0_iova_base: u64,
    run1_iova_base: u64,
    run1_byte_len: u32,
) -> [u8; IODMASG_GEN_WIRE_LEN] {
    let mut out = [0u8; IODMASG_GEN_WIRE_LEN];
    out[0..4].copy_from_slice(&cmd_id.to_le_bytes());
    out[4..8].copy_from_slice(&run0_byte_len.to_le_bytes());
    out[8..16].copy_from_slice(&run0_iova_base.to_le_bytes());
    out[16..24].copy_from_slice(&run1_iova_base.to_le_bytes());
    out[24..28].copy_from_slice(&run1_byte_len.to_le_bytes());
    out
}

fn decode_gen_out_emitted_segments(raw: &[u8; IODMASG_GEN_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn decode_gen_out_coalesced_merges(raw: &[u8; IODMASG_GEN_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iodmasgctl_entry",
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

fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

fn ioctl_rc(fd: u64, req: u64, buf: &mut [u8]) -> isize {
    match unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) } {
        Ok(v) => v as isize,
        Err(errno) => -(errno.max(1) as isize),
    }
}

fn sysctlbyname_summary(name: &[u8], fallback_oid: i32, out_buf: &mut [u8]) -> Result<usize, u64> {
    let mut out_len: usize = out_buf.len();
    if unsafe {
        bsd_syscall6(
            SYS_SYSCTLBYNAME,
            name.as_ptr() as u64,
            name.len() as u64,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )
    }
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [CTL_KERN, fallback_oid];
    out_len = out_buf.len();
    unsafe {
        bsd_syscall6(
            SYS_SYSCTL,
            mib.as_ptr() as u64,
            2,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )?;
    }
    Ok(out_len)
}

fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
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

#[no_mangle]
pub unsafe extern "C" fn iodmasgctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/iodmasg (O_RDWR = 2).
    let fd = match open_dev(DEV_IODMASG_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"iodmasgctl: open /dev/iodmasg failed\n");
            return 1;
        }
    };

    // 2. CREATE_SPEC (op = 1, cmd_id = 203, addr_bits = 64, max_sg_entries = 16, flags = 3,
    //    alignment_bytes = 4096, max_segment_size = 65536).
    let mut create_req = encode_prepare_spec_wire(
        IODMASG_OP_CREATE_SPEC,
        TEST_CMD_ID,
        TEST_ADDR_BITS,
        TEST_MAX_SG_ENTRIES,
        IODMASG_FLAGS_NO4G_ZEROBOUNCE,
        TEST_ALIGNMENT_BYTES,
        TEST_MAX_SEGMENT_SIZE,
        TEST_DMA_TAG_COOKIE,
    );
    if ioctl_rc(fd, IODMASG_IOC_PREPARE_SPEC, &mut create_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iodmasgctl: CREATE_SPEC failed\n");
        return 2;
    }

    // 3. Submit two adjacent 16 KiB runs straddling 4 GiB -> ioctl == 0, merges >= 1, segments == 2.
    let mut straddle_req = encode_gen_segments_wire(
        TEST_CMD_ID,
        STRADDLE_RUN0_LEN,
        STRADDLE_RUN0_IOVA,
        STRADDLE_RUN1_IOVA,
        STRADDLE_RUN1_LEN,
    );
    if ioctl_rc(fd, IODMASG_IOC_GEN_SEGMENTS, &mut straddle_req) != 0
        || decode_gen_out_coalesced_merges(&straddle_req) < 1
        || decode_gen_out_emitted_segments(&straddle_req) != EXPECTED_SPLIT_SEGMENTS
    {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iodmasgctl: 4 GiB straddle coalesce/split check failed\n",
        );
        return 3;
    }

    // 4. Submit unaligned zero-bounce run (run0_iova_base = 0x5200_0040, len = 0x1000) -> ioctl < 0 (EINVAL).
    let mut unaligned_req =
        encode_gen_segments_wire(TEST_CMD_ID, UNALIGNED_RUN0_LEN, UNALIGNED_RUN0_IOVA, 0, 0);
    if ioctl_rc(fd, IODMASG_IOC_GEN_SEGMENTS, &mut unaligned_req) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iodmasgctl: unaligned zero-bounce run was not rejected with EINVAL\n",
        );
        return 4;
    }

    // 5. COMPLETE_RELEASE (op = 2, cmd_id = 203), read sysctl summary, close fd, print status.
    let mut release_req =
        encode_prepare_spec_wire(IODMASG_OP_COMPLETE_RELEASE, TEST_CMD_ID, 0, 0, 0, 0, 0, 0);
    if ioctl_rc(fd, IODMASG_IOC_PREPARE_SPEC, &mut release_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iodmasgctl: COMPLETE_RELEASE failed\n");
        return 5;
    }

    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_IOKIT_DMA_SG_MAPPER_SUMMARY,
        KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"iodmasgctl: sysctlbyname kern.iokit_dma_sg_mapper_summary failed\n",
            );
            return 6;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"iodmasgctl: close /dev/iodmasg failed\n");
        return 7;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"iodmasgctl: empty iokit_dma_sg_mapper_summary telemetry\n",
        );
        return 8;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"iodmasgctl: sg_coalesce_4g_split=OK zero_bounce_guard=EINVAL ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_str(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit_now(99)
}
