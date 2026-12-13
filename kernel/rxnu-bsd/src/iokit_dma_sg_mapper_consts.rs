#![forbid(unsafe_code)]

//! Stage M203 (`v39.3.0`) of Phase XLI — Darwin 24.2 IOKit `IODMACommand` /
//! `IOMultiVMAddrMapper` 64-Bit Scatter-Gather Segment Coalescer, `4 GiB` / `maxSegmentSize`
//! Boundary Splitter & Zero-Bounce Alignment Auditor (`/dev/iodmasg`), `sysctl [1, 284]`
//! (`kern.iokit_dma_sg_mapper_summary`), and Fixed-Size Little-Endian `ioctl` Wire Codecs
//! (`IoDmaCommandSpecWire` `48B`, `IoDmaSegmentGenWire` `40B`).

/// VFS character device path for the Darwin 24.2 IOKit `IODMACommand` scatter-gather mapper.
pub const DEV_IODMASG_PATH: &str = "/dev/iodmasg";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_dma_sg_mapper_summary` (`[1, 284]`).
pub const KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_OID: i32 = 284;

/// Alias for `KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_OID` (`284`).
pub const CTL_KERN_IOKIT_DMA_SG_MAPPER_SUMMARY: i32 = KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitDmaSgMapperSubsystem` (`kern.iokit_dma_sg_mapper_summary`).
pub const KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME: &str = "kern.iokit_dma_sg_mapper_summary";

/// Alias for `KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME`.
pub const SYSCTL_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME: &str = KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME;

/// Alias for `KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME`.
pub const SYSCTL_KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME: &str =
    KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME;

/// Hardware `4 GiB` (`2^32`) DMA boundary (`0x1_0000_0000`).
pub const IODMA_BOUNDARY_4G: u64 = 0x1_0000_0000;

/// Low 32-bit offset mask within a `4 GiB` DMA window (`0xFFFF_FFFF`).
pub const IODMA_BOUNDARY_4G_OFFSET_MASK: u64 = IODMA_BOUNDARY_4G - 1;

/// 32-bit `IODMACommand` IOVA addressing ceiling mode (`32` bits: `iova + len <= 0x1_0000_0000`).
pub const IODMA_ADDR_BITS_32: u8 = 32;

/// 64-bit `IODMACommand` / `IOMultiVMAddrMapper` IOVA addressing mode (`64` bits).
pub const IODMA_ADDR_BITS_64: u8 = 64;

/// Constraint flag (`1 << 0`): splits any logical span straddling a `4 GiB` multiple
/// (`(start >> 32) != ((end - 1) >> 32)`) at `0x1_0000_0000` multiples, incrementing `boundary_splits`.
pub const IODMA_FLAG_NO_4G_CROSS: u16 = 1 << 0;

/// Constraint flag (`1 << 1`): zero-bounce strict auditor rejecting any input run whose `iova` or
/// `byte_len` violates `alignment_bytes` (`Errno::Einval` + `alignment_mask_rejects`).
pub const IODMA_FLAG_ZERO_BOUNCE_STRICT: u16 = 1 << 1;

/// Constraint flag (`1 << 2`): raw physical DMA bypass (`kIOMapInhibitCache` / physical passthrough);
/// requires `caller_euid == 0` (`suser`), else returns `Errno::Eperm` and increments `perm_denials`.
pub const IODMA_FLAG_RAW_PHYS_BYPASS: u16 = 1 << 2;

/// Bitmask of all defined `IoDmaCommandSpecWire::flags` bits (`0x0007`).
pub const IODMA_VALID_FLAGS_MASK: u16 =
    IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT | IODMA_FLAG_RAW_PHYS_BYPASS;

/// Minimum allowed `max_segment_size` in bytes (`4096` / 1 hardware page).
pub const IODMA_MIN_MAX_SEGMENT_SIZE: u64 = 4096;

/// Maximum number of concurrently registered `IODMACommand` specs (`64`).
pub const IODMA_MAX_SPECS: usize = 64;

/// Completion status `kIOReturnSuccess` (`0`) written to `IoDmaCommandSpecWire::out_status`.
pub const IODMA_STATUS_OK: u32 = 0;

/// `IoDmaCommandSpecWire::op` (`1`): register or update an `IODMACommand` scatter-gather spec.
pub const IODMA_OP_CREATE_SPEC: u32 = 1;

/// `IoDmaCommandSpecWire::op` (`2`): complete and release a registered `IODMACommand` spec.
pub const IODMA_OP_COMPLETE_RELEASE: u32 = 2;

/// Fixed byte length for `IoDmaCommandSpecWire` (`48` bytes).
pub const IODMASG_PREPARE_SPEC_WIRE_LEN: usize = 48;

/// Fixed byte length for `IoDmaSegmentGenWire` (`40` bytes).
pub const IODMASG_GEN_SEGMENTS_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('D', 1, IoDmaCommandSpecWire)` (`48` bytes): create or release DMA command spec.
pub const IODMASG_IOC_PREPARE_SPEC: u64 = 0xC030_4401;

/// Darwin `ioctl` `_IOWR('D', 2, IoDmaSegmentGenWire)` (`40` bytes): audit alignment, coalesce adjacent
/// IOVA runs, split across `4 GiB` and `max_segment_size` boundaries, and emit scatter-gather telemetry.
pub const IODMASG_IOC_GEN_SEGMENTS: u64 = 0xC028_4402;

/// Returns `true` iff `addr_bits` is `IODMA_ADDR_BITS_32` (`32`) or `IODMA_ADDR_BITS_64` (`64`).
#[inline]
pub const fn is_valid_dma_addr_bits(addr_bits: u8) -> bool {
    addr_bits == IODMA_ADDR_BITS_32 || addr_bits == IODMA_ADDR_BITS_64
}

/// Returns `true` iff `flags` sets no undefined bits outside `IODMA_VALID_FLAGS_MASK` (`0x0007`).
#[inline]
pub const fn is_valid_dma_spec_flags(flags: u16) -> bool {
    (flags & !IODMA_VALID_FLAGS_MASK) == 0
}

/// Returns `true` iff `alignment_bytes` is a non-zero power of two.
#[inline]
pub const fn is_valid_dma_alignment(alignment_bytes: u32) -> bool {
    alignment_bytes != 0 && alignment_bytes.is_power_of_two()
}

/// Returns `true` iff `max_segment_size >= IODMA_MIN_MAX_SEGMENT_SIZE` (`4096`).
#[inline]
pub const fn is_valid_max_segment_size(max_segment_size: u64) -> bool {
    max_segment_size >= IODMA_MIN_MAX_SEGMENT_SIZE
}

/// Returns `true` iff `flags` enables `4 GiB` boundary splitting (`IODMA_FLAG_NO_4G_CROSS`).
#[inline]
pub const fn has_no_4g_cross(flags: u16) -> bool {
    (flags & IODMA_FLAG_NO_4G_CROSS) != 0
}

/// Returns `true` iff `flags` enables zero-bounce alignment auditing (`IODMA_FLAG_ZERO_BOUNCE_STRICT`).
#[inline]
pub const fn has_zero_bounce_strict(flags: u16) -> bool {
    (flags & IODMA_FLAG_ZERO_BOUNCE_STRICT) != 0
}

/// Returns `true` iff `flags` requests privileged raw physical DMA bypass (`IODMA_FLAG_RAW_PHYS_BYPASS`).
#[inline]
pub const fn requires_raw_phys_suser(flags: u16) -> bool {
    (flags & IODMA_FLAG_RAW_PHYS_BYPASS) != 0
}

/// Returns `true` iff `(iova_base, byte_len)` satisfies `(iova & (alignment - 1)) == 0` and
/// `(len & (alignment - 1)) == 0` for non-zero power-of-two `alignment_bytes`.
#[inline]
pub const fn satisfies_zero_bounce_alignment(
    iova_base: u64,
    byte_len: u32,
    alignment_bytes: u32,
) -> bool {
    if !is_valid_dma_alignment(alignment_bytes) {
        return false;
    }
    let mask = (alignment_bytes as u64) - 1;
    (iova_base & mask) == 0 && ((byte_len as u64) & mask) == 0
}

/// Returns `true` iff `[start, start + len)` straddles at least one `4 GiB` (`0x1_0000_0000`) boundary.
#[inline]
pub const fn span_crosses_4g_boundary(start: u64, len: u64) -> bool {
    if len <= 1 {
        return false;
    }
    match start.checked_add(len - 1) {
        Some(last_byte) => (start >> 32) != (last_byte >> 32),
        None => true,
    }
}

/// Symbolic human-readable name for an `IoDmaCommandSpecWire::op` opcode.
#[inline]
pub const fn iodma_spec_op_name(op: u32) -> &'static str {
    match op {
        IODMA_OP_CREATE_SPEC => "CreateSpec",
        IODMA_OP_COMPLETE_RELEASE => "CompleteRelease",
        _ => "InvalidOp",
    }
}

/// 48-byte wire payload for `IODMASG_IOC_PREPARE_SPEC` (`0xC030_4401`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`1 = CREATE_SPEC`, `2 = COMPLETE_RELEASE`)
/// - `[4..8]`   `cmd_id: u32`
/// - `[8]`      `addr_bits: u8` (`32` or `64`)
/// - `[9]`      `max_sg_entries: u8`
/// - `[10..12]` `flags: u16`
/// - `[12..16]` `alignment_bytes: u32`
/// - `[16..24]` `max_segment_size: u64`
/// - `[24..32]` `dma_tag_cookie: u64`
/// - `[32..36]` `out_active_specs: u32`
/// - `[36..40]` `out_status: u32`
/// - `[40..48]` `out_total_generations: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoDmaCommandSpecWire {
    pub op: u32,
    pub cmd_id: u32,
    pub addr_bits: u8,
    pub max_sg_entries: u8,
    pub flags: u16,
    pub alignment_bytes: u32,
    pub max_segment_size: u64,
    pub dma_tag_cookie: u64,
    pub out_active_specs: u32,
    pub out_status: u32,
    pub out_total_generations: u64,
}

const _: () = assert!(core::mem::size_of::<IoDmaCommandSpecWire>() == IODMASG_PREPARE_SPEC_WIRE_LEN);

impl IoDmaCommandSpecWire {
    pub const SIZE: usize = IODMASG_PREPARE_SPEC_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            cmd_id: 0,
            addr_bits: 0,
            max_sg_entries: 0,
            flags: 0,
            alignment_bytes: 0,
            max_segment_size: 0,
            dma_tag_cookie: 0,
            out_active_specs: 0,
            out_status: 0,
            out_total_generations: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_create_spec(
        cmd_id: u32,
        addr_bits: u8,
        max_sg_entries: u8,
        flags: u16,
        alignment_bytes: u32,
        max_segment_size: u64,
        dma_tag_cookie: u64,
    ) -> Self {
        Self {
            op: IODMA_OP_CREATE_SPEC,
            cmd_id,
            addr_bits,
            max_sg_entries,
            flags,
            alignment_bytes,
            max_segment_size,
            dma_tag_cookie,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_complete_release(cmd_id: u32) -> Self {
        Self {
            op: IODMA_OP_COMPLETE_RELEASE,
            cmd_id,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IODMASG_PREPARE_SPEC_WIRE_LEN] {
        let mut out = [0u8; IODMASG_PREPARE_SPEC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.cmd_id.to_le_bytes());
        out[8] = self.addr_bits;
        out[9] = self.max_sg_entries;
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.alignment_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.max_segment_size.to_le_bytes());
        out[24..32].copy_from_slice(&self.dma_tag_cookie.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_active_specs.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_status.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_total_generations.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IODMASG_PREPARE_SPEC_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            cmd_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            addr_bits: raw[8],
            max_sg_entries: raw[9],
            flags: u16::from_le_bytes([raw[10], raw[11]]),
            alignment_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            max_segment_size: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            dma_tag_cookie: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_active_specs: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_status: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_total_generations: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `IODMASG_IOC_GEN_SEGMENTS` (`0xC028_4402`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `cmd_id: u32`
/// - `[4..8]`   `run0_byte_len: u32`
/// - `[8..16]`  `run0_iova_base: u64`
/// - `[16..24]` `run1_iova_base: u64`
/// - `[24..28]` `run1_byte_len: u32`
/// - `[28..32]` `out_emitted_segments: u32`
/// - `[32..36]` `out_coalesced_merges: u32`
/// - `[36..40]` `out_first_seg_len: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoDmaSegmentGenWire {
    pub cmd_id: u32,
    pub run0_byte_len: u32,
    pub run0_iova_base: u64,
    pub run1_iova_base: u64,
    pub run1_byte_len: u32,
    pub out_emitted_segments: u32,
    pub out_coalesced_merges: u32,
    pub out_first_seg_len: u32,
}

const _: () = assert!(core::mem::size_of::<IoDmaSegmentGenWire>() == IODMASG_GEN_SEGMENTS_WIRE_LEN);

impl IoDmaSegmentGenWire {
    pub const SIZE: usize = IODMASG_GEN_SEGMENTS_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            cmd_id: 0,
            run0_byte_len: 0,
            run0_iova_base: 0,
            run1_iova_base: 0,
            run1_byte_len: 0,
            out_emitted_segments: 0,
            out_coalesced_merges: 0,
            out_first_seg_len: 0,
        }
    }

    #[inline]
    pub const fn new_single_run(cmd_id: u32, run0_iova_base: u64, run0_byte_len: u32) -> Self {
        Self {
            cmd_id,
            run0_byte_len,
            run0_iova_base,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_two_runs(
        cmd_id: u32,
        run0_iova_base: u64,
        run0_byte_len: u32,
        run1_iova_base: u64,
        run1_byte_len: u32,
    ) -> Self {
        Self {
            cmd_id,
            run0_byte_len,
            run0_iova_base,
            run1_iova_base,
            run1_byte_len,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IODMASG_GEN_SEGMENTS_WIRE_LEN] {
        let mut out = [0u8; IODMASG_GEN_SEGMENTS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.cmd_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.run0_byte_len.to_le_bytes());
        out[8..16].copy_from_slice(&self.run0_iova_base.to_le_bytes());
        out[16..24].copy_from_slice(&self.run1_iova_base.to_le_bytes());
        out[24..28].copy_from_slice(&self.run1_byte_len.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_emitted_segments.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_coalesced_merges.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_first_seg_len.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IODMASG_GEN_SEGMENTS_WIRE_LEN {
            return None;
        }
        Some(Self {
            cmd_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            run0_byte_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            run0_iova_base: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            run1_iova_base: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            run1_byte_len: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_emitted_segments: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_coalesced_merges: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_first_seg_len: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
