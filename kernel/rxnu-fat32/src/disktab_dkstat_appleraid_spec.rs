#![forbid(unsafe_code)]

//! Pure safe `#![no_std]` + `alloc` specification & inspector grounded in:
//! - `bsd/sys/disktab.h` (`DISKTAB`, `partition_t`, `disktab_t`)
//! - `bsd/sys/dkstat.h` (`tk_*` TTY counters, BSD `CP_*` / `CPUSTATES = 5`,
//!   and disk transfer latency/IOPS accumulator)
//! - Apple `CoreStorage` Physical Volume Header (`"CS"` at offset `0x58`, CRC-32C)
//! - Apple `AppleRAID` Header (`"AppleRAIDHeader"` magic, RAID level & geometry)

use alloc::string::String;

/// Default disktab path (`bsd/sys/disktab.h`).
pub const DISKTAB_PATH: &str = "/etc/disktab";
pub const DISKTAB_MAXDNMLEN: usize = 24;
pub const DISKTAB_MAXMPTLEN: usize = 16;
pub const DISKTAB_MAXFSTLEN: usize = 8;
pub const DISKTAB_MAXTYPLEN: usize = 24;
pub const DISKTAB_NBOOTS: usize = 2;
pub const DISKTAB_MAXBFLEN: usize = 24;
pub const DISKTAB_MAXHNLEN: usize = 32;
pub const DISKTAB_NPART: usize = 8;

/// BSD `dkstat.h` CPU state indices (`CPUSTATES = 5`).
pub const CP_USER: usize = 0;
pub const CP_NICE: usize = 1;
pub const CP_SYS: usize = 2;
pub const CP_INTR: usize = 3;
pub const CP_IDLE: usize = 4;
pub const CPUSTATES: usize = 5;

/// Apple CoreStorage Physical Volume header signature (`"CS"`) and offset.
pub const CORESTORAGE_SIG: &[u8; 2] = b"CS";
pub const CORESTORAGE_SIG_OFFSET: usize = 0x58;
pub const CORESTORAGE_MIN_HEADER_LEN: usize = 0x200;

/// AppleRAID header magic (`"AppleRAIDHeader"`).
pub const APPLERAID_MAGIC: &[u8; 15] = b"AppleRAIDHeader";
pub const APPLERAID_MIN_HEADER_LEN: usize = 0x60;

/// Partition descriptor mirroring `struct partition` (`partition_t`) in `bsd/sys/disktab.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisktabPartition {
    pub p_base: i32,
    pub p_size: i32,
    pub p_bsize: i16,
    pub p_fsize: i16,
    pub p_opt: u8,
    pub p_cpg: i16,
    pub p_density: i16,
    pub p_minfree: u8,
    pub p_newfs: u8,
    pub p_mountpt: String,
    pub p_automnt: u8,
    pub p_type: String,
}

impl Default for DisktabPartition {
    fn default() -> Self {
        Self {
            p_base: 0,
            p_size: 0,
            p_bsize: 0,
            p_fsize: 0,
            p_opt: b't',
            p_cpg: 0,
            p_density: 0,
            p_minfree: 0,
            p_newfs: 0,
            p_mountpt: String::new(),
            p_automnt: 0,
            p_type: String::new(),
        }
    }
}

/// Disk geometry and partition table mirroring `struct disktab` (`disktab_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisktabEntry {
    pub d_name: String,
    pub d_type: String,
    pub d_secsize: i32,
    pub d_ntracks: i32,
    pub d_nsectors: i32,
    pub d_ncylinders: i32,
    pub d_rpm: i32,
    pub d_front: i16,
    pub d_back: i16,
    pub d_ngroups: i16,
    pub d_ag_size: i16,
    pub d_ag_alts: i16,
    pub d_ag_off: i16,
    pub d_boot0_blkno: [i32; DISKTAB_NBOOTS],
    pub d_bootfile: String,
    pub d_hostname: String,
    pub d_rootpartition: u8,
    pub d_rwpartition: u8,
    pub d_partitions: [DisktabPartition; DISKTAB_NPART],
}

impl DisktabEntry {
    /// Returns the geometric total sector count (`tracks * sectors * cylinders`).
    pub const fn total_sectors(&self) -> u64 {
        if self.d_ntracks <= 0 || self.d_nsectors <= 0 || self.d_ncylinders <= 0 {
            return 0;
        }
        (self.d_ntracks as u64)
            .saturating_mul(self.d_nsectors as u64)
            .saturating_mul(self.d_ncylinders as u64)
    }

    /// Returns the number of partitions with `p_size > 0`.
    pub fn active_partitions(&self) -> usize {
        self.d_partitions.iter().filter(|p| p.p_size > 0).count()
    }

    /// Returns a reference to partition slot `idx` if in range `0..DISKTAB_NPART`.
    pub fn partition(&self, idx: usize) -> Option<&DisktabPartition> {
        self.d_partitions.get(idx)
    }
}

/// Terminal I/O counters declared in XNU `bsd/sys/dkstat.h` (`KERNEL_PRIVATE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DkstatTtyCounters {
    pub tk_cancc: u64,
    pub tk_nin: u64,
    pub tk_nout: u64,
    pub tk_rawcc: u64,
}

/// BSD `dkstat.h` 5-state CPU tick accumulator (`CP_USER..=CP_IDLE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DkstatCpuTicks {
    pub states: [u64; CPUSTATES],
}

impl DkstatCpuTicks {
    /// Adds `delta` ticks to the given CPU state index (`0..CPUSTATES`).
    pub fn record(&mut self, state: usize, delta: u64) {
        if state < CPUSTATES {
            self.states[state] = self.states[state].saturating_add(delta);
        }
    }

    /// Total ticks across all 5 states.
    pub fn total(&self) -> u64 {
        self.states
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    /// Non-idle ticks (`CP_USER + CP_NICE + CP_SYS + CP_INTR`).
    pub fn busy(&self) -> u64 {
        self.states[CP_USER]
            .saturating_add(self.states[CP_NICE])
            .saturating_add(self.states[CP_SYS])
            .saturating_add(self.states[CP_INTR])
    }

    /// Utilization in permille (`0..=1000`).
    pub fn utilization_permille(&self) -> u32 {
        let tot = self.total();
        if tot == 0 {
            return 0;
        }
        ((self.busy() as u128 * 1000) / (tot as u128)) as u32
    }
}

/// Per-disk I/O throughput, latency, and IOPS accumulator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskIoStatsAccumulator {
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub total_read_ns: u64,
    pub total_write_ns: u64,
    pub errors: u64,
}

impl DiskIoStatsAccumulator {
    pub fn record_read(&mut self, bytes: u64, latency_ns: u64) {
        self.reads = self.reads.saturating_add(1);
        self.read_bytes = self.read_bytes.saturating_add(bytes);
        self.total_read_ns = self.total_read_ns.saturating_add(latency_ns);
    }

    pub fn record_write(&mut self, bytes: u64, latency_ns: u64) {
        self.writes = self.writes.saturating_add(1);
        self.write_bytes = self.write_bytes.saturating_add(bytes);
        self.total_write_ns = self.total_write_ns.saturating_add(latency_ns);
    }

    pub fn record_error(&mut self) {
        self.errors = self.errors.saturating_add(1);
    }

    pub const fn avg_read_latency_ns(&self) -> u64 {
        if self.reads == 0 {
            0
        } else {
            self.total_read_ns / self.reads
        }
    }

    pub const fn avg_write_latency_ns(&self) -> u64 {
        if self.writes == 0 {
            0
        } else {
            self.total_write_ns / self.writes
        }
    }

    /// Computes aggregate IOPS over a measurement window in nanoseconds.
    pub fn iops_for_window_ns(&self, window_ns: u64) -> u64 {
        if window_ns == 0 {
            return 0;
        }
        let ops = self.reads.saturating_add(self.writes) as u128;
        ((ops * 1_000_000_000u128) / (window_ns as u128)) as u64
    }
}

/// Errors produced by non-destructive Apple volume header probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeProbeError {
    TruncatedBuffer,
    InvalidSignature,
    Crc32cMismatch { expected: u32, actual: u32 },
    InvalidBlockSize,
}

/// Castagnoli CRC-32C (`0x82F6_3B78`) used by Apple CoreStorage headers.
pub fn crc32c_castagnoli(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Parsed Apple CoreStorage Physical Volume Header (`"CS"` at offset `0x58`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreStorageHeader {
    pub crc32c: u32,
    pub crc32c_seed: u32,
    pub version: u16,
    pub block_type: u16,
    pub block_size: u32,
    pub physical_size: u64,
    pub pv_uuid: [u8; 16],
    pub vg_uuid: [u8; 16],
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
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

/// Non-destructively probes a 512-byte Apple CoreStorage volume header.
///
/// Layout:
/// - `0x00..0x04`: `crc32c` (LE, computed over `0x08..0x200`)
/// - `0x04..0x08`: `crc32c_seed` (LE)
/// - `0x08..0x0A`: `version` (LE)
/// - `0x0A..0x0C`: `block_type` (LE)
/// - `0x38..0x3C`: `block_size` (LE, power-of-two >= 512)
/// - `0x40..0x48`: `physical_size` (LE)
/// - `0x58..0x5A`: `"CS"` signature
/// - `0x120..0x130`: `pv_uuid`
/// - `0x130..0x140`: `vg_uuid`
pub fn probe_corestorage_header(buf: &[u8]) -> Result<CoreStorageHeader, VolumeProbeError> {
    if buf.len() < CORESTORAGE_MIN_HEADER_LEN {
        return Err(VolumeProbeError::TruncatedBuffer);
    }
    if &buf[CORESTORAGE_SIG_OFFSET..CORESTORAGE_SIG_OFFSET + 2] != CORESTORAGE_SIG {
        return Err(VolumeProbeError::InvalidSignature);
    }
    let expected = read_u32_le(buf, 0x00);
    let actual = crc32c_castagnoli(&buf[0x08..CORESTORAGE_MIN_HEADER_LEN]);
    if expected != actual {
        return Err(VolumeProbeError::Crc32cMismatch { expected, actual });
    }
    let block_size = read_u32_le(buf, 0x38);
    if block_size < 512 || !block_size.is_power_of_two() {
        return Err(VolumeProbeError::InvalidBlockSize);
    }
    let mut pv_uuid = [0u8; 16];
    let mut vg_uuid = [0u8; 16];
    pv_uuid.copy_from_slice(&buf[0x120..0x130]);
    vg_uuid.copy_from_slice(&buf[0x130..0x140]);
    Ok(CoreStorageHeader {
        crc32c: expected,
        crc32c_seed: read_u32_le(buf, 0x04),
        version: read_u16_le(buf, 0x08),
        block_type: read_u16_le(buf, 0x0A),
        block_size,
        physical_size: read_u64_le(buf, 0x40),
        pv_uuid,
        vg_uuid,
    })
}

/// AppleRAID array topology level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleRaidLevel {
    Concat,
    Stripe,
    Mirror,
    Unknown(u32),
}

impl AppleRaidLevel {
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Concat,
            1 => Self::Stripe,
            2 => Self::Mirror,
            other => Self::Unknown(other),
        }
    }
}

/// Parsed AppleRAID metadata header (`"AppleRAIDHeader"` magic at offset `0x00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleRaidHeader {
    pub version: u32,
    pub level: AppleRaidLevel,
    pub chunk_size: u32,
    pub member_index: u32,
    pub member_count: u32,
    pub sequence_number: u64,
    pub set_uuid: [u8; 16],
    pub member_uuid: [u8; 16],
}

/// Non-destructively probes an AppleRAID header buffer.
///
/// Layout:
/// - `0x00..0x0F`: `"AppleRAIDHeader"` magic (15 bytes, NUL-padded to `0x10`)
/// - `0x10..0x14`: `version` (LE)
/// - `0x14..0x18`: `level` (LE: 0=Concat, 1=Stripe, 2=Mirror)
/// - `0x18..0x1C`: `chunk_size` (LE)
/// - `0x1C..0x20`: `member_index` (LE)
/// - `0x20..0x24`: `member_count` (LE)
/// - `0x28..0x30`: `sequence_number` (LE)
/// - `0x30..0x40`: `set_uuid`
/// - `0x40..0x50`: `member_uuid`
pub fn probe_appleraid_header(buf: &[u8]) -> Result<AppleRaidHeader, VolumeProbeError> {
    if buf.len() < APPLERAID_MIN_HEADER_LEN {
        return Err(VolumeProbeError::TruncatedBuffer);
    }
    if &buf[0..APPLERAID_MAGIC.len()] != APPLERAID_MAGIC {
        return Err(VolumeProbeError::InvalidSignature);
    }
    let chunk_size = read_u32_le(buf, 0x18);
    if chunk_size != 0 && !chunk_size.is_power_of_two() {
        return Err(VolumeProbeError::InvalidBlockSize);
    }
    let mut set_uuid = [0u8; 16];
    let mut member_uuid = [0u8; 16];
    set_uuid.copy_from_slice(&buf[0x30..0x40]);
    member_uuid.copy_from_slice(&buf[0x40..0x50]);
    Ok(AppleRaidHeader {
        version: read_u32_le(buf, 0x10),
        level: AppleRaidLevel::from_raw(read_u32_le(buf, 0x14)),
        chunk_size,
        member_index: read_u32_le(buf, 0x1C),
        member_count: read_u32_le(buf, 0x20),
        sequence_number: read_u64_le(buf, 0x28),
        set_uuid,
        member_uuid,
    })
}

/// Unified result of a non-destructive Apple volume header probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbedVolumeFormat {
    CoreStorage(CoreStorageHeader),
    AppleRaid(AppleRaidHeader),
    Unknown,
}

/// Probes `buf` for either an `AppleRAIDHeader` or a CRC-verified `CoreStorage` header.
pub fn probe_apple_volume_header(buf: &[u8]) -> ProbedVolumeFormat {
    if let Ok(raid) = probe_appleraid_header(buf) {
        return ProbedVolumeFormat::AppleRaid(raid);
    }
    if let Ok(cs) = probe_corestorage_header(buf) {
        return ProbedVolumeFormat::CoreStorage(cs);
    }
    ProbedVolumeFormat::Unknown
}
