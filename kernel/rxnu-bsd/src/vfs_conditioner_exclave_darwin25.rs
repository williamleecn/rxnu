#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity definitions for:
//! - `bsd/vfs/vfs_disk_conditioner.h` / `vfs_disk_conditioner.c` & `bsd/sys/fsctl.h`
//! - `bsd/vfs/vfs_io_compression_stats.h` / `vfs_io_compression_stats.c` & `bsd/sys/vnode.h`
//! - `bsd/vfs/vfs_exclave_fs.h`
//!
//! Verified notes from `xnu-12377.121.6`:
//! - `disk_conditioner_info` is 64 bytes on LP64 x86_64 (56 bytes of fields + 8-byte alignment tail).
//!   `DISK_CONDITIONER_IOC_GET = _IOR('A', 18, disk_conditioner_info) = 0x4040_4112`.
//!   `DISK_CONDITIONER_IOC_SET = _IOW('A', 19, disk_conditioner_info) = 0x8040_4113`.
//! - `vfs_disk_conditioner.c:141-145` interprets `*_throughput_mbps` as binary megabits/sec:
//!   `bytes_per_sec = mbps * 1024 * 1024 / 8`.
//! - `struct io_compression_stats` (`360` B) lives in `bsd/sys/vnode.h:2749-2754` rather than
//!   `bsd/sys/fsctl.h`; no `IO_COMPRESSION_STATS_*` `_IOWR` macro is defined in `fsctl.h`.
//! - `exclave_fs_dirent_t` (`bsd/vfs/vfs_exclave_fs.h:35-43`) is `52` bytes packed
//!   (`4 + 20 + 4 + 4 + 4 + 8 + 8 = 52`), not 48 bytes.

use alloc::vec::Vec;

// ============================================================================
// 1. VFS Disk Conditioner (bsd/sys/fsctl.h & bsd/vfs/vfs_disk_conditioner.{h,c})
// ============================================================================

/// Darwin `ioccom.h` encoding helpers.
pub const IOCPARM_MASK: u32 = 0x1FFF;
pub const IOC_OUT: u32 = 0x4000_0000;
pub const IOC_IN: u32 = 0x8000_0000;
pub const IOC_INOUT: u32 = IOC_IN | IOC_OUT;

#[inline]
pub const fn iocbasecmd(cmd: u32) -> u32 {
    cmd & !(IOCPARM_MASK << 16)
}

#[inline]
pub const fn ior(group: u8, num: u8, size: usize) -> u32 {
    IOC_OUT | (((size as u32) & IOCPARM_MASK) << 16) | ((group as u32) << 8) | (num as u32)
}

#[inline]
pub const fn iow(group: u8, num: u8, size: usize) -> u32 {
    IOC_IN | (((size as u32) & IOCPARM_MASK) << 16) | ((group as u32) << 8) | (num as u32)
}

pub const DISK_CONDITIONER_INFO_WIRE_LEN: usize = 64;

/// `disk_conditioner_info` revision 2 (`bsd/sys/fsctl.h:246-259`), LP64 x86_64 layout (`64` B).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskConditionerInfoWire {
    pub enabled: i32,
    pub _pad0: u32,
    pub access_time_usec: u64,
    pub read_throughput_mbps: u64,
    pub write_throughput_mbps: u64,
    pub is_ssd: i32,
    pub ioqueue_depth: u32,
    pub maxreadcnt: u32,
    pub maxwritecnt: u32,
    pub segreadcnt: u32,
    pub segwritecnt: u32,
    pub _pad_tail: [u8; 8],
}

const _: () =
    assert!(core::mem::size_of::<DiskConditionerInfoWire>() == DISK_CONDITIONER_INFO_WIRE_LEN);

pub const DISK_CONDITIONER_IOC_GET: u32 = ior(b'A', 18, DISK_CONDITIONER_INFO_WIRE_LEN);
pub const DISK_CONDITIONER_FSCTL_GET: u32 = iocbasecmd(DISK_CONDITIONER_IOC_GET);
pub const DISK_CONDITIONER_IOC_SET: u32 = iow(b'A', 19, DISK_CONDITIONER_INFO_WIRE_LEN);
pub const DISK_CONDITIONER_FSCTL_SET: u32 = iocbasecmd(DISK_CONDITIONER_IOC_SET);

impl DiskConditionerInfoWire {
    pub fn encode(&self) -> [u8; DISK_CONDITIONER_INFO_WIRE_LEN] {
        let mut out = [0u8; DISK_CONDITIONER_INFO_WIRE_LEN];
        out[0..4].copy_from_slice(&self.enabled.to_le_bytes());
        out[4..8].copy_from_slice(&self._pad0.to_le_bytes());
        out[8..16].copy_from_slice(&self.access_time_usec.to_le_bytes());
        out[16..24].copy_from_slice(&self.read_throughput_mbps.to_le_bytes());
        out[24..32].copy_from_slice(&self.write_throughput_mbps.to_le_bytes());
        out[32..36].copy_from_slice(&self.is_ssd.to_le_bytes());
        out[36..40].copy_from_slice(&self.ioqueue_depth.to_le_bytes());
        out[40..44].copy_from_slice(&self.maxreadcnt.to_le_bytes());
        out[44..48].copy_from_slice(&self.maxwritecnt.to_le_bytes());
        out[48..52].copy_from_slice(&self.segreadcnt.to_le_bytes());
        out[52..56].copy_from_slice(&self.segwritecnt.to_le_bytes());
        out[56..64].copy_from_slice(&self._pad_tail);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DISK_CONDITIONER_INFO_WIRE_LEN {
            return None;
        }
        let mut pad_tail = [0u8; 8];
        pad_tail.copy_from_slice(&raw[56..64]);
        Some(Self {
            enabled: i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            _pad0: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            access_time_usec: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            read_throughput_mbps: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            write_throughput_mbps: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            is_ssd: i32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            ioqueue_depth: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            maxreadcnt: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            maxwritecnt: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
            segreadcnt: u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]),
            segwritecnt: u32::from_le_bytes([raw[52], raw[53], raw[54], raw[55]]),
            _pad_tail: pad_tail,
        })
    }
}

/// Estimates conditioned I/O latency in microseconds (`vfs_disk_conditioner.c:132-145`).
/// Throughput uses XNU's binary megabits/sec unit: `bytes_per_sec = mbps * 1024 * 1024 / 8`.
#[must_use]
pub const fn estimate_conditioned_io_delay_usec(
    info: &DiskConditionerInfoWire,
    byte_len: u64,
    is_write: bool,
) -> u64 {
    if info.enabled == 0 {
        return 0;
    }
    let mut delay = info.access_time_usec;
    let mbps = if is_write {
        info.write_throughput_mbps
    } else {
        info.read_throughput_mbps
    };
    if mbps > 0 {
        let bytes_per_sec = mbps.saturating_mul(1024 * 1024 / 8);
        if bytes_per_sec > 0 {
            let xfer_usec = (byte_len as u128)
                .saturating_mul(1_000_000u128)
                .saturating_div(bytes_per_sec as u128);
            let xfer_u64 = if xfer_usec > u64::MAX as u128 {
                u64::MAX
            } else {
                xfer_usec as u64
            };
            delay = delay.saturating_add(xfer_u64);
        }
    }
    delay
}

/// Clamps an I/O transfer count to the effective mount `maxreadcnt`/`maxwritecnt`.
#[must_use]
pub const fn clamp_mount_io_count(
    info: &DiskConditionerInfoWire,
    requested: u32,
    mount_default_max: u32,
    is_write: bool,
) -> u32 {
    if info.enabled == 0 {
        return if requested > mount_default_max && mount_default_max > 0 {
            mount_default_max
        } else {
            requested
        };
    }
    let limit = if is_write {
        info.maxwritecnt
    } else {
        info.maxreadcnt
    };
    let effective = if limit == 0 { mount_default_max } else { limit };
    if effective > 0 && requested > effective {
        effective
    } else {
        requested
    }
}

// ============================================================================
// 2. VFS I/O Compression Stats (vfs_io_compression_stats.{h,c} & sys/vnode.h)
// ============================================================================

pub const IO_COMPRESSION_STATS_DEFAULT_BLOCK_SIZE: usize = 4 * 1024;
pub const IO_COMPRESSION_STATS_MIN_BLOCK_SIZE: usize = 4 * 1024;
pub const IO_COMPRESSION_STATS_MAX_BLOCK_SIZE: usize = 1024 * 1024 * 1024;

pub const IOCS_STORE_BUFFER_NUM_SLOTS: usize = 10_000;
pub const IOCS_BUFFER_NUM_SIZE_BUCKETS: usize = 10;
pub const IOCS_BUFFER_MAX_BUCKET: usize = 9;
pub const IOCS_BUFFER_NUM_COMPRESSION_BUCKETS: usize = 7;
pub const IOCS_BLOCK_NUM_SIZE_BUCKETS: usize = 16;

pub const IOCS_SBE_PATH_LEN: usize = 128;
pub const IOCS_PATH_START_BYTES_TO_COPY: usize = 108;
pub const IOCS_PATH_END_BYTES_TO_COPY: usize = 20;

pub const IOCS_SYSCTL_LIVE: u32 = 0x0000_0001;
pub const IOCS_SYSCTL_STORE_BUFFER_RD_ONLY: u32 = 0x0000_0002;
pub const IOCS_SYSCTL_STORE_BUFFER_MARK: u32 = 0x0000_0004;

pub const IO_COMPRESSION_STATS_WIRE_LEN: usize =
    8 + 8 + (IOCS_BUFFER_NUM_SIZE_BUCKETS * IOCS_BUFFER_NUM_COMPRESSION_BUCKETS * 4)
        + (IOCS_BLOCK_NUM_SIZE_BUCKETS * 4); // 360 bytes

/// `struct io_compression_stats` (`bsd/sys/vnode.h:2749-2754`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoCompressionStatsWire {
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub buffer_size_compression_dist:
        [[u32; IOCS_BUFFER_NUM_COMPRESSION_BUCKETS]; IOCS_BUFFER_NUM_SIZE_BUCKETS],
    pub block_compressed_size_dist: [u32; IOCS_BLOCK_NUM_SIZE_BUCKETS],
}

impl Default for IoCompressionStatsWire {
    fn default() -> Self {
        Self {
            uncompressed_size: 0,
            compressed_size: 0,
            buffer_size_compression_dist: [[0; IOCS_BUFFER_NUM_COMPRESSION_BUCKETS];
                IOCS_BUFFER_NUM_SIZE_BUCKETS],
            block_compressed_size_dist: [0; IOCS_BLOCK_NUM_SIZE_BUCKETS],
        }
    }
}

impl IoCompressionStatsWire {
    pub fn encode(&self) -> [u8; IO_COMPRESSION_STATS_WIRE_LEN] {
        let mut out = [0u8; IO_COMPRESSION_STATS_WIRE_LEN];
        let mut off = 0;
        out[off..off + 8].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        off += 8;
        out[off..off + 8].copy_from_slice(&self.compressed_size.to_le_bytes());
        off += 8;
        for row in &self.buffer_size_compression_dist {
            for &cell in row {
                out[off..off + 4].copy_from_slice(&cell.to_le_bytes());
                off += 4;
            }
        }
        for &b in &self.block_compressed_size_dist {
            out[off..off + 4].copy_from_slice(&b.to_le_bytes());
            off += 4;
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IO_COMPRESSION_STATS_WIRE_LEN {
            return None;
        }
        let mut off = 0;
        let uncompressed_size = u64::from_le_bytes([
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ]);
        off += 8;
        let compressed_size = u64::from_le_bytes([
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ]);
        off += 8;
        let mut buffer_size_compression_dist =
            [[0u32; IOCS_BUFFER_NUM_COMPRESSION_BUCKETS]; IOCS_BUFFER_NUM_SIZE_BUCKETS];
        for row in &mut buffer_size_compression_dist {
            for cell in row.iter_mut() {
                *cell = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
                off += 4;
            }
        }
        let mut block_compressed_size_dist = [0u32; IOCS_BLOCK_NUM_SIZE_BUCKETS];
        for b in &mut block_compressed_size_dist {
            *b = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            off += 4;
        }
        Some(Self {
            uncompressed_size,
            compressed_size,
            buffer_size_compression_dist,
            block_compressed_size_dist,
        })
    }
}

/// Pure accumulator matching `vfs_io_compression_stats.c:335-361`.
#[derive(Debug, Clone, Default)]
pub struct IoCompressionStatsAccumulator {
    pub stats: IoCompressionStatsWire,
}

impl IoCompressionStatsAccumulator {
    #[inline]
    pub const fn new() -> Self {
        Self {
            stats: IoCompressionStatsWire {
                uncompressed_size: 0,
                compressed_size: 0,
                buffer_size_compression_dist: [[0; IOCS_BUFFER_NUM_COMPRESSION_BUCKETS];
                    IOCS_BUFFER_NUM_SIZE_BUCKETS],
                block_compressed_size_dist: [0; IOCS_BLOCK_NUM_SIZE_BUCKETS],
            },
        }
    }

    #[inline]
    pub const fn size_bucket(size: u32) -> usize {
        if size <= 4096 {
            return 0;
        }
        if size > 1024 * 1024 {
            return IOCS_BUFFER_MAX_BUCKET;
        }
        let log2down = 31 - (size - 1).leading_zeros();
        let idx = log2down.saturating_sub(11) as usize;
        if idx > IOCS_BUFFER_MAX_BUCKET {
            IOCS_BUFFER_MAX_BUCKET
        } else {
            idx
        }
    }

    #[inline]
    pub const fn compressibility_bucket(uncompressed_size: u32, compressed_size: u32) -> usize {
        if uncompressed_size == 0 || compressed_size >= uncompressed_size {
            return 0;
        }
        let saved_pc = ((uncompressed_size - compressed_size) as u64 * 100)
            / (uncompressed_size as u64);
        if saved_pc == 0 {
            return 0;
        }
        let log2down = 63 - saved_pc.leading_zeros();
        let idx = log2down as usize;
        if idx >= IOCS_BUFFER_NUM_COMPRESSION_BUCKETS {
            IOCS_BUFFER_NUM_COMPRESSION_BUCKETS - 1
        } else {
            idx
        }
    }

    pub fn record_buffer(&mut self, uncompressed_size: u32, compressed_size: u32) {
        self.stats.uncompressed_size = self
            .stats
            .uncompressed_size
            .saturating_add(uncompressed_size as u64);
        self.stats.compressed_size = self
            .stats
            .compressed_size
            .saturating_add(compressed_size as u64);
        let sb = Self::size_bucket(uncompressed_size);
        let cb = Self::compressibility_bucket(uncompressed_size, compressed_size);
        self.stats.buffer_size_compression_dist[sb][cb] =
            self.stats.buffer_size_compression_dist[sb][cb].saturating_add(1);
    }

    pub fn record_block(&mut self, compressed_block_bytes: u32) {
        let bucket = (compressed_block_bytes / 256) as usize;
        let idx = if bucket >= IOCS_BLOCK_NUM_SIZE_BUCKETS {
            IOCS_BLOCK_NUM_SIZE_BUCKETS - 1
        } else {
            bucket
        };
        self.stats.block_compressed_size_dist[idx] =
            self.stats.block_compressed_size_dist[idx].saturating_add(1);
    }
}

// ============================================================================
// 3. ExclaveFS (bsd/vfs/vfs_exclave_fs.h)
// ============================================================================

pub const EXCLAVE_FS_BASEDIR_ROOT_ID: u64 = 0;

pub const EXCLAVE_FS_SYNC_OP_BARRIER: u64 = 0;
pub const EXCLAVE_FS_SYNC_OP_FULL: u64 = 1;
pub const EXCLAVE_FS_SYNC_OP_UBC: u64 = 2;

pub const EXCLAVE_FS_REGISTER_ENTITLEMENT: &str = "com.apple.private.vfs.exclave-fs-register";
pub const EXCLAVE_FS_LIST_ENTITLEMENT: &str = "com.apple.private.vfs.exclave-fs-list";

/// Exact packed byte size of `exclave_fs_dirent_t` (`bsd/vfs/vfs_exclave_fs.h:35-43`).
pub const EXCLAVE_FS_DIRENT_WIRE_LEN: usize = 52;

/// Packed `exclave_fs_dirent_t` wire header (`52` bytes packed).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExclaveFsDirentWire {
    pub length: u32,
    pub returned_attrs: [u32; 5],
    pub name_offset: i32,
    pub name_length: u32,
    pub obj_type: u32,
    pub file_id: u64,
    pub data_length: i64,
}

const _: () = assert!(core::mem::size_of::<ExclaveFsDirentWire>() == EXCLAVE_FS_DIRENT_WIRE_LEN);

impl ExclaveFsDirentWire {
    pub fn encode(&self) -> [u8; EXCLAVE_FS_DIRENT_WIRE_LEN] {
        let mut out = [0u8; EXCLAVE_FS_DIRENT_WIRE_LEN];
        let length = self.length;
        let attrs = self.returned_attrs;
        let name_offset = self.name_offset;
        let name_length = self.name_length;
        let obj_type = self.obj_type;
        let file_id = self.file_id;
        let data_length = self.data_length;
        out[0..4].copy_from_slice(&length.to_le_bytes());
        for (i, a) in attrs.iter().enumerate() {
            let start = 4 + i * 4;
            out[start..start + 4].copy_from_slice(&a.to_le_bytes());
        }
        out[24..28].copy_from_slice(&name_offset.to_le_bytes());
        out[28..32].copy_from_slice(&name_length.to_le_bytes());
        out[32..36].copy_from_slice(&obj_type.to_le_bytes());
        out[36..44].copy_from_slice(&file_id.to_le_bytes());
        out[44..52].copy_from_slice(&data_length.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EXCLAVE_FS_DIRENT_WIRE_LEN {
            return None;
        }
        let mut attrs = [0u32; 5];
        for (i, a) in attrs.iter_mut().enumerate() {
            let start = 4 + i * 4;
            *a = u32::from_le_bytes([raw[start], raw[start + 1], raw[start + 2], raw[start + 3]]);
        }
        Some(Self {
            length: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            returned_attrs: attrs,
            name_offset: i32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            name_length: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            obj_type: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            file_id: u64::from_le_bytes([
                raw[36], raw[37], raw[38], raw[39], raw[40], raw[41], raw[42], raw[43],
            ]),
            data_length: i64::from_le_bytes([
                raw[44], raw[45], raw[46], raw[47], raw[48], raw[49], raw[50], raw[51],
            ]),
        })
    }
}

/// Appends one `ExclaveFsDirentWire` + UTF-8 name bytes (aligned to 4 bytes) into `buf`.
pub fn push_exclave_dirent(
    buf: &mut Vec<u8>,
    obj_type: u32,
    file_id: u64,
    data_length: i64,
    returned_attrs: [u32; 5],
    name: &[u8],
) {
    let raw_len = EXCLAVE_FS_DIRENT_WIRE_LEN + name.len();
    let aligned_len = (raw_len + 3) & !3;
    let hdr = ExclaveFsDirentWire {
        length: aligned_len as u32,
        returned_attrs,
        name_offset: EXCLAVE_FS_DIRENT_WIRE_LEN as i32,
        name_length: name.len() as u32,
        obj_type,
        file_id,
        data_length,
    };
    buf.extend_from_slice(&hdr.encode());
    buf.extend_from_slice(name);
    let pad = aligned_len - raw_len;
    for _ in 0..pad {
        buf.push(0);
    }
}

/// Iterator over a packed stream of `ExclaveFsDirentWire` entries + inline names.
pub struct ExclaveFsDirentIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> ExclaveFsDirentIter<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl<'a> Iterator for ExclaveFsDirentIter<'a> {
    type Item = (ExclaveFsDirentWire, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let rem = self.buf.get(self.offset..)?;
        if rem.len() < EXCLAVE_FS_DIRENT_WIRE_LEN {
            return None;
        }
        let hdr = ExclaveFsDirentWire::decode(rem)?;
        let entry_len = hdr.length as usize;
        let name_off = hdr.name_offset;
        let name_len = hdr.name_length as usize;
        if entry_len < EXCLAVE_FS_DIRENT_WIRE_LEN || entry_len > rem.len() || name_off < 0 {
            return None;
        }
        let name_start = name_off as usize;
        let name_end = name_start.checked_add(name_len)?;
        if name_end > entry_len {
            return None;
        }
        let name = &rem[name_start..name_end];
        self.offset += entry_len;
        Some((hdr, name))
    }
}
