#![forbid(unsafe_code)]

//! QEMU/VirtIO `QCOW2` v2/v3 big-endian header codec and L1/L2 cluster-lookup
//! specification (`docs/interop/qcow2.txt`).
//!
//! All multi-byte header, L1 table, and L2 table fields are stored in **big-endian**
//! byte order.

/// `QCOW2` header magic: `"QFI\xfb"` (`0x5146_49FB`).
pub const QCOW2_MAGIC: u32 = 0x5146_49FB;
/// Legacy `QCOW2` v2 format version (`72`-byte header).
pub const QCOW2_VERSION_2: u32 = 2;
/// Extended `QCOW2` v3 format version (`>= 104`-byte header).
pub const QCOW2_VERSION_3: u32 = 3;

/// Fixed byte length of a `QCOW2` v2 header.
pub const QCOW2_V2_HEADER_LEN: usize = 72;
/// Minimum byte length of a `QCOW2` v3 header.
pub const QCOW2_V3_MIN_HEADER_LEN: usize = 104;

/// Minimum allowed `cluster_bits` (`512`-byte clusters).
pub const QCOW2_MIN_CLUSTER_BITS: u32 = 9;
/// Maximum allowed `cluster_bits` (`2 MiB` clusters).
pub const QCOW2_MAX_CLUSTER_BITS: u32 = 21;
/// Maximum allowed `refcount_order` (`64`-bit refcount entries).
pub const QCOW2_MAX_REFCOUNT_ORDER: u32 = 6;

/// Encryption methods (`crypt_method`).
pub const QCOW2_CRYPT_NONE: u32 = 0;
pub const QCOW2_CRYPT_AES: u32 = 1;
pub const QCOW2_CRYPT_LUKS: u32 = 2;

/// Cluster compression algorithms (`compression_type`, v3 optional byte at offset 104).
pub const QCOW2_COMP_DEFLATE: u8 = 0;
pub const QCOW2_COMP_ZSTD: u8 = 1;

/// `incompatible_features` bitflags (v3).
pub const QCOW2_INCOMPAT_DIRTY: u64 = 1;
pub const QCOW2_INCOMPAT_CORRUPT: u64 = 2;
pub const QCOW2_INCOMPAT_EXTERNAL_DATA: u64 = 4;
pub const QCOW2_INCOMPAT_COMPRESSION: u64 = 8;
pub const QCOW2_INCOMPAT_EXTL2: u64 = 16;

/// L1/L2 descriptor flag: cluster has refcount `1` (copy-on-write not required).
pub const OFLAG_COPIED: u64 = 1 << 63;
/// L2 descriptor flag: cluster is stored in compressed form.
pub const OFLAG_COMPRESSED: u64 = 1 << 62;
/// Mask extracting the 512-byte-aligned host byte offset of a standard L2 cluster.
pub const L2_STD_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
/// Standard L2 descriptor flag: cluster reads as all zeroes.
pub const L2_STD_ZERO_FLAG: u64 = 1 << 0;
/// Mask extracting the 512-byte-aligned host byte offset of an L2 table from an L1 entry.
pub const L1_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;

/// Decoded `QCOW2` v2 or v3 image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qcow2HeaderWire {
    pub magic: u32,
    pub version: u32,
    pub backing_file_offset: u64,
    pub backing_file_size: u32,
    pub cluster_bits: u32,
    pub size: u64,
    pub crypt_method: u32,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub nb_snapshots: u32,
    pub snapshots_offset: u64,
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub autoclear_features: u64,
    pub refcount_order: u32,
    pub header_length: u32,
    pub compression_type: u8,
}

impl Qcow2HeaderWire {
    /// Returns the logical cluster size in bytes (`1 << cluster_bits`).
    #[inline]
    pub const fn cluster_size(&self) -> u64 {
        1u64 << self.cluster_bits
    }

    /// Returns the number of 64-bit entries inside one L2 table cluster.
    #[inline]
    pub const fn l2_entries_per_cluster(&self) -> u64 {
        self.cluster_size() / 8
    }

    /// Returns `true` if `self` satisfies structural invariants for v2 or v3.
    pub const fn is_valid(&self) -> bool {
        if self.magic != QCOW2_MAGIC {
            return false;
        }
        if self.cluster_bits < QCOW2_MIN_CLUSTER_BITS
            || self.cluster_bits > QCOW2_MAX_CLUSTER_BITS
        {
            return false;
        }
        match self.version {
            QCOW2_VERSION_2 => true,
            QCOW2_VERSION_3 => {
                self.refcount_order <= QCOW2_MAX_REFCOUNT_ORDER
                    && self.header_length >= QCOW2_V3_MIN_HEADER_LEN as u32
                    && (self.header_length % 8) == 0
            }
            _ => false,
        }
    }
}

/// Result of decoding a 64-bit big-endian `QCOW2` L2 table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qcow2ClusterMapping {
    Unallocated,
    ZeroCluster,
    StandardHostOffset {
        host_byte_offset: u64,
        refcount_one: bool,
    },
    Compressed {
        host_byte_offset: u64,
        compressed_sectors: usize,
    },
}

#[inline]
fn read_be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_be_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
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

/// Parses and validates a big-endian `QCOW2` v2 (`72` B) or v3 (`>= 104` B) header.
pub fn parse_qcow2_header(bytes: &[u8]) -> Option<Qcow2HeaderWire> {
    if bytes.len() < QCOW2_V2_HEADER_LEN {
        return None;
    }
    let magic = read_be_u32(bytes, 0);
    let version = read_be_u32(bytes, 4);
    if magic != QCOW2_MAGIC {
        return None;
    }
    let cluster_bits = read_be_u32(bytes, 20);
    if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return None;
    }

    let (
        incompatible_features,
        compatible_features,
        autoclear_features,
        refcount_order,
        header_length,
        compression_type,
    ) = match version {
        QCOW2_VERSION_2 => (0, 0, 0, 4, QCOW2_V2_HEADER_LEN as u32, QCOW2_COMP_DEFLATE),
        QCOW2_VERSION_3 => {
            if bytes.len() < QCOW2_V3_MIN_HEADER_LEN {
                return None;
            }
            let rco = read_be_u32(bytes, 96);
            let hlen = read_be_u32(bytes, 100);
            if rco > QCOW2_MAX_REFCOUNT_ORDER
                || hlen < QCOW2_V3_MIN_HEADER_LEN as u32
                || (hlen % 8) != 0
                || bytes.len() < hlen as usize
            {
                return None;
            }
            let comp = if hlen >= 105 {
                bytes[104]
            } else {
                QCOW2_COMP_DEFLATE
            };
            (
                read_be_u64(bytes, 72),
                read_be_u64(bytes, 80),
                read_be_u64(bytes, 88),
                rco,
                hlen,
                comp,
            )
        }
        _ => return None,
    };

    Some(Qcow2HeaderWire {
        magic,
        version,
        backing_file_offset: read_be_u64(bytes, 8),
        backing_file_size: read_be_u32(bytes, 16),
        cluster_bits,
        size: read_be_u64(bytes, 24),
        crypt_method: read_be_u32(bytes, 32),
        l1_size: read_be_u32(bytes, 36),
        l1_table_offset: read_be_u64(bytes, 40),
        refcount_table_offset: read_be_u64(bytes, 48),
        refcount_table_clusters: read_be_u32(bytes, 56),
        nb_snapshots: read_be_u32(bytes, 60),
        snapshots_offset: read_be_u64(bytes, 64),
        incompatible_features,
        compatible_features,
        autoclear_features,
        refcount_order,
        header_length,
        compression_type,
    })
}

/// Encodes a [`Qcow2HeaderWire`] into a big-endian v2 (`72` B) or v3 (`>= 104` B) buffer.
pub fn encode_qcow2_header(hdr: &Qcow2HeaderWire) -> Option<alloc::vec::Vec<u8>> {
    if !hdr.is_valid() {
        return None;
    }
    let out_len = if hdr.version == QCOW2_VERSION_2 {
        QCOW2_V2_HEADER_LEN
    } else {
        hdr.header_length as usize
    };
    let mut out = alloc::vec![0u8; out_len];
    out[0..4].copy_from_slice(&hdr.magic.to_be_bytes());
    out[4..8].copy_from_slice(&hdr.version.to_be_bytes());
    out[8..16].copy_from_slice(&hdr.backing_file_offset.to_be_bytes());
    out[16..20].copy_from_slice(&hdr.backing_file_size.to_be_bytes());
    out[20..24].copy_from_slice(&hdr.cluster_bits.to_be_bytes());
    out[24..32].copy_from_slice(&hdr.size.to_be_bytes());
    out[32..36].copy_from_slice(&hdr.crypt_method.to_be_bytes());
    out[36..40].copy_from_slice(&hdr.l1_size.to_be_bytes());
    out[40..48].copy_from_slice(&hdr.l1_table_offset.to_be_bytes());
    out[48..56].copy_from_slice(&hdr.refcount_table_offset.to_be_bytes());
    out[56..60].copy_from_slice(&hdr.refcount_table_clusters.to_be_bytes());
    out[60..64].copy_from_slice(&hdr.nb_snapshots.to_be_bytes());
    out[64..72].copy_from_slice(&hdr.snapshots_offset.to_be_bytes());

    if hdr.version == QCOW2_VERSION_3 {
        out[72..80].copy_from_slice(&hdr.incompatible_features.to_be_bytes());
        out[80..88].copy_from_slice(&hdr.compatible_features.to_be_bytes());
        out[88..96].copy_from_slice(&hdr.autoclear_features.to_be_bytes());
        out[96..100].copy_from_slice(&hdr.refcount_order.to_be_bytes());
        out[100..104].copy_from_slice(&hdr.header_length.to_be_bytes());
        if out.len() >= 105 {
            out[104] = hdr.compression_type;
        }
    }
    Some(out)
}

/// Decodes a 64-bit `QCOW2` L2 entry using the exact `cluster_bits` compressed-descriptor split.
///
/// For compressed descriptors (`OFLAG_COMPRESSED` set), per `docs/interop/qcow2.txt`:
/// `x = 62 - (cluster_bits - 8)`, `host_byte_offset = entry & ((1 << x) - 1)`,
/// and `compressed_sectors = ((entry >> x) & ((1 << (62 - x)) - 1)) + 1`.
pub fn decode_l2_entry(entry: u64, cluster_bits: u32) -> Qcow2ClusterMapping {
    if (entry & OFLAG_COMPRESSED) != 0 {
        let x = 62u32.saturating_sub(cluster_bits.saturating_sub(8));
        let offset_mask = (1u64 << x) - 1;
        let sectors_bits = 62u32.saturating_sub(x);
        let sectors_mask = (1u64 << sectors_bits) - 1;
        let host_byte_offset = entry & offset_mask;
        let compressed_sectors = (((entry >> x) & sectors_mask) as usize) + 1;
        Qcow2ClusterMapping::Compressed {
            host_byte_offset,
            compressed_sectors,
        }
    } else if (entry & L2_STD_ZERO_FLAG) != 0 {
        Qcow2ClusterMapping::ZeroCluster
    } else {
        let host_byte_offset = entry & L2_STD_OFFSET_MASK;
        if host_byte_offset == 0 {
            Qcow2ClusterMapping::Unallocated
        } else {
            Qcow2ClusterMapping::StandardHostOffset {
                host_byte_offset,
                refcount_one: (entry & OFLAG_COPIED) != 0,
            }
        }
    }
}

/// Encodes a compressed L2 descriptor from `(host_byte_offset, compressed_sectors, cluster_bits)`.
pub fn encode_compressed_l2_entry(
    host_byte_offset: u64,
    compressed_sectors: usize,
    cluster_bits: u32,
) -> Option<u64> {
    if compressed_sectors == 0
        || !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits)
    {
        return None;
    }
    let x = 62u32 - (cluster_bits - 8);
    let offset_mask = (1u64 << x) - 1;
    let sectors_bits = 62u32 - x;
    let sectors_mask = (1u64 << sectors_bits) - 1;
    let stored = (compressed_sectors - 1) as u64;
    if host_byte_offset > offset_mask || stored > sectors_mask {
        return None;
    }
    Some(OFLAG_COMPRESSED | (stored << x) | host_byte_offset)
}

/// Resolves a guest virtual byte offset through the L1 table and an L2 entry reader closure.
pub fn resolve_guest_offset_via_l1_l2<F>(
    header: &Qcow2HeaderWire,
    l1_table: &[u64],
    guest_offset: u64,
    read_l2_entry: F,
) -> Option<Qcow2ClusterMapping>
where
    F: FnOnce(u64, usize) -> Option<u64>,
{
    if !header.is_valid() || guest_offset >= header.size {
        return None;
    }
    let cluster_size = header.cluster_size();
    let l2_entries = header.l2_entries_per_cluster();
    let cluster_idx = guest_offset / cluster_size;
    let l1_idx = usize::try_from(cluster_idx / l2_entries).ok()?;
    let l2_idx = usize::try_from(cluster_idx % l2_entries).ok()?;
    let l1_entry = *l1_table.get(l1_idx)?;
    let l2_table_offset = l1_entry & L1_OFFSET_MASK;
    if l2_table_offset == 0 {
        return Some(Qcow2ClusterMapping::Unallocated);
    }
    let l2_entry = read_l2_entry(l2_table_offset, l2_idx)?;
    Some(decode_l2_entry(l2_entry, header.cluster_bits))
}

/// Adds the intra-cluster offset to a [`Qcow2ClusterMapping::StandardHostOffset`].
#[inline]
pub const fn standard_host_byte_offset(
    mapping: Qcow2ClusterMapping,
    guest_offset: u64,
    cluster_bits: u32,
) -> Option<u64> {
    match mapping {
        Qcow2ClusterMapping::StandardHostOffset {
            host_byte_offset, ..
        } => {
            let mask = (1u64 << cluster_bits) - 1;
            host_byte_offset.checked_add(guest_offset & mask)
        }
        _ => None,
    }
}
