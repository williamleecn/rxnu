#![forbid(unsafe_code)]

//! Stage M204 (`v39.4.0`, Phase XLI) — BSD `/dev/v9p0` OASIS VirtIO 1.2 Plan 9 `9P2000.L` IPC Tag
//! RPC Transport (`virtio-9p-pci`, `1af4:1049`, Secondary PCIe Bus `08:00.0` behind `00:1e.7`
//! `pcie-root-port` `rp8`, completing the full 8-function `00:1e.0..00:1e.7` root-port cluster,
//! Intel VT-d Domain `41`, `IOVA = 0x5200_0000`) Character Device `ioctl` Constants (`0x4030_3901`,
//! `0xC020_3902`), `Virtio9pInfoWire` (`48B`) & `Virtio9pRpcProbeWire` (`32B`) Codecs, and
//! `sysctl kern.pci_virtio_9p_summary` (`[1, 285]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;
use core::mem::{offset_of, size_of};

/// VFS character device path for the VirtIO 1.2 `9P2000.L` IPC controller `/dev/v9p0`.
pub const DEV_V9P0_PATH: &str = "/dev/v9p0";

/// `sysctl` MIB leaf OID and canonical name for `kern.pci_virtio_9p_summary` (`[CTL_KERN = 1, 285]`).
pub const KERN_PCI_VIRTIO_9P_SUMMARY_OID: i32 = 285;
pub const CTL_KERN_PCI_VIRTIO_9P_SUMMARY: i32 = KERN_PCI_VIRTIO_9P_SUMMARY_OID;
pub const KERN_PCI_VIRTIO_9P_SUMMARY_NAME: &str = "kern.pci_virtio_9p_summary";

/// Red Hat / OASIS VirtIO `9P2000.L` (`virtio-9p-pci` / `v9p0`) PCI Vendor & Device IDs (`1af4:1049`).
pub const VIRTIO_9P_VENDOR_ID: u16 = 0x1af4;
pub const VIRTIO_9P_DEVICE_ID: u16 = 0x1049;
pub const VIRTIO_9P_BSD_VENDOR_ID: u16 = VIRTIO_9P_VENDOR_ID;
pub const VIRTIO_9P_BSD_DEVICE_ID: u16 = VIRTIO_9P_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`41`), Secondary PCIe Bus (`8`, `08:00.0` behind `00:1e.7` `rp8`),
/// Modern MMIO `BAR4` span (`16_384` bytes), and VT-d Bus-Master DMA IOVA base (`0x5200_0000`).
pub const VTD_VIRTIO_9P_DOMAIN_ID: u16 = 41;
pub const VIRTIO_9P_VTD_DOMAIN_ID: u16 = VTD_VIRTIO_9P_DOMAIN_ID;
pub const VIRTIO_9P_DEFAULT_BUS: u8 = 8;
pub const VIRTIO_9P_SECONDARY_BUS_DEFAULT: u8 = VIRTIO_9P_DEFAULT_BUS;
pub const VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT: u64 = 16_384;
pub const VIRTIO_9P_DMA_IOVA_BASE: u64 = 0x5200_0000;
pub const VIRTIO_9P_DMA_IOVA_BASE_DEFAULT: u64 = VIRTIO_9P_DMA_IOVA_BASE;

/// Plan 9 `9P2000.L` default/bounded `msize` (`8192` default, `4096..=65536` probe bounds) and
/// canonical 14-byte IPC mount tag (`b"rxnu_ipc_tag00"`, padded to `16` bytes on the wire).
pub const VIRTIO_9P_DEFAULT_MSIZE: u32 = 8_192;
pub const VIRTIO_9P_MIN_MSIZE: u32 = 4_096;
pub const VIRTIO_9P_MAX_MSIZE: u32 = 65_536;
pub const VIRTIO_9P_DEFAULT_TAG: &[u8; 14] = b"rxnu_ipc_tag00";
pub const VIRTIO_9P_DEFAULT_TAG_LEN: u8 = 14;
pub const VIRTIO_9P_MOUNT_TAG_WIRE_BYTES: usize = 16;
pub const VIRTIO_9P_DEFAULT_MOUNT_TAG_16B: [u8; 16] = *b"rxnu_ipc_tag00\0\0";

/// `/dev/v9p0` `V9P_IOC_RPC_PROBE` `9P2000.L` RPC probe opcodes and deterministic fallback digest seed.
pub const V9P_OP_TVERSION_PROBE: u32 = 1;
pub const V9P_OP_TATTACH_CLUNK_PROBE: u32 = 2;
pub const VIRTIO_9P_PROBE_OP_TVERSION: u32 = V9P_OP_TVERSION_PROBE;
pub const VIRTIO_9P_PROBE_OP_TATTACH_CLUNK: u32 = V9P_OP_TATTACH_CLUNK_PROBE;
pub const VIRTIO_9P_FALLBACK_DIGEST_SIG: u64 = 0x1AF4_1049_3950_324C;

/// Fixed wire payload byte lengths for `/dev/v9p0` Darwin `ioctl` commands.
pub const V9P_INFO_WIRE_LEN: usize = 48;
pub const V9P_RPC_PROBE_WIRE_LEN: usize = 32;
pub const VIRTIO_9P_INFO_WIRE_LEN: usize = V9P_INFO_WIRE_LEN;
pub const VIRTIO_9P_RPC_PROBE_WIRE_LEN: usize = V9P_RPC_PROBE_WIRE_LEN;

/// Darwin `ioctl` `_IOR('9', 1, Virtio9pInfoWire)` (`48` bytes): queries `virtio-9p-pci`
/// (`1af4:1049`) PCI IDs, Intel VT-d domain (`41`), secondary PCIe bus (`8`), hardware presence,
/// negotiated `9P2000.L` `msize` (`8192`), mount tag (`"rxnu_ipc_tag00"`, `tag_len = 14`), Modern
/// MMIO `BAR4` byte span (`16384`), and VT-d DMA IOVA base (`0x5200_0000`).
pub const V9P_IOC_GET_INFO: u64 = 0x4030_3901;

/// Darwin `ioctl` `_IOWR('9', 2, Virtio9pRpcProbeWire)` (`32` bytes): superuser-gated
/// (`euid == 0`) `9P2000.L` `Tversion/Rversion` (`op = 1`) or `Tattach/Rattach + Tclunk/Rclunk`
/// (`op = 2`) Split Virtqueue `0` DMA RPC probe.
pub const V9P_IOC_RPC_PROBE: u64 = 0xC020_3902;

/// Normalizes a `(mount_tag, tag_len)` pair, falling back to `b"rxnu_ipc_tag00\0\0"` (`14` bytes)
/// when `tag_len == 0` or all leading tag bytes are NUL.
#[inline]
pub fn sanitize_virtio_9p_mount_tag(mount_tag: [u8; 16], tag_len: u8) -> ([u8; 16], u8) {
    let clamped = (tag_len as usize).min(VIRTIO_9P_MOUNT_TAG_WIRE_BYTES);
    let mut clean = [0u8; VIRTIO_9P_MOUNT_TAG_WIRE_BYTES];
    let mut actual = 0usize;
    while actual < clamped && mount_tag[actual] != 0 {
        clean[actual] = mount_tag[actual];
        actual += 1;
    }
    if actual == 0 {
        (VIRTIO_9P_DEFAULT_MOUNT_TAG_16B, VIRTIO_9P_DEFAULT_TAG_LEN)
    } else {
        (clean, actual as u8)
    }
}

/// 48-byte wire payload returned by `ioctl(fd, V9P_IOC_GET_INFO, &mut info)` (`0x4030_3901`):
/// - `[0..2]`   `vendor_id: u16`        (little-endian PCI vendor ID, `0x1af4`)
/// - `[2..4]`   `device_id: u16`        (little-endian PCI device ID, `0x1049`)
/// - `[4..6]`   `vtd_domain: u16`       (little-endian Intel VT-d domain ID, `41`)
/// - `[6]`      `pci_bus: u8`           (secondary PCIe bus behind `00:1e.7` `rp8`, default `8`)
/// - `[7]`      `hw_present: u8`        (`1` when live PCI device attached, `0` in host fallback)
/// - `[8..12]`  `negotiated_msize: u32` (little-endian negotiated `9P2000.L` `msize`, default `8192`)
/// - `[12..16]` `tag_len: u32`          (little-endian valid byte count in `mount_tag`, default `14`)
/// - `[16..32]` `mount_tag: [u8; 16]`   (NUL-padded IPC tag, default `*b"rxnu_ipc_tag00\0\0"`)
/// - `[32..40]` `bar4_len_bytes: u64`   (little-endian Modern MMIO `BAR4` length, default `16384`)
/// - `[40..48]` `dma_iova_base: u64`    (little-endian VT-d DMA IOVA base, default `0x5200_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Virtio9pInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_present: u8,
    pub negotiated_msize: u32,
    pub tag_len: u32,
    pub mount_tag: [u8; 16],
    pub bar4_len_bytes: u64,
    pub dma_iova_base: u64,
}

impl Default for Virtio9pInfoWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

const _: () = {
    assert!(size_of::<Virtio9pInfoWire>() == V9P_INFO_WIRE_LEN);
    assert!(offset_of!(Virtio9pInfoWire, vendor_id) == 0);
    assert!(offset_of!(Virtio9pInfoWire, device_id) == 2);
    assert!(offset_of!(Virtio9pInfoWire, vtd_domain) == 4);
    assert!(offset_of!(Virtio9pInfoWire, pci_bus) == 6);
    assert!(offset_of!(Virtio9pInfoWire, hw_present) == 7);
    assert!(offset_of!(Virtio9pInfoWire, negotiated_msize) == 8);
    assert!(offset_of!(Virtio9pInfoWire, tag_len) == 12);
    assert!(offset_of!(Virtio9pInfoWire, mount_tag) == 16);
    assert!(offset_of!(Virtio9pInfoWire, bar4_len_bytes) == 32);
    assert!(offset_of!(Virtio9pInfoWire, dma_iova_base) == 40);
};

impl Virtio9pInfoWire {
    pub const SIZE: usize = V9P_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_present: 0,
            negotiated_msize: 0,
            tag_len: 0,
            mount_tag: [0u8; 16],
            bar4_len_bytes: 0,
            dma_iova_base: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        pci_bus: u8,
        hw_present: u8,
        negotiated_msize: u32,
        tag_len: u32,
        mount_tag: [u8; 16],
        bar4_len_bytes: u64,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_present,
            negotiated_msize,
            tag_len,
            mount_tag,
            bar4_len_bytes,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; V9P_INFO_WIRE_LEN] {
        let mut out = [0u8; V9P_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_present;
        out[8..12].copy_from_slice(&self.negotiated_msize.to_le_bytes());
        out[12..16].copy_from_slice(&self.tag_len.to_le_bytes());
        out[16..32].copy_from_slice(&self.mount_tag);
        out[32..40].copy_from_slice(&self.bar4_len_bytes.to_le_bytes());
        out[40..48].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < V9P_INFO_WIRE_LEN {
            return None;
        }
        let mut mount_tag = [0u8; 16];
        mount_tag.copy_from_slice(&raw[16..32]);
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_present: raw[7],
            negotiated_msize: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            tag_len: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            mount_tag,
            bar4_len_bytes: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            dma_iova_base: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 32-byte wire payload transferred by `ioctl(fd, V9P_IOC_RPC_PROBE, &mut req)` (`0xC020_3902`):
/// - `[0..4]`   `op: u32`                   (`1 = TVERSION_PROBE`, `2 = TATTACH_CLUNK_PROBE`)
/// - `[4..8]`   `requested_msize: u32`      (`4096..=65536`, else `Errno::Einval`)
/// - `[8..16]`  `probe_cookie: u64`         (caller-supplied 64-bit correlation cookie)
/// - `[16..20]` `out_negotiated_msize: u32` (negotiated `9P2000.L` `msize`)
/// - `[20..24]` `out_completed_rpcs: u32`   (cumulative completed `9P2000.L` Virtqueue RPCs)
/// - `[24..32]` `out_reply_digest64: u64`   (non-zero 64-bit `Rversion` / `Rattach+Rclunk` digest)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Virtio9pRpcProbeWire {
    pub op: u32,
    pub requested_msize: u32,
    pub probe_cookie: u64,
    pub out_negotiated_msize: u32,
    pub out_completed_rpcs: u32,
    pub out_reply_digest64: u64,
}

const _: () = {
    assert!(size_of::<Virtio9pRpcProbeWire>() == V9P_RPC_PROBE_WIRE_LEN);
    assert!(offset_of!(Virtio9pRpcProbeWire, op) == 0);
    assert!(offset_of!(Virtio9pRpcProbeWire, requested_msize) == 4);
    assert!(offset_of!(Virtio9pRpcProbeWire, probe_cookie) == 8);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_negotiated_msize) == 16);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_completed_rpcs) == 20);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_reply_digest64) == 24);
};

impl Virtio9pRpcProbeWire {
    pub const SIZE: usize = V9P_RPC_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            requested_msize: 0,
            probe_cookie: 0,
            out_negotiated_msize: 0,
            out_completed_rpcs: 0,
            out_reply_digest64: 0,
        }
    }

    #[inline]
    pub const fn new(
        op: u32,
        requested_msize: u32,
        probe_cookie: u64,
        out_negotiated_msize: u32,
        out_completed_rpcs: u32,
        out_reply_digest64: u64,
    ) -> Self {
        Self {
            op,
            requested_msize,
            probe_cookie,
            out_negotiated_msize,
            out_completed_rpcs,
            out_reply_digest64,
        }
    }

    #[inline]
    pub const fn new_req(op: u32, requested_msize: u32, probe_cookie: u64) -> Self {
        Self {
            op,
            requested_msize,
            probe_cookie,
            out_negotiated_msize: 0,
            out_completed_rpcs: 0,
            out_reply_digest64: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; V9P_RPC_PROBE_WIRE_LEN] {
        let mut out = [0u8; V9P_RPC_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.requested_msize.to_le_bytes());
        out[8..16].copy_from_slice(&self.probe_cookie.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_negotiated_msize.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_completed_rpcs.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_reply_digest64.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < V9P_RPC_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            requested_msize: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            probe_cookie: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_negotiated_msize: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_completed_rpcs: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_reply_digest64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 285]`
/// (`kern.pci_virtio_9p_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciVirtio9pBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub mount_tag: [u8; 16],
    pub tag_len: u8,
    pub negotiated_msize: u32,
    pub bar4_len_bytes: u64,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub rpc_probes: u64,
    pub perm_denials: u64,
}

impl Default for PciVirtio9pBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciVirtio9pBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: VTD_VIRTIO_9P_DOMAIN_ID,
            pci_bus: VIRTIO_9P_DEFAULT_BUS,
            mount_tag: VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
            tag_len: VIRTIO_9P_DEFAULT_TAG_LEN,
            negotiated_msize: VIRTIO_9P_DEFAULT_MSIZE,
            bar4_len_bytes: VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT,
            dma_iova_base: VIRTIO_9P_DMA_IOVA_BASE,
            info_queries: 0,
            rpc_probes: 0,
            perm_denials: 0,
        }
    }

    #[inline]
    pub fn mount_tag_str(&self) -> &str {
        let len = (self.tag_len as usize).min(VIRTIO_9P_MOUNT_TAG_WIRE_BYTES);
        core::str::from_utf8(&self.mount_tag[..len]).unwrap_or("rxnu_ipc_tag00")
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} msize={} info_queries={} rpc_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.negotiated_msize,
            self.info_queries,
            self.rpc_probes,
            seqlock_seq,
        )
    }
}
