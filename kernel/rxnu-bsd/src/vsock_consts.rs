#![forbid(unsafe_code)]

//! Stage M74 (`v13.4.0`) — Darwin `AF_VSOCK` (`domain = 40`), 16-Byte `sockaddr_vm`
//! (Darwin BSD & Linux ABI dual-decoder), `/dev/vsock` `ioctl`, VirtIO 1.0 Spec 5.10
//! 44-Byte `VirtioVsockHdr` Wire Codec, Wrap-Safe Credit Window Calculator, and Telemetry Constants.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};

/// Darwin / XNU `AF_VSOCK` address family & socket types.
pub const AF_VSOCK_DARWIN: u8 = 40;
pub const PF_VSOCK_DARWIN: u8 = AF_VSOCK_DARWIN;
pub const SOCK_STREAM_VSOCK: i32 = 1;
pub const SOCK_SEQPACKET_VSOCK: i32 = 5;

/// BSD `shutdown(2)` modes (`xnu/bsd/sys/socket.h`).
pub const SHUT_RD_DARWIN: i32 = 0;
pub const SHUT_WR_DARWIN: i32 = 1;
pub const SHUT_RDWR_DARWIN: i32 = 2;

/// `/dev/vsock` `ioctl` commands (`IOCTL_VM_SOCKETS_GET_LOCAL_CID = 0x7B9` & `_IOR` alias).
pub const IOCTL_VM_SOCKETS_GET_LOCAL_CID: u64 = 0x07B9;
pub const IOCTL_VM_SOCKETS_GET_LOCAL_CID_DARWIN: u64 = 0x4004_07B9;

/// `sysctl` MIB leaf for `kern.virtio_vsock_summary` (`[CTL_KERN = 1, 155]`).
pub const CTL_KERN_VIRTIO_VSOCK_SUMMARY: i32 = 155;

/// Well-known VirtIO / VM Sockets Context IDs (`CID`) & port constants.
pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
pub const VMADDR_CID_HYPERVISOR: u32 = 0;
pub const VMADDR_CID_LOCAL: u32 = 1;
pub const VMADDR_CID_HOST: u32 = 2;
pub const VIRTIO_VSOCK_DEFAULT_GUEST_CID: u32 = 3;

pub const VMADDR_PORT_ANY: u32 = 0xFFFF_FFFF;
pub const VSOCK_EPHEMERAL_PORT_BASE: u32 = 49_152;
pub const VSOCK_EPHEMERAL_PORT_MAX: u32 = 65_534;

/// 64 KiB stream/seqpacket credit window & queue bounds.
pub const VSOCK_DEFAULT_BUF_ALLOC: u32 = 65_536;
pub const VSOCK_MAX_BACKLOG: usize = 64;
pub const VSOCK_MAX_PACKET_PAYLOAD: usize = 65_536;
pub const VSOCK_HW_MAX_SLOT_PAYLOAD: usize = 2048 - VIRTIO_VSOCK_HDR_LEN;

/// 16-byte `struct sockaddr_vm` layout constants.
pub const SOCKADDR_VM_SIZE: usize = 16;
pub const SOCKADDR_VM_MIN_DECODE_LEN: usize = 12;

/// VirtIO 1.0 Spec 5.10.6 `struct virtio_vsock_hdr` (`44` bytes little-endian).
pub const VIRTIO_VSOCK_HDR_LEN: usize = 44;

pub const VSOCK_HDR_OFF_SRC_CID: usize = 0;
pub const VSOCK_HDR_OFF_DST_CID: usize = 8;
pub const VSOCK_HDR_OFF_SRC_PORT: usize = 16;
pub const VSOCK_HDR_OFF_DST_PORT: usize = 20;
pub const VSOCK_HDR_OFF_LEN: usize = 24;
pub const VSOCK_HDR_OFF_TYPE: usize = 28;
pub const VSOCK_HDR_OFF_OP: usize = 30;
pub const VSOCK_HDR_OFF_FLAGS: usize = 32;
pub const VSOCK_HDR_OFF_BUF_ALLOC: usize = 36;
pub const VSOCK_HDR_OFF_FWD_CNT: usize = 40;

/// `virtio_vsock_hdr.type_` socket types.
pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;
pub const VIRTIO_VSOCK_TYPE_SEQPACKET: u16 = 2;

/// `virtio_vsock_hdr.op` packet operations.
pub const VIRTIO_VSOCK_OP_INVALID: u16 = 0;
pub const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
pub const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
pub const VIRTIO_VSOCK_OP_RST: u16 = 3;
pub const VIRTIO_VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VIRTIO_VSOCK_OP_RW: u16 = 5;
pub const VIRTIO_VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VIRTIO_VSOCK_OP_CREDIT_REQUEST: u16 = 7;

/// `virtio_vsock_hdr.flags` bits for `OP_SHUTDOWN` and `TYPE_SEQPACKET`.
pub const VIRTIO_VSOCK_SHUTDOWN_RCV: u32 = 1;
pub const VIRTIO_VSOCK_SHUTDOWN_SEND: u32 = 2;
pub const VIRTIO_VSOCK_SHUTDOWN_MASK: u32 =
    VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND;
pub const VIRTIO_VSOCK_SEQ_EOM: u32 = 1;
pub const VIRTIO_VSOCK_SEQ_EOR: u32 = 2;

/// `AF_VSOCK` connection lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VsockState {
    #[default]
    Unbound,
    Bound,
    Listening,
    Connecting,
    Connected,
    Closing,
}

/// 16-byte `sockaddr_vm` supporting Darwin BSD (`[svm_len, svm_family=40, res1, port, cid, flags, zero]`)
/// and Linux (`[u16 family=40, res1, port, cid, flags, zero]` when `byte[0] == 40 && byte[1] == 0`) layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockAddrVm {
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
}

impl SockAddrVm {
    #[inline]
    pub const fn new(svm_cid: u32, svm_port: u32) -> Self {
        Self {
            svm_port,
            svm_cid,
            svm_flags: 0,
        }
    }

    /// Encodes `self` into the 16-byte Darwin BSD `sockaddr_vm` wire format.
    #[inline]
    pub fn encode_darwin(&self) -> [u8; SOCKADDR_VM_SIZE] {
        let mut out = [0u8; SOCKADDR_VM_SIZE];
        out[0] = SOCKADDR_VM_SIZE as u8;
        out[1] = AF_VSOCK_DARWIN;
        out[4..8].copy_from_slice(&self.svm_port.to_le_bytes());
        out[8..12].copy_from_slice(&self.svm_cid.to_le_bytes());
        out[12] = self.svm_flags;
        out
    }

    /// Decodes a Darwin BSD or Linux `sockaddr_vm` byte slice.
    pub fn decode(addr_bytes: &[u8]) -> BsdResult<Self> {
        if addr_bytes.len() < SOCKADDR_VM_MIN_DECODE_LEN {
            return Err(Errno::Einval);
        }
        let is_darwin = addr_bytes[1] == AF_VSOCK_DARWIN;
        let is_linux = addr_bytes[0] == AF_VSOCK_DARWIN && addr_bytes[1] == 0;
        if !is_darwin && !is_linux {
            return Err(Errno::Eafnosupport);
        }
        let svm_port =
            u32::from_le_bytes([addr_bytes[4], addr_bytes[5], addr_bytes[6], addr_bytes[7]]);
        let svm_cid =
            u32::from_le_bytes([addr_bytes[8], addr_bytes[9], addr_bytes[10], addr_bytes[11]]);
        let svm_flags = if addr_bytes.len() > 12 { addr_bytes[12] } else { 0 };
        Ok(Self {
            svm_port,
            svm_cid,
            svm_flags,
        })
    }
}

/// Exact 44-byte VirtIO 1.0 Spec 5.10.6 `struct virtio_vsock_hdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioVsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub type_: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VirtioVsockHdr {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn new_packet(
        src: SockAddrVm,
        dst: SockAddrVm,
        type_: u16,
        op: u16,
        len: u32,
        flags: u32,
        buf_alloc: u32,
        fwd_cnt: u32,
    ) -> Self {
        Self {
            src_cid: src.svm_cid as u64,
            dst_cid: dst.svm_cid as u64,
            src_port: src.svm_port,
            dst_port: dst.svm_port,
            len,
            type_,
            op,
            flags,
            buf_alloc,
            fwd_cnt,
        }
    }

    #[inline]
    pub const fn rst(src: SockAddrVm, dst: SockAddrVm, type_: u16) -> Self {
        Self::new_packet(src, dst, type_, VIRTIO_VSOCK_OP_RST, 0, 0, 0, 0)
    }

    #[inline]
    pub fn encode_44b(&self) -> [u8; VIRTIO_VSOCK_HDR_LEN] {
        let mut out = [0u8; VIRTIO_VSOCK_HDR_LEN];
        out[VSOCK_HDR_OFF_SRC_CID..VSOCK_HDR_OFF_SRC_CID + 8]
            .copy_from_slice(&self.src_cid.to_le_bytes());
        out[VSOCK_HDR_OFF_DST_CID..VSOCK_HDR_OFF_DST_CID + 8]
            .copy_from_slice(&self.dst_cid.to_le_bytes());
        out[VSOCK_HDR_OFF_SRC_PORT..VSOCK_HDR_OFF_SRC_PORT + 4]
            .copy_from_slice(&self.src_port.to_le_bytes());
        out[VSOCK_HDR_OFF_DST_PORT..VSOCK_HDR_OFF_DST_PORT + 4]
            .copy_from_slice(&self.dst_port.to_le_bytes());
        out[VSOCK_HDR_OFF_LEN..VSOCK_HDR_OFF_LEN + 4].copy_from_slice(&self.len.to_le_bytes());
        out[VSOCK_HDR_OFF_TYPE..VSOCK_HDR_OFF_TYPE + 2]
            .copy_from_slice(&self.type_.to_le_bytes());
        out[VSOCK_HDR_OFF_OP..VSOCK_HDR_OFF_OP + 2].copy_from_slice(&self.op.to_le_bytes());
        out[VSOCK_HDR_OFF_FLAGS..VSOCK_HDR_OFF_FLAGS + 4]
            .copy_from_slice(&self.flags.to_le_bytes());
        out[VSOCK_HDR_OFF_BUF_ALLOC..VSOCK_HDR_OFF_BUF_ALLOC + 4]
            .copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[VSOCK_HDR_OFF_FWD_CNT..VSOCK_HDR_OFF_FWD_CNT + 4]
            .copy_from_slice(&self.fwd_cnt.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode_44b(raw: &[u8]) -> Option<Self> {
        if raw.len() < VIRTIO_VSOCK_HDR_LEN {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            dst_cid: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            src_port: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            dst_port: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            len: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            type_: u16::from_le_bytes([raw[28], raw[29]]),
            op: u16::from_le_bytes([raw[30], raw[31]]),
            flags: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            buf_alloc: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            fwd_cnt: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
        })
    }
}

/// Serializes `[44B VirtioVsockHdr | payload]` into a contiguous packet buffer.
#[inline]
pub fn serialize_hdr44_packet(hdr: &VirtioVsockHdr, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(VIRTIO_VSOCK_HDR_LEN + payload.len());
    pkt.extend_from_slice(&hdr.encode_44b());
    pkt.extend_from_slice(payload);
    pkt
}

/// Translates BSD `shutdown(2)` mode into VirtIO 1.0 `VIRTIO_VSOCK_SHUTDOWN_*` header flags.
#[inline]
pub const fn decode_shutdown_how(how: i32) -> BsdResult<u32> {
    match how {
        SHUT_RD_DARWIN => Ok(VIRTIO_VSOCK_SHUTDOWN_RCV),
        SHUT_WR_DARWIN => Ok(VIRTIO_VSOCK_SHUTDOWN_SEND),
        SHUT_RDWR_DARWIN => Ok(VIRTIO_VSOCK_SHUTDOWN_MASK),
        _ => Err(Errno::Einval),
    }
}

/// VirtIO 1.0 Spec 5.10.6.3 wrap-safe credit window free-space calculator.
#[inline]
pub const fn peer_free_credit(peer_buf_alloc: u32, peer_fwd_cnt: u32, tx_cnt: u32) -> u32 {
    peer_buf_alloc.saturating_sub(tx_cnt.wrapping_sub(peer_fwd_cnt))
}

/// Lock-free `SeqLock` telemetry snapshot backing `sysctl kern.virtio_vsock_summary` (`[1, 155]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsockTelemetrySnapshot {
    pub hw_pci: bool,
    pub guest_cid: u32,
    pub active_conns: u64,
    pub total_accepts: u64,
    pub hdr44_packets_tx: u64,
    pub hdr44_packets_rx: u64,
    pub payload_bytes_tx: u64,
    pub payload_bytes_rx: u64,
    pub credit_updates: u64,
    pub dev_vsock_ioctls: u64,
}

impl VsockTelemetrySnapshot {
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            guest_cid: VIRTIO_VSOCK_DEFAULT_GUEST_CID,
            active_conns: 0,
            total_accepts: 0,
            hdr44_packets_tx: 0,
            hdr44_packets_rx: 0,
            payload_bytes_tx: 0,
            payload_bytes_rx: 0,
            credit_updates: 0,
            dev_vsock_ioctls: 0,
        }
    }

    pub fn format_sysctl_summary(&self, hw_pci: bool, guest_cid: u32, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} guest_cid={} active_conns={} total_accepts={} hdr44_packets_tx={} hdr44_packets_rx={} payload_bytes_tx={} payload_bytes_rx={} credit_updates={} seqlock_seq={}",
            u8::from(hw_pci),
            guest_cid,
            self.active_conns,
            self.total_accepts,
            self.hdr44_packets_tx,
            self.hdr44_packets_rx,
            self.payload_bytes_tx,
            self.payload_bytes_rx,
            self.credit_updates,
            seqlock_seq,
        )
    }
}
