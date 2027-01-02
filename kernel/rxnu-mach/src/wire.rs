//! Exact 64-bit Mach message, MIG descriptor, and `OSNotificationHeader64` binary wire codecs.
//!
//! Verified byte-for-byte against `xnu/osfmk/mach/message.h` (`__LP64__`) and
//! `xnu/iokit/IOKit/OSMessageNotification.h` (`IOAsyncCompletionContent __attribute__((packed))`).

use crate::{KernReturn, PortName};
use alloc::vec::Vec;

pub const MACH_MSG_TIMEOUT_NONE: u32 = 0;

pub const MACH_MSGH_BITS_ZERO: u32 = 0x0000_0000;
pub const MACH_MSGH_BITS_REMOTE_MASK: u32 = 0x0000_001F;
pub const MACH_MSGH_BITS_LOCAL_MASK: u32 = 0x0000_1F00;
pub const MACH_MSGH_BITS_VOUCHER_MASK: u32 = 0x001F_0000;
pub const MACH_MSGH_BITS_PORTS_MASK: u32 =
    MACH_MSGH_BITS_REMOTE_MASK | MACH_MSGH_BITS_LOCAL_MASK | MACH_MSGH_BITS_VOUCHER_MASK;
pub const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
pub const MACH_MSGH_BITS_USER: u32 = 0x801F_1F1F;
pub const MACH_MSGH_BITS_RAISEIMP: u32 = 0x2000_0000;
pub const MACH_MSGH_BITS_DENAP: u32 = MACH_MSGH_BITS_RAISEIMP;
pub const MACH_MSGH_BITS_IMPHOLDASRT: u32 = 0x1000_0000;
pub const MACH_MSGH_BITS_DENAPHOLDASRT: u32 = MACH_MSGH_BITS_IMPHOLDASRT;
pub const MACH_MSGH_BITS_CIRCULAR: u32 = 0x1000_0000;
pub const MACH_MSGH_BITS_USED: u32 = 0xB01F_1F1F;

pub const MACH_MSG_TYPE_PORT_NONE: u8 = 0;
pub const MACH_MSG_TYPE_PORT_NAME: u8 = 15;
pub const MACH_MSG_TYPE_MOVE_RECEIVE: u8 = 16;
pub const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;
pub const MACH_MSG_TYPE_MOVE_SEND_ONCE: u8 = 18;
pub const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
pub const MACH_MSG_TYPE_MAKE_SEND: u8 = 20;
pub const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
pub const MACH_MSG_TYPE_COPY_RECEIVE: u8 = 22;
pub const MACH_MSG_TYPE_DISPOSE_RECEIVE: u8 = 24;
pub const MACH_MSG_TYPE_DISPOSE_SEND: u8 = 25;
pub const MACH_MSG_TYPE_DISPOSE_SEND_ONCE: u8 = 26;
pub const MACH_MSG_TYPE_PORT_RECEIVE: u8 = MACH_MSG_TYPE_MOVE_RECEIVE;
pub const MACH_MSG_TYPE_PORT_SEND: u8 = MACH_MSG_TYPE_MOVE_SEND;
pub const MACH_MSG_TYPE_PORT_SEND_ONCE: u8 = MACH_MSG_TYPE_MOVE_SEND_ONCE;
pub const MACH_MSG_TYPE_LAST: u8 = 22;

pub const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;
pub const MACH_MSG_OOL_DESCRIPTOR: u8 = 1;
pub const MACH_MSG_OOL_PORTS_DESCRIPTOR: u8 = 2;
pub const MACH_MSG_OOL_VOLATILE_DESCRIPTOR: u8 = 3;
pub const MACH_MSG_GUARDED_PORT_DESCRIPTOR: u8 = 4;
pub const MACH_MSG_DESCRIPTOR_MAX: u8 = MACH_MSG_GUARDED_PORT_DESCRIPTOR;

pub const MACH_MSG_PHYSICAL_COPY: u8 = 0;
pub const MACH_MSG_VIRTUAL_COPY: u8 = 1;
pub const MACH_MSG_ALLOCATE: u8 = 2;
pub const MACH_MSG_OVERWRITE: u8 = 3;

pub const MACH_MSG_GUARD_FLAGS_NONE: u32 = 0x0000;
pub const MACH_MSG_GUARD_FLAGS_IMMOVABLE_RECEIVE: u32 = 0x0001;
pub const MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND: u32 = 0x0002;
pub const MACH_MSG_GUARD_FLAGS_MASK: u32 = 0x0003;

// `mach_msg` option flags (`xnu-12377.121.6/osfmk/mach/message.h`).
pub const MACH_MSG_OPTION_NONE: u32 = 0x0000_0000;
pub const MACH_SEND_MSG: u32 = 0x0000_0001;
pub const MACH_RCV_MSG: u32 = 0x0000_0002;
pub const MACH_RCV_LARGE: u32 = 0x0000_0004;
pub const MACH_RCV_LARGE_IDENTITY: u32 = 0x0000_0008;
pub const MACH_SEND_TIMEOUT: u32 = 0x0000_0010;
pub const MACH_SEND_OVERRIDE: u32 = 0x0000_0020;
pub const MACH_SEND_INTERRUPT: u32 = 0x0000_0040;
pub const MACH_SEND_NOTIFY: u32 = 0x0000_0080;
pub const MACH_SEND_ALWAYS: u32 = 0x0001_0000;
pub const MACH_SEND_FILTER_NONFATAL: u32 = 0x0001_0000;
pub const MACH_SEND_TRAILER: u32 = 0x0002_0000;
pub const MACH_SEND_NOIMPORTANCE: u32 = 0x0004_0000;
pub const MACH_SEND_NODENAP: u32 = MACH_SEND_NOIMPORTANCE;
pub const MACH_SEND_IMPORTANCE: u32 = 0x0008_0000;
pub const MACH_SEND_SYNC_OVERRIDE: u32 = 0x0010_0000;
pub const MACH_SEND_PROPAGATE_QOS: u32 = 0x0020_0000;
pub const MACH_SEND_SYNC_USE_THRPRI: u32 = MACH_SEND_PROPAGATE_QOS;
pub const MACH_SEND_KERNEL: u32 = 0x0040_0000;
pub const MACH_SEND_SYNC_BOOTSTRAP_CHECKIN: u32 = 0x0080_0000;

pub const MACH_RCV_TIMEOUT: u32 = 0x0000_0100;
pub const MACH_MSG_STRICT_REPLY: u32 = 0x0000_0200;
pub const MACH_RCV_NOTIFY: u32 = 0x0000_0000;
pub const MACH_RCV_INTERRUPT: u32 = 0x0000_0400;
pub const MACH_RCV_VOUCHER: u32 = 0x0000_0800;
pub const MACH_RCV_OVERWRITE: u32 = 0x0000_0000;
pub const MACH_RCV_GUARDED_DESC: u32 = 0x0000_1000;
pub const MACH_RCV_SYNC_WAIT: u32 = 0x0000_4000;
pub const MACH_RCV_SYNC_PEEK: u32 = 0x0000_8000;

// Trailer format, element selectors, and LP64 sizes (`xnu-12377.121.6/osfmk/mach/message.h`).
pub const MACH_MSG_TRAILER_FORMAT_0: u32 = 0;
pub const MACH_MSG_TRAILER_MINIMUM_SIZE: usize = 8;
pub const MACH_MSG_TRAILER_SEQNO_SIZE: usize = 12;
pub const MACH_MSG_TRAILER_SECURITY_SIZE: usize = 20;
pub const MACH_MSG_TRAILER_FORMAT_0_SIZE: usize = 20;
pub const MACH_MSG_TRAILER_AUDIT_SIZE: usize = 52;
pub const MACH_MSG_TRAILER_CONTEXT_SIZE: usize = 60;
pub const MACH_MSG_TRAILER_MAC_SIZE: usize = 68;
pub const MAX_TRAILER_SIZE: usize = MACH_MSG_TRAILER_MAC_SIZE;

pub const MACH_RCV_TRAILER_NULL: u32 = 0;
pub const MACH_RCV_TRAILER_SEQNO: u32 = 1;
pub const MACH_RCV_TRAILER_SENDER: u32 = 2;
pub const MACH_RCV_TRAILER_AUDIT: u32 = 3;
pub const MACH_RCV_TRAILER_CTX: u32 = 4;
pub const MACH_RCV_TRAILER_AV: u32 = 7;
pub const MACH_RCV_TRAILER_LABELS: u32 = 8;
pub const MACH_RCV_TRAILER_MASK: u32 = 0x0F00_0000;

#[inline]
pub const fn mach_rcv_trailer_type(x: u32) -> u32 {
    (x & 0xF) << 28
}

#[inline]
pub const fn mach_rcv_trailer_elements(x: u32) -> u32 {
    (x & 0xF) << 24
}

#[inline]
pub const fn get_rcv_elements(y: u32) -> u32 {
    (y >> 24) & 0xF
}

/// Returns the LP64 byte size matching `REQUESTED_TRAILER_SIZE_NATIVE` in
/// `xnu-12377.121.6/osfmk/mach/message.h`.
#[inline]
pub const fn mach_rcv_trailer_byte_size(trailer_elements: u32) -> usize {
    match trailer_elements {
        MACH_RCV_TRAILER_NULL => MACH_MSG_TRAILER_MINIMUM_SIZE,
        MACH_RCV_TRAILER_SEQNO => MACH_MSG_TRAILER_SEQNO_SIZE,
        MACH_RCV_TRAILER_SENDER => MACH_MSG_TRAILER_SECURITY_SIZE,
        MACH_RCV_TRAILER_AUDIT => MACH_MSG_TRAILER_AUDIT_SIZE,
        MACH_RCV_TRAILER_CTX => MACH_MSG_TRAILER_CONTEXT_SIZE,
        MACH_RCV_TRAILER_AV => MACH_MSG_TRAILER_MAC_SIZE,
        _ => MAX_TRAILER_SIZE,
    }
}

// `mach_msg_return_t` error codes (`xnu-12377.121.6/osfmk/mach/message.h`).
pub const MACH_MSG_SUCCESS: u32 = 0x0000_0000;
pub const MACH_MSG_MASK: u32 = 0x0000_3E00;
pub const MACH_MSG_IPC_SPACE: u32 = 0x0000_2000;
pub const MACH_MSG_VM_SPACE: u32 = 0x0000_1000;
pub const MACH_MSG_IPC_KERNEL: u32 = 0x0000_0800;
pub const MACH_MSG_VM_KERNEL: u32 = 0x0000_0400;

pub const MACH_SEND_IN_PROGRESS: u32 = 0x1000_0001;
pub const MACH_SEND_INVALID_DATA: u32 = 0x1000_0002;
pub const MACH_SEND_INVALID_DEST: u32 = 0x1000_0003;
pub const MACH_SEND_TIMED_OUT: u32 = 0x1000_0004;
pub const MACH_SEND_INVALID_VOUCHER: u32 = 0x1000_0005;
pub const MACH_SEND_INTERRUPTED: u32 = 0x1000_0007;
pub const MACH_SEND_MSG_TOO_SMALL: u32 = 0x1000_0008;
pub const MACH_SEND_INVALID_REPLY: u32 = 0x1000_0009;
pub const MACH_SEND_INVALID_RIGHT: u32 = 0x1000_000A;
pub const MACH_SEND_INVALID_NOTIFY: u32 = 0x1000_000B;
pub const MACH_SEND_INVALID_MEMORY: u32 = 0x1000_000C;
pub const MACH_SEND_NO_BUFFER: u32 = 0x1000_000D;
pub const MACH_SEND_TOO_LARGE: u32 = 0x1000_000E;
pub const MACH_SEND_INVALID_TYPE: u32 = 0x1000_000F;
pub const MACH_SEND_INVALID_HEADER: u32 = 0x1000_0010;
pub const MACH_SEND_INVALID_TRAILER: u32 = 0x1000_0011;
pub const MACH_SEND_INVALID_CONTEXT: u32 = 0x1000_0012;
pub const MACH_SEND_INVALID_OPTIONS: u32 = 0x1000_0013;
pub const MACH_SEND_INVALID_RT_OOL_SIZE: u32 = 0x1000_0015;
pub const MACH_SEND_NO_GRANT_DEST: u32 = 0x1000_0016;
pub const MACH_SEND_MSG_FILTERED: u32 = 0x1000_0017;
pub const MACH_SEND_AUX_TOO_SMALL: u32 = 0x1000_0018;
pub const MACH_SEND_AUX_TOO_LARGE: u32 = 0x1000_0019;

pub const MACH_RCV_IN_PROGRESS: u32 = 0x1000_4001;
pub const MACH_RCV_INVALID_NAME: u32 = 0x1000_4002;
pub const MACH_RCV_TIMED_OUT: u32 = 0x1000_4003;
pub const MACH_RCV_TOO_LARGE: u32 = 0x1000_4004;
pub const MACH_RCV_INTERRUPTED: u32 = 0x1000_4005;
pub const MACH_RCV_PORT_CHANGED: u32 = 0x1000_4006;
pub const MACH_RCV_INVALID_NOTIFY: u32 = 0x1000_4007;
pub const MACH_RCV_INVALID_DATA: u32 = 0x1000_4008;
pub const MACH_RCV_PORT_DIED: u32 = 0x1000_4009;
pub const MACH_RCV_IN_SET: u32 = 0x1000_400A;
pub const MACH_RCV_HEADER_ERROR: u32 = 0x1000_400B;
pub const MACH_RCV_BODY_ERROR: u32 = 0x1000_400C;
pub const MACH_RCV_INVALID_TYPE: u32 = 0x1000_400D;
pub const MACH_RCV_SCATTER_SMALL: u32 = 0x1000_400E;
pub const MACH_RCV_INVALID_TRAILER: u32 = 0x1000_400F;
pub const MACH_RCV_IN_PROGRESS_TIMED: u32 = 0x1000_4011;
pub const MACH_RCV_INVALID_REPLY: u32 = 0x1000_4012;
pub const MACH_RCV_INVALID_ARGUMENTS: u32 = 0x1000_4013;

/// Standard little-endian `NDR_record_t` (`{0, 0, 0, 0, 1, 0, 0, 0}` on x86_64).
pub const NDR_RECORD_X86_64: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

/// `kOSNotificationMessageID = 53` (`OSMessageNotification.h`).
pub const K_OS_NOTIFICATION_MESSAGE_ID: i32 = 53;
/// `kIOAsyncCompletionNotificationType = 150` (`OSMessageNotification.h`).
pub const K_IO_ASYNC_COMPLETION_NOTIFICATION_TYPE: u32 = 150;

#[inline]
pub const fn mach_msgh_bits(remote: u8, local: u8) -> u32 {
    (remote as u32) | ((local as u32) << 8)
}

#[inline]
pub const fn mach_msgh_bits_set_ports(remote: u8, local: u8, voucher: u8) -> u32 {
    ((remote as u32) & MACH_MSGH_BITS_REMOTE_MASK)
        | (((local as u32) << 8) & MACH_MSGH_BITS_LOCAL_MASK)
        | (((voucher as u32) << 16) & MACH_MSGH_BITS_VOUCHER_MASK)
}

#[inline]
pub const fn mach_msgh_bits_set(remote: u8, local: u8, voucher: u8, other: u32) -> u32 {
    mach_msgh_bits_set_ports(remote, local, voucher) | (other & !MACH_MSGH_BITS_PORTS_MASK)
}

#[inline]
pub const fn mach_msgh_bits_remote(bits: u32) -> u8 {
    (bits & MACH_MSGH_BITS_REMOTE_MASK) as u8
}

#[inline]
pub const fn mach_msgh_bits_local(bits: u32) -> u8 {
    ((bits & MACH_MSGH_BITS_LOCAL_MASK) >> 8) as u8
}

#[inline]
pub const fn mach_msgh_bits_voucher(bits: u32) -> u8 {
    ((bits & MACH_MSGH_BITS_VOUCHER_MASK) >> 16) as u8
}

#[inline]
pub const fn mach_msgh_bits_is_complex(bits: u32) -> bool {
    (bits & MACH_MSGH_BITS_COMPLEX) != 0
}

/// 24-byte `mach_msg_header_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachMsgHeaderWire {
    pub msgh_bits: u32,
    pub msgh_size: u32,
    pub msgh_remote_port: PortName,
    pub msgh_local_port: PortName,
    pub msgh_voucher_port: u32,
    pub msgh_id: i32,
}

impl MachMsgHeaderWire {
    pub const SIZE: usize = 24;

    pub fn decode(buf: &[u8]) -> Result<Self, KernReturn> {
        if buf.len() < Self::SIZE {
            return Err(KernReturn::MigBadArguments);
        }
        Ok(Self {
            msgh_bits: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            msgh_size: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            msgh_remote_port: PortName(u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]])),
            msgh_local_port: PortName(u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]])),
            msgh_voucher_port: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            msgh_id: i32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.msgh_bits.to_le_bytes());
        out.extend_from_slice(&self.msgh_size.to_le_bytes());
        out.extend_from_slice(&self.msgh_remote_port.raw().to_le_bytes());
        out.extend_from_slice(&self.msgh_local_port.raw().to_le_bytes());
        out.extend_from_slice(&self.msgh_voucher_port.to_le_bytes());
        out.extend_from_slice(&self.msgh_id.to_le_bytes());
    }

    #[inline]
    pub const fn is_complex(&self) -> bool {
        (self.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0
    }
}

/// 12-byte `mach_msg_port_descriptor_t` (`type == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachPortDescriptorWire {
    pub name: PortName,
    pub disposition: u8,
}

impl MachPortDescriptorWire {
    pub const SIZE: usize = 12;

    pub fn decode(b: &[u8]) -> Result<Self, KernReturn> {
        if b.len() < Self::SIZE || b[11] != MACH_MSG_PORT_DESCRIPTOR {
            return Err(KernReturn::MigTypeError);
        }
        Ok(Self {
            name: PortName(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            disposition: b[10],
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.name.raw().to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // pad1
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2
        out.push(self.disposition);
        out.push(MACH_MSG_PORT_DESCRIPTOR);
    }
}

/// 16-byte `mach_msg_ool_descriptor64_t` (`type == 1` on `__LP64__`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachOolDescriptor64Wire {
    pub address: u64,
    pub deallocate: bool,
    pub copy_options: u8,
    pub size: u32,
}

impl MachOolDescriptor64Wire {
    pub const SIZE: usize = 16;

    pub fn decode(b: &[u8]) -> Result<Self, KernReturn> {
        if b.len() < Self::SIZE || !matches!(b[11], MACH_MSG_OOL_DESCRIPTOR | MACH_MSG_OOL_VOLATILE_DESCRIPTOR) {
            return Err(KernReturn::MigTypeError);
        }
        Ok(Self {
            address: u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            deallocate: b[8] != 0,
            copy_options: b[9],
            size: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.address.to_le_bytes());
        out.push(u8::from(self.deallocate));
        out.push(self.copy_options);
        out.push(0); // pad1
        out.push(MACH_MSG_OOL_DESCRIPTOR);
        out.extend_from_slice(&self.size.to_le_bytes());
    }
}

/// Encodes a standard 36-byte `mig_reply_error_t` packet (`req_id + 100`, `NDR`, `RetCode`).
pub fn encode_mig_error_reply(
    req_hdr: &MachMsgHeaderWire,
    ret_code: KernReturn,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    let hdr = MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
        msgh_size: 36,
        msgh_remote_port: req_hdr.msgh_local_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: req_hdr.msgh_id.wrapping_add(100),
    };
    hdr.encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&ret_code.code().to_le_bytes());
    out
}

/// Patch `msgh_size` (`bytes[4..8]`) once the full reply packet is assembled.
pub fn finalize_mach_msg_size(packet: &mut [u8]) {
    if packet.len() >= 8 {
        let len = packet.len() as u32;
        packet[4..8].copy_from_slice(&len.to_le_bytes());
    }
}

/// Decoded async completion notification delivered to a user `wake_port` (`IOConnectCallAsyncMethod`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoAsyncCompletionNotification {
    pub async_reference: [u64; 8],
    pub result: i32,
    pub args: Vec<u64>,
}

/// Encodes the exact 64-bit `OSNotificationHeader64` + `__attribute__((packed))` `IOAsyncCompletionContent`
/// payload matching `IOUserClient::_sendAsyncResult64` (`IOUserClient.cpp:2309`).
///
/// Layout after 24-byte `mach_msg_header_t` (when queued as `MachMessage::payload`):
/// - `[0..4]`: `size: u32` (`4 + args.len() * 8`)
/// - `[4..8]`: `type: u32` (`kIOAsyncCompletionNotificationType = 150`)
/// - `[8..72]`: `reference: [u64; 8]` (64 bytes)
/// - `[72..76]`: `result: i32` (`IOReturn`)
/// - `[76..76 + 8*N]`: `args: [u64; N]` (packed! No 4-byte alignment gap after `result`!)
pub fn encode_io_async_completion_payload(
    reference: &[u64; 8],
    result: KernReturn,
    args: &[u64],
) -> Vec<u8> {
    let content_size = (4 + args.len() * 8) as u32;
    let mut buf = Vec::with_capacity(76 + args.len() * 8);
    buf.extend_from_slice(&content_size.to_le_bytes());
    buf.extend_from_slice(&K_IO_ASYNC_COMPLETION_NOTIFICATION_TYPE.to_le_bytes());
    for &r in reference {
        buf.extend_from_slice(&r.to_le_bytes());
    }
    buf.extend_from_slice(&result.code().to_le_bytes());
    for &a in args {
        buf.extend_from_slice(&a.to_le_bytes());
    }
    buf
}

pub fn decode_io_async_completion_payload(
    buf: &[u8],
) -> Result<IoAsyncCompletionNotification, KernReturn> {
    if buf.len() < 76 {
        return Err(KernReturn::MigBadArguments);
    }
    let content_size = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let notify_type = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if notify_type != K_IO_ASYNC_COMPLETION_NOTIFICATION_TYPE || content_size < 4 {
        return Err(KernReturn::MigTypeError);
    }
    if 72 + content_size > buf.len() || ((content_size - 4) & 7) != 0 {
        return Err(KernReturn::MigBadArguments);
    }
    let mut async_reference = [0u64; 8];
    for (i, slot) in async_reference.iter_mut().enumerate() {
        let off = 8 + i * 8;
        *slot = u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
    }
    let result = i32::from_le_bytes([buf[72], buf[73], buf[74], buf[75]]);
    let arg_count = (content_size - 4) / 8;
    let mut args = Vec::with_capacity(arg_count);
    for i in 0..arg_count {
        let off = 76 + i * 8;
        args.push(u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]));
    }
    Ok(IoAsyncCompletionNotification {
        async_reference,
        result,
        args,
    })
}
