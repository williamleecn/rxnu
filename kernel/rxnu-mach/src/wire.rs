//! Exact 64-bit Mach message, MIG descriptor, and `OSNotificationHeader64` binary wire codecs.
//!
//! Verified byte-for-byte against `xnu/osfmk/mach/message.h` (`__LP64__`) and
//! `xnu/iokit/IOKit/OSMessageNotification.h` (`IOAsyncCompletionContent __attribute__((packed))`).

use crate::{KernReturn, PortName};
use alloc::vec::Vec;

pub const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
pub const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;
pub const MACH_MSG_TYPE_MOVE_SEND_ONCE: u8 = 18;
pub const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
pub const MACH_MSG_TYPE_MAKE_SEND: u8 = 20;
pub const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;

pub const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;
pub const MACH_MSG_OOL_DESCRIPTOR: u8 = 1;
pub const MACH_MSG_PHYSICAL_COPY: u8 = 0;
pub const MACH_MSG_VIRTUAL_COPY: u8 = 1;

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
        if b.len() < Self::SIZE || b[11] != MACH_MSG_OOL_DESCRIPTOR {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packed_os_notification_header64_roundtrip() {
        let reference = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let payload = encode_io_async_completion_payload(
            &reference,
            KernReturn::Success,
            &[0xCAFE_0001, 0xCAFE_0002],
        );
        // 8 (size+type) + 64 (ref) + 4 (result) + 16 (2 packed u64s) = 92 bytes!
        assert_eq!(payload.len(), 92);
        let decoded = decode_io_async_completion_payload(&payload).unwrap();
        assert_eq!(decoded.async_reference, reference);
        assert_eq!(decoded.result, 0);
        assert_eq!(decoded.args, alloc::vec![0xCAFE_0001, 0xCAFE_0002]);
    }
}
