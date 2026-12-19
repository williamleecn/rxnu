#![forbid(unsafe_code)]

//! Fusion-MPT `MpiSgeSimple64Wire`, `MpiIocInitReqWire`, and `MpiPortEnableReqWire` wire codecs.

use super::*;

/// `12`-byte Fusion-MPT `SGESimple64` scatter-gather element (`FlagsLength: u32` + `Address: u64`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MpiSgeSimple64Wire {
    pub flags_length: u32,
    pub address: u64,
}

impl MpiSgeSimple64Wire {
    pub const SIZE: usize = 12;
    #[inline]
    pub const fn new(flags: u8, length: u32, address: u64) -> Self {
        Self {
            flags_length: ((flags as u32) << 24) | (length & MPI_SGE_LENGTH_MASK),
            address,
        }
    }
    #[inline]
    pub const fn new_to_host(address: u64, length: u32) -> Self {
        Self::new(MPI_SGE_FLAGS_SIMPLE_64_TO_HOST, length, address)
    }
    #[inline]
    pub const fn new_to_ioc(address: u64, length: u32) -> Self {
        Self::new(MPI_SGE_FLAGS_SIMPLE_64_TO_IOC, length, address)
    }
    #[inline]
    pub const fn flags(&self) -> u8 {
        (self.flags_length >> 24) as u8
    }
    #[inline]
    pub const fn byte_length(&self) -> u32 {
        self.flags_length & MPI_SGE_LENGTH_MASK
    }
    #[inline]
    pub const fn is_64bit(&self) -> bool {
        (self.flags() & MPI_SGE_FLAGS_64_BIT_ADDRESSING) != 0
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.flags_length.to_le_bytes());
        out[4..12].copy_from_slice(&self.address.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            flags_length: le_u32(raw, 0),
            address: le_u64(raw, 4),
        })
    }
}

/// `44`-byte (`11`-dword) Fusion-MPT `MPIMsgIOCInit` request frame (`MPI_FUNCTION_IOC_INIT = 0x02`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MpiIocInitReqWire {
    pub who_init: u8,
    pub chain_offset: u8,
    pub function: u8,
    pub flags: u8,
    pub max_devices: u8,
    pub max_buses: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
    pub reply_frame_size: u16,
    pub host_mfa_high_addr: u32,
    pub sense_buffer_high_addr: u32,
    pub reply_fifo_host_signaling_addr: u32,
    pub host_page_buffer_sge: [u8; 12],
    pub msg_version: u16,
    pub header_version: u16,
}

impl Default for MpiIocInitReqWire {
    fn default() -> Self {
        Self::new_default(MPTSAS_MSG_CONTEXT_MAGIC | 1)
    }
}

impl MpiIocInitReqWire {
    pub const SIZE: usize = 44;
    pub const DWORDS: usize = 11;

    #[inline]
    pub const fn new_default(msg_context: u32) -> Self {
        Self {
            who_init: MPI_WHOINIT_HOST_DRIVER,
            chain_offset: 0,
            function: MPI_FUNCTION_IOC_INIT,
            flags: 0,
            max_devices: MPTSAS_MAX_DEVICES_DEFAULT,
            max_buses: MPTSAS_MAX_BUSES_DEFAULT,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
            reply_frame_size: MPTSAS_REPLY_FRAME_BYTES as u16,
            host_mfa_high_addr: 0,
            sense_buffer_high_addr: 0,
            reply_fifo_host_signaling_addr: 0,
            host_page_buffer_sge: [0u8; 12],
            msg_version: MPI_VERSION_01_05,
            header_version: MPI_HEADER_VERSION_01_00,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.who_init;
        out[2] = self.chain_offset;
        out[3] = self.function;
        out[4] = self.flags;
        out[5] = self.max_devices;
        out[6] = self.max_buses;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out[12..14].copy_from_slice(&self.reply_frame_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.host_mfa_high_addr.to_le_bytes());
        out[20..24].copy_from_slice(&self.sense_buffer_high_addr.to_le_bytes());
        out[24..28].copy_from_slice(&self.reply_fifo_host_signaling_addr.to_le_bytes());
        out[28..40].copy_from_slice(&self.host_page_buffer_sge);
        out[40..42].copy_from_slice(&self.msg_version.to_le_bytes());
        out[42..44].copy_from_slice(&self.header_version.to_le_bytes());
        out
    }

    pub fn encode_dwords(&self) -> [u32; Self::DWORDS] {
        let raw = self.encode();
        let mut words = [0u32; Self::DWORDS];
        for (i, w) in words.iter_mut().enumerate() {
            *w = le_u32(&raw, i * 4);
        }
        words
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut sge = [0u8; 12];
        sge.copy_from_slice(&raw[28..40]);
        Some(Self {
            who_init: raw[0],
            chain_offset: raw[2],
            function: raw[3],
            flags: raw[4],
            max_devices: raw[5],
            max_buses: raw[6],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
            reply_frame_size: le_u16(raw, 12),
            host_mfa_high_addr: le_u32(raw, 16),
            sense_buffer_high_addr: le_u32(raw, 20),
            reply_fifo_host_signaling_addr: le_u32(raw, 24),
            host_page_buffer_sge: sge,
            msg_version: le_u16(raw, 40),
            header_version: le_u16(raw, 42),
        })
    }
}

/// `12`-byte (`3`-dword) Fusion-MPT `MPIMsgPortEnable` request frame (`MPI_FUNCTION_PORT_ENABLE = 0x06`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MpiPortEnableReqWire {
    pub chain_offset: u8,
    pub function: u8,
    pub port_number: u8,
    pub msg_flags: u8,
    pub msg_context: u32,
}

impl Default for MpiPortEnableReqWire {
    fn default() -> Self {
        Self::new(0, MPTSAS_MSG_CONTEXT_MAGIC | 2)
    }
}

impl MpiPortEnableReqWire {
    pub const SIZE: usize = 12;
    #[inline]
    pub const fn new(port_number: u8, msg_context: u32) -> Self {
        Self {
            chain_offset: 0,
            function: MPI_FUNCTION_PORT_ENABLE,
            port_number,
            msg_flags: 0,
            msg_context: msg_context & MPI_CONTEXT_REPLY_MASK,
        }
    }
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[2] = self.chain_offset;
        out[3] = self.function;
        out[6] = self.port_number;
        out[7] = self.msg_flags;
        out[8..12].copy_from_slice(&self.msg_context.to_le_bytes());
        out
    }
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            chain_offset: raw[2],
            function: raw[3],
            port_number: raw[6],
            msg_flags: raw[7],
            msg_context: le_u32(raw, 8),
        })
    }
}
