#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for `osfmk/kdp/{kdp_protocol,kdp_core,kdp_dyld}.h`,
//! `osfmk/mach/{audit_triggers_types,host_notify,host_reboot}.h`, and
//! `osfmk/vm/vm_compressor_pager_xnu.h`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// ===========================================================================
// 1. osfmk/kdp/kdp_protocol.h
// ===========================================================================
pub const KDP_REXMIT_SECS: u32 = 3;
pub const KDP_REXMIT_TRIES: u32 = 8;
pub const KDP_MAX_ATTN_WAIT: u32 = 30;
pub const KDP_REMOTE_PORT: u16 = 41139;
pub const UDP_HOST_COMM_BASE: u16 = 41140;
pub const UDP_HOST_EXCEP_BASE: u16 = 41145;
pub const NUM_UDP_HOST_PORTS: u16 = 5;
pub const KDP_FEATURE_BP: u32 = 0x1;
pub const VM_PROT_VOLATILE: u32 = 0x08;
pub const VM_PROT_SPARSE: u32 = 0x10;
pub const MAX_KDP_PKT_SIZE: usize = 1200;
pub const MAX_KDP_DATA_SIZE: usize = 1024;
pub const KDP_MANUAL_PACKET_SIZE: usize = 128;
pub const KDP_HDR_SIZE: usize = 8;

pub const KDP_DUMPINFO_GETINFO: u32 = 0x0000_0000;
pub const KDP_DUMPINFO_SETINFO: u32 = 0x0000_0001;
pub const KDP_DUMPINFO_CORE: u32 = 0x0000_0102;
pub const KDP_DUMPINFO_PANICLOG: u32 = 0x0000_0103;
pub const KDP_DUMPINFO_SYSTEMLOG: u32 = 0x0000_0104;
pub const KDP_DUMPINFO_DISABLE: u32 = 0x0000_0105;
pub const KDP_DUMPINFO_MASK: u32 = 0x0000_0FFF;
pub const KDP_DUMPINFO_DUMP: u32 = 0x0000_0100;
pub const KDP_DUMPINFO_REBOOT: u32 = 0x1000_0000;
pub const KDP_DUMPINFO_NORESUME: u32 = 0x2000_0000;
pub const KDP_DUMPINFO_NOINTR: u32 = 0x4000_0000;

/// KDP request codes matching `kdp_req_t`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdpReq {
    Connect = 0, Disconnect = 1, HostInfo = 2, Version = 3, MaxBytes = 4,
    ReadMem = 5, WriteMem = 6, ReadRegs = 7, WriteRegs = 8, Load = 9,
    ImagePath = 10, Suspend = 11, ResumeCpus = 12, Exception = 13, Termination = 14,
    BreakpointSet = 15, BreakpointRemove = 16, Regions = 17, Reattach = 18, HostReboot = 19,
    ReadMem64 = 20, WriteMem64 = 21, Breakpoint64Set = 22, Breakpoint64Remove = 23,
    KernelVersion = 24, ReadPhysMem64 = 25, WritePhysMem64 = 26, ReadIoPort = 27,
    WriteIoPort = 28, ReadMsr64 = 29, WriteMsr64 = 30, DumpInfo = 31, InvalidRequest = 32,
}

impl KdpReq {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Connect), 1 => Some(Self::Disconnect), 2 => Some(Self::HostInfo),
            3 => Some(Self::Version), 4 => Some(Self::MaxBytes), 5 => Some(Self::ReadMem),
            6 => Some(Self::WriteMem), 7 => Some(Self::ReadRegs), 8 => Some(Self::WriteRegs),
            9 => Some(Self::Load), 10 => Some(Self::ImagePath), 11 => Some(Self::Suspend),
            12 => Some(Self::ResumeCpus), 13 => Some(Self::Exception), 14 => Some(Self::Termination),
            15 => Some(Self::BreakpointSet), 16 => Some(Self::BreakpointRemove),
            17 => Some(Self::Regions), 18 => Some(Self::Reattach), 19 => Some(Self::HostReboot),
            20 => Some(Self::ReadMem64), 21 => Some(Self::WriteMem64),
            22 => Some(Self::Breakpoint64Set), 23 => Some(Self::Breakpoint64Remove),
            24 => Some(Self::KernelVersion), 25 => Some(Self::ReadPhysMem64),
            26 => Some(Self::WritePhysMem64), 27 => Some(Self::ReadIoPort),
            28 => Some(Self::WriteIoPort), 29 => Some(Self::ReadMsr64),
            30 => Some(Self::WriteMsr64), 31 => Some(Self::DumpInfo),
            32 => Some(Self::InvalidRequest), _ => None,
        }
    }
}

/// KDP error codes matching `kdp_error_t`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdpError {
    NoError = 0, AlreadyConnected = 1, BadNbytes = 2, BadFlavor = 3, BadAccess = 4,
    MaxBreakpoints = 100, BreakpointNotFound = 101, BreakpointAlreadySet = 102,
}

impl KdpError {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::NoError), 1 => Some(Self::AlreadyConnected),
            2 => Some(Self::BadNbytes), 3 => Some(Self::BadFlavor), 4 => Some(Self::BadAccess),
            100 => Some(Self::MaxBreakpoints), 101 => Some(Self::BreakpointNotFound),
            102 => Some(Self::BreakpointAlreadySet), _ => None,
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdpTerminationCode { Fault = 0, Exit = 1, PowerOff = 2, Reboot = 3, CommandMode = 4 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdpCodecError {
    Truncated, PacketTooLarge, InvalidRequest, InvalidErrorCode, DataTooLarge,
    BadLength, NotConnected, SessionKeyMismatch, BadSequence, UnexpectedRequest,
}

/// Common 8-byte KDP packet header matching `kdp_hdr_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdpPktHdr {
    pub request: KdpReq,
    pub is_reply: bool,
    pub seq: u8,
    pub len: u16,
    pub key: u32,
}

impl KdpPktHdr {
    pub const fn new(request: KdpReq, is_reply: bool, seq: u8, len: u16, key: u32) -> Self {
        Self { request, is_reply, seq, len, key }
    }
    pub fn encode(&self) -> [u8; KDP_HDR_SIZE] {
        let mut out = [0u8; KDP_HDR_SIZE];
        out[0] = ((self.request as u8) & 0x7F) | (u8::from(self.is_reply) << 7);
        out[1] = self.seq;
        out[2..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..8].copy_from_slice(&self.key.to_le_bytes());
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, KdpCodecError> {
        if buf.len() < KDP_HDR_SIZE {
            return Err(KdpCodecError::Truncated);
        }
        let request = KdpReq::from_u8(buf[0] & 0x7F).ok_or(KdpCodecError::InvalidRequest)?;
        let len = u16::from_le_bytes([buf[2], buf[3]]);
        if (len as usize) < KDP_HDR_SIZE || (len as usize) > MAX_KDP_PKT_SIZE {
            return Err(KdpCodecError::BadLength);
        }
        if buf.len() < (len as usize) {
            return Err(KdpCodecError::Truncated);
        }
        Ok(Self {
            request,
            is_reply: (buf[0] & 0x80) != 0,
            seq: buf[1],
            len,
            key: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

fn read_le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
fn read_le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub fn encode_readmem64_req(seq: u8, key: u32, address: u64, nbytes: u32) -> Result<Vec<u8>, KdpCodecError> {
    if (nbytes as usize) > MAX_KDP_DATA_SIZE { return Err(KdpCodecError::DataTooLarge); }
    let total = KDP_HDR_SIZE + 12;
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&KdpPktHdr::new(KdpReq::ReadMem64, false, seq, total as u16, key).encode());
    pkt.extend_from_slice(&address.to_le_bytes());
    pkt.extend_from_slice(&nbytes.to_le_bytes());
    Ok(pkt)
}

pub fn decode_readmem64_req(buf: &[u8]) -> Result<(KdpPktHdr, u64, u32), KdpCodecError> {
    let hdr = KdpPktHdr::decode(buf)?;
    if hdr.request != KdpReq::ReadMem64 || hdr.is_reply { return Err(KdpCodecError::UnexpectedRequest); }
    if (hdr.len as usize) != KDP_HDR_SIZE + 12 { return Err(KdpCodecError::BadLength); }
    let nbytes = read_le_u32(&buf[16..20]);
    if (nbytes as usize) > MAX_KDP_DATA_SIZE { return Err(KdpCodecError::DataTooLarge); }
    Ok((hdr, read_le_u64(&buf[8..16]), nbytes))
}

pub fn encode_readmem64_reply(seq: u8, key: u32, error: KdpError, data: &[u8]) -> Result<Vec<u8>, KdpCodecError> {
    if data.len() > MAX_KDP_DATA_SIZE { return Err(KdpCodecError::DataTooLarge); }
    let total = KDP_HDR_SIZE + 4 + data.len();
    if total > MAX_KDP_PKT_SIZE { return Err(KdpCodecError::PacketTooLarge); }
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&KdpPktHdr::new(KdpReq::ReadMem64, true, seq, total as u16, key).encode());
    pkt.extend_from_slice(&(error as u32).to_le_bytes());
    pkt.extend_from_slice(data);
    Ok(pkt)
}

pub fn decode_readmem64_reply(buf: &[u8]) -> Result<(KdpPktHdr, KdpError, Vec<u8>), KdpCodecError> {
    let hdr = KdpPktHdr::decode(buf)?;
    if hdr.request != KdpReq::ReadMem64 || !hdr.is_reply { return Err(KdpCodecError::UnexpectedRequest); }
    if (hdr.len as usize) < KDP_HDR_SIZE + 4 { return Err(KdpCodecError::BadLength); }
    let err = KdpError::from_u32(read_le_u32(&buf[8..12])).ok_or(KdpCodecError::InvalidErrorCode)?;
    let data = buf[12..(hdr.len as usize)].to_vec();
    if data.len() > MAX_KDP_DATA_SIZE { return Err(KdpCodecError::DataTooLarge); }
    Ok((hdr, err, data))
}

pub fn encode_writemem64_req(seq: u8, key: u32, address: u64, data: &[u8]) -> Result<Vec<u8>, KdpCodecError> {
    if data.len() > MAX_KDP_DATA_SIZE { return Err(KdpCodecError::DataTooLarge); }
    let total = KDP_HDR_SIZE + 12 + data.len();
    if total > MAX_KDP_PKT_SIZE { return Err(KdpCodecError::PacketTooLarge); }
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&KdpPktHdr::new(KdpReq::WriteMem64, false, seq, total as u16, key).encode());
    pkt.extend_from_slice(&address.to_le_bytes());
    pkt.extend_from_slice(&(data.len() as u32).to_le_bytes());
    pkt.extend_from_slice(data);
    Ok(pkt)
}

pub fn decode_writemem64_req(buf: &[u8]) -> Result<(KdpPktHdr, u64, Vec<u8>), KdpCodecError> {
    let hdr = KdpPktHdr::decode(buf)?;
    if hdr.request != KdpReq::WriteMem64 || hdr.is_reply { return Err(KdpCodecError::UnexpectedRequest); }
    if (hdr.len as usize) < KDP_HDR_SIZE + 12 { return Err(KdpCodecError::BadLength); }
    let nbytes = read_le_u32(&buf[16..20]) as usize;
    if nbytes > MAX_KDP_DATA_SIZE { return Err(KdpCodecError::DataTooLarge); }
    if (hdr.len as usize) != KDP_HDR_SIZE + 12 + nbytes { return Err(KdpCodecError::BadLength); }
    Ok((hdr, read_le_u64(&buf[8..16]), buf[20..(20 + nbytes)].to_vec()))
}

/// KDP session sequence/key state machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KdpSessionState {
    connected: bool,
    session_key: u32,
    expected_seq: u8,
    reply_port: u16,
    exc_port: u16,
    rexmit_count: u32,
}

impl KdpSessionState {
    pub const fn new() -> Self {
        Self { connected: false, session_key: 0, expected_seq: 0, reply_port: 0, exc_port: 0, rexmit_count: 0 }
    }
    pub const fn is_connected(&self) -> bool { self.connected }
    pub const fn session_key(&self) -> u32 { self.session_key }
    pub const fn expected_seq(&self) -> u8 { self.expected_seq }

    pub fn connect(&mut self, key: u32, reply_port: u16, exc_port: u16, initial_seq: u8) -> KdpError {
        if self.connected { return KdpError::AlreadyConnected; }
        self.connected = true;
        self.session_key = key;
        self.reply_port = reply_port;
        self.exc_port = exc_port;
        self.expected_seq = initial_seq.wrapping_add(1);
        self.rexmit_count = 0;
        KdpError::NoError
    }

    pub fn disconnect(&mut self, key: u32) -> KdpError {
        if !self.connected || self.session_key != key { return KdpError::BadAccess; }
        *self = Self::new();
        KdpError::NoError
    }

    pub fn reattach(&mut self, key: u32, new_reply_port: u16) -> KdpError {
        if !self.connected || self.session_key != key { return KdpError::BadAccess; }
        self.reply_port = new_reply_port;
        self.rexmit_count = 0;
        KdpError::NoError
    }

    pub fn validate_request(&mut self, hdr: &KdpPktHdr) -> Result<(), KdpCodecError> {
        if !self.connected { return Err(KdpCodecError::NotConnected); }
        if hdr.key != self.session_key { return Err(KdpCodecError::SessionKeyMismatch); }
        if hdr.seq != self.expected_seq { return Err(KdpCodecError::BadSequence); }
        self.expected_seq = self.expected_seq.wrapping_add(1);
        self.rexmit_count = 0;
        Ok(())
    }

    pub fn record_rexmit(&mut self) -> bool {
        if self.rexmit_count >= KDP_REXMIT_TRIES { return false; }
        self.rexmit_count += 1;
        true
    }
}

// ===========================================================================
// 2. osfmk/kdp/kdp_core.h & osfmk/kdp/kdp_dyld.h
// ===========================================================================
pub const KDP_RRQ: u16 = 1;
pub const KDP_WRQ: u16 = 2;
pub const KDP_DATA: u16 = 3;
pub const KDP_ACK: u16 = 4;
pub const KDP_ERROR: u16 = 5;
pub const KDP_SEEK: u16 = 6;
pub const KDP_EOF: u16 = 7;
pub const KDP_FLUSH: u16 = 8;
pub const KDP_FEATURE_LARGE_CRASHDUMPS: u32 = 1;
pub const KDP_FEATURE_LARGE_PKT_SIZE: u32 = 2;
pub const CORE_REMOTE_PORT: u16 = 1069;
pub const KDP_CRASHDUMP_POLL_COUNT: u32 = 2500;
pub const CORE_EUNDEF: u32 = 0;
pub const CORE_ENOTFOUND: u32 = 1;
pub const CORE_EACCESS: u32 = 2;
pub const CORE_ENOSPACE: u32 = 3;
pub const CORE_EBADOP: u32 = 4;
pub const CORE_EBADID: u32 = 5;
pub const CORE_EEXISTS: u32 = 6;
pub const CORE_ENOUSER: u32 = 7;
pub const ZLIB_CHUNK_MAGIC: u32 = 0x5A4C_4942; // "ZLIB"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernDumpType { Disk, Net, StackshotDisk }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreHdr { pub opcode: u16, pub block_or_code: u32 }

impl CoreHdr {
    pub fn encode(&self) -> [u8; 6] {
        let mut out = [0u8; 6];
        out[0..2].copy_from_slice(&self.opcode.to_le_bytes());
        out[2..6].copy_from_slice(&self.block_or_code.to_le_bytes());
        out
    }
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 6 { return None; }
        Some(Self { opcode: u16::from_le_bytes([buf[0], buf[1]]), block_or_code: read_le_u32(&buf[2..6]) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachOCoreSegmentHeader {
    pub vmaddr: u64, pub vmsize: u64, pub fileoff: u64, pub filesize: u64,
    pub initprot: u32, pub maxprot: u32,
}

impl MachOCoreSegmentHeader {
    pub fn encode(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..8].copy_from_slice(&self.vmaddr.to_le_bytes());
        out[8..16].copy_from_slice(&self.vmsize.to_le_bytes());
        out[16..24].copy_from_slice(&self.fileoff.to_le_bytes());
        out[24..32].copy_from_slice(&self.filesize.to_le_bytes());
        out[32..36].copy_from_slice(&self.initprot.to_le_bytes());
        out[36..40].copy_from_slice(&self.maxprot.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZlibChunkHeader { pub magic: u32, pub raw_len: u32, pub compressed_len: u32, pub crc32: u32 }

impl ZlibChunkHeader {
    pub const fn new(raw_len: u32, compressed_len: u32, crc32: u32) -> Self {
        Self { magic: ZLIB_CHUNK_MAGIC, raw_len, compressed_len, crc32 }
    }
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.raw_len.to_le_bytes());
        out[8..12].copy_from_slice(&self.compressed_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.crc32.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone)]
pub struct KernCoredumpCallbackConfig {
    pub core_name: String, pub dump_type: KernDumpType,
    pub encrypt_core: bool, pub corezip_disabled: bool,
    pub segments: Vec<MachOCoreSegmentHeader>,
}

impl KernCoredumpCallbackConfig {
    pub fn new(core_name: String, dump_type: KernDumpType, encrypt_core: bool) -> Self {
        Self { core_name, dump_type, encrypt_core, corezip_disabled: false, segments: Vec::new() }
    }
    pub fn add_segment(&mut self, seg: MachOCoreSegmentHeader) { self.segments.push(seg); }
    pub fn total_filesize(&self) -> u64 {
        self.segments.iter().fold(0u64, |acc, s| acc.saturating_add(s.filesize))
    }
    pub fn build_segment_table(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.segments.len() * 40);
        out.extend_from_slice(&(self.segments.len() as u32).to_le_bytes());
        for seg in &self.segments { out.extend_from_slice(&seg.encode()); }
        out
    }
}

pub const DYLD_ALL_IMAGE_INFOS_ADDRESS_MINIMUM_VERSION: u32 = 9;
pub const DYLD_ALL_IMAGE_INFOS_TIMESTAMP_MINIMUM_VERSION: u32 = 15;
pub const DYLD_ALL_IMAGE_INFOS_COMPACTINFO_MINIMUM_VERSION: u32 = 16;
pub const DYLD_MAX_PROCESS_INFO_NOTIFY_COUNT: usize = 8;
pub const DYLD_PROCESS_INFO_NOTIFY_MAGIC: u32 = 0x4941_4E46;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdpDyldImageInfo {
    pub load_address: u64, pub uuid: [u8; 16], pub path: String, pub mod_date: u64,
}

#[derive(Debug, Default)]
pub struct KdpDyldImageTable { entries: Vec<KdpDyldImageInfo> }

impl KdpDyldImageTable {
    pub const fn new() -> Self { Self { entries: Vec::new() } }
    pub fn register_image(&mut self, info: KdpDyldImageInfo) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.load_address == info.load_address) {
            *e = info;
        } else {
            self.entries.push(info);
        }
    }
    pub fn unregister_by_address(&mut self, load_address: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.load_address != load_address);
        self.entries.len() < before
    }
    pub fn find_by_uuid(&self, uuid: &[u8; 16]) -> Option<&KdpDyldImageInfo> {
        self.entries.iter().find(|e| &e.uuid == uuid)
    }
    pub fn find_by_address(&self, load_address: u64) -> Option<&KdpDyldImageInfo> {
        self.entries.iter().find(|e| e.load_address == load_address)
    }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
}

// ===========================================================================
// 3. osfmk/mach/{audit_triggers_types,host_notify,host_reboot}.h
// ===========================================================================
pub type AuditString = String;
pub const HOST_NOTIFY_CALENDAR_CHANGE: u32 = 0;
pub const HOST_NOTIFY_CALENDAR_SET: u32 = 1;
pub const HOST_NOTIFY_TYPE_MAX: u32 = 1;
pub const HOST_CALENDAR_CHANGED_REPLYID: u32 = 950;
pub const HOST_CALENDAR_SET_REPLYID: u32 = 951;
pub const HOST_REBOOT_HALT: u32 = 0x0008;
pub const HOST_REBOOT_UPSDELAY: u32 = 0x0100;
pub const HOST_REBOOT_DEBUGGER: u32 = 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRebootOptions(pub u32);

impl HostRebootOptions {
    const KNOWN: u32 = HOST_REBOOT_HALT | HOST_REBOOT_UPSDELAY | HOST_REBOOT_DEBUGGER;
    pub const fn is_halt(self) -> bool { (self.0 & HOST_REBOOT_HALT) != 0 }
    pub const fn is_ups_delay(self) -> bool { (self.0 & HOST_REBOOT_UPSDELAY) != 0 }
    pub const fn is_debugger(self) -> bool { (self.0 & HOST_REBOOT_DEBUGGER) != 0 }
    pub const fn is_valid(self) -> bool { (self.0 & !Self::KNOWN) == 0 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostNotifyError { InvalidNotifyType }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostNotifySubscriber { pub port_id: u64, pub notify_type: u32 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostNotifyEvent { pub reply_id: u32, pub notify_type: u32, pub timestamp_ns: u64 }

/// `IrqRwLock`-backed host notification subscriber fan-out table.
pub struct HostNotifyTable { subscribers: IrqRwLock<Vec<HostNotifySubscriber>> }

impl Default for HostNotifyTable { fn default() -> Self { Self::new() } }

impl HostNotifyTable {
    pub const fn new() -> Self { Self { subscribers: IrqRwLock::new(Vec::new()) } }
    pub fn register(&self, port_id: u64, notify_type: u32) -> Result<(), HostNotifyError> {
        if notify_type > HOST_NOTIFY_TYPE_MAX { return Err(HostNotifyError::InvalidNotifyType); }
        let mut g = self.subscribers.write();
        if !g.iter().any(|s| s.port_id == port_id && s.notify_type == notify_type) {
            g.push(HostNotifySubscriber { port_id, notify_type });
        }
        Ok(())
    }
    pub fn unregister(&self, port_id: u64, notify_type: u32) -> bool {
        let mut g = self.subscribers.write();
        let before = g.len();
        g.retain(|s| !(s.port_id == port_id && s.notify_type == notify_type));
        g.len() < before
    }
    pub fn subscriber_count(&self, notify_type: u32) -> usize {
        self.subscribers.read().iter().filter(|s| s.notify_type == notify_type).count()
    }
    pub fn fan_out_event(&self, notify_type: u32, timestamp_ns: u64) -> Result<Vec<(u64, HostNotifyEvent)>, HostNotifyError> {
        let reply_id = match notify_type {
            HOST_NOTIFY_CALENDAR_CHANGE => HOST_CALENDAR_CHANGED_REPLYID,
            HOST_NOTIFY_CALENDAR_SET => HOST_CALENDAR_SET_REPLYID,
            _ => return Err(HostNotifyError::InvalidNotifyType),
        };
        let g = self.subscribers.read();
        Ok(g.iter()
            .filter(|s| s.notify_type == notify_type)
            .map(|s| (s.port_id, HostNotifyEvent { reply_id, notify_type, timestamp_ns }))
            .collect())
    }
}

// ===========================================================================
// 4. osfmk/vm/vm_compressor_pager_xnu.h
// ===========================================================================
pub const C_DONT_BLOCK: u32 = 0x0000_0001;
pub const C_KEEP: u32 = 0x0000_0002;
pub const C_KDP: u32 = 0x0000_0004;
pub const C_PAGE_UNMODIFIED: u32 = 0x0000_0008;
pub const C_KDP_MULTICPU: u32 = 0x0000_0010;
pub const C_MTE: u32 = 0x0000_0020;
pub const C_MTE_DROP_TAGS: u32 = 0x0000_0040;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressorPagerError { SlotNotFound, DestinationOccupied }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedSlot { pub offset: u64, pub data: Vec<u8>, pub unmodified: bool, pub owner_obj_id: u64 }

/// Per-object compressed page slot table with CoW ownership transfer.
pub struct VmCompressorPager {
    object_id: u64,
    slots: IrqRwLock<BTreeMap<u64, CompressedSlot>>,
}

impl VmCompressorPager {
    pub const fn new(object_id: u64) -> Self { Self { object_id, slots: IrqRwLock::new(BTreeMap::new()) } }
    pub const fn object_id(&self) -> u64 { self.object_id }

    pub fn compressor_pager_put(&self, offset: u64, data: Vec<u8>, flags: u32) -> (Option<Vec<u8>>, i32) {
        let slot = CompressedSlot { offset, data, unmodified: (flags & C_PAGE_UNMODIFIED) != 0, owner_obj_id: self.object_id };
        match self.slots.write().insert(offset, slot) {
            Some(old) => (Some(old.data), 0),
            None => (None, 1),
        }
    }

    pub fn compressor_pager_get(&self, offset: u64, flags: u32) -> Result<(Vec<u8>, i32), CompressorPagerError> {
        if (flags & C_KEEP) != 0 {
            let g = self.slots.read();
            let slot = g.get(&offset).ok_or(CompressorPagerError::SlotNotFound)?;
            return Ok((slot.data.clone(), 0));
        }
        let slot = self.slots.write().remove(&offset).ok_or(CompressorPagerError::SlotNotFound)?;
        Ok((slot.data, -1))
    }

    pub fn vm_compressor_pager_get_count(&self) -> usize { self.slots.read().len() }

    /// Transfers CoW ownership from `src` to `dst`, locking in ascending `object_id` order.
    pub fn compressor_pager_transfer(
        src: &Self,
        dst: &Self,
        src_offset: u64,
        dst_offset: u64,
    ) -> Result<(i32, i32), CompressorPagerError> {
        if src.object_id == dst.object_id {
            let mut g = src.slots.write();
            if src_offset == dst_offset {
                return if g.contains_key(&src_offset) { Ok((0, 0)) } else { Err(CompressorPagerError::SlotNotFound) };
            }
            if g.contains_key(&dst_offset) { return Err(CompressorPagerError::DestinationOccupied); }
            let mut slot = g.remove(&src_offset).ok_or(CompressorPagerError::SlotNotFound)?;
            slot.offset = dst_offset;
            g.insert(dst_offset, slot);
            return Ok((0, 0));
        }
        let move_slot = |sg: &mut BTreeMap<u64, CompressedSlot>, dg: &mut BTreeMap<u64, CompressedSlot>| {
            if dg.contains_key(&dst_offset) { return Err(CompressorPagerError::DestinationOccupied); }
            let mut slot = sg.remove(&src_offset).ok_or(CompressorPagerError::SlotNotFound)?;
            slot.offset = dst_offset;
            slot.owner_obj_id = dst.object_id;
            dg.insert(dst_offset, slot);
            Ok((-1, 1))
        };
        if src.object_id < dst.object_id {
            let (mut sg, mut dg) = (src.slots.write(), dst.slots.write());
            move_slot(&mut sg, &mut dg)
        } else {
            let (mut dg, mut sg) = (dst.slots.write(), src.slots.write());
            move_slot(&mut sg, &mut dg)
        }
    }
}
