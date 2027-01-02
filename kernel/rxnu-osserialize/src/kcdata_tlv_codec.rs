#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `osfmk/kern/kcdata.h` binary TLV codec & schema inspector.
//! Wire layout: `kcdata_item` (16 B: `type: u32, size: u32, flags: u64`),
//! `kcdata_subtype_descriptor` (40 B), `kcdata_type_definition` (40 B header + elements).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const KCDATA_ALIGNMENT_SIZE: usize = 0x10;
pub const KCDATA_ITEM_HEADER_SIZE: usize = 16;
pub const KCDATA_DESC_MAXLEN: usize = 32;
pub const KCDATA_SUBTYPE_DESCRIPTOR_SIZE: usize = 40;
pub const KCDATA_TYPE_DEF_HEADER_SIZE: usize = 40;
pub const KCDATA_MAX_CONTAINER_DEPTH: usize = 32;

pub const KCDATA_BUFFER_BEGIN_CRASHINFO: u32 = 0xDEAD_F157;
pub const KCDATA_BUFFER_BEGIN_STACKSHOT: u32 = 0x59A2_5807;
pub const KCDATA_BUFFER_BEGIN_COMPRESSED: u32 = 0x434F_4D50;
pub const KCDATA_BUFFER_BEGIN_DELTA_STACKSHOT: u32 = 0xDE17_A59A;
pub const KCDATA_BUFFER_BEGIN_BTINFO: u32 = 0x4641_4E47;
pub const KCDATA_BUFFER_BEGIN_OS_REASON: u32 = 0x53A2_0900;
pub const KCDATA_BUFFER_BEGIN_XNUPOST_CONFIG: u32 = 0x1E21_C09F;

pub const KCDATA_TYPE_INVALID: u32 = 0x0;
pub const KCDATA_TYPE_STRING_DESC: u32 = 0x1;
pub const KCDATA_TYPE_UINT32_DESC: u32 = 0x2;
pub const KCDATA_TYPE_UINT64_DESC: u32 = 0x3;
pub const KCDATA_TYPE_INT32_DESC: u32 = 0x4;
pub const KCDATA_TYPE_INT64_DESC: u32 = 0x5;
pub const KCDATA_TYPE_BINDATA_DESC: u32 = 0x6;
pub const KCDATA_TYPE_ARRAY: u32 = 0x11;
pub const KCDATA_TYPE_TYPEDEFINTION: u32 = 0x12;
pub const KCDATA_TYPE_CONTAINER_BEGIN: u32 = 0x13;
pub const KCDATA_TYPE_CONTAINER_END: u32 = 0x14;
pub const KCDATA_TYPE_ARRAY_PAD0: u32 = 0x20;
pub const KCDATA_TYPE_ARRAY_PADF: u32 = 0x2F;
pub const KCDATA_TYPE_BUFFER_END: u32 = 0xF191_58ED;

pub const KCS_SUBTYPE_FLAGS_NONE: u8 = 0x0;
pub const KCS_SUBTYPE_FLAGS_ARRAY: u8 = 0x1;
pub const KCS_SUBTYPE_FLAGS_STRUCT: u8 = 0x2;
pub const KCS_SUBTYPE_FLAGS_MERGE: u8 = 0x4;

pub const KC_ST_CHAR: u8 = 1;
pub const KC_ST_INT8: u8 = 2;
pub const KC_ST_UINT8: u8 = 3;
pub const KC_ST_INT16: u8 = 4;
pub const KC_ST_UINT16: u8 = 5;
pub const KC_ST_INT32: u8 = 6;
pub const KC_ST_UINT32: u8 = 7;
pub const KC_ST_INT64: u8 = 8;
pub const KC_ST_UINT64: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KcdataError {
    BufferTooShort,
    InvalidBeginMagic(u32),
    MissingBufferEnd,
    TruncatedItem,
    InvalidDescPayload,
    InvalidArrayPadding,
    InvalidTypeDefinition,
    ContainerOverflow,
    UnmatchedContainerEnd,
    UnclosedContainers(usize),
    InvalidUtf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KcdataItemHeader {
    pub item_type: u32,
    pub size: u32,
    pub flags: u64,
}

impl KcdataItemHeader {
    pub fn decode(b: &[u8]) -> Result<Self, KcdataError> {
        if b.len() < KCDATA_ITEM_HEADER_SIZE {
            return Err(KcdataError::BufferTooShort);
        }
        Ok(Self {
            item_type: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            size: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            flags: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        })
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.item_type.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcdataSubtypeDescriptor {
    pub kcs_flags: u8,
    pub kcs_elem_type: u8,
    pub kcs_elem_offset: u16,
    pub kcs_elem_size: u32,
    pub kcs_name: String,
}

impl KcdataSubtypeDescriptor {
    pub fn elem_count(&self) -> u32 {
        if (self.kcs_flags & KCS_SUBTYPE_FLAGS_ARRAY) != 0 { (self.kcs_elem_size >> 16) & 0xFFFF } else { 1 }
    }

    pub fn total_elem_size(&self) -> u32 {
        if (self.kcs_flags & KCS_SUBTYPE_FLAGS_ARRAY) != 0 {
            (self.kcs_elem_size & 0xFFFF) * ((self.kcs_elem_size >> 16) & 0xFFFF)
        } else {
            self.kcs_elem_size
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.kcs_flags);
        out.push(self.kcs_elem_type);
        out.extend_from_slice(&self.kcs_elem_offset.to_le_bytes());
        out.extend_from_slice(&self.kcs_elem_size.to_le_bytes());
        encode_desc_name(&self.kcs_name, out);
    }

    pub fn decode(b: &[u8]) -> Result<Self, KcdataError> {
        if b.len() < KCDATA_SUBTYPE_DESCRIPTOR_SIZE {
            return Err(KcdataError::InvalidTypeDefinition);
        }
        Ok(Self {
            kcs_flags: b[0],
            kcs_elem_type: b[1],
            kcs_elem_offset: u16::from_le_bytes([b[2], b[3]]),
            kcs_elem_size: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            kcs_name: decode_cstr_field(&b[8..8 + KCDATA_DESC_MAXLEN])?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcdataTypeDefinition {
    pub type_id: u32,
    pub name: String,
    pub elements: Vec<KcdataSubtypeDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KcdataRecord {
    StringDesc { desc: String, value: String },
    Uint32Desc { desc: String, value: u32 },
    Uint64Desc { desc: String, value: u64 },
    Int32Desc { desc: String, value: i32 },
    Int64Desc { desc: String, value: i64 },
    BinDataDesc { desc: String, data: Vec<u8> },
    Array { elem_type: u32, elem_count: u32, padding: u8, data: Vec<u8> },
    TypeDefinition(KcdataTypeDefinition),
    ContainerBegin { container_type: u32, container_id: u64 },
    ContainerEnd { container_id: u64 },
    Raw { item_type: u32, flags: u64, data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcdataParsedBuffer {
    pub begin_magic: u32,
    pub begin_flags: u64,
    pub records: Vec<KcdataRecord>,
}

pub fn is_valid_begin_magic(magic: u32) -> bool {
    matches!(
        magic,
        KCDATA_BUFFER_BEGIN_CRASHINFO
            | KCDATA_BUFFER_BEGIN_STACKSHOT
            | KCDATA_BUFFER_BEGIN_COMPRESSED
            | KCDATA_BUFFER_BEGIN_DELTA_STACKSHOT
            | KCDATA_BUFFER_BEGIN_BTINFO
            | KCDATA_BUFFER_BEGIN_OS_REASON
            | KCDATA_BUFFER_BEGIN_XNUPOST_CONFIG
    )
}

#[inline]
fn align16(len: usize) -> usize {
    (len + (KCDATA_ALIGNMENT_SIZE - 1)) & !(KCDATA_ALIGNMENT_SIZE - 1)
}

fn encode_desc_name(desc: &str, out: &mut Vec<u8>) {
    let mut buf = [0u8; KCDATA_DESC_MAXLEN];
    let n = desc.len().min(KCDATA_DESC_MAXLEN - 1);
    buf[..n].copy_from_slice(&desc.as_bytes()[..n]);
    out.extend_from_slice(&buf);
}

fn decode_cstr_field(bytes: &[u8]) -> Result<String, KcdataError> {
    if bytes.len() < KCDATA_DESC_MAXLEN || bytes[KCDATA_DESC_MAXLEN - 1] != 0 {
        return Err(KcdataError::InvalidDescPayload);
    }
    let nul = bytes[..KCDATA_DESC_MAXLEN].iter().position(|&b| b == 0).unwrap_or(KCDATA_DESC_MAXLEN - 1);
    core::str::from_utf8(&bytes[..nul]).map(String::from).map_err(|_| KcdataError::InvalidUtf8)
}

/// Builder for XNU `kcdata` binary TLV buffers.
#[derive(Debug, Clone)]
pub struct KcdataBufferBuilder {
    buf: Vec<u8>,
    container_stack: Vec<u64>,
    finished: bool,
}

impl KcdataBufferBuilder {
    pub fn new(begin_magic: u32, flags: u64) -> Result<Self, KcdataError> {
        if !is_valid_begin_magic(begin_magic) {
            return Err(KcdataError::InvalidBeginMagic(begin_magic));
        }
        let mut buf = Vec::new();
        KcdataItemHeader { item_type: begin_magic, size: 0, flags }.encode_into(&mut buf);
        Ok(Self { buf, container_stack: Vec::new(), finished: false })
    }

    fn push_item(&mut self, item_type: u32, flags: u64, payload: &[u8]) {
        KcdataItemHeader { item_type, size: payload.len() as u32, flags }.encode_into(&mut self.buf);
        self.buf.extend_from_slice(payload);
    }

    fn push_desc_bytes(&mut self, item_type: u32, desc: &str, data: &[u8]) {
        let mut p = Vec::with_capacity(KCDATA_DESC_MAXLEN + data.len());
        encode_desc_name(desc, &mut p);
        p.extend_from_slice(data);
        self.push_item(item_type, 0, &p);
    }

    pub fn push_uint32_desc(&mut self, desc: &str, value: u32) {
        self.push_desc_bytes(KCDATA_TYPE_UINT32_DESC, desc, &value.to_le_bytes());
    }

    pub fn push_uint64_desc(&mut self, desc: &str, value: u64) {
        self.push_desc_bytes(KCDATA_TYPE_UINT64_DESC, desc, &value.to_le_bytes());
    }

    pub fn push_int32_desc(&mut self, desc: &str, value: i32) {
        self.push_desc_bytes(KCDATA_TYPE_INT32_DESC, desc, &value.to_le_bytes());
    }

    pub fn push_int64_desc(&mut self, desc: &str, value: i64) {
        self.push_desc_bytes(KCDATA_TYPE_INT64_DESC, desc, &value.to_le_bytes());
    }

    pub fn push_bindata_desc(&mut self, desc: &str, data: &[u8]) {
        self.push_desc_bytes(KCDATA_TYPE_BINDATA_DESC, desc, data);
    }

    pub fn push_string_desc(&mut self, desc: &str, value: &str) {
        let padded_len = align16(KCDATA_DESC_MAXLEN + value.len() + 1);
        let mut p = Vec::with_capacity(padded_len);
        encode_desc_name(desc, &mut p);
        p.extend_from_slice(value.as_bytes());
        p.push(0);
        p.resize(padded_len, 0);
        self.push_item(KCDATA_TYPE_STRING_DESC, 0, &p);
    }

    pub fn push_array_padded(&mut self, elem_type: u32, elem_count: u32, raw_data: &[u8]) {
        let padded_len = align16(raw_data.len());
        let pad = (padded_len - raw_data.len()) as u32;
        let flags = ((elem_type as u64) << 32) | (elem_count as u64);
        let mut p = Vec::with_capacity(padded_len);
        p.extend_from_slice(raw_data);
        p.resize(padded_len, 0);
        self.push_item(KCDATA_TYPE_ARRAY_PAD0 + (pad & 0xF), flags, &p);
    }

    pub fn push_type_definition(&mut self, def: &KcdataTypeDefinition) {
        let mut p = Vec::with_capacity(
            KCDATA_TYPE_DEF_HEADER_SIZE + def.elements.len() * KCDATA_SUBTYPE_DESCRIPTOR_SIZE,
        );
        p.extend_from_slice(&def.type_id.to_le_bytes());
        p.extend_from_slice(&(def.elements.len() as u32).to_le_bytes());
        encode_desc_name(&def.name, &mut p);
        for el in &def.elements {
            el.encode_into(&mut p);
        }
        self.push_item(KCDATA_TYPE_TYPEDEFINTION, 0, &p);
    }

    pub fn begin_container(&mut self, container_type: u32, container_id: u64) -> Result<(), KcdataError> {
        if self.container_stack.len() >= KCDATA_MAX_CONTAINER_DEPTH {
            return Err(KcdataError::ContainerOverflow);
        }
        self.container_stack.push(container_id);
        self.push_item(KCDATA_TYPE_CONTAINER_BEGIN, container_id, &container_type.to_le_bytes());
        Ok(())
    }

    pub fn end_container(&mut self, container_id: u64) -> Result<(), KcdataError> {
        if self.container_stack.last().copied() == Some(container_id) {
            self.container_stack.pop();
            self.push_item(KCDATA_TYPE_CONTAINER_END, container_id, &[]);
            Ok(())
        } else {
            Err(KcdataError::UnmatchedContainerEnd)
        }
    }

    pub fn finish(mut self) -> Result<Vec<u8>, KcdataError> {
        if !self.container_stack.is_empty() {
            return Err(KcdataError::UnclosedContainers(self.container_stack.len()));
        }
        if !self.finished {
            self.push_item(KCDATA_TYPE_BUFFER_END, 0, &[]);
            self.finished = true;
        }
        Ok(self.buf)
    }
}

/// Zero-unsafe parser & validator for XNU `kcdata` binary TLV buffers.
pub struct KcdataBufferParser;

impl KcdataBufferParser {
    pub fn parse(bytes: &[u8]) -> Result<KcdataParsedBuffer, KcdataError> {
        let begin = KcdataItemHeader::decode(bytes)?;
        if !is_valid_begin_magic(begin.item_type) {
            return Err(KcdataError::InvalidBeginMagic(begin.item_type));
        }
        let mut off = KCDATA_ITEM_HEADER_SIZE.checked_add(begin.size as usize).ok_or(KcdataError::TruncatedItem)?;
        if off > bytes.len() {
            return Err(KcdataError::TruncatedItem);
        }
        let mut records = Vec::new();
        let mut container_stack: Vec<u64> = Vec::new();
        let mut saw_end = false;

        while off < bytes.len() {
            let hdr = KcdataItemHeader::decode(&bytes[off..])?;
            let payload_start = off + KCDATA_ITEM_HEADER_SIZE;
            let payload_end = payload_start.checked_add(hdr.size as usize).ok_or(KcdataError::TruncatedItem)?;
            if payload_end > bytes.len() {
                return Err(KcdataError::TruncatedItem);
            }
            let payload = &bytes[payload_start..payload_end];
            off = payload_end;
            if hdr.item_type == KCDATA_TYPE_BUFFER_END {
                saw_end = true;
                break;
            }
            records.push(Self::decode_record(hdr, payload, &mut container_stack)?);
        }
        if !saw_end {
            return Err(KcdataError::MissingBufferEnd);
        }
        if !container_stack.is_empty() {
            return Err(KcdataError::UnclosedContainers(container_stack.len()));
        }
        Ok(KcdataParsedBuffer { begin_magic: begin.item_type, begin_flags: begin.flags, records })
    }

    fn decode_desc(payload: &[u8], min_tail: usize) -> Result<(String, &[u8]), KcdataError> {
        if payload.len() < KCDATA_DESC_MAXLEN + min_tail {
            return Err(KcdataError::InvalidDescPayload);
        }
        Ok((decode_cstr_field(payload)?, &payload[KCDATA_DESC_MAXLEN..]))
    }

    fn decode_record(hdr: KcdataItemHeader, payload: &[u8], stack: &mut Vec<u64>) -> Result<KcdataRecord, KcdataError> {
        if (hdr.item_type & !0xFu32) == KCDATA_TYPE_ARRAY_PAD0 {
            let pad = (hdr.item_type & 0xF) as usize;
            if pad > payload.len() {
                return Err(KcdataError::InvalidArrayPadding);
            }
            return Ok(KcdataRecord::Array {
                elem_type: ((hdr.flags >> 32) & 0xFFFF_FFFF) as u32,
                elem_count: (hdr.flags & 0xFFFF_FFFF) as u32,
                padding: pad as u8,
                data: payload[..payload.len() - pad].to_vec(),
            });
        }
        match hdr.item_type {
            KCDATA_TYPE_UINT32_DESC => {
                let (desc, v) = Self::decode_desc(payload, 4)?;
                Ok(KcdataRecord::Uint32Desc { desc, value: u32::from_le_bytes([v[0], v[1], v[2], v[3]]) })
            }
            KCDATA_TYPE_UINT64_DESC => {
                let (desc, v) = Self::decode_desc(payload, 8)?;
                Ok(KcdataRecord::Uint64Desc {
                    desc,
                    value: u64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]),
                })
            }
            KCDATA_TYPE_INT32_DESC => {
                let (desc, v) = Self::decode_desc(payload, 4)?;
                Ok(KcdataRecord::Int32Desc { desc, value: i32::from_le_bytes([v[0], v[1], v[2], v[3]]) })
            }
            KCDATA_TYPE_INT64_DESC => {
                let (desc, v) = Self::decode_desc(payload, 8)?;
                Ok(KcdataRecord::Int64Desc {
                    desc,
                    value: i64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]),
                })
            }
            KCDATA_TYPE_STRING_DESC => {
                let (desc, tail) = Self::decode_desc(payload, 0)?;
                let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                let value = core::str::from_utf8(&tail[..nul]).map(String::from).map_err(|_| KcdataError::InvalidUtf8)?;
                Ok(KcdataRecord::StringDesc { desc, value })
            }
            KCDATA_TYPE_BINDATA_DESC => {
                let (desc, tail) = Self::decode_desc(payload, 0)?;
                Ok(KcdataRecord::BinDataDesc { desc, data: tail.to_vec() })
            }
            KCDATA_TYPE_ARRAY => Ok(KcdataRecord::Array {
                elem_type: ((hdr.flags >> 32) & 0xFFFF_FFFF) as u32,
                elem_count: (hdr.flags & 0xFFFF_FFFF) as u32,
                padding: 0,
                data: payload.to_vec(),
            }),
            KCDATA_TYPE_TYPEDEFINTION => {
                if payload.len() < KCDATA_TYPE_DEF_HEADER_SIZE {
                    return Err(KcdataError::InvalidTypeDefinition);
                }
                let type_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let num_elems = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
                let name = decode_cstr_field(&payload[8..8 + KCDATA_DESC_MAXLEN])?;
                let expected = KCDATA_TYPE_DEF_HEADER_SIZE
                    .checked_add(num_elems.checked_mul(KCDATA_SUBTYPE_DESCRIPTOR_SIZE).ok_or(KcdataError::InvalidTypeDefinition)?)
                    .ok_or(KcdataError::InvalidTypeDefinition)?;
                if payload.len() < expected {
                    return Err(KcdataError::InvalidTypeDefinition);
                }
                let mut elements = Vec::with_capacity(num_elems);
                for i in 0..num_elems {
                    elements.push(KcdataSubtypeDescriptor::decode(&payload[KCDATA_TYPE_DEF_HEADER_SIZE + i * KCDATA_SUBTYPE_DESCRIPTOR_SIZE..])?);
                }
                Ok(KcdataRecord::TypeDefinition(KcdataTypeDefinition { type_id, name, elements }))
            }
            KCDATA_TYPE_CONTAINER_BEGIN => {
                if payload.len() < 4 {
                    return Err(KcdataError::InvalidDescPayload);
                }
                if stack.len() >= KCDATA_MAX_CONTAINER_DEPTH {
                    return Err(KcdataError::ContainerOverflow);
                }
                stack.push(hdr.flags);
                Ok(KcdataRecord::ContainerBegin {
                    container_type: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
                    container_id: hdr.flags,
                })
            }
            KCDATA_TYPE_CONTAINER_END => match stack.pop() {
                Some(open_id) if open_id == hdr.flags => Ok(KcdataRecord::ContainerEnd { container_id: hdr.flags }),
                _ => Err(KcdataError::UnmatchedContainerEnd),
            },
            _ => Ok(KcdataRecord::Raw { item_type: hdr.item_type, flags: hdr.flags, data: payload.to_vec() }),
        }
    }
}

/// Counts records per `item_type` inside a parsed buffer for quick inspection.
pub fn summarize_record_counts(parsed: &KcdataParsedBuffer) -> Vec<(u32, usize)> {
    let mut counts: Vec<(u32, usize)> = vec![];
    for r in &parsed.records {
        let key = match r {
            KcdataRecord::StringDesc { .. } => KCDATA_TYPE_STRING_DESC,
            KcdataRecord::Uint32Desc { .. } => KCDATA_TYPE_UINT32_DESC,
            KcdataRecord::Uint64Desc { .. } => KCDATA_TYPE_UINT64_DESC,
            KcdataRecord::Int32Desc { .. } => KCDATA_TYPE_INT32_DESC,
            KcdataRecord::Int64Desc { .. } => KCDATA_TYPE_INT64_DESC,
            KcdataRecord::BinDataDesc { .. } => KCDATA_TYPE_BINDATA_DESC,
            KcdataRecord::Array { padding, .. } => KCDATA_TYPE_ARRAY_PAD0 + (*padding as u32),
            KcdataRecord::TypeDefinition(_) => KCDATA_TYPE_TYPEDEFINTION,
            KcdataRecord::ContainerBegin { .. } => KCDATA_TYPE_CONTAINER_BEGIN,
            KcdataRecord::ContainerEnd { .. } => KCDATA_TYPE_CONTAINER_END,
            KcdataRecord::Raw { item_type, .. } => *item_type,
        };
        if let Some(entry) = counts.iter_mut().find(|(k, _)| *k == key) {
            entry.1 += 1;
        } else {
            counts.push((key, 1));
        }
    }
    counts
}
