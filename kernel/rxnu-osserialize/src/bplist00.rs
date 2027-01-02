#![forbid(unsafe_code)]

//! Pure Safe Rust Apple Binary Property List (`bplist00` / `CFBinaryPList.c`)
//! encoder, validating decoder with cycle/depth protection, and XML / `0xD3` transcoders.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{
    encode_iocf_plist_xml, encode_osserialize_binary_checked, OsValue, SerializeError,
};

pub const BPLIST00_MAGIC: [u8; 8] = *b"bplist00";
pub const BPLIST00_TRAILER_LEN: usize = 32;
pub const MAX_BPLIST_OBJECTS: u64 = 65_536;
pub const MAX_BPLIST_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BplistError {
    BufferTooShort,
    InvalidMagic,
    InvalidTrailer,
    InvalidOffsetIntSize,
    InvalidObjectRefSize,
    TooManyObjects,
    InvalidTopObject,
    InvalidOffsetTable,
    ObjectOffsetOutOfBounds,
    ObjectRefOutOfBounds,
    CycleDetected,
    NestingTooDeep,
    UnsupportedMarker,
    InvalidLength,
    InvalidUtf8,
    InvalidUtf16,
    InvalidDictKey,
    Serialize(SerializeError),
}

#[derive(Clone)]
enum FlatNode<'a> {
    Bool(bool),
    Number(u64),
    Data(&'a [u8]),
    AsciiStr(&'a str),
    Utf16Str(Vec<u16>),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
}

fn minimal_be_int_len(val: u64) -> usize {
    if val <= 0xFF {
        1
    } else if val <= 0xFFFF {
        2
    } else if val <= 0xFFFF_FFFF {
        4
    } else {
        8
    }
}

fn push_be_int(out: &mut Vec<u8>, val: u64, byte_len: usize) {
    let be = val.to_be_bytes();
    out.extend_from_slice(&be[8 - byte_len..8]);
}

fn push_marker_and_len(out: &mut Vec<u8>, hi_nibble: u8, len: usize) {
    if len < 0x0F {
        out.push(hi_nibble | (len as u8));
    } else {
        out.push(hi_nibble | 0x0F);
        let blen = minimal_be_int_len(len as u64);
        let pow = match blen {
            1 => 0u8,
            2 => 1u8,
            4 => 2u8,
            _ => 3u8,
        };
        out.push(0x10 | pow);
        push_be_int(out, len as u64, blen);
    }
}

fn flatten<'a>(val: &'a OsValue, nodes: &mut Vec<FlatNode<'a>>) -> usize {
    let id = nodes.len();
    match val {
        OsValue::Bool(b) => {
            nodes.push(FlatNode::Bool(*b));
        }
        OsValue::Number { value, .. } => {
            nodes.push(FlatNode::Number(*value));
        }
        OsValue::Data(bytes) => {
            nodes.push(FlatNode::Data(bytes.as_slice()));
        }
        OsValue::Str(s) | OsValue::Symbol(s) => {
            if s.is_ascii() {
                nodes.push(FlatNode::AsciiStr(s.as_str()));
            } else {
                nodes.push(FlatNode::Utf16Str(s.encode_utf16().collect()));
            }
        }
        OsValue::Array(items) | OsValue::Set(items) => {
            nodes.push(FlatNode::Array(Vec::new()));
            let mut refs = Vec::with_capacity(items.len());
            for item in items {
                refs.push(flatten(item, nodes));
            }
            nodes[id] = FlatNode::Array(refs);
        }
        OsValue::Dict(entries) => {
            nodes.push(FlatNode::Dict(Vec::new()));
            let mut pairs = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let k_id = nodes.len();
                if k.is_ascii() {
                    nodes.push(FlatNode::AsciiStr(k.as_str()));
                } else {
                    nodes.push(FlatNode::Utf16Str(k.encode_utf16().collect()));
                }
                let v_id = flatten(v, nodes);
                pairs.push((k_id, v_id));
            }
            nodes[id] = FlatNode::Dict(pairs);
        }
    }
    id
}

/// Encodes an `OsValue` tree into Apple's `bplist00` binary property list format.
pub fn encode_bplist00(root: &OsValue) -> Vec<u8> {
    let mut nodes = Vec::new();
    let top_object = flatten(root, &mut nodes) as u64;
    let num_objects = nodes.len() as u64;
    let ref_size = minimal_be_int_len(num_objects.saturating_sub(1));

    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&BPLIST00_MAGIC);

    let mut offsets = Vec::with_capacity(nodes.len());
    for node in &nodes {
        offsets.push(out.len() as u64);
        match node {
            FlatNode::Bool(false) => out.push(0x08),
            FlatNode::Bool(true) => out.push(0x09),
            FlatNode::Number(val) => {
                let blen = minimal_be_int_len(*val);
                let pow = match blen {
                    1 => 0u8,
                    2 => 1u8,
                    4 => 2u8,
                    _ => 3u8,
                };
                out.push(0x10 | pow);
                push_be_int(&mut out, *val, blen);
            }
            FlatNode::Data(bytes) => {
                push_marker_and_len(&mut out, 0x40, bytes.len());
                out.extend_from_slice(bytes);
            }
            FlatNode::AsciiStr(s) => {
                push_marker_and_len(&mut out, 0x50, s.len());
                out.extend_from_slice(s.as_bytes());
            }
            FlatNode::Utf16Str(units) => {
                push_marker_and_len(&mut out, 0x60, units.len());
                for &u in units {
                    out.extend_from_slice(&u.to_be_bytes());
                }
            }
            FlatNode::Array(refs) => {
                push_marker_and_len(&mut out, 0xA0, refs.len());
                for &r in refs {
                    push_be_int(&mut out, r as u64, ref_size);
                }
            }
            FlatNode::Dict(pairs) => {
                push_marker_and_len(&mut out, 0xD0, pairs.len());
                for &(k_ref, _) in pairs {
                    push_be_int(&mut out, k_ref as u64, ref_size);
                }
                for &(_, v_ref) in pairs {
                    push_be_int(&mut out, v_ref as u64, ref_size);
                }
            }
        }
    }

    let offset_table_offset = out.len() as u64;
    let offset_int_size = minimal_be_int_len(offset_table_offset);
    for off in offsets {
        push_be_int(&mut out, off, offset_int_size);
    }

    // 32-byte trailer
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_int_size as u8);
    out.push(ref_size as u8);
    out.extend_from_slice(&num_objects.to_be_bytes());
    out.extend_from_slice(&top_object.to_be_bytes());
    out.extend_from_slice(&offset_table_offset.to_be_bytes());
    out
}

fn read_be_int(bytes: &[u8], pos: usize, size: usize) -> Result<u64, BplistError> {
    let end = pos.checked_add(size).ok_or(BplistError::InvalidLength)?;
    if end > bytes.len() {
        return Err(BplistError::BufferTooShort);
    }
    let mut val = 0u64;
    for &b in &bytes[pos..end] {
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn is_valid_int_size(sz: u8) -> bool {
    matches!(sz, 1 | 2 | 4 | 8)
}

struct BplistDecoder<'a> {
    bytes: &'a [u8],
    offset_table_end: usize,
    ref_size: usize,
    offsets: Vec<usize>,
}

impl<'a> BplistDecoder<'a> {
    fn read_length(&self, marker: u8, pos: usize) -> Result<(usize, usize), BplistError> {
        let low = marker & 0x0F;
        if low < 0x0F {
            return Ok((low as usize, pos));
        }
        if pos >= self.offset_table_end {
            return Err(BplistError::InvalidLength);
        }
        let int_marker = self.bytes[pos];
        if (int_marker & 0xF0) != 0x10 {
            return Err(BplistError::InvalidLength);
        }
        let pow = int_marker & 0x0F;
        if pow > 3 {
            return Err(BplistError::InvalidLength);
        }
        let int_len = 1usize << pow;
        let val = read_be_int(self.bytes, pos + 1, int_len)?;
        let len = usize::try_from(val).map_err(|_| BplistError::InvalidLength)?;
        Ok((len, pos + 1 + int_len))
    }

    fn decode_obj(
        &self,
        obj_idx: usize,
        depth: usize,
        active: &mut Vec<usize>,
    ) -> Result<OsValue, BplistError> {
        if depth > MAX_BPLIST_DEPTH {
            return Err(BplistError::NestingTooDeep);
        }
        if obj_idx >= self.offsets.len() {
            return Err(BplistError::ObjectRefOutOfBounds);
        }
        if active.contains(&obj_idx) {
            return Err(BplistError::CycleDetected);
        }
        active.push(obj_idx);
        let result = self.decode_obj_inner(self.offsets[obj_idx], depth, active);
        active.pop();
        result
    }

    fn decode_obj_inner(
        &self,
        pos: usize,
        depth: usize,
        active: &mut Vec<usize>,
    ) -> Result<OsValue, BplistError> {
        if pos >= self.offset_table_end {
            return Err(BplistError::ObjectOffsetOutOfBounds);
        }
        let marker = self.bytes[pos];
        match marker {
            0x08 => Ok(OsValue::Bool(false)),
            0x09 => Ok(OsValue::Bool(true)),
            0x10..=0x13 => {
                let int_len = 1usize << (marker & 0x0F);
                if pos + 1 + int_len > self.offset_table_end {
                    return Err(BplistError::InvalidLength);
                }
                let value = read_be_int(self.bytes, pos + 1, int_len)?;
                Ok(OsValue::Number {
                    value,
                    bit_width: (int_len * 8) as u8,
                })
            }
            0x40..=0x4F => {
                let (len, start) = self.read_length(marker, pos + 1)?;
                let end = start.checked_add(len).ok_or(BplistError::InvalidLength)?;
                if end > self.offset_table_end {
                    return Err(BplistError::InvalidLength);
                }
                Ok(OsValue::Data(self.bytes[start..end].to_vec()))
            }
            0x50..=0x5F => {
                let (len, start) = self.read_length(marker, pos + 1)?;
                let end = start.checked_add(len).ok_or(BplistError::InvalidLength)?;
                if end > self.offset_table_end {
                    return Err(BplistError::InvalidLength);
                }
                let s = core::str::from_utf8(&self.bytes[start..end])
                    .map_err(|_| BplistError::InvalidUtf8)?;
                Ok(OsValue::Str(String::from(s)))
            }
            0x60..=0x6F => {
                let (unit_count, start) = self.read_length(marker, pos + 1)?;
                let byte_len = unit_count
                    .checked_mul(2)
                    .ok_or(BplistError::InvalidLength)?;
                let end = start.checked_add(byte_len).ok_or(BplistError::InvalidLength)?;
                if end > self.offset_table_end {
                    return Err(BplistError::InvalidLength);
                }
                let mut units = Vec::with_capacity(unit_count);
                for i in 0..unit_count {
                    let off = start + i * 2;
                    units.push(u16::from_be_bytes([self.bytes[off], self.bytes[off + 1]]));
                }
                let mut s = String::new();
                for ch in char::decode_utf16(units) {
                    s.push(ch.map_err(|_| BplistError::InvalidUtf16)?);
                }
                Ok(OsValue::Str(s))
            }
            0xA0..=0xAF => {
                let (count, start) = self.read_length(marker, pos + 1)?;
                let refs_bytes = count
                    .checked_mul(self.ref_size)
                    .ok_or(BplistError::InvalidLength)?;
                let end = start.checked_add(refs_bytes).ok_or(BplistError::InvalidLength)?;
                if end > self.offset_table_end {
                    return Err(BplistError::InvalidLength);
                }
                let mut items = Vec::with_capacity(count);
                for i in 0..count {
                    let ref_val = read_be_int(self.bytes, start + i * self.ref_size, self.ref_size)?;
                    let r_idx =
                        usize::try_from(ref_val).map_err(|_| BplistError::ObjectRefOutOfBounds)?;
                    items.push(self.decode_obj(r_idx, depth + 1, active)?);
                }
                Ok(OsValue::Array(items))
            }
            0xD0..=0xDF => {
                let (count, start) = self.read_length(marker, pos + 1)?;
                let half_bytes = count
                    .checked_mul(self.ref_size)
                    .ok_or(BplistError::InvalidLength)?;
                let total_bytes = half_bytes
                    .checked_mul(2)
                    .ok_or(BplistError::InvalidLength)?;
                let end = start.checked_add(total_bytes).ok_or(BplistError::InvalidLength)?;
                if end > self.offset_table_end {
                    return Err(BplistError::InvalidLength);
                }
                let mut entries = Vec::with_capacity(count);
                for i in 0..count {
                    let k_ref = read_be_int(self.bytes, start + i * self.ref_size, self.ref_size)?;
                    let v_ref = read_be_int(
                        self.bytes,
                        start + half_bytes + i * self.ref_size,
                        self.ref_size,
                    )?;
                    let k_idx =
                        usize::try_from(k_ref).map_err(|_| BplistError::ObjectRefOutOfBounds)?;
                    let v_idx =
                        usize::try_from(v_ref).map_err(|_| BplistError::ObjectRefOutOfBounds)?;
                    let key_val = self.decode_obj(k_idx, depth + 1, active)?;
                    let key = match key_val {
                        OsValue::Str(s) | OsValue::Symbol(s) => s,
                        _ => return Err(BplistError::InvalidDictKey),
                    };
                    let val = self.decode_obj(v_idx, depth + 1, active)?;
                    entries.push((key, val));
                }
                Ok(OsValue::Dict(entries))
            }
            _ => Err(BplistError::UnsupportedMarker),
        }
    }
}

/// Decodes and strictly validates an Apple `bplist00` binary property list.
pub fn decode_bplist00(bytes: &[u8]) -> Result<OsValue, BplistError> {
    if bytes.len() < BPLIST00_MAGIC.len() + BPLIST00_TRAILER_LEN {
        return Err(BplistError::BufferTooShort);
    }
    if bytes[..8] != BPLIST00_MAGIC {
        return Err(BplistError::InvalidMagic);
    }
    let trailer_start = bytes.len() - BPLIST00_TRAILER_LEN;
    let trailer = &bytes[trailer_start..];
    let offset_int_size = trailer[6];
    let object_ref_size = trailer[7];
    if !is_valid_int_size(offset_int_size) {
        return Err(BplistError::InvalidOffsetIntSize);
    }
    if !is_valid_int_size(object_ref_size) {
        return Err(BplistError::InvalidObjectRefSize);
    }
    let num_objects = read_be_int(trailer, 8, 8)?;
    let top_object = read_be_int(trailer, 16, 8)?;
    let offset_table_offset = read_be_int(trailer, 24, 8)?;

    if num_objects == 0 || num_objects > MAX_BPLIST_OBJECTS {
        return Err(BplistError::TooManyObjects);
    }
    if top_object >= num_objects {
        return Err(BplistError::InvalidTopObject);
    }
    let off_table_start =
        usize::try_from(offset_table_offset).map_err(|_| BplistError::InvalidOffsetTable)?;
    let off_table_bytes = (num_objects as usize)
        .checked_mul(offset_int_size as usize)
        .ok_or(BplistError::InvalidOffsetTable)?;
    let off_table_end = off_table_start
        .checked_add(off_table_bytes)
        .ok_or(BplistError::InvalidOffsetTable)?;
    if off_table_start < 8 || off_table_end > trailer_start {
        return Err(BplistError::InvalidOffsetTable);
    }

    let mut offsets = Vec::with_capacity(num_objects as usize);
    for i in 0..(num_objects as usize) {
        let off = read_be_int(
            bytes,
            off_table_start + i * (offset_int_size as usize),
            offset_int_size as usize,
        )?;
        let off_usize =
            usize::try_from(off).map_err(|_| BplistError::ObjectOffsetOutOfBounds)?;
        if off_usize < 8 || off_usize >= off_table_start {
            return Err(BplistError::ObjectOffsetOutOfBounds);
        }
        offsets.push(off_usize);
    }

    let decoder = BplistDecoder {
        bytes,
        offset_table_end: off_table_start,
        ref_size: object_ref_size as usize,
        offsets,
    };
    let mut active = vec![];
    decoder.decode_obj(top_object as usize, 0, &mut active)
}

/// Transcodes an Apple `bplist00` buffer into a canonical XML property list document.
pub fn transcode_bplist00_to_xml(bytes: &[u8]) -> Result<String, BplistError> {
    let val = decode_bplist00(bytes)?;
    encode_iocf_plist_xml(&val).map_err(BplistError::Serialize)
}

/// Transcodes an Apple `bplist00` buffer into XNU `OSSerializeBinary` (`0x0000_00D3`).
pub fn transcode_bplist00_to_osserialize_binary(bytes: &[u8]) -> Result<Vec<u8>, BplistError> {
    let val = decode_bplist00(bytes)?;
    encode_osserialize_binary_checked(&val).map_err(BplistError::Serialize)
}
