#![no_std]
#![forbid(unsafe_code)]

//! Pure-Rust, zero-`unsafe` encoder and decoder for Apple XNU's `OSSerializeBinary` (`0x000000D3`)
//! and XML property dictionaries (`IOCFSerialize` / `OSUnserializeBinary`), including RFC 4648
//! Base64 `<data>` support for `IODTNVRAM` / `/usr/sbin/nvram`.
//!
//! Verified byte-for-byte against `xnu/libkern/libkern/OSSerializeBinary.h` and `OSSerializeBinary.cpp`.

extern crate alloc;

mod decode;
pub mod encode_binary;
pub use encode_binary::*;
pub mod encode_xml;
pub use encode_xml::*;
pub mod bplist00;
pub mod core_entitlements_der_ce;
pub mod kcdata_tlv_codec;
pub mod binary_backref_dedup_spec;

pub use decode::{
    decode_auto, decode_base64, decode_binary, decode_xml_subset, encode_base64, MAX_XML_DEPTH,
};

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Exact 4-byte signature `"\323\0\0"` (`[0xD3, 0x00, 0x00, 0x00]`, LE `0x0000_00D3`).
pub const OS_SERIALIZE_BINARY_SIGNATURE: [u8; 4] = [0xD3, 0x00, 0x00, 0x00];

/// Darwin 25 `kOSSerializeBinarySignature` (`"\323\0\0"`) as little-endian `u32`.
pub const K_OS_SERIALIZE_BINARY_SIGNATURE: u32 = 0x0000_00D3;

/// Darwin 25 `kOSSerializeIndexedBinarySignature` (`0x0000_00D4`) from `OSSerializeBinary.h`.
pub const K_OS_SERIALIZE_INDEXED_BINARY_SIGNATURE: u32 = 0x0000_00D4;

/// Returns `true` if `bytes` begins with the 4-byte `OSSerializeBinary` (`0x0000_00D3`) header.
#[inline]
pub fn is_binary_osserialize_header(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == OS_SERIALIZE_BINARY_SIGNATURE
}

pub const K_OS_SERIALIZE_DICTIONARY: u32 = 0x0100_0000;
pub const K_OS_SERIALIZE_ARRAY: u32 = 0x0200_0000;
pub const K_OS_SERIALIZE_SET: u32 = 0x0300_0000;
pub const K_OS_SERIALIZE_NUMBER: u32 = 0x0400_0000;
pub const K_OS_SERIALIZE_SYMBOL: u32 = 0x0800_0000;
pub const K_OS_SERIALIZE_STRING: u32 = 0x0900_0000;
pub const K_OS_SERIALIZE_DATA: u32 = 0x0A00_0000;
pub const K_OS_SERIALIZE_BOOLEAN: u32 = 0x0B00_0000;
pub const K_OS_SERIALIZE_OBJECT: u32 = 0x0C00_0000;

pub const K_OS_SERIALIZE_TYPE_MASK: u32 = 0x7F00_0000;
pub const K_OS_SERIALIZE_DATA_MASK: u32 = 0x00FF_FFFF;
pub const K_OS_SERIALIZE_END_COLLECTION: u32 = 0x8000_0000;
/// Alias for bit 31 (`0x8000_0000`) matching the high flag bit in `OSSerializeBinary` tags.
pub const K_OS_SERIALIZE_INDEXED: u32 = 0x8000_0000;

/// Strongly-typed property value replacing XNU's `OSObject` hierarchy inside RXNU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsValue {
    Dict(Vec<(String, OsValue)>),
    Array(Vec<OsValue>),
    Set(Vec<OsValue>),
    Symbol(String),
    Str(String),
    Data(Vec<u8>),
    Number { value: u64, bit_width: u8 },
    Bool(bool),
}

impl OsValue {
    #[inline]
    pub fn u32(val: u32) -> Self {
        Self::Number {
            value: val as u64,
            bit_width: 32,
        }
    }

    #[inline]
    pub fn u64(val: u64) -> Self {
        Self::Number {
            value: val,
            bit_width: 64,
        }
    }

    #[inline]
    pub fn sym(s: &str) -> Self {
        Self::Symbol(s.to_string())
    }

    #[inline]
    pub fn string(s: &str) -> Self {
        Self::Str(s.to_string())
    }

    pub fn dict_get(&self, key: &str) -> Option<&OsValue> {
        match self {
            OsValue::Dict(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            OsValue::Symbol(s) | OsValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            OsValue::Number { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            OsValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn dict_get_str(&self, key: &str) -> Option<&str> {
        self.dict_get(key)?.as_str()
    }

    pub fn dict_get_u64(&self, key: &str) -> Option<u64> {
        self.dict_get(key)?.as_u64()
    }

    pub fn dict_get_bool(&self, key: &str) -> Option<bool> {
        self.dict_get(key)?.as_bool()
    }
}

/// Ordered dictionary helper used across `rio-kit` `IORegistry` nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PropMap {
    entries: Vec<(String, OsValue)>,
}

impl PropMap {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn insert(&mut self, key: &str, value: OsValue) {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == key) {
            *existing = value;
        } else {
            self.entries.push((key.to_string(), value));
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<OsValue> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(pos).1)
    }

    pub fn get(&self, key: &str) -> Option<&OsValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.iter().any(|(k, _)| k == key)
    }

    pub fn entries(&self) -> &[(String, OsValue)] {
        &self.entries
    }

    pub fn into_entries(self) -> Vec<(String, OsValue)> {
        self.entries
    }

    pub fn into_os_value(self) -> OsValue {
        OsValue::Dict(self.entries)
    }

    pub fn to_os_value(&self) -> OsValue {
        OsValue::Dict(self.entries.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerializeError {
    BufferTooShort,
    InvalidSignature,
    UnalignedLength,
    UnexpectedEof,
    InvalidTag,
    InvalidSymbolNul,
    InvalidUtf8,
    InvalidObjectRef,
    MalformedDictKey,
    TooLarge,
    MalformedXml,
    NestingTooDeep,
}

fn push_u32_le(buf: &mut Vec<u8>, word: u32) {
    buf.extend_from_slice(&word.to_le_bytes());
}

fn push_padded_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(bytes);
    let rem = bytes.len() & 3;
    if rem != 0 {
        let pad = 4 - rem;
        for _ in 0..pad {
            buf.push(0);
        }
    }
}

/// Encodes an `OsValue` into Apple's exact `OSSerializeBinary` (`0x000000D3`) wire format.
pub fn encode_binary(root: &OsValue) -> Result<Vec<u8>, SerializeError> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&OS_SERIALIZE_BINARY_SIGNATURE);
    let mut sym_intern: Vec<(String, u32)> = Vec::new();
    let mut next_obj_idx: u32 = 0;
    encode_node(root, true, &mut out, &mut sym_intern, &mut next_obj_idx)?;
    Ok(out)
}

fn encode_symbol_key(
    key: &str,
    out: &mut Vec<u8>,
    sym_intern: &mut Vec<(String, u32)>,
    next_obj_idx: &mut u32,
) -> Result<(), SerializeError> {
    if let Some(&(_, tag_idx)) = sym_intern.iter().find(|(s, _)| s == key) {
        push_u32_le(
            out,
            K_OS_SERIALIZE_OBJECT | (tag_idx & K_OS_SERIALIZE_DATA_MASK),
        );
        return Ok(());
    }
    let len_with_nul = key.len().checked_add(1).ok_or(SerializeError::TooLarge)?;
    if len_with_nul > (K_OS_SERIALIZE_DATA_MASK as usize) {
        return Err(SerializeError::TooLarge);
    }
    let idx = *next_obj_idx;
    *next_obj_idx = next_obj_idx.saturating_add(1);
    sym_intern.push((key.to_string(), idx));

    push_u32_le(out, K_OS_SERIALIZE_SYMBOL | (len_with_nul as u32));
    let mut tmp = Vec::with_capacity(len_with_nul);
    tmp.extend_from_slice(key.as_bytes());
    tmp.push(0);
    push_padded_bytes(out, &tmp);
    Ok(())
}

fn encode_node(
    val: &OsValue,
    is_end_of_parent: bool,
    out: &mut Vec<u8>,
    sym_intern: &mut Vec<(String, u32)>,
    next_obj_idx: &mut u32,
) -> Result<(), SerializeError> {
    let end_bit = if is_end_of_parent {
        K_OS_SERIALIZE_END_COLLECTION
    } else {
        0
    };

    match val {
        OsValue::Dict(entries) => {
            if entries.len() > (K_OS_SERIALIZE_DATA_MASK as usize) {
                return Err(SerializeError::TooLarge);
            }
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(
                out,
                end_bit | K_OS_SERIALIZE_DICTIONARY | (entries.len() as u32),
            );
            for (i, (k, v)) in entries.iter().enumerate() {
                encode_symbol_key(k, out, sym_intern, next_obj_idx)?;
                let last = i + 1 == entries.len();
                encode_node(v, last, out, sym_intern, next_obj_idx)?;
            }
        }
        OsValue::Array(items) => {
            if items.len() > (K_OS_SERIALIZE_DATA_MASK as usize) {
                return Err(SerializeError::TooLarge);
            }
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(out, end_bit | K_OS_SERIALIZE_ARRAY | (items.len() as u32));
            for (i, item) in items.iter().enumerate() {
                encode_node(item, i + 1 == items.len(), out, sym_intern, next_obj_idx)?;
            }
        }
        OsValue::Set(items) => {
            if items.len() > (K_OS_SERIALIZE_DATA_MASK as usize) {
                return Err(SerializeError::TooLarge);
            }
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(out, end_bit | K_OS_SERIALIZE_SET | (items.len() as u32));
            for (i, item) in items.iter().enumerate() {
                encode_node(item, i + 1 == items.len(), out, sym_intern, next_obj_idx)?;
            }
        }
        OsValue::Number { value, bit_width } => {
            let bw = match *bit_width {
                8 | 16 | 32 | 64 => *bit_width as u32,
                _ => 64,
            };
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(out, end_bit | K_OS_SERIALIZE_NUMBER | bw);
            out.extend_from_slice(&value.to_le_bytes());
        }
        OsValue::Bool(b) => {
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(out, end_bit | K_OS_SERIALIZE_BOOLEAN | u32::from(*b));
        }
        OsValue::Symbol(s) => {
            let len_with_nul = s.len().checked_add(1).ok_or(SerializeError::TooLarge)?;
            if len_with_nul > (K_OS_SERIALIZE_DATA_MASK as usize) {
                return Err(SerializeError::TooLarge);
            }
            let idx = *next_obj_idx;
            *next_obj_idx = next_obj_idx.saturating_add(1);
            sym_intern.push((s.clone(), idx));
            push_u32_le(out, end_bit | K_OS_SERIALIZE_SYMBOL | (len_with_nul as u32));
            let mut tmp = Vec::with_capacity(len_with_nul);
            tmp.extend_from_slice(s.as_bytes());
            tmp.push(0);
            push_padded_bytes(out, &tmp);
        }
        OsValue::Str(s) => {
            if s.len() > (K_OS_SERIALIZE_DATA_MASK as usize) {
                return Err(SerializeError::TooLarge);
            }
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(out, end_bit | K_OS_SERIALIZE_STRING | (s.len() as u32));
            push_padded_bytes(out, s.as_bytes());
        }
        OsValue::Data(bytes) => {
            if bytes.len() > (K_OS_SERIALIZE_DATA_MASK as usize) {
                return Err(SerializeError::TooLarge);
            }
            *next_obj_idx = next_obj_idx.saturating_add(1);
            push_u32_le(out, end_bit | K_OS_SERIALIZE_DATA | (bytes.len() as u32));
            push_padded_bytes(out, bytes);
        }
    }
    Ok(())
}
