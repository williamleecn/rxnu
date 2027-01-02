#![forbid(unsafe_code)]

//! Apple IOKit `kOSSerializeBinarySignature` (`0x0000_00D3`) Object-ID Table &
//! `kOSSerializeObject` (`0x0C00_0000 | obj_id`) Back-Reference Graph Encoder/Decoder
//! with strict DAG cycle-rejection and recursion-depth guards.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    OsValue, K_OS_SERIALIZE_ARRAY, K_OS_SERIALIZE_BINARY_SIGNATURE, K_OS_SERIALIZE_BOOLEAN,
    K_OS_SERIALIZE_DATA, K_OS_SERIALIZE_DATA_MASK, K_OS_SERIALIZE_DICTIONARY,
    K_OS_SERIALIZE_END_COLLECTION, K_OS_SERIALIZE_NUMBER, K_OS_SERIALIZE_OBJECT,
    K_OS_SERIALIZE_SET, K_OS_SERIALIZE_STRING, K_OS_SERIALIZE_SYMBOL, K_OS_SERIALIZE_TYPE_MASK,
};

pub const MAX_BACKREF_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackrefError {
    BufferTooShort,
    InvalidSignature(u32),
    TruncatedWord,
    UnknownTag(u32),
    InvalidObjectRef(u32),
    CycleDetected(u32),
    MaxDepthExceeded,
    InvalidUtf8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackrefEncodeStats {
    pub unique_objects: u32,
    pub dedup_hits: u32,
    pub wire_bytes: usize,
}

/// Encodes an `OsValue` into `OSSerializeBinary` (`0x0000_00D3`) with symbol/string deduplication.
pub fn encode_binary_with_backrefs(value: &OsValue) -> (Vec<u8>, BackrefEncodeStats) {
    let mut enc = BackrefEncoder::new();
    enc.write_value(value, true);
    let stats = BackrefEncodeStats {
        unique_objects: enc.next_id,
        dedup_hits: enc.dedup_hits,
        wire_bytes: enc.out.len(),
    };
    (enc.out, stats)
}

struct BackrefEncoder {
    out: Vec<u8>,
    next_id: u32,
    dedup_hits: u32,
    sym_table: BTreeMap<String, u32>,
    str_table: BTreeMap<String, u32>,
}

impl BackrefEncoder {
    fn new() -> Self {
        let mut out = Vec::new();
        out.extend_from_slice(&K_OS_SERIALIZE_BINARY_SIGNATURE.to_le_bytes());
        Self {
            out,
            next_id: 0,
            dedup_hits: 0,
            sym_table: BTreeMap::new(),
            str_table: BTreeMap::new(),
        }
    }

    fn push_word(&mut self, word: u32) {
        self.out.extend_from_slice(&word.to_le_bytes());
    }

    fn write_padded_bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() % 4)) % 4;
        for _ in 0..pad {
            self.out.push(0);
        }
    }

    fn write_sym(&mut self, s: &str, is_last: bool) {
        let end_bit = if is_last { K_OS_SERIALIZE_END_COLLECTION } else { 0 };
        if let Some(&id) = self.sym_table.get(s) {
            self.dedup_hits += 1;
            self.push_word(end_bit | K_OS_SERIALIZE_OBJECT | (id & K_OS_SERIALIZE_DATA_MASK));
            return;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.sym_table.insert(String::from(s), id);
        let len = s.len() + 1;
        self.push_word(end_bit | K_OS_SERIALIZE_SYMBOL | (len as u32 & K_OS_SERIALIZE_DATA_MASK));
        let mut tmp = Vec::with_capacity(len);
        tmp.extend_from_slice(s.as_bytes());
        tmp.push(0);
        self.write_padded_bytes(&tmp);
    }

    fn write_str(&mut self, s: &str, is_last: bool) {
        let end_bit = if is_last { K_OS_SERIALIZE_END_COLLECTION } else { 0 };
        if let Some(&id) = self.str_table.get(s) {
            self.dedup_hits += 1;
            self.push_word(end_bit | K_OS_SERIALIZE_OBJECT | (id & K_OS_SERIALIZE_DATA_MASK));
            return;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.str_table.insert(String::from(s), id);
        let len = s.len() + 1;
        self.push_word(end_bit | K_OS_SERIALIZE_STRING | (len as u32 & K_OS_SERIALIZE_DATA_MASK));
        let mut tmp = Vec::with_capacity(len);
        tmp.extend_from_slice(s.as_bytes());
        tmp.push(0);
        self.write_padded_bytes(&tmp);
    }

    fn write_value(&mut self, val: &OsValue, is_last: bool) {
        let end_bit = if is_last { K_OS_SERIALIZE_END_COLLECTION } else { 0 };
        match val {
            OsValue::Dict(entries) => {
                self.next_id += 1;
                self.push_word(
                    end_bit | K_OS_SERIALIZE_DICTIONARY | (entries.len() as u32 & K_OS_SERIALIZE_DATA_MASK),
                );
                for (i, (k, v)) in entries.iter().enumerate() {
                    let last_pair = i + 1 == entries.len();
                    self.write_sym(k, false);
                    self.write_value(v, last_pair);
                }
            }
            OsValue::Array(items) => {
                self.next_id += 1;
                self.push_word(
                    end_bit | K_OS_SERIALIZE_ARRAY | (items.len() as u32 & K_OS_SERIALIZE_DATA_MASK),
                );
                for (i, item) in items.iter().enumerate() {
                    self.write_value(item, i + 1 == items.len());
                }
            }
            OsValue::Set(items) => {
                self.next_id += 1;
                self.push_word(
                    end_bit | K_OS_SERIALIZE_SET | (items.len() as u32 & K_OS_SERIALIZE_DATA_MASK),
                );
                for (i, item) in items.iter().enumerate() {
                    self.write_value(item, i + 1 == items.len());
                }
            }
            OsValue::Symbol(s) => self.write_sym(s, is_last),
            OsValue::Str(s) => self.write_str(s, is_last),
            OsValue::Data(d) => {
                self.next_id += 1;
                self.push_word(end_bit | K_OS_SERIALIZE_DATA | (d.len() as u32 & K_OS_SERIALIZE_DATA_MASK));
                self.write_padded_bytes(d);
            }
            OsValue::Number { value, bit_width } => {
                self.next_id += 1;
                let bw = if *bit_width == 0 { 64 } else { *bit_width };
                self.push_word(end_bit | K_OS_SERIALIZE_NUMBER | (bw as u32 & K_OS_SERIALIZE_DATA_MASK));
                self.out.extend_from_slice(&value.to_le_bytes());
            }
            OsValue::Bool(b) => {
                self.next_id += 1;
                self.push_word(end_bit | K_OS_SERIALIZE_BOOLEAN | if *b { 1 } else { 0 });
            }
        }
    }
}

/// Decodes `OSSerializeBinary` (`0x0000_00D3`) supporting `kOSSerializeObject` back-references
/// with strict DAG cycle detection and depth bounding.
pub fn decode_binary_with_backrefs(bytes: &[u8]) -> Result<OsValue, BackrefError> {
    if bytes.len() < 4 {
        return Err(BackrefError::BufferTooShort);
    }
    let sig = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if sig != K_OS_SERIALIZE_BINARY_SIGNATURE {
        return Err(BackrefError::InvalidSignature(sig));
    }
    let mut dec = BackrefDecoder { bytes, pos: 4, objects: Vec::new(), active_ids: Vec::new() };
    let (val, _) = dec.read_value(0)?;
    Ok(val)
}

struct BackrefDecoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    objects: Vec<Option<OsValue>>,
    active_ids: Vec<u32>,
}

impl<'a> BackrefDecoder<'a> {
    fn read_word(&mut self) -> Result<u32, BackrefError> {
        let s = self.bytes.get(self.pos..self.pos + 4).ok_or(BackrefError::TruncatedWord)?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_padded(&mut self, len: usize) -> Result<&'a [u8], BackrefError> {
        let s = self.bytes.get(self.pos..self.pos + len).ok_or(BackrefError::TruncatedWord)?;
        let aligned = (len + 3) & !3;
        if self.pos + aligned > self.bytes.len() {
            return Err(BackrefError::TruncatedWord);
        }
        self.pos += aligned;
        Ok(s)
    }

    fn read_value(&mut self, depth: usize) -> Result<(OsValue, bool), BackrefError> {
        if depth > MAX_BACKREF_DEPTH {
            return Err(BackrefError::MaxDepthExceeded);
        }
        let word = self.read_word()?;
        let is_last = (word & K_OS_SERIALIZE_END_COLLECTION) != 0;
        let kind = word & K_OS_SERIALIZE_TYPE_MASK;
        let data = word & K_OS_SERIALIZE_DATA_MASK;

        if kind == K_OS_SERIALIZE_OBJECT {
            if self.active_ids.contains(&data) {
                return Err(BackrefError::CycleDetected(data));
            }
            let obj = self
                .objects
                .get(data as usize)
                .and_then(|o| o.clone())
                .ok_or(BackrefError::InvalidObjectRef(data))?;
            return Ok((obj, is_last));
        }

        let id = self.objects.len() as u32;
        self.objects.push(None);
        self.active_ids.push(id);

        let val = match kind {
            K_OS_SERIALIZE_DICTIONARY => {
                let mut entries = Vec::with_capacity(data as usize);
                for _ in 0..data {
                    let (kval, _) = self.read_value(depth + 1)?;
                    let (vval, _) = self.read_value(depth + 1)?;
                    let key = kval.as_str().map(String::from).ok_or(BackrefError::InvalidUtf8)?;
                    entries.push((key, vval));
                }
                OsValue::Dict(entries)
            }
            K_OS_SERIALIZE_ARRAY => {
                let mut items = Vec::with_capacity(data as usize);
                for _ in 0..data {
                    let (v, _) = self.read_value(depth + 1)?;
                    items.push(v);
                }
                OsValue::Array(items)
            }
            K_OS_SERIALIZE_SET => {
                let mut items = Vec::with_capacity(data as usize);
                for _ in 0..data {
                    let (v, _) = self.read_value(depth + 1)?;
                    items.push(v);
                }
                OsValue::Set(items)
            }
            K_OS_SERIALIZE_SYMBOL => {
                let raw = self.read_padded(data as usize)?;
                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let s = core::str::from_utf8(&raw[..nul]).map_err(|_| BackrefError::InvalidUtf8)?;
                OsValue::Symbol(String::from(s))
            }
            K_OS_SERIALIZE_STRING => {
                let raw = self.read_padded(data as usize)?;
                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let s = core::str::from_utf8(&raw[..nul]).map_err(|_| BackrefError::InvalidUtf8)?;
                OsValue::Str(String::from(s))
            }
            K_OS_SERIALIZE_DATA => {
                let raw = self.read_padded(data as usize)?;
                OsValue::Data(raw.to_vec())
            }
            K_OS_SERIALIZE_NUMBER => {
                let s = self.bytes.get(self.pos..self.pos + 8).ok_or(BackrefError::TruncatedWord)?;
                self.pos += 8;
                let v = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                OsValue::Number { value: v, bit_width: data as u8 }
            }
            K_OS_SERIALIZE_BOOLEAN => OsValue::Bool(data != 0),
            _ => return Err(BackrefError::UnknownTag(word)),
        };

        self.active_ids.pop();
        self.objects[id as usize] = Some(val.clone());
        Ok((val, is_last))
    }
}
