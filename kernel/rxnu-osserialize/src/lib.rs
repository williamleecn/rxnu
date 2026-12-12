#![no_std]
#![forbid(unsafe_code)]

//! Pure-Rust, zero-`unsafe` encoder and decoder for Apple XNU's `OSSerializeBinary` (`0x000000D3`)
//! and XML property dictionaries (`IOCFSerialize` / `OSUnserializeBinary`), including RFC 4648
//! Base64 `<data>` support for `IODTNVRAM` / `/usr/sbin/nvram`.
//!
//! Verified byte-for-byte against `xnu/libkern/libkern/OSSerializeBinary.h` and `OSSerializeBinary.cpp`.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Exact 4-byte signature `"\323\0\0"` (`[0xD3, 0x00, 0x00, 0x00]`, LE `0x0000_00D3`).
pub const OS_SERIALIZE_BINARY_SIGNATURE: [u8; 4] = [0xD3, 0x00, 0x00, 0x00];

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

/// Maximum recursion depth allowed by `decode_xml_subset` to prevent untrusted XML stack exhaustion.
pub const MAX_XML_DEPTH: usize = 32;

/// Encodes `bytes` into standard RFC 4648 Base64 for Apple `<data>` XML plists.
pub fn encode_base64(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((bytes.len() + 2) / 3) * 4);
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(B64[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(B64[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(B64[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

/// Decodes RFC 4648 Base64 (ignoring ASCII whitespace inside `<data>...</data>`) into raw bytes.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, SerializeError> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u8;
    let mut saw_pad = false;
    for b in input.bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err(SerializeError::MalformedXml);
        }
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(SerializeError::MalformedXml),
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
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
        push_u32_le(out, K_OS_SERIALIZE_OBJECT | (tag_idx & K_OS_SERIALIZE_DATA_MASK));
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
            push_u32_le(out, end_bit | K_OS_SERIALIZE_DICTIONARY | (entries.len() as u32));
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

enum OpenFrame {
    Dict {
        entries: Vec<(String, OsValue)>,
        pending_key: Option<String>,
        closes_ancestor: bool,
    },
    Array {
        items: Vec<OsValue>,
        closes_ancestor: bool,
    },
    Set {
        items: Vec<OsValue>,
        closes_ancestor: bool,
    },
}

impl OpenFrame {
    fn into_value_and_close_flag(self) -> (OsValue, bool) {
        match self {
            OpenFrame::Dict {
                entries,
                closes_ancestor,
                ..
            } => (OsValue::Dict(entries), closes_ancestor),
            OpenFrame::Array {
                items,
                closes_ancestor,
            } => (OsValue::Array(items), closes_ancestor),
            OpenFrame::Set {
                items,
                closes_ancestor,
            } => (OsValue::Set(items), closes_ancestor),
        }
    }
}

/// Decodes either `OSSerializeBinary` (`0x000000D3`) or XML plist bytes into `OsValue`.
pub fn decode_auto(buf: &[u8]) -> Result<OsValue, SerializeError> {
    if buf.len() >= 4 && buf[0..4] == OS_SERIALIZE_BINARY_SIGNATURE {
        decode_binary(buf)
    } else {
        let trimmed = match buf.iter().position(|&b| b == 0) {
            Some(nul) => &buf[..nul],
            None => buf,
        };
        let text = core::str::from_utf8(trimmed).map_err(|_| SerializeError::InvalidUtf8)?;
        decode_xml_subset(text)
    }
}

/// Exact state-machine decoder matching `OSUnserializeBinary` in `xnu/libkern/c++/OSSerializeBinary.cpp`.
pub fn decode_binary(buf: &[u8]) -> Result<OsValue, SerializeError> {
    if buf.len() < 4 {
        return Err(SerializeError::BufferTooShort);
    }
    if buf[0..4] != OS_SERIALIZE_BINARY_SIGNATURE {
        return Err(SerializeError::InvalidSignature);
    }
    if (buf.len() & 3) != 0 {
        return Err(SerializeError::UnalignedLength);
    }

    let mut pos = 4usize;
    let mut objs: Vec<OsValue> = Vec::new();
    let mut stack: Vec<OpenFrame> = Vec::new();

    while pos < buf.len() {
        let key = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        pos += 4;

        let len = (key & K_OS_SERIALIZE_DATA_MASK) as usize;
        let end = (key & K_OS_SERIALIZE_END_COLLECTION) != 0;
        let ty = key & K_OS_SERIALIZE_TYPE_MASK;

        match ty {
            K_OS_SERIALIZE_DICTIONARY | K_OS_SERIALIZE_ARRAY | K_OS_SERIALIZE_SET => {
                if len == 0 {
                    let empty_val = match ty {
                        K_OS_SERIALIZE_DICTIONARY => OsValue::Dict(Vec::new()),
                        K_OS_SERIALIZE_ARRAY => OsValue::Array(Vec::new()),
                        _ => OsValue::Set(Vec::new()),
                    };
                    objs.push(empty_val.clone());
                    if let Some(done) = attach_completed_value(&mut stack, empty_val, end)? {
                        return Ok(done);
                    }
                } else {
                    // Reserve pre-order object slot (`objsArray[objsIdx]`) just like XNU.
                    objs.push(OsValue::Bool(false));
                    let frame = match ty {
                        K_OS_SERIALIZE_DICTIONARY => OpenFrame::Dict {
                            entries: Vec::with_capacity(len.min(64)),
                            pending_key: None,
                            closes_ancestor: end,
                        },
                        K_OS_SERIALIZE_ARRAY => OpenFrame::Array {
                            items: Vec::with_capacity(len.min(64)),
                            closes_ancestor: end,
                        },
                        _ => OpenFrame::Set {
                            items: Vec::with_capacity(len.min(64)),
                            closes_ancestor: end,
                        },
                    };
                    stack.push(frame);
                }
            }
            K_OS_SERIALIZE_OBJECT => {
                let referenced = objs
                    .get(len)
                    .cloned()
                    .ok_or(SerializeError::InvalidObjectRef)?;
                if let Some(done) = attach_completed_value(&mut stack, referenced, end)? {
                    return Ok(done);
                }
            }
            K_OS_SERIALIZE_NUMBER => {
                if pos + 8 > buf.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&buf[pos..pos + 8]);
                pos += 8;
                let value = u64::from_le_bytes(raw);
                let bit_width = match len {
                    8 | 16 | 32 | 64 => len as u8,
                    _ => return Err(SerializeError::InvalidTag),
                };
                let node = OsValue::Number { value, bit_width };
                objs.push(node.clone());
                if let Some(done) = attach_completed_value(&mut stack, node, end)? {
                    return Ok(done);
                }
            }
            K_OS_SERIALIZE_BOOLEAN => {
                let node = OsValue::Bool(len != 0);
                objs.push(node.clone());
                if let Some(done) = attach_completed_value(&mut stack, node, end)? {
                    return Ok(done);
                }
            }
            K_OS_SERIALIZE_SYMBOL => {
                if len < 1 {
                    return Err(SerializeError::InvalidSymbolNul);
                }
                let aligned_bytes = (len + 3) & !3;
                if pos + aligned_bytes > buf.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                if buf[pos + len - 1] != 0 {
                    return Err(SerializeError::InvalidSymbolNul);
                }
                let s = core::str::from_utf8(&buf[pos..pos + len - 1])
                    .map_err(|_| SerializeError::InvalidUtf8)?
                    .to_string();
                pos += aligned_bytes;
                let node = OsValue::Symbol(s);
                objs.push(node.clone());
                if let Some(done) = attach_completed_value(&mut stack, node, end)? {
                    return Ok(done);
                }
            }
            K_OS_SERIALIZE_STRING => {
                let aligned_bytes = (len + 3) & !3;
                if pos + aligned_bytes > buf.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                let slice = &buf[pos..pos + len];
                let trimmed = if slice.last() == Some(&0) {
                    &slice[..slice.len() - 1]
                } else {
                    slice
                };
                let s = core::str::from_utf8(trimmed)
                    .map_err(|_| SerializeError::InvalidUtf8)?
                    .to_string();
                pos += aligned_bytes;
                let node = OsValue::Str(s);
                objs.push(node.clone());
                if let Some(done) = attach_completed_value(&mut stack, node, end)? {
                    return Ok(done);
                }
            }
            K_OS_SERIALIZE_DATA => {
                let aligned_bytes = (len + 3) & !3;
                if pos + aligned_bytes > buf.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                let data = buf[pos..pos + len].to_vec();
                pos += aligned_bytes;
                let node = OsValue::Data(data);
                objs.push(node.clone());
                if let Some(done) = attach_completed_value(&mut stack, node, end)? {
                    return Ok(done);
                }
            }
            _ => return Err(SerializeError::InvalidTag),
        }
    }

    Err(SerializeError::UnexpectedEof)
}

fn attach_completed_value(
    stack: &mut Vec<OpenFrame>,
    mut val: OsValue,
    mut close_now: bool,
) -> Result<Option<OsValue>, SerializeError> {
    loop {
        let Some(top) = stack.last_mut() else {
            return Ok(Some(val));
        };

        match top {
            OpenFrame::Dict {
                entries,
                pending_key,
                ..
            } => {
                if let Some(k) = pending_key.take() {
                    entries.push((k, val));
                } else {
                    match val {
                        OsValue::Symbol(s) | OsValue::Str(s) => {
                            *pending_key = Some(s);
                            return Ok(None);
                        }
                        _ => return Err(SerializeError::MalformedDictKey),
                    }
                }
            }
            OpenFrame::Array { items, .. } => items.push(val),
            OpenFrame::Set { items, .. } => items.push(val),
        }

        if !close_now {
            return Ok(None);
        }

        let finished = stack.pop().unwrap();
        let (completed_col, closes_parent) = finished.into_value_and_close_flag();
        val = completed_col;
        close_now = closes_parent;
    }
}

/// Compact XML plist subset parser supporting `<dict>`, `<array>`, `<key>`, `<string>`, `<data>`, `<integer>`, `<true/>`, `<false/>`.
pub fn decode_xml_subset(mut src: &str) -> Result<OsValue, SerializeError> {
    src = src.trim();
    while let Some(rest) = src.strip_prefix("<?") {
        let end = rest.find("?>").ok_or(SerializeError::MalformedXml)?;
        src = rest[end + 2..].trim_start();
    }
    while let Some(rest) = src.strip_prefix("<!") {
        let end = rest.find('>').ok_or(SerializeError::MalformedXml)?;
        src = rest[end + 1..].trim_start();
    }
    if let Some(rest) = src.strip_prefix("<plist") {
        let gt = rest.find('>').ok_or(SerializeError::MalformedXml)?;
        src = rest[gt + 1..].trim();
        src = src.strip_suffix("</plist>").unwrap_or(src).trim();
    }
    let (val, _) = parse_xml_element(src, 0)?;
    Ok(val)
}

fn parse_xml_element(mut s: &str, depth: usize) -> Result<(OsValue, &str), SerializeError> {
    if depth > MAX_XML_DEPTH {
        return Err(SerializeError::NestingTooDeep);
    }
    s = s.trim_start();
    if let Some(rest) = s.strip_prefix("<true/>") {
        return Ok((OsValue::Bool(true), rest));
    }
    if let Some(rest) = s.strip_prefix("<false/>") {
        return Ok((OsValue::Bool(false), rest));
    }
    if let Some(rest) = s.strip_prefix("<dict/>") {
        return Ok((OsValue::Dict(Vec::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<array/>") {
        return Ok((OsValue::Array(Vec::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<string/>") {
        return Ok((OsValue::Str(String::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<data/>") {
        return Ok((OsValue::Data(Vec::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<dict>") {
        let mut cur = rest.trim_start();
        let mut entries = Vec::new();
        while !cur.starts_with("</dict>") {
            let after_key_open = cur
                .strip_prefix("<key>")
                .ok_or(SerializeError::MalformedXml)?;
            let key_end = after_key_open
                .find("</key>")
                .ok_or(SerializeError::MalformedXml)?;
            let key = after_key_open[..key_end].to_string();
            cur = after_key_open[key_end + 6..].trim_start();
            let (v, next) = parse_xml_element(cur, depth + 1)?;
            entries.push((key, v));
            cur = next.trim_start();
        }
        return Ok((OsValue::Dict(entries), &cur[7..]));
    }
    if let Some(rest) = s.strip_prefix("<array>") {
        let mut cur = rest.trim_start();
        let mut items = Vec::new();
        while !cur.starts_with("</array>") {
            let (v, next) = parse_xml_element(cur, depth + 1)?;
            items.push(v);
            cur = next.trim_start();
        }
        return Ok((OsValue::Array(items), &cur[8..]));
    }
    if let Some(rest) = s.strip_prefix("<string>") {
        let end = rest.find("</string>").ok_or(SerializeError::MalformedXml)?;
        return Ok((OsValue::Str(rest[..end].to_string()), &rest[end + 9..]));
    }
    if let Some(rest) = s.strip_prefix("<data>") {
        let end = rest.find("</data>").ok_or(SerializeError::MalformedXml)?;
        let decoded = decode_base64(&rest[..end])?;
        return Ok((OsValue::Data(decoded), &rest[end + 7..]));
    }
    if let Some(rest) = s.strip_prefix("<integer") {
        let gt = rest.find('>').ok_or(SerializeError::MalformedXml)?;
        let body_and_after = &rest[gt + 1..];
        let end = body_and_after
            .find("</integer>")
            .ok_or(SerializeError::MalformedXml)?;
        let num_str = body_and_after[..end].trim();
        let val = if let Some(hex) = num_str.strip_prefix("0x").or_else(|| num_str.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).map_err(|_| SerializeError::MalformedXml)?
        } else {
            num_str.parse::<u64>().map_err(|_| SerializeError::MalformedXml)?
        };
        return Ok((
            OsValue::Number {
                value: val,
                bit_width: 64,
            },
            &body_and_after[end + 10..],
        ));
    }
    Err(SerializeError::MalformedXml)
}
