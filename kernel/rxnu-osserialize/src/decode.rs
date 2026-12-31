//! `OSUnserializeBinary` (`0x000000D3`), XML Property List Subset & RFC 4648 Base64 Decoders.

#![forbid(unsafe_code)]


#[path = "decode_p65.rs"]
mod decode_p65;
pub use self::decode_p65::decode_xml_subset;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{
    OsValue, SerializeError, K_OS_SERIALIZE_ARRAY, K_OS_SERIALIZE_BOOLEAN, K_OS_SERIALIZE_DATA,
    K_OS_SERIALIZE_DATA_MASK, K_OS_SERIALIZE_DICTIONARY, K_OS_SERIALIZE_END_COLLECTION,
    K_OS_SERIALIZE_NUMBER, K_OS_SERIALIZE_OBJECT, K_OS_SERIALIZE_SET, K_OS_SERIALIZE_STRING,
    K_OS_SERIALIZE_SYMBOL, K_OS_SERIALIZE_TYPE_MASK, OS_SERIALIZE_BINARY_SIGNATURE,
};

/// Maximum recursion depth allowed by `decode_xml_subset` and `decode_binary`.
pub const MAX_XML_DEPTH: usize = 32;
pub const MAX_BIN_DEPTH: usize = 32;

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

enum OpenFrame {
    Dict {
        obj_slot: usize,
        entries: Vec<(String, OsValue)>,
        pending_key: Option<String>,
        closes_ancestor: bool,
    },
    Array {
        obj_slot: usize,
        items: Vec<OsValue>,
        closes_ancestor: bool,
    },
    Set {
        obj_slot: usize,
        items: Vec<OsValue>,
        closes_ancestor: bool,
    },
}

impl OpenFrame {
    fn obj_slot(&self) -> usize {
        match self {
            OpenFrame::Dict { obj_slot, .. }
            | OpenFrame::Array { obj_slot, .. }
            | OpenFrame::Set { obj_slot, .. } => *obj_slot,
        }
    }

    fn into_value_and_close_flag(self) -> Result<(usize, OsValue, bool), SerializeError> {
        match self {
            OpenFrame::Dict {
                obj_slot,
                entries,
                pending_key,
                closes_ancestor,
            } => {
                if pending_key.is_some() {
                    return Err(SerializeError::MalformedDictKey);
                }
                Ok((obj_slot, OsValue::Dict(entries), closes_ancestor))
            }
            OpenFrame::Array {
                obj_slot,
                items,
                closes_ancestor,
            } => Ok((obj_slot, OsValue::Array(items), closes_ancestor)),
            OpenFrame::Set {
                obj_slot,
                items,
                closes_ancestor,
            } => Ok((obj_slot, OsValue::Set(items), closes_ancestor)),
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
                    if let Some(done) = attach_completed_value(&mut stack, &mut objs, empty_val, end)? {
                        return Ok(done);
                    }
                } else {
                    if stack.len() >= MAX_BIN_DEPTH {
                        return Err(SerializeError::NestingTooDeep);
                    }
                    let obj_slot = objs.len();
                    objs.push(OsValue::Bool(false));
                    let frame = match ty {
                        K_OS_SERIALIZE_DICTIONARY => OpenFrame::Dict {
                            obj_slot,
                            entries: Vec::with_capacity(len.min(64)),
                            pending_key: None,
                            closes_ancestor: end,
                        },
                        K_OS_SERIALIZE_ARRAY => OpenFrame::Array {
                            obj_slot,
                            items: Vec::with_capacity(len.min(64)),
                            closes_ancestor: end,
                        },
                        _ => OpenFrame::Set {
                            obj_slot,
                            items: Vec::with_capacity(len.min(64)),
                            closes_ancestor: end,
                        },
                    };
                    stack.push(frame);
                }
            }
            K_OS_SERIALIZE_OBJECT => {
                if stack.iter().any(|f| f.obj_slot() == len) {
                    return Err(SerializeError::InvalidObjectRef);
                }
                let referenced = objs
                    .get(len)
                    .cloned()
                    .ok_or(SerializeError::InvalidObjectRef)?;
                if let Some(done) = attach_completed_value(&mut stack, &mut objs, referenced, end)? {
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
                if let Some(done) = attach_completed_value(&mut stack, &mut objs, node, end)? {
                    return Ok(done);
                }
            }
            K_OS_SERIALIZE_BOOLEAN => {
                let node = OsValue::Bool(len != 0);
                objs.push(node.clone());
                if let Some(done) = attach_completed_value(&mut stack, &mut objs, node, end)? {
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
                if let Some(done) = attach_completed_value(&mut stack, &mut objs, node, end)? {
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
                if let Some(done) = attach_completed_value(&mut stack, &mut objs, node, end)? {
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
                if let Some(done) = attach_completed_value(&mut stack, &mut objs, node, end)? {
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
    objs: &mut [OsValue],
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
                    if close_now {
                        return Err(SerializeError::MalformedDictKey);
                    }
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

        let finished = stack.pop().ok_or(SerializeError::UnexpectedEof)?;
        let (obj_slot, completed_col, closes_parent) = finished.into_value_and_close_flag()?;
        if let Some(slot) = objs.get_mut(obj_slot) {
            *slot = completed_col.clone();
        }
        val = completed_col;
        close_now = closes_parent;
    }
}

