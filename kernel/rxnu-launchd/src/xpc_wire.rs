//! Darwin XPC Wire v5 Dictionary Binary Serializer & Deserializer (`0x4213_3742` v5).

use crate::consts::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const MAX_XPC_NESTING_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XpcValue {
    Null,
    Bool(bool),
    Int64(i64),
    Uint64(u64),
    Date(i64),
    Data(Vec<u8>),
    String(String),
    Uuid([u8; 16]),
    Array(Vec<XpcValue>),
    Dictionary(XpcDict),
}

pub type XpcDict = BTreeMap<String, XpcValue>;

/// Returns the canonical Darwin XPC wire type name for a `XPC_TYPE_*` tag.
pub fn xpc_type_name(tag: u32) -> Option<&'static str> {
    match tag {
        XPC_TYPE_NULL => Some("null"),
        XPC_TYPE_BOOL => Some("bool"),
        XPC_TYPE_INT64 => Some("int64"),
        XPC_TYPE_UINT64 => Some("uint64"),
        XPC_TYPE_DOUBLE => Some("double"),
        XPC_TYPE_POINTER => Some("pointer"),
        XPC_TYPE_DATE => Some("date"),
        XPC_TYPE_DATA => Some("data"),
        XPC_TYPE_STRING => Some("string"),
        XPC_TYPE_UUID => Some("uuid"),
        XPC_TYPE_FD => Some("fd"),
        XPC_TYPE_SHMEM => Some("shmem"),
        XPC_TYPE_MACH_SEND => Some("mach_send"),
        XPC_TYPE_ARRAY => Some("array"),
        XPC_TYPE_DICTIONARY => Some("dictionary"),
        XPC_TYPE_ERROR => Some("error"),
        XPC_TYPE_CONNECTION => Some("connection"),
        XPC_TYPE_ENDPOINT => Some("endpoint"),
        XPC_TYPE_SERIALIZER => Some("serializer"),
        XPC_TYPE_PIPE => Some("pipe"),
        XPC_TYPE_MACH_RECV => Some("mach_recv"),
        XPC_TYPE_BUNDLE => Some("bundle"),
        XPC_TYPE_SERVICE => Some("service"),
        XPC_TYPE_SERVICE_INSTANCE => Some("service_instance"),
        XPC_TYPE_ACTIVITY => Some("activity"),
        XPC_TYPE_FILE_TRANSFER => Some("file_transfer"),
        _ => None,
    }
}

/// Validates an XPC v5 wire frame header (magic `0x4213_3742`, version `5`,
/// root `XPC_TYPE_DICTIONARY`, and bounded `body_len`) and returns the total
/// frame byte length (`16 + body_len`) on success.
pub fn validate_xpc_v5_frame(buf: &[u8]) -> Option<usize> {
    if buf.len() < 20 {
        return None;
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let version = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let root_type = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let body_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    if magic != XPC_SERIALIZER_MAGIC
        || version != XPC_SERIALIZER_VERSION
        || root_type != XPC_TYPE_DICTIONARY
        || body_len < 4
    {
        return None;
    }
    let total = 16usize.checked_add(body_len)?;
    if total > buf.len() {
        return None;
    }
    Some(total)
}

fn push_aligned4_cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

fn push_aligned4_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

fn encode_dict_body(out: &mut Vec<u8>, dict: &XpcDict) {
    out.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    for (key, val) in dict {
        push_aligned4_cstr(out, key);
        encode_xpc_value(out, val);
    }
}

fn encode_xpc_value(out: &mut Vec<u8>, val: &XpcValue) {
    match val {
        XpcValue::Null => {
            out.extend_from_slice(&XPC_TYPE_NULL.to_le_bytes());
        }
        XpcValue::Bool(b) => {
            out.extend_from_slice(&XPC_TYPE_BOOL.to_le_bytes());
            out.extend_from_slice(&(u32::from(*b)).to_le_bytes());
        }
        XpcValue::Int64(v) => {
            out.extend_from_slice(&XPC_TYPE_INT64.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcValue::Uint64(v) => {
            out.extend_from_slice(&XPC_TYPE_UINT64.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcValue::Date(v) => {
            out.extend_from_slice(&XPC_TYPE_DATE.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XpcValue::Data(bytes) => {
            out.extend_from_slice(&XPC_TYPE_DATA.to_le_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            push_aligned4_bytes(out, bytes);
        }
        XpcValue::String(s) => {
            out.extend_from_slice(&XPC_TYPE_STRING.to_le_bytes());
            let slen_with_nul = (s.len() + 1) as u32;
            out.extend_from_slice(&slen_with_nul.to_le_bytes());
            push_aligned4_cstr(out, s);
        }
        XpcValue::Uuid(uuid) => {
            out.extend_from_slice(&XPC_TYPE_UUID.to_le_bytes());
            out.extend_from_slice(uuid);
        }
        XpcValue::Array(items) => {
            out.extend_from_slice(&XPC_TYPE_ARRAY.to_le_bytes());
            out.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for item in items {
                encode_xpc_value(out, item);
            }
        }
        XpcValue::Dictionary(nested) => {
            out.extend_from_slice(&XPC_TYPE_DICTIONARY.to_le_bytes());
            encode_dict_body(out, nested);
        }
    }
}

/// Encodes an `XpcDict` into a 4-byte-aligned XPC v5 wire payload
/// (`[magic: u32, version: u32, XPC_TYPE_DICTIONARY, byte_len, count, entries...]`).
pub fn encode_xpc_dictionary(dict: &XpcDict) -> Vec<u8> {
    let mut body = Vec::new();
    encode_dict_body(&mut body, dict);

    let mut pkt = Vec::with_capacity(16 + body.len());
    pkt.extend_from_slice(&XPC_SERIALIZER_MAGIC.to_le_bytes());
    pkt.extend_from_slice(&XPC_SERIALIZER_VERSION.to_le_bytes());
    pkt.extend_from_slice(&XPC_TYPE_DICTIONARY.to_le_bytes());
    pkt.extend_from_slice(&(body.len() as u32).to_le_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

fn read_u32(body: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice = body.get(*pos..end)?;
    let val = u32::from_le_bytes(slice.try_into().ok()?);
    *pos = end;
    Some(val)
}

fn decode_dict_body(body: &[u8], pos: &mut usize, depth: usize) -> Option<XpcDict> {
    if depth > MAX_XPC_NESTING_DEPTH {
        return None;
    }
    let count = read_u32(body, pos)? as usize;
    let mut out = XpcDict::new();

    for _ in 0..count {
        let nul_rel = body.get(*pos..)?.iter().position(|&b| b == 0)?;
        let key_end = pos.checked_add(nul_rel)?;
        let key = String::from(core::str::from_utf8(body.get(*pos..key_end)?).ok()?);
        *pos = key_end.checked_add(1)?.checked_add(3)? & !3;
        let val = decode_xpc_value(body, pos, depth)?;
        out.insert(key, val);
    }
    Some(out)
}

fn decode_xpc_value(body: &[u8], pos: &mut usize, depth: usize) -> Option<XpcValue> {
    if depth > MAX_XPC_NESTING_DEPTH {
        return None;
    }
    let ty = read_u32(body, pos)?;
    let val = match ty {
        XPC_TYPE_NULL => XpcValue::Null,
        XPC_TYPE_BOOL => {
            let raw = read_u32(body, pos)?;
            XpcValue::Bool(raw != 0)
        }
        XPC_TYPE_INT64 => {
            let end = pos.checked_add(8)?;
            let v = i64::from_le_bytes(body.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            XpcValue::Int64(v)
        }
        XPC_TYPE_UINT64 => {
            let end = pos.checked_add(8)?;
            let v = u64::from_le_bytes(body.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            XpcValue::Uint64(v)
        }
        XPC_TYPE_DATE => {
            let end = pos.checked_add(8)?;
            let v = i64::from_le_bytes(body.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            XpcValue::Date(v)
        }
        XPC_TYPE_DATA => {
            let dlen = read_u32(body, pos)? as usize;
            let end = pos.checked_add(dlen)?;
            let slice = body.get(*pos..end)?;
            let bytes = slice.to_vec();
            *pos = end.checked_add(3)? & !3;
            XpcValue::Data(bytes)
        }
        XPC_TYPE_STRING => {
            let slen = read_u32(body, pos)? as usize;
            let end = pos.checked_add(slen)?;
            if slen < 1 || end > body.len() || body[end - 1] != 0 {
                return None;
            }
            let s = String::from(core::str::from_utf8(body.get(*pos..end - 1)?).ok()?);
            *pos = end.checked_add(3)? & !3;
            XpcValue::String(s)
        }
        XPC_TYPE_UUID => {
            let end = pos.checked_add(16)?;
            let slice = body.get(*pos..end)?;
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(slice);
            *pos = end;
            XpcValue::Uuid(uuid)
        }
        XPC_TYPE_ARRAY => {
            let next_depth = depth.checked_add(1)?;
            if next_depth > MAX_XPC_NESTING_DEPTH {
                return None;
            }
            let count = read_u32(body, pos)? as usize;
            // Guard against bogus counts allocating huge vectors on truncated input.
            if count > body.len().saturating_sub(*pos) / 4 {
                return None;
            }
            let mut items = vec![];
            items.reserve(count);
            for _ in 0..count {
                items.push(decode_xpc_value(body, pos, next_depth)?);
            }
            XpcValue::Array(items)
        }
        XPC_TYPE_DICTIONARY => {
            let next_depth = depth.checked_add(1)?;
            let nested = decode_dict_body(body, pos, next_depth)?;
            XpcValue::Dictionary(nested)
        }
        _ => return None,
    };
    Some(val)
}

/// Decodes an XPC v5 wire dictionary payload back into `XpcDict`.
pub fn decode_xpc_dictionary(buf: &[u8]) -> Option<XpcDict> {
    let total = validate_xpc_v5_frame(buf)?;
    let body = &buf[16..total];
    let mut pos = 0usize;
    let out = decode_dict_body(body, &mut pos, 0)?;
    Some(out)
}
