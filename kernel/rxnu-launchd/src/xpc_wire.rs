//! Darwin XPC Wire v5 Dictionary Binary Serializer & Deserializer (`0x4213_3742` v5).

use crate::consts::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XpcValue {
    Null,
    Bool(bool),
    Int64(i64),
    Uint64(u64),
    String(String),
}

pub type XpcDict = BTreeMap<String, XpcValue>;

fn push_aligned4_cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

/// Encodes an `XpcDict` into a 4-byte-aligned XPC v5 wire payload (`[magic: u32, version: u32, XPC_TYPE_DICTIONARY, byte_len, count, entries...]`).
pub fn encode_xpc_dictionary(dict: &XpcDict) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(dict.len() as u32).to_le_bytes());

    for (key, val) in dict {
        push_aligned4_cstr(&mut body, key);
        match val {
            XpcValue::Null => {
                body.extend_from_slice(&XPC_TYPE_NULL.to_le_bytes());
            }
            XpcValue::Bool(b) => {
                body.extend_from_slice(&XPC_TYPE_BOOL.to_le_bytes());
                body.extend_from_slice(&(u32::from(*b)).to_le_bytes());
            }
            XpcValue::Int64(v) => {
                body.extend_from_slice(&XPC_TYPE_INT64.to_le_bytes());
                body.extend_from_slice(&v.to_le_bytes());
            }
            XpcValue::Uint64(v) => {
                body.extend_from_slice(&XPC_TYPE_UINT64.to_le_bytes());
                body.extend_from_slice(&v.to_le_bytes());
            }
            XpcValue::String(s) => {
                body.extend_from_slice(&XPC_TYPE_STRING.to_le_bytes());
                let slen_with_nul = (s.len() + 1) as u32;
                body.extend_from_slice(&slen_with_nul.to_le_bytes());
                push_aligned4_cstr(&mut body, s);
            }
        }
    }

    let mut pkt = Vec::with_capacity(16 + body.len());
    pkt.extend_from_slice(&XPC_SERIALIZER_MAGIC.to_le_bytes());
    pkt.extend_from_slice(&XPC_SERIALIZER_VERSION.to_le_bytes());
    pkt.extend_from_slice(&XPC_TYPE_DICTIONARY.to_le_bytes());
    pkt.extend_from_slice(&(body.len() as u32).to_le_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

/// Decodes an XPC v5 wire dictionary payload back into `XpcDict`.
pub fn decode_xpc_dictionary(buf: &[u8]) -> Option<XpcDict> {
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
        || 16usize.checked_add(body_len).map_or(true, |e| e > buf.len())
    {
        return None;
    }
    let body = &buf[16..16 + body_len];
    let count = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let mut pos = 4usize;
    let mut out = XpcDict::new();

    for _ in 0..count {
        let nul_rel = body.get(pos..)?.iter().position(|&b| b == 0)?;
        let key = String::from(core::str::from_utf8(&body[pos..pos + nul_rel]).ok()?);
        pos += nul_rel + 1;
        pos = (pos + 3) & !3;

        let ty = u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?);
        pos += 4;
        let val = match ty {
            XPC_TYPE_NULL => XpcValue::Null,
            XPC_TYPE_BOOL => {
                let raw = u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                XpcValue::Bool(raw != 0)
            }
            XPC_TYPE_INT64 => {
                let v = i64::from_le_bytes(body.get(pos..pos + 8)?.try_into().ok()?);
                pos += 8;
                XpcValue::Int64(v)
            }
            XPC_TYPE_UINT64 => {
                let v = u64::from_le_bytes(body.get(pos..pos + 8)?.try_into().ok()?);
                pos += 8;
                XpcValue::Uint64(v)
            }
            XPC_TYPE_STRING => {
                let slen = u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                let end = pos.checked_add(slen)?;
                if slen < 1 || end > body.len() || body[end - 1] != 0 {
                    return None;
                }
                let s = String::from(core::str::from_utf8(&body[pos..end - 1]).ok()?);
                pos = end.checked_add(3)? & !3;
                XpcValue::String(s)
            }
            _ => return None,
        };
        out.insert(key, val);
    }
    Some(out)
}
