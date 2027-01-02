#![forbid(unsafe_code)]

//! Apple Darwin 25 `CoreEntitlements` ASN.1 DER (`CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE_7172`)
//! encoder, strict definite-length decoder, and `OsValue` transcoder.

use alloc::string::String;
use alloc::vec::Vec;

use crate::OsValue;

pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xFADE_7172;
pub const DER_BLOB_HEADER_LEN: usize = 8;
pub const MAX_DER_DEPTH: usize = 16;

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_UTF8_STRING: u8 = 0x0C;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;
pub const TAG_APP_ENTITLEMENTS: u8 = 0x70; // APPLICATION [CONSTRUCTED 16]

pub const DER_ENTITLEMENTS_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerCeError {
    BufferTooShort,
    InvalidMagic,
    InvalidLength,
    IndefiniteLength,
    NonMinimalLength,
    TrailingBytes,
    NestingTooDeep,
    UnexpectedTag,
    InvalidBoolean,
    InvalidInteger,
    InvalidUtf8,
    InvalidVersion,
    RootMustBeDict,
}

fn push_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn wrap_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(tag);
    push_der_length(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn encode_der_integer(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut payload = Vec::with_capacity(9);
    // Prefix 0x00 if high bit is set so the unsigned value stays non-negative in ASN.1 DER.
    if (be[first_nz] & 0x80) != 0 {
        payload.push(0);
    }
    payload.extend_from_slice(&be[first_nz..]);
    wrap_tlv(TAG_INTEGER, &payload)
}

fn encode_der_value(val: &OsValue, depth: usize) -> Result<Vec<u8>, DerCeError> {
    if depth > MAX_DER_DEPTH {
        return Err(DerCeError::NestingTooDeep);
    }
    match val {
        OsValue::Bool(b) => Ok(vec_bool(*b)),
        OsValue::Number { value, .. } => Ok(encode_der_integer(*value)),
        OsValue::Data(bytes) => Ok(wrap_tlv(TAG_OCTET_STRING, bytes)),
        OsValue::Str(s) | OsValue::Symbol(s) => Ok(wrap_tlv(TAG_UTF8_STRING, s.as_bytes())),
        OsValue::Array(items) | OsValue::Set(items) => {
            let mut body = Vec::new();
            for item in items {
                body.extend_from_slice(&encode_der_value(item, depth + 1)?);
            }
            Ok(wrap_tlv(TAG_SEQUENCE, &body))
        }
        OsValue::Dict(entries) => encode_der_dict_set(entries, depth + 1),
    }
}

fn vec_bool(b: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(3);
    v.push(TAG_BOOLEAN);
    v.push(1);
    v.push(if b { 0xFF } else { 0x00 });
    v
}

fn encode_der_dict_set(entries: &[(String, OsValue)], depth: usize) -> Result<Vec<u8>, DerCeError> {
    if depth > MAX_DER_DEPTH {
        return Err(DerCeError::NestingTooDeep);
    }
    // Canonical DER SET ordering: sort lexicographically by key bytes.
    let mut sorted: Vec<&(String, OsValue)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut set_body = Vec::new();
    for (k, v) in sorted {
        let mut pair = Vec::new();
        pair.extend_from_slice(&wrap_tlv(TAG_UTF8_STRING, k.as_bytes()));
        pair.extend_from_slice(&encode_der_value(v, depth + 1)?);
        set_body.extend_from_slice(&wrap_tlv(TAG_SEQUENCE, &pair));
    }
    Ok(wrap_tlv(TAG_SET, &set_body))
}

/// Encodes an `OsValue::Dict` into an 8-byte CodeSignature-wrapped ASN.1 DER
/// `CoreEntitlements` blob (`0xFADE_7172`).
pub fn encode_der_entitlements_blob(dict: &OsValue) -> Result<Vec<u8>, DerCeError> {
    let OsValue::Dict(entries) = dict else {
        return Err(DerCeError::RootMustBeDict);
    };
    let mut root_body = encode_der_integer(DER_ENTITLEMENTS_VERSION);
    root_body.extend_from_slice(&encode_der_dict_set(entries, 1)?);
    let der = wrap_tlv(TAG_APP_ENTITLEMENTS, &root_body);

    let total_len = DER_BLOB_HEADER_LEN + der.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&der);
    Ok(out)
}

fn read_der_tlv<'a>(buf: &'a [u8]) -> Result<(u8, &'a [u8], &'a [u8]), DerCeError> {
    if buf.len() < 2 {
        return Err(DerCeError::BufferTooShort);
    }
    let tag = buf[0];
    let first_len = buf[1];
    let (len, hdr_len) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else if first_len == 0x80 {
        return Err(DerCeError::IndefiniteLength);
    } else {
        let count = (first_len & 0x7F) as usize;
        if count == 0 || count > 4 {
            return Err(DerCeError::InvalidLength);
        }
        if buf.len() < 2 + count {
            return Err(DerCeError::BufferTooShort);
        }
        let mut val = 0usize;
        for &b in &buf[2..2 + count] {
            val = (val << 8) | (b as usize);
        }
        // Strict DER minimality: reject values < 128 or leading zero byte in length.
        if val < 0x80 || buf[2] == 0 {
            return Err(DerCeError::NonMinimalLength);
        }
        (val, 2 + count)
    };
    let end = hdr_len.checked_add(len).ok_or(DerCeError::InvalidLength)?;
    if end > buf.len() {
        return Err(DerCeError::BufferTooShort);
    }
    Ok((tag, &buf[hdr_len..end], &buf[end..]))
}

fn decode_der_integer(payload: &[u8]) -> Result<u64, DerCeError> {
    if payload.is_empty() || payload.len() > 9 {
        return Err(DerCeError::InvalidInteger);
    }
    if payload.len() == 9 && payload[0] != 0 {
        return Err(DerCeError::InvalidInteger);
    }
    if payload.len() >= 2 {
        if payload[0] == 0 && (payload[1] & 0x80) == 0 {
            return Err(DerCeError::NonMinimalLength);
        }
        if payload[0] == 0xFF && (payload[1] & 0x80) != 0 {
            return Err(DerCeError::NonMinimalLength);
        }
    }
    let slice = if payload[0] == 0 && payload.len() > 1 {
        &payload[1..]
    } else {
        payload
    };
    if slice.len() > 8 {
        return Err(DerCeError::InvalidInteger);
    }
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn decode_der_dict_set(payload: &[u8], depth: usize) -> Result<OsValue, DerCeError> {
    if depth > MAX_DER_DEPTH {
        return Err(DerCeError::NestingTooDeep);
    }
    let mut entries = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (seq_tag, seq_body, next) = read_der_tlv(rest)?;
        if seq_tag != TAG_SEQUENCE {
            return Err(DerCeError::UnexpectedTag);
        }
        let (k_tag, k_body, after_k) = read_der_tlv(seq_body)?;
        if k_tag != TAG_UTF8_STRING {
            return Err(DerCeError::UnexpectedTag);
        }
        let key = core::str::from_utf8(k_body).map_err(|_| DerCeError::InvalidUtf8)?;
        let (v_tag, v_body, after_v) = read_der_tlv(after_k)?;
        if !after_v.is_empty() {
            return Err(DerCeError::TrailingBytes);
        }
        let val = decode_der_value(v_tag, v_body, depth + 1)?;
        entries.push((String::from(key), val));
        rest = next;
    }
    Ok(OsValue::Dict(entries))
}

fn decode_der_value(tag: u8, payload: &[u8], depth: usize) -> Result<OsValue, DerCeError> {
    if depth > MAX_DER_DEPTH {
        return Err(DerCeError::NestingTooDeep);
    }
    match tag {
        TAG_BOOLEAN => {
            if payload.len() != 1 {
                return Err(DerCeError::InvalidBoolean);
            }
            match payload[0] {
                0x00 => Ok(OsValue::Bool(false)),
                0xFF => Ok(OsValue::Bool(true)),
                _ => Err(DerCeError::InvalidBoolean),
            }
        }
        TAG_INTEGER => Ok(OsValue::Number {
            value: decode_der_integer(payload)?,
            bit_width: 64,
        }),
        TAG_OCTET_STRING => Ok(OsValue::Data(payload.to_vec())),
        TAG_UTF8_STRING => {
            let s = core::str::from_utf8(payload).map_err(|_| DerCeError::InvalidUtf8)?;
            Ok(OsValue::Str(String::from(s)))
        }
        TAG_SEQUENCE => {
            let mut items = Vec::new();
            let mut rest = payload;
            while !rest.is_empty() {
                let (it_tag, it_body, next) = read_der_tlv(rest)?;
                items.push(decode_der_value(it_tag, it_body, depth + 1)?);
                rest = next;
            }
            Ok(OsValue::Array(items))
        }
        TAG_SET | TAG_APP_ENTITLEMENTS => decode_der_dict_set(payload, depth),
        _ => Err(DerCeError::UnexpectedTag),
    }
}

/// Decodes and strictly validates an 8-byte CodeSignature-wrapped ASN.1 DER
/// `CoreEntitlements` blob (`0xFADE_7172`).
pub fn decode_der_entitlements_blob(blob: &[u8]) -> Result<OsValue, DerCeError> {
    if blob.len() < DER_BLOB_HEADER_LEN {
        return Err(DerCeError::BufferTooShort);
    }
    let magic = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    if magic != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
        return Err(DerCeError::InvalidMagic);
    }
    let total_len = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    if total_len < DER_BLOB_HEADER_LEN || total_len > blob.len() {
        return Err(DerCeError::InvalidLength);
    }
    if total_len != blob.len() {
        return Err(DerCeError::TrailingBytes);
    }

    let (root_tag, root_body, trailing) = read_der_tlv(&blob[DER_BLOB_HEADER_LEN..total_len])?;
    if !trailing.is_empty() {
        return Err(DerCeError::TrailingBytes);
    }
    if root_tag != TAG_APP_ENTITLEMENTS {
        return Err(DerCeError::UnexpectedTag);
    }
    let (ver_tag, ver_body, after_ver) = read_der_tlv(root_body)?;
    if ver_tag != TAG_INTEGER {
        return Err(DerCeError::UnexpectedTag);
    }
    if decode_der_integer(ver_body)? != DER_ENTITLEMENTS_VERSION {
        return Err(DerCeError::InvalidVersion);
    }
    let (set_tag, set_body, after_set) = read_der_tlv(after_ver)?;
    if set_tag != TAG_SET {
        return Err(DerCeError::UnexpectedTag);
    }
    if !after_set.is_empty() {
        return Err(DerCeError::TrailingBytes);
    }
    decode_der_dict_set(set_body, 1)
}

/// Fast lookup of a boolean entitlement key inside a `0xFADE_7172` DER entitlements blob.
pub fn query_der_entitlement_bool(blob: &[u8], key: &str) -> Option<bool> {
    let dict = decode_der_entitlements_blob(blob).ok()?;
    dict.dict_get_bool(key)
}
