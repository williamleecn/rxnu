#![forbid(unsafe_code)]

//! Pure Safe Rust `OSSerializeBinary` (`0x0000_00D3`) multi-type encoder and
//! roundtrip introspection helpers matching Apple XNU `OSSerializeBinary.cpp`.

use alloc::vec::Vec;

use crate::{
    OsValue, SerializeError, K_OS_SERIALIZE_ARRAY, K_OS_SERIALIZE_BOOLEAN, K_OS_SERIALIZE_DATA,
    K_OS_SERIALIZE_DATA_MASK, K_OS_SERIALIZE_DICTIONARY, K_OS_SERIALIZE_END_COLLECTION,
    K_OS_SERIALIZE_NUMBER, K_OS_SERIALIZE_SET, K_OS_SERIALIZE_STRING, K_OS_SERIALIZE_SYMBOL,
    K_OS_SERIALIZE_TYPE_MASK, OS_SERIALIZE_BINARY_SIGNATURE,
};

/// Summary counts produced by `inspect_osserialize_binary`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsSerializeBinaryStats {
    pub total_bytes: usize,
    pub total_tags: usize,
    pub dict_count: usize,
    pub array_count: usize,
    pub set_count: usize,
    pub number_count: usize,
    pub symbol_count: usize,
    pub string_count: usize,
    pub data_count: usize,
    pub bool_count: usize,
    pub end_collection_count: usize,
}

#[inline]
fn write_u32_le(out: &mut Vec<u8>, word: u32) {
    out.extend_from_slice(&word.to_le_bytes());
}

#[inline]
fn write_padded_4(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    let rem = bytes.len() & 3;
    if rem != 0 {
        for _ in 0..(4 - rem) {
            out.push(0);
        }
    }
}

/// Encodes an `OsValue` tree into an authentic Apple XNU `OSSerializeBinary`
/// (`0x0000_00D3`) 32-bit little-endian stream.
///
/// Sets `K_OS_SERIALIZE_END_COLLECTION` (`0x8000_0000`) on the root node and on
/// the final element of every non-empty collection (`Dict`, `Array`, `Set`).
/// Decoding the returned bytes with `decode_binary` yields a 1-to-1 equal `OsValue`.
pub fn encode_osserialize_binary(val: &OsValue) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&OS_SERIALIZE_BINARY_SIGNATURE);
    encode_value_node(val, true, &mut out);
    out
}

/// Checked variant of `encode_osserialize_binary` that validates lengths against
/// `K_OS_SERIALIZE_DATA_MASK` and symbol NUL constraints before encoding.
pub fn encode_osserialize_binary_checked(val: &OsValue) -> Result<Vec<u8>, SerializeError> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&OS_SERIALIZE_BINARY_SIGNATURE);
    encode_value_node_checked(val, true, &mut out)?;
    Ok(out)
}

fn encode_value_node(val: &OsValue, is_end: bool, out: &mut Vec<u8>) {
    let end_flag = if is_end {
        K_OS_SERIALIZE_END_COLLECTION
    } else {
        0
    };
    match val {
        OsValue::Dict(entries) => {
            let count = (entries.len() as u32) & K_OS_SERIALIZE_DATA_MASK;
            write_u32_le(out, end_flag | K_OS_SERIALIZE_DICTIONARY | count);
            for (idx, (k, v)) in entries.iter().enumerate() {
                let sym_len = (k.len() + 1) as u32 & K_OS_SERIALIZE_DATA_MASK;
                write_u32_le(out, K_OS_SERIALIZE_SYMBOL | sym_len);
                let mut nul_buf = Vec::with_capacity(k.len() + 1);
                nul_buf.extend_from_slice(k.as_bytes());
                nul_buf.push(0);
                write_padded_4(out, &nul_buf);
                encode_value_node(v, idx + 1 == entries.len(), out);
            }
        }
        OsValue::Array(items) => {
            let count = (items.len() as u32) & K_OS_SERIALIZE_DATA_MASK;
            write_u32_le(out, end_flag | K_OS_SERIALIZE_ARRAY | count);
            for (idx, item) in items.iter().enumerate() {
                encode_value_node(item, idx + 1 == items.len(), out);
            }
        }
        OsValue::Set(items) => {
            let count = (items.len() as u32) & K_OS_SERIALIZE_DATA_MASK;
            write_u32_le(out, end_flag | K_OS_SERIALIZE_SET | count);
            for (idx, item) in items.iter().enumerate() {
                encode_value_node(item, idx + 1 == items.len(), out);
            }
        }
        OsValue::Number { value, bit_width } => {
            let width = match *bit_width {
                8 | 16 | 32 | 64 => *bit_width as u32,
                _ => 64,
            };
            write_u32_le(out, end_flag | K_OS_SERIALIZE_NUMBER | width);
            out.extend_from_slice(&value.to_le_bytes());
        }
        OsValue::Bool(b) => {
            write_u32_le(out, end_flag | K_OS_SERIALIZE_BOOLEAN | u32::from(*b));
        }
        OsValue::Symbol(s) => {
            let sym_len = (s.len() + 1) as u32 & K_OS_SERIALIZE_DATA_MASK;
            write_u32_le(out, end_flag | K_OS_SERIALIZE_SYMBOL | sym_len);
            let mut nul_buf = Vec::with_capacity(s.len() + 1);
            nul_buf.extend_from_slice(s.as_bytes());
            nul_buf.push(0);
            write_padded_4(out, &nul_buf);
        }
        OsValue::Str(s) => {
            let len = (s.len() as u32) & K_OS_SERIALIZE_DATA_MASK;
            write_u32_le(out, end_flag | K_OS_SERIALIZE_STRING | len);
            write_padded_4(out, s.as_bytes());
        }
        OsValue::Data(bytes) => {
            let len = (bytes.len() as u32) & K_OS_SERIALIZE_DATA_MASK;
            write_u32_le(out, end_flag | K_OS_SERIALIZE_DATA | len);
            write_padded_4(out, bytes);
        }
    }
}

fn encode_value_node_checked(
    val: &OsValue,
    is_end: bool,
    out: &mut Vec<u8>,
) -> Result<(), SerializeError> {
    let max_len = K_OS_SERIALIZE_DATA_MASK as usize;
    let end_flag = if is_end {
        K_OS_SERIALIZE_END_COLLECTION
    } else {
        0
    };
    match val {
        OsValue::Dict(entries) => {
            if entries.len() > max_len {
                return Err(SerializeError::TooLarge);
            }
            write_u32_le(
                out,
                end_flag | K_OS_SERIALIZE_DICTIONARY | (entries.len() as u32),
            );
            for (idx, (k, v)) in entries.iter().enumerate() {
                if k.as_bytes().contains(&0) {
                    return Err(SerializeError::InvalidSymbolNul);
                }
                let sym_len = k.len().checked_add(1).ok_or(SerializeError::TooLarge)?;
                if sym_len > max_len {
                    return Err(SerializeError::TooLarge);
                }
                write_u32_le(out, K_OS_SERIALIZE_SYMBOL | (sym_len as u32));
                let mut nul_buf = Vec::with_capacity(sym_len);
                nul_buf.extend_from_slice(k.as_bytes());
                nul_buf.push(0);
                write_padded_4(out, &nul_buf);
                encode_value_node_checked(v, idx + 1 == entries.len(), out)?;
            }
        }
        OsValue::Array(items) => {
            if items.len() > max_len {
                return Err(SerializeError::TooLarge);
            }
            write_u32_le(out, end_flag | K_OS_SERIALIZE_ARRAY | (items.len() as u32));
            for (idx, item) in items.iter().enumerate() {
                encode_value_node_checked(item, idx + 1 == items.len(), out)?;
            }
        }
        OsValue::Set(items) => {
            if items.len() > max_len {
                return Err(SerializeError::TooLarge);
            }
            write_u32_le(out, end_flag | K_OS_SERIALIZE_SET | (items.len() as u32));
            for (idx, item) in items.iter().enumerate() {
                encode_value_node_checked(item, idx + 1 == items.len(), out)?;
            }
        }
        OsValue::Number { value, bit_width } => {
            let width = match *bit_width {
                8 | 16 | 32 | 64 => *bit_width as u32,
                _ => return Err(SerializeError::InvalidTag),
            };
            write_u32_le(out, end_flag | K_OS_SERIALIZE_NUMBER | width);
            out.extend_from_slice(&value.to_le_bytes());
        }
        OsValue::Bool(b) => {
            write_u32_le(out, end_flag | K_OS_SERIALIZE_BOOLEAN | u32::from(*b));
        }
        OsValue::Symbol(s) => {
            if s.as_bytes().contains(&0) {
                return Err(SerializeError::InvalidSymbolNul);
            }
            let sym_len = s.len().checked_add(1).ok_or(SerializeError::TooLarge)?;
            if sym_len > max_len {
                return Err(SerializeError::TooLarge);
            }
            write_u32_le(out, end_flag | K_OS_SERIALIZE_SYMBOL | (sym_len as u32));
            let mut nul_buf = Vec::with_capacity(sym_len);
            nul_buf.extend_from_slice(s.as_bytes());
            nul_buf.push(0);
            write_padded_4(out, &nul_buf);
        }
        OsValue::Str(s) => {
            if s.len() > max_len {
                return Err(SerializeError::TooLarge);
            }
            write_u32_le(out, end_flag | K_OS_SERIALIZE_STRING | (s.len() as u32));
            write_padded_4(out, s.as_bytes());
        }
        OsValue::Data(bytes) => {
            if bytes.len() > max_len {
                return Err(SerializeError::TooLarge);
            }
            write_u32_le(out, end_flag | K_OS_SERIALIZE_DATA | (bytes.len() as u32));
            write_padded_4(out, bytes);
        }
    }
    Ok(())
}

/// Walks an `OSSerializeBinary` (`0x0000_00D3`) byte stream and returns tag-level
/// introspection counts without constructing a full `OsValue` tree.
pub fn inspect_osserialize_binary(bytes: &[u8]) -> Result<OsSerializeBinaryStats, SerializeError> {
    if bytes.len() < 4 {
        return Err(SerializeError::BufferTooShort);
    }
    if bytes[..4] != OS_SERIALIZE_BINARY_SIGNATURE {
        return Err(SerializeError::InvalidSignature);
    }
    if (bytes.len() & 3) != 0 {
        return Err(SerializeError::UnalignedLength);
    }

    let mut stats = OsSerializeBinaryStats {
        total_bytes: bytes.len(),
        ..OsSerializeBinaryStats::default()
    };
    let mut pos = 4usize;
    while pos < bytes.len() {
        let word = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        pos += 4;
        stats.total_tags += 1;
        if (word & K_OS_SERIALIZE_END_COLLECTION) != 0 {
            stats.end_collection_count += 1;
        }
        let len = (word & K_OS_SERIALIZE_DATA_MASK) as usize;
        match word & K_OS_SERIALIZE_TYPE_MASK {
            K_OS_SERIALIZE_DICTIONARY => stats.dict_count += 1,
            K_OS_SERIALIZE_ARRAY => stats.array_count += 1,
            K_OS_SERIALIZE_SET => stats.set_count += 1,
            K_OS_SERIALIZE_NUMBER => {
                if pos + 8 > bytes.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                pos += 8;
                stats.number_count += 1;
            }
            K_OS_SERIALIZE_SYMBOL => {
                let padded = (len + 3) & !3;
                if pos + padded > bytes.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                pos += padded;
                stats.symbol_count += 1;
            }
            K_OS_SERIALIZE_STRING => {
                let padded = (len + 3) & !3;
                if pos + padded > bytes.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                pos += padded;
                stats.string_count += 1;
            }
            K_OS_SERIALIZE_DATA => {
                let padded = (len + 3) & !3;
                if pos + padded > bytes.len() {
                    return Err(SerializeError::UnexpectedEof);
                }
                pos += padded;
                stats.data_count += 1;
            }
            K_OS_SERIALIZE_BOOLEAN => stats.bool_count += 1,
            crate::K_OS_SERIALIZE_OBJECT => {}
            _ => return Err(SerializeError::InvalidTag),
        }
    }
    Ok(stats)
}
