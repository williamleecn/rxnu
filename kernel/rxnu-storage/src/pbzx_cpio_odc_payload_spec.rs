#![forbid(unsafe_code)]

//! Apple `.pkg` / OS Installer `pbzx` chunked payload stream inspector/builder
//! and POSIX.1 `cpio` `odc` (`"070707"`) portable ASCII octal archive codec.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const PBZX_MAGIC: &[u8; 4] = b"pbzx";
pub const PBZX_HEADER_LEN: usize = 12; // 4B magic + 8B BE flags/block-size
pub const PBZX_CHUNK_HEADER_LEN: usize = 16; // 8B BE uncompressed_size + 8B BE compressed_size
pub const XZ_HEADER_MAGIC: &[u8; 6] = b"\xFD7zXZ\x00";
pub const XZ_FOOTER_MAGIC: &[u8; 2] = b"YZ";

pub const CPIO_ODC_MAGIC: &[u8; 6] = b"070707";
pub const CPIO_ODC_HEADER_LEN: usize = 76;
pub const CPIO_ODC_TRAILER_NAME: &str = "TRAILER!!!";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    Truncated,
    InvalidMagic,
    InvalidXzHeader,
    InvalidXzFooter,
    InvalidChunkSizes,
    CompressedChunkNeedsDecoder,
    InvalidOctalField,
    MissingNulTerminator,
    PathTraversal,
    MissingTrailer,
    Overflow,
}

/// Parsed `pbzx` stream header (`12` bytes: `"pbzx"` + `u64` BE flags/block-size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PbzxHeader {
    pub flags_block_size: u64,
}

/// Single chunk inside a `pbzx` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbzxChunk<'a> {
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub is_compressed: bool,
    pub payload: &'a [u8],
}

/// Parsed `pbzx` stream container referencing borrowed chunk payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbzxStream<'a> {
    pub header: PbzxHeader,
    pub chunks: Vec<PbzxChunk<'a>>,
}

/// Validates and parses a `pbzx` byte stream.
/// When `compressed_size < uncompressed_size`, validates XZ header (`\xFD7zXZ\x00`)
/// and footer (`YZ`) framing.
pub fn parse_pbzx_stream(buf: &[u8]) -> Result<PbzxStream<'_>, PayloadError> {
    if buf.len() < PBZX_HEADER_LEN {
        return Err(PayloadError::Truncated);
    }
    if &buf[0..4] != PBZX_MAGIC {
        return Err(PayloadError::InvalidMagic);
    }
    let flags_block_size = u64::from_be_bytes([
        buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
    ]);
    let mut chunks = Vec::new();
    let mut pos = PBZX_HEADER_LEN;

    while pos < buf.len() {
        if buf.len() - pos < PBZX_CHUNK_HEADER_LEN {
            return Err(PayloadError::Truncated);
        }
        let uncomp = u64::from_be_bytes([
            buf[pos],
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
            buf[pos + 4],
            buf[pos + 5],
            buf[pos + 6],
            buf[pos + 7],
        ]);
        let comp = u64::from_be_bytes([
            buf[pos + 8],
            buf[pos + 9],
            buf[pos + 10],
            buf[pos + 11],
            buf[pos + 12],
            buf[pos + 13],
            buf[pos + 14],
            buf[pos + 15],
        ]);
        pos += PBZX_CHUNK_HEADER_LEN;

        if comp > uncomp || comp == 0 {
            return Err(PayloadError::InvalidChunkSizes);
        }
        let comp_usize = usize::try_from(comp).map_err(|_| PayloadError::Overflow)?;
        let end = pos.checked_add(comp_usize).ok_or(PayloadError::Overflow)?;
        if end > buf.len() {
            return Err(PayloadError::Truncated);
        }
        let payload = &buf[pos..end];
        pos = end;

        let is_compressed = comp < uncomp;
        if is_compressed {
            if payload.len() < XZ_HEADER_MAGIC.len() + XZ_FOOTER_MAGIC.len()
                || &payload[..6] != XZ_HEADER_MAGIC
            {
                return Err(PayloadError::InvalidXzHeader);
            }
            if &payload[payload.len() - 2..] != XZ_FOOTER_MAGIC {
                return Err(PayloadError::InvalidXzFooter);
            }
        }
        chunks.push(PbzxChunk {
            uncompressed_size: uncomp,
            compressed_size: comp,
            is_compressed,
            payload,
        });
    }
    Ok(PbzxStream {
        header: PbzxHeader { flags_block_size },
        chunks,
    })
}

/// Concatenates all raw (uncompressed) chunks in a `pbzx` stream.
pub fn reassemble_pbzx_raw_stream(stream: &PbzxStream<'_>) -> Result<Vec<u8>, PayloadError> {
    let mut total = 0usize;
    for ch in &stream.chunks {
        if ch.is_compressed {
            return Err(PayloadError::CompressedChunkNeedsDecoder);
        }
        total = total.checked_add(ch.payload.len()).ok_or(PayloadError::Overflow)?;
    }
    let mut out = Vec::with_capacity(total);
    for ch in &stream.chunks {
        out.extend_from_slice(ch.payload);
    }
    Ok(out)
}

/// Builds a `pbzx` stream from raw uncompressed payload slices chunked at `block_size`.
pub fn build_pbzx_raw_stream(flags_block_size: u64, raw_payload: &[u8]) -> Result<Vec<u8>, PayloadError> {
    let block = usize::try_from(flags_block_size.max(1)).map_err(|_| PayloadError::Overflow)?;
    let mut out = Vec::with_capacity(PBZX_HEADER_LEN + raw_payload.len() + PBZX_CHUNK_HEADER_LEN);
    out.extend_from_slice(PBZX_MAGIC);
    out.extend_from_slice(&flags_block_size.to_be_bytes());
    if !raw_payload.is_empty() {
        for slice in raw_payload.chunks(block) {
            let sz = slice.len() as u64;
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

/// Builds a `pbzx` stream from explicit `(uncompressed_size, chunk_bytes)` entries
/// (allowing mixed raw and XZ-framed chunks for testing & packaging).
pub fn build_pbzx_mixed_stream(
    flags_block_size: u64,
    chunks: &[(u64, &[u8])],
) -> Result<Vec<u8>, PayloadError> {
    let mut out = Vec::new();
    out.extend_from_slice(PBZX_MAGIC);
    out.extend_from_slice(&flags_block_size.to_be_bytes());
    for &(uncomp, bytes) in chunks {
        let comp = bytes.len() as u64;
        if comp > uncomp || comp == 0 {
            return Err(PayloadError::InvalidChunkSizes);
        }
        out.extend_from_slice(&uncomp.to_be_bytes());
        out.extend_from_slice(&comp.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Single POSIX.1 `cpio` `odc` (`"070707"`) archive entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioOdcEntry {
    pub dev: u32,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub rdev: u32,
    pub mtime: u64,
    pub name: String,
    pub data: Vec<u8>,
}

fn parse_octal(field: &[u8]) -> Result<u64, PayloadError> {
    let mut val = 0u64;
    if field.is_empty() {
        return Err(PayloadError::InvalidOctalField);
    }
    for &b in field {
        if !(b'0'..=b'7').contains(&b) {
            return Err(PayloadError::InvalidOctalField);
        }
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(PayloadError::Overflow)?;
    }
    Ok(val)
}

fn write_octal(dst: &mut [u8], mut val: u64) -> Result<(), PayloadError> {
    for slot in dst.iter_mut().rev() {
        *slot = b'0' + (val & 7) as u8;
        val >>= 3;
    }
    if val != 0 {
        return Err(PayloadError::Overflow);
    }
    Ok(())
}

/// Validates and sanitizes a `cpio` pathname, rejecting `..` traversal, backslashes, and NUL bytes.
pub fn sanitize_cpio_path(raw: &str) -> Result<String, PayloadError> {
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') {
        return Err(PayloadError::PathTraversal);
    }
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    if raw == "." || trimmed.is_empty() {
        return Ok(String::from("."));
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(PayloadError::PathTraversal);
        }
    }
    Ok(String::from(trimmed))
}

fn encode_single_odc(out: &mut Vec<u8>, e: &CpioOdcEntry) -> Result<(), PayloadError> {
    let mut hdr = [b'0'; CPIO_ODC_HEADER_LEN];
    hdr[0..6].copy_from_slice(CPIO_ODC_MAGIC);
    write_octal(&mut hdr[6..12], e.dev as u64)?;
    write_octal(&mut hdr[12..18], e.ino as u64)?;
    write_octal(&mut hdr[18..24], e.mode as u64)?;
    write_octal(&mut hdr[24..30], e.uid as u64)?;
    write_octal(&mut hdr[30..36], e.gid as u64)?;
    write_octal(&mut hdr[36..42], e.nlink as u64)?;
    write_octal(&mut hdr[42..48], e.rdev as u64)?;
    write_octal(&mut hdr[48..59], e.mtime)?;
    let name_bytes = e.name.as_bytes();
    write_octal(&mut hdr[59..65], (name_bytes.len() + 1) as u64)?;
    write_octal(&mut hdr[65..76], e.data.len() as u64)?;
    out.extend_from_slice(&hdr);
    out.extend_from_slice(name_bytes);
    out.push(0);
    out.extend_from_slice(&e.data);
    Ok(())
}

/// Builds a deterministic POSIX.1 `cpio` `odc` archive terminated by `"TRAILER!!!"`.
pub fn build_cpio_odc_archive(entries: &[CpioOdcEntry]) -> Result<Vec<u8>, PayloadError> {
    let mut out = Vec::new();
    for entry in entries {
        let mut clean = entry.clone();
        clean.name = sanitize_cpio_path(&entry.name)?;
        encode_single_odc(&mut out, &clean)?;
    }
    let trailer = CpioOdcEntry {
        dev: 0,
        ino: 0,
        mode: 0,
        uid: 0,
        gid: 0,
        nlink: 1,
        rdev: 0,
        mtime: 0,
        name: String::from(CPIO_ODC_TRAILER_NAME),
        data: Vec::new(),
    };
    encode_single_odc(&mut out, &trailer)?;
    Ok(out)
}

/// Parses a POSIX.1 `cpio` `odc` archive, rejecting path traversal (`..`) and missing `"TRAILER!!!"`.
pub fn parse_cpio_odc_archive(buf: &[u8]) -> Result<Vec<CpioOdcEntry>, PayloadError> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut saw_trailer = false;

    while pos < buf.len() {
        if buf.len() - pos < CPIO_ODC_HEADER_LEN {
            return Err(PayloadError::Truncated);
        }
        let h = &buf[pos..pos + CPIO_ODC_HEADER_LEN];
        if &h[0..6] != CPIO_ODC_MAGIC {
            return Err(PayloadError::InvalidMagic);
        }
        let dev = parse_octal(&h[6..12])? as u32;
        let ino = parse_octal(&h[12..18])? as u32;
        let mode = parse_octal(&h[18..24])? as u32;
        let uid = parse_octal(&h[24..30])? as u32;
        let gid = parse_octal(&h[30..36])? as u32;
        let nlink = parse_octal(&h[36..42])? as u32;
        let rdev = parse_octal(&h[42..48])? as u32;
        let mtime = parse_octal(&h[48..59])?;
        let namesize = usize::try_from(parse_octal(&h[59..65])?).map_err(|_| PayloadError::Overflow)?;
        let filesize = usize::try_from(parse_octal(&h[65..76])?).map_err(|_| PayloadError::Overflow)?;
        pos += CPIO_ODC_HEADER_LEN;

        if namesize == 0 {
            return Err(PayloadError::MissingNulTerminator);
        }
        let name_end = pos.checked_add(namesize).ok_or(PayloadError::Overflow)?;
        if name_end > buf.len() {
            return Err(PayloadError::Truncated);
        }
        let name_raw = &buf[pos..name_end];
        if name_raw[namesize - 1] != 0 {
            return Err(PayloadError::MissingNulTerminator);
        }
        let name_str = core::str::from_utf8(&name_raw[..namesize - 1])
            .map_err(|_| PayloadError::InvalidMagic)?;
        pos = name_end;

        let data_end = pos.checked_add(filesize).ok_or(PayloadError::Overflow)?;
        if data_end > buf.len() {
            return Err(PayloadError::Truncated);
        }
        let data = buf[pos..data_end].to_vec();
        pos = data_end;

        if name_str == CPIO_ODC_TRAILER_NAME {
            saw_trailer = true;
            break;
        }
        let clean_name = sanitize_cpio_path(name_str)?;
        entries.push(CpioOdcEntry {
            dev,
            ino,
            mode,
            uid,
            gid,
            nlink,
            rdev,
            mtime,
            name: clean_name,
            data,
        });
    }

    if !saw_trailer {
        return Err(PayloadError::MissingTrailer);
    }
    Ok(entries)
}
