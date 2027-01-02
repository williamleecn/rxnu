#![forbid(unsafe_code)]

//! Apple macOS `.pkg` / `.xip` `XAR` archive (`"xar!"` `0x7861_7221`) wire header,
//! TOC XML structural extractor, path-traversal guard, and heap bounds verifier.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const XAR_HEADER_MAGIC: u32 = 0x7861_7221;
pub const XAR_HEADER_MIN_SIZE: u16 = 28;
pub const XAR_HEADER_VERSION: u16 = 1;
pub const XAR_CKSUM_NONE: u32 = 0;
pub const XAR_CKSUM_SHA1: u32 = 1;
pub const XAR_CKSUM_MD5: u32 = 2;
pub const XAR_CKSUM_SHA256: u32 = 3;
pub const XAR_CKSUM_SHA512: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XarChecksumAlg {
    None,
    Sha1,
    Md5,
    Sha256,
    Sha512,
    Other(u32),
}

impl XarChecksumAlg {
    pub const fn from_u32(val: u32) -> Self {
        match val {
            XAR_CKSUM_NONE => Self::None,
            XAR_CKSUM_SHA1 => Self::Sha1,
            XAR_CKSUM_MD5 => Self::Md5,
            XAR_CKSUM_SHA256 => Self::Sha256,
            XAR_CKSUM_SHA512 => Self::Sha512,
            other => Self::Other(other),
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::None => XAR_CKSUM_NONE,
            Self::Sha1 => XAR_CKSUM_SHA1,
            Self::Md5 => XAR_CKSUM_MD5,
            Self::Sha256 => XAR_CKSUM_SHA256,
            Self::Sha512 => XAR_CKSUM_SHA512,
            Self::Other(v) => v,
        }
    }

    pub const fn digest_len(self) -> Option<usize> {
        match self {
            Self::None => Some(0),
            Self::Sha1 => Some(20),
            Self::Md5 => Some(16),
            Self::Sha256 => Some(32),
            Self::Sha512 => Some(64),
            Self::Other(_) => None,
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "sha1" | "sha-1" => Self::Sha1,
            "md5" => Self::Md5,
            "sha256" | "sha-256" => Self::Sha256,
            "sha512" | "sha-512" => Self::Sha512,
            _ => Self::Other(u32::MAX),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XarEncoding {
    OctetStream,
    Gzip,
    Bzip2,
    Xz,
    Other(String),
}

impl XarEncoding {
    pub fn from_style(style: &str) -> Self {
        match style {
            "application/octet-stream" => Self::OctetStream,
            "application/x-gzip" => Self::Gzip,
            "application/x-bzip2" => Self::Bzip2,
            "application/x-xz" => Self::Xz,
            other => Self::Other(String::from(other)),
        }
    }

    pub fn as_style(&self) -> &str {
        match self {
            Self::OctetStream => "application/octet-stream",
            Self::Gzip => "application/x-gzip",
            Self::Bzip2 => "application/x-bzip2",
            Self::Xz => "application/x-xz",
            Self::Other(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XarFileKind {
    File,
    Directory,
    Symlink,
    Other(String),
}

impl XarFileKind {
    pub fn from_str_tag(s: &str) -> Self {
        match s {
            "file" => Self::File,
            "directory" => Self::Directory,
            "symlink" => Self::Symlink,
            other => Self::Other(String::from(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XarError {
    TruncatedHeader,
    InvalidMagic,
    InvalidHeaderSize,
    UnsupportedVersion,
    InvalidTocXml,
    PathTraversal,
    HeapOutOfBounds,
    Overflow,
    InvalidNumericField,
}

/// 28-byte big-endian XAR header plus optional extended padding hash name (`"sha256"`/`"sha512"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarHeaderWire {
    pub magic: u32,
    pub size: u16,
    pub version: u16,
    pub toc_length_compressed: u64,
    pub toc_length_uncompressed: u64,
    pub cksum_alg: u32,
    pub extended_hash_name: Option<String>,
}

impl XarHeaderWire {
    pub fn parse(buf: &[u8]) -> Result<Self, XarError> {
        if buf.len() < XAR_HEADER_MIN_SIZE as usize {
            return Err(XarError::TruncatedHeader);
        }
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != XAR_HEADER_MAGIC {
            return Err(XarError::InvalidMagic);
        }
        let size = u16::from_be_bytes([buf[4], buf[5]]);
        if size < XAR_HEADER_MIN_SIZE || buf.len() < size as usize {
            return Err(XarError::InvalidHeaderSize);
        }
        let version = u16::from_be_bytes([buf[6], buf[7]]);
        if version != XAR_HEADER_VERSION {
            return Err(XarError::UnsupportedVersion);
        }
        let toc_length_compressed = u64::from_be_bytes([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]);
        let toc_length_uncompressed = u64::from_be_bytes([buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23]]);
        let cksum_alg = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let extended_hash_name = if size > XAR_HEADER_MIN_SIZE {
            let ext = &buf[XAR_HEADER_MIN_SIZE as usize..size as usize];
            let end = ext.iter().position(|&b| b == 0).unwrap_or(ext.len());
            if end == 0 {
                None
            } else {
                Some(String::from(core::str::from_utf8(&ext[..end]).map_err(|_| XarError::InvalidHeaderSize)?))
            }
        } else {
            None
        };
        Ok(Self { magic, size, version, toc_length_compressed, toc_length_uncompressed, cksum_alg, extended_hash_name })
    }

    pub fn encode(&self) -> Result<Vec<u8>, XarError> {
        if self.magic != XAR_HEADER_MAGIC { return Err(XarError::InvalidMagic); }
        if self.size < XAR_HEADER_MIN_SIZE { return Err(XarError::InvalidHeaderSize); }
        if self.version != XAR_HEADER_VERSION { return Err(XarError::UnsupportedVersion); }
        let mut out = alloc::vec![0u8; self.size as usize];
        out[0..4].copy_from_slice(&self.magic.to_be_bytes());
        out[4..6].copy_from_slice(&self.size.to_be_bytes());
        out[6..8].copy_from_slice(&self.version.to_be_bytes());
        out[8..16].copy_from_slice(&self.toc_length_compressed.to_be_bytes());
        out[16..24].copy_from_slice(&self.toc_length_uncompressed.to_be_bytes());
        out[24..28].copy_from_slice(&self.cksum_alg.to_be_bytes());
        if let Some(ref name) = self.extended_hash_name {
            let avail = (self.size - XAR_HEADER_MIN_SIZE) as usize;
            let bytes = name.as_bytes();
            if bytes.len() > avail { return Err(XarError::InvalidHeaderSize); }
            out[28..28 + bytes.len()].copy_from_slice(bytes);
        }
        Ok(out)
    }

    pub fn checksum_alg(&self) -> XarChecksumAlg {
        let alg = XarChecksumAlg::from_u32(self.cksum_alg);
        if matches!(alg, XarChecksumAlg::Other(_)) {
            if let Some(ref name) = self.extended_hash_name {
                return XarChecksumAlg::from_name(name);
            }
        }
        alg
    }

    pub fn heap_offset(&self) -> Result<u64, XarError> {
        (self.size as u64).checked_add(self.toc_length_compressed).ok_or(XarError::Overflow)
    }

    pub fn validate_archive_len(&self, total_archive_len: u64) -> Result<u64, XarError> {
        let heap_off = self.heap_offset()?;
        if heap_off > total_archive_len { return Err(XarError::HeapOutOfBounds); }
        Ok(total_archive_len - heap_off)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarTocChecksum {
    pub style: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarFileEntry {
    pub name: String,
    pub full_path: String,
    pub kind: XarFileKind,
    pub data_offset: Option<u64>,
    pub data_length: Option<u64>,
    pub data_size: Option<u64>,
    pub encoding: Option<XarEncoding>,
    pub extracted_checksum: Option<(String, String)>,
    pub archived_checksum: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarToc {
    pub checksum: Option<XarTocChecksum>,
    pub files: Vec<XarFileEntry>,
}

fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    name.split('/').all(|seg| seg != ".." && seg != "." && !seg.is_empty())
}

fn parse_u64_decimal(s: &str) -> Result<u64, XarError> {
    s.trim().parse::<u64>().map_err(|_| XarError::InvalidNumericField)
}

fn extract_attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = attrs;
    while let Some(pos) = rest.find(key) {
        let after = &rest[pos + key.len()..];
        if let Some(after_eq) = after.trim_start().strip_prefix('=') {
            let v = after_eq.trim_start();
            if let Some(q) = v.chars().next().filter(|&c| c == '"' || c == '\'') {
                if let Some(end) = v[1..].find(q) {
                    return Some(&v[1..1 + end]);
                }
            }
        }
        rest = after;
    }
    None
}

fn parse_tag_header(raw: &str) -> (&str, &str, bool) {
    let s = raw.trim();
    let self_closing = s.ends_with('/');
    let body = if self_closing { &s[..s.len() - 1] } else { s }.trim();
    match body.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&body[..idx], body[idx..].trim(), self_closing),
        None => (body, "", self_closing),
    }
}

/// Safely extracts `<checksum>` and `<file>` entries from a decompressed XAR TOC XML string.
/// Rejects path traversal (`..`, absolute paths, backslashes, NUL bytes) and validates all
/// `<offset> + <length>` / `<size>` ranges against `heap_len` when provided.
pub fn parse_xar_toc_xml(xml: &str, heap_len: Option<u64>) -> Result<XarToc, XarError> {
    let (mut saw_xar, mut saw_toc, mut in_toc_cksum, mut in_data) = (false, false, false, false);
    let mut toc_checksum: Option<XarTocChecksum> = None;
    let (mut files, mut stack, mut file_indices): (Vec<XarFileEntry>, Vec<String>, Vec<usize>) =
        (Vec::new(), Vec::new(), Vec::new());
    let (mut cksum_style, mut cur_cksum_attr, mut cur_text) = (String::new(), String::new(), String::new());
    let (mut cksum_off, mut cksum_sz): (Option<u64>, Option<u64>) = (None, None);

    let mut pos = 0usize;
    while let Some(lt_rel) = xml[pos..].find('<') {
        let lt = pos + lt_rel;
        let text = xml[pos..lt].trim();
        if !text.is_empty() { cur_text.push_str(text); }
        let gt = lt + 1 + xml[lt + 1..].find('>').ok_or(XarError::InvalidTocXml)?;
        let inside = xml[lt + 1..gt].trim();
        pos = gt + 1;
        if inside.starts_with('?') || inside.starts_with('!') { continue; }

        if let Some(close_name) = inside.strip_prefix('/') {
            let name = close_name.trim();
            if in_toc_cksum {
                match name {
                    "offset" => cksum_off = Some(parse_u64_decimal(&cur_text)?),
                    "size" => cksum_sz = Some(parse_u64_decimal(&cur_text)?),
                    "checksum" => {
                        let off = cksum_off.ok_or(XarError::InvalidTocXml)?;
                        let sz = cksum_sz.ok_or(XarError::InvalidTocXml)?;
                        if let Some(hl) = heap_len {
                            if off.checked_add(sz).ok_or(XarError::Overflow)? > hl {
                                return Err(XarError::HeapOutOfBounds);
                            }
                        }
                        toc_checksum = Some(XarTocChecksum { style: cksum_style.clone(), offset: off, size: sz });
                        in_toc_cksum = false;
                    }
                    _ => {}
                }
            } else if let Some(&fi) = file_indices.last() {
                match name {
                    "name" => {
                        if !is_safe_entry_name(&cur_text) { return Err(XarError::PathTraversal); }
                        let mut parts: Vec<&str> = Vec::new();
                        for &idx in &file_indices[..file_indices.len() - 1] {
                            if !files[idx].name.is_empty() { parts.push(files[idx].name.as_str()); }
                        }
                        parts.push(cur_text.as_str());
                        let full_path = parts.join("/");
                        files[fi].name = cur_text.clone();
                        files[fi].full_path = full_path;
                    }
                    "type" => files[fi].kind = XarFileKind::from_str_tag(&cur_text),
                    "data" => {
                        if let (Some(hl), Some(off), Some(len)) = (heap_len, files[fi].data_offset, files[fi].data_length) {
                            if off.checked_add(len).ok_or(XarError::Overflow)? > hl {
                                return Err(XarError::HeapOutOfBounds);
                            }
                        }
                        in_data = false;
                    }
                    "offset" if in_data => files[fi].data_offset = Some(parse_u64_decimal(&cur_text)?),
                    "length" if in_data => files[fi].data_length = Some(parse_u64_decimal(&cur_text)?),
                    "size" if in_data => files[fi].data_size = Some(parse_u64_decimal(&cur_text)?),
                    "extracted-checksum" if in_data => {
                        files[fi].extracted_checksum = Some((cur_cksum_attr.clone(), cur_text.clone()));
                    }
                    "archived-checksum" if in_data => {
                        files[fi].archived_checksum = Some((cur_cksum_attr.clone(), cur_text.clone()));
                    }
                    "file" => { file_indices.pop(); }
                    _ => {}
                }
            }
            cur_text.clear();
            let _ = stack.pop();
            continue;
        }

        cur_text.clear();
        let (name, attrs, self_closing) = parse_tag_header(inside);
        if name == "xar" {
            saw_xar = true;
        } else if name == "toc" {
            saw_toc = true;
        } else if name == "checksum" && stack.last().map(|s| s.as_str()) == Some("toc") {
            in_toc_cksum = true;
            cksum_style = String::from(extract_attr(attrs, "style").unwrap_or(""));
            cksum_off = None;
            cksum_sz = None;
        } else if name == "file" {
            let idx = files.len();
            files.push(XarFileEntry {
                name: String::new(), full_path: String::new(), kind: XarFileKind::File,
                data_offset: None, data_length: None, data_size: None, encoding: None,
                extracted_checksum: None, archived_checksum: None,
            });
            if !self_closing { file_indices.push(idx); }
        } else if name == "data" && !file_indices.is_empty() {
            in_data = true;
        } else if name == "encoding" && in_data {
            let style = extract_attr(attrs, "style").unwrap_or("");
            if let Some(&fi) = file_indices.last() { files[fi].encoding = Some(XarEncoding::from_style(style)); }
        } else if (name == "extracted-checksum" || name == "archived-checksum") && in_data {
            cur_cksum_attr = String::from(extract_attr(attrs, "style").unwrap_or(""));
        }
        if !self_closing { stack.push(String::from(name)); }
    }
    if !saw_xar || !saw_toc { return Err(XarError::InvalidTocXml); }
    Ok(XarToc { checksum: toc_checksum, files })
}

/// Returns the bounded raw heap slice for an entry's `(data_offset, data_length)`.
pub fn resolve_heap_slice<'a>(
    archive: &'a [u8],
    header: &XarHeaderWire,
    data_offset: u64,
    data_length: u64,
) -> Result<&'a [u8], XarError> {
    let heap_off = header.heap_offset()?;
    let start = heap_off.checked_add(data_offset).ok_or(XarError::Overflow)?;
    let end = start.checked_add(data_length).ok_or(XarError::Overflow)?;
    if end > archive.len() as u64 { return Err(XarError::HeapOutOfBounds); }
    Ok(&archive[start as usize..end as usize])
}
