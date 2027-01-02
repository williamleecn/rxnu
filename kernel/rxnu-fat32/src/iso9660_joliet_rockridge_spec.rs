#![forbid(unsafe_code)]

//! Microsoft Joliet Supplementary Volume Descriptor (`type = 2`, UCS-2BE) and
//! IEEE P1281 SUSP 1.12 / P1282 Rock Ridge (`RRIP`) System Use Area TLV parser/builder.

use alloc::string::String;
use alloc::vec::Vec;

use crate::iso9660_eltorito_spec::{
    encode_both_endian_u16, encode_both_endian_u32, parse_both_endian_u16, parse_both_endian_u32,
    ISO9660_BLOCK_SIZE, ISO9660_STANDARD_ID,
};

/// Supplementary Volume Descriptor type byte (`2`).
pub const ISO9660_VD_TYPE_SUPPLEMENTARY: u8 = 2;
/// Joliet UCS-2BE escape sequences (`escape_sequences[0..3]`).
pub const JOLIET_ESC_L1: [u8; 3] = [0x25, 0x2F, 0x40];
pub const JOLIET_ESC_L2: [u8; 3] = [0x25, 0x2F, 0x43];
pub const JOLIET_ESC_L3: [u8; 3] = [0x25, 0x2F, 0x45];

/// Defensive cap on `CE` continuation hops to prevent cyclic media loops.
pub const SUSP_MAX_CE_HOPS: usize = 8;

/// Rock Ridge `NM` entry flags.
pub const RR_NM_CONTINUE: u8 = 1 << 0;
pub const RR_NM_CURRENT: u8 = 1 << 1;
pub const RR_NM_PARENT: u8 = 1 << 2;

/// Rock Ridge `SL` entry and component flags.
pub const RR_SL_CONTINUE: u8 = 1 << 0;
pub const RR_SL_COMP_CONTINUE: u8 = 1 << 0;
pub const RR_SL_COMP_CURRENT: u8 = 1 << 1;
pub const RR_SL_COMP_PARENT: u8 = 1 << 2;
pub const RR_SL_COMP_ROOT: u8 = 1 << 3;

/// Joliet UCS-2BE level identified from SVD bytes `88..91`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JolietLevel {
    Level1,
    Level2,
    Level3,
}

impl JolietLevel {
    #[inline]
    pub const fn escape_seq(self) -> [u8; 3] {
        match self {
            Self::Level1 => JOLIET_ESC_L1,
            Self::Level2 => JOLIET_ESC_L2,
            Self::Level3 => JOLIET_ESC_L3,
        }
    }
}

/// Decodes a UTF-16BE Joliet filename or volume identifier, stripping trailing `;1` version suffixes.
pub fn decode_joliet_name(raw_be: &[u8]) -> Option<String> {
    if raw_be.len() % 2 != 0 {
        return None;
    }
    let iter = raw_be
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]));
    let mut s = String::new();
    for decoded in char::decode_utf16(iter) {
        let ch = decoded.ok()?;
        if ch == '\0' {
            break;
        }
        s.push(ch);
    }
    let trimmed = s.trim_end_matches(' ');
    if let Some((base, ver)) = trimmed.rsplit_once(';') {
        if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) {
            return Some(String::from(base));
        }
    }
    Some(String::from(trimmed))
}

/// Parsed Joliet Supplementary Volume Descriptor (`type = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JolietSvd {
    pub level: JolietLevel,
    pub volume_id: String,
    pub volume_space_size: u32,
    pub logical_block_size: u16,
}

/// Parses a 2048-byte Joliet Supplementary Volume Descriptor.
pub fn parse_joliet_svd_2048(block: &[u8]) -> Option<JolietSvd> {
    if block.len() < ISO9660_BLOCK_SIZE
        || block[0] != ISO9660_VD_TYPE_SUPPLEMENTARY
        || &block[1..6] != ISO9660_STANDARD_ID
        || block[6] != 1
    {
        return None;
    }
    let level = match [block[88], block[89], block[90]] {
        JOLIET_ESC_L1 => JolietLevel::Level1,
        JOLIET_ESC_L2 => JolietLevel::Level2,
        JOLIET_ESC_L3 => JolietLevel::Level3,
        _ => return None,
    };
    Some(JolietSvd {
        level,
        volume_id: decode_joliet_name(&block[40..72])?,
        volume_space_size: parse_both_endian_u32(&block[80..88])?,
        logical_block_size: parse_both_endian_u16(&block[128..132])?,
    })
}

/// Encodes a 2048-byte Joliet Supplementary Volume Descriptor.
pub fn encode_joliet_svd_2048(svd: &JolietSvd) -> [u8; ISO9660_BLOCK_SIZE] {
    let mut out = [0u8; ISO9660_BLOCK_SIZE];
    out[0] = ISO9660_VD_TYPE_SUPPLEMENTARY;
    out[1..6].copy_from_slice(ISO9660_STANDARD_ID);
    out[6] = 1;
    // Pad volume_id with UTF-16BE spaces (0x0020).
    for i in 0..16 {
        out[40 + i * 2..42 + i * 2].copy_from_slice(&0x0020u16.to_be_bytes());
    }
    for (i, u) in svd.volume_id.encode_utf16().take(16).enumerate() {
        out[40 + i * 2..42 + i * 2].copy_from_slice(&u.to_be_bytes());
    }
    out[80..88].copy_from_slice(&encode_both_endian_u32(svd.volume_space_size));
    out[88..91].copy_from_slice(&svd.level.escape_seq());
    out[128..132].copy_from_slice(&encode_both_endian_u16(svd.logical_block_size));
    out
}

/// Component record inside a Rock Ridge `SL` symbolic link entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlComponent {
    pub flags: u8,
    pub content: Vec<u8>,
}

/// Decoded IEEE P1281 SUSP 1.12 / P1282 Rock Ridge (`RRIP`) TLV entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RockRidgeEntry {
    Sp { check_bytes: [u8; 2], len_skp: u8 },
    Ce { block: u32, offset: u32, len: u32 },
    Px { mode: u32, nlink: u32, uid: u32, gid: u32, ino: u32 },
    Nm { flags: u8, content: Vec<u8> },
    Sl { flags: u8, components: Vec<SlComponent> },
    Tf { flags: u8, data: Vec<u8> },
    Cl { child_dir_lba: u32 },
    Pl { parent_dir_lba: u32 },
    Re,
    Unknown { sig: [u8; 2], version: u8, data: Vec<u8> },
}

fn parse_sl_components(data: &[u8]) -> Vec<SlComponent> {
    let mut comps = Vec::new();
    let mut off = 0usize;
    while off + 2 <= data.len() {
        let flags = data[off];
        let clen = data[off + 1] as usize;
        if off + 2 + clen > data.len() {
            break;
        }
        comps.push(SlComponent {
            flags,
            content: data[off + 2..off + 2 + clen].to_vec(),
        });
        off += 2 + clen;
    }
    comps
}

/// Parses sequential SUSP / Rock Ridge TLV entries from a System Use Area slice.
pub fn parse_susp_entries(sua: &[u8]) -> Vec<RockRidgeEntry> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= sua.len() {
        let sig = [sua[off], sua[off + 1]];
        let len = sua[off + 2] as usize;
        let version = sua[off + 3];
        if len < 4 || off + len > sua.len() {
            break;
        }
        let body = &sua[off + 4..off + len];
        let entry = match &sig {
            b"SP" if body.len() >= 3 => RockRidgeEntry::Sp {
                check_bytes: [body[0], body[1]],
                len_skp: body[2],
            },
            b"CE" if body.len() >= 24 => {
                if let (Some(block), Some(offset), Some(ce_len)) = (
                    parse_both_endian_u32(&body[0..8]),
                    parse_both_endian_u32(&body[8..16]),
                    parse_both_endian_u32(&body[16..24]),
                ) {
                    RockRidgeEntry::Ce {
                        block,
                        offset,
                        len: ce_len,
                    }
                } else {
                    RockRidgeEntry::Unknown { sig, version, data: body.to_vec() }
                }
            }
            b"PX" if body.len() >= 32 => {
                let ino = if body.len() >= 40 {
                    parse_both_endian_u32(&body[32..40]).unwrap_or(0)
                } else {
                    0
                };
                if let (Some(mode), Some(nlink), Some(uid), Some(gid)) = (
                    parse_both_endian_u32(&body[0..8]),
                    parse_both_endian_u32(&body[8..16]),
                    parse_both_endian_u32(&body[16..24]),
                    parse_both_endian_u32(&body[24..32]),
                ) {
                    RockRidgeEntry::Px { mode, nlink, uid, gid, ino }
                } else {
                    RockRidgeEntry::Unknown { sig, version, data: body.to_vec() }
                }
            }
            b"NM" if !body.is_empty() => RockRidgeEntry::Nm {
                flags: body[0],
                content: body[1..].to_vec(),
            },
            b"SL" if !body.is_empty() => RockRidgeEntry::Sl {
                flags: body[0],
                components: parse_sl_components(&body[1..]),
            },
            b"TF" if !body.is_empty() => RockRidgeEntry::Tf {
                flags: body[0],
                data: body[1..].to_vec(),
            },
            b"CL" if body.len() >= 8 => {
                if let Some(child_dir_lba) = parse_both_endian_u32(&body[0..8]) {
                    RockRidgeEntry::Cl { child_dir_lba }
                } else {
                    RockRidgeEntry::Unknown { sig, version, data: body.to_vec() }
                }
            }
            b"PL" if body.len() >= 8 => {
                if let Some(parent_dir_lba) = parse_both_endian_u32(&body[0..8]) {
                    RockRidgeEntry::Pl { parent_dir_lba }
                } else {
                    RockRidgeEntry::Unknown { sig, version, data: body.to_vec() }
                }
            }
            b"RE" => RockRidgeEntry::Re,
            _ => RockRidgeEntry::Unknown { sig, version, data: body.to_vec() },
        };
        out.push(entry);
        off += len;
    }
    out
}

/// Parses SUSP entries following up to [`SUSP_MAX_CE_HOPS`] `CE` continuation areas.
pub fn parse_susp_with_ce<F>(initial_sua: &[u8], mut read_ce: F) -> Vec<RockRidgeEntry>
where
    F: FnMut(u32, u32, u32) -> Option<Vec<u8>>,
{
    let mut all = Vec::new();
    let mut pending = parse_susp_entries(initial_sua);
    let mut hops = 0usize;
    loop {
        let mut next_ce = None;
        for e in pending.drain(..) {
            if let RockRidgeEntry::Ce { block, offset, len } = e {
                next_ce = Some((block, offset, len));
            }
            all.push(e);
        }
        let Some((block, offset, len)) = next_ce else {
            break;
        };
        if hops >= SUSP_MAX_CE_HOPS {
            break;
        }
        hops += 1;
        let Some(buf) = read_ce(block, offset, len) else {
            break;
        };
        pending = parse_susp_entries(&buf);
    }
    all
}

/// Reassembles a POSIX filename from one or more Rock Ridge `NM` entries.
pub fn reassemble_nm_name(entries: &[RockRidgeEntry]) -> Option<String> {
    let mut raw = Vec::new();
    let mut found = false;
    for e in entries {
        if let RockRidgeEntry::Nm { flags, content } = e {
            found = true;
            if (*flags & RR_NM_CURRENT) != 0 {
                return Some(String::from("."));
            }
            if (*flags & RR_NM_PARENT) != 0 {
                return Some(String::from(".."));
            }
            raw.extend_from_slice(content);
            if (*flags & RR_NM_CONTINUE) == 0 {
                break;
            }
        }
    }
    found.then(|| String::from_utf8(raw).ok()).flatten()
}

/// Reassembles a POSIX symbolic link target from one or more Rock Ridge `SL` entries.
pub fn reassemble_sl_target(entries: &[RockRidgeEntry]) -> Option<String> {
    let mut out = String::new();
    let mut cur_part = Vec::new();
    let mut first = true;
    let mut found = false;

    for e in entries {
        if let RockRidgeEntry::Sl { flags, components } = e {
            found = true;
            for c in components {
                if (c.flags & RR_SL_COMP_ROOT) != 0 {
                    out.clear();
                    out.push('/');
                    first = true;
                    continue;
                }
                if (c.flags & RR_SL_COMP_CURRENT) != 0 {
                    if !first && !out.ends_with('/') {
                        out.push('/');
                    }
                    out.push('.');
                    first = false;
                    continue;
                }
                if (c.flags & RR_SL_COMP_PARENT) != 0 {
                    if !first && !out.ends_with('/') {
                        out.push('/');
                    }
                    out.push_str("..");
                    first = false;
                    continue;
                }
                cur_part.extend_from_slice(&c.content);
                if (c.flags & RR_SL_COMP_CONTINUE) == 0 {
                    if !first && !out.ends_with('/') {
                        out.push('/');
                    }
                    let piece = core::str::from_utf8(&cur_part).ok()?;
                    out.push_str(piece);
                    cur_part.clear();
                    first = false;
                }
            }
            if (*flags & RR_SL_CONTINUE) == 0 {
                break;
            }
        }
    }
    found.then_some(out)
}

/// Encodes a Rock Ridge `PX` entry (44 bytes including `st_ino`).
pub fn encode_susp_px(mode: u32, nlink: u32, uid: u32, gid: u32, ino: u32) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[0..2].copy_from_slice(b"PX");
    out[2] = 44;
    out[3] = 1;
    out[4..12].copy_from_slice(&encode_both_endian_u32(mode));
    out[12..20].copy_from_slice(&encode_both_endian_u32(nlink));
    out[20..28].copy_from_slice(&encode_both_endian_u32(uid));
    out[28..36].copy_from_slice(&encode_both_endian_u32(gid));
    out[36..44].copy_from_slice(&encode_both_endian_u32(ino));
    out
}

/// Encodes a Rock Ridge `NM` entry.
pub fn encode_susp_nm(flags: u8, name: &[u8]) -> Vec<u8> {
    let len = (5 + name.len()).min(u8::MAX as usize);
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(b"NM");
    out.push(len as u8);
    out.push(1);
    out.push(flags);
    out.extend_from_slice(&name[..len - 5]);
    out
}
