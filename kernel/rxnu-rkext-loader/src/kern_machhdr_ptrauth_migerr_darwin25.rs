#![forbid(unsafe_code)]

//! Darwin 25 `libkern/libkern/{kernel_mach_header,ptrauth_utils,tree}.h` and
//! `osfmk/mach/{mig_errors,mig_voucher_support}.h` (XNU `xnu-12377.121.6`).

use alloc::vec::Vec;
use core::cmp::Ordering;

// ===========================================================================
// 1. `libkern/libkern/kernel_mach_header.h`
// ===========================================================================

pub const MH_MAGIC_KERNEL: u32 = 0xfeed_facf;
pub const LC_SEGMENT_KERNEL: u32 = 0x19;
pub const MH_DYLIB_IN_CACHE: u32 = 0x8000_0000;
pub const SECT_MODINITFUNC: &str = "__mod_init_func";
pub const SECT_MODTERMFUNC: &str = "__mod_term_func";
pub const KERNEL_SEG_TEXT: &str = "__TEXT";
pub const KERNEL_SEG_DATA_CONST: &str = "__DATA_CONST";
pub const KERNEL_SEG_KLD: &str = "__KLD";
pub const KERNEL_SEG_HIB: &str = "__HIB";
pub const KERNEL_MACH_HEADER_64_SIZE: usize = 32;
pub const KERNEL_SEGMENT_CMD_64_SIZE: usize = 72;
pub const KERNEL_SECTION_64_SIZE: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelMachOError {
    BufferTooShort,
    BadMagic(u32),
    InvalidCommandSize,
    CommandOverflow,
    SegmentBoundsOverflow,
    SectionOutOfSegment,
    SectionFileOutOfBounds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelMachHeader64 {
    pub magic: u32, pub cputype: u32, pub cpusubtype: u32, pub filetype: u32,
    pub ncmds: u32, pub sizeofcmds: u32, pub flags: u32, pub reserved: u32,
}

impl KernelMachHeader64 {
    #[inline]
    pub const fn is_in_fileset(&self) -> bool { (self.flags & MH_DYLIB_IN_CACHE) != 0 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelSegmentCommand64 {
    pub cmd: u32, pub cmdsize: u32, pub segname: [u8; 16],
    pub vmaddr: u64, pub vmsize: u64, pub fileoff: u64, pub filesize: u64,
    pub maxprot: u32, pub initprot: u32, pub nsects: u32, pub flags: u32,
    pub cmd_offset: usize,
}

impl KernelSegmentCommand64 {
    pub fn seg_name_str(&self) -> &str { fixed_cstr(&self.segname) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelSection64 {
    pub sectname: [u8; 16], pub segname: [u8; 16],
    pub addr: u64, pub size: u64, pub offset: u32, pub align: u32,
    pub reloff: u32, pub nreloc: u32, pub flags: u32,
}

impl KernelSection64 {
    pub fn sect_name_str(&self) -> &str { fixed_cstr(&self.sectname) }
    pub fn seg_name_str(&self) -> &str { fixed_cstr(&self.segname) }
}

#[inline]
fn fixed_cstr(raw: &[u8; 16]) -> &str {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..end]).unwrap_or("")
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Result<u32, KernelMachOError> {
    let end = off.checked_add(4).ok_or(KernelMachOError::CommandOverflow)?;
    let s = b.get(off..end).ok_or(KernelMachOError::BufferTooShort)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Result<u64, KernelMachOError> {
    let end = off.checked_add(8).ok_or(KernelMachOError::CommandOverflow)?;
    let s = b.get(off..end).ok_or(KernelMachOError::BufferTooShort)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

#[inline]
fn read_name16(b: &[u8], off: usize) -> Result<[u8; 16], KernelMachOError> {
    let end = off.checked_add(16).ok_or(KernelMachOError::CommandOverflow)?;
    let s = b.get(off..end).ok_or(KernelMachOError::BufferTooShort)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(s);
    Ok(out)
}

/// Safe bounds-checked view of a Darwin 25 LP64 kernel Mach-O image.
pub struct KernelMachOView<'a> {
    bytes: &'a [u8],
    header: KernelMachHeader64,
    segments: Vec<KernelSegmentCommand64>,
    sections: Vec<KernelSection64>,
}

impl<'a> KernelMachOView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, KernelMachOError> {
        if bytes.len() < KERNEL_MACH_HEADER_64_SIZE {
            return Err(KernelMachOError::BufferTooShort);
        }
        let magic = read_u32_le(bytes, 0)?;
        if magic != MH_MAGIC_KERNEL { return Err(KernelMachOError::BadMagic(magic)); }
        let header = KernelMachHeader64 {
            magic, cputype: read_u32_le(bytes, 4)?, cpusubtype: read_u32_le(bytes, 8)?,
            filetype: read_u32_le(bytes, 12)?, ncmds: read_u32_le(bytes, 16)?,
            sizeofcmds: read_u32_le(bytes, 20)?, flags: read_u32_le(bytes, 24)?,
            reserved: read_u32_le(bytes, 28)?,
        };
        let cmds_end = KERNEL_MACH_HEADER_64_SIZE
            .checked_add(header.sizeofcmds as usize).ok_or(KernelMachOError::CommandOverflow)?;
        if cmds_end > bytes.len() { return Err(KernelMachOError::BufferTooShort); }

        let (mut cursor, mut segments, mut sections) = (KERNEL_MACH_HEADER_64_SIZE, Vec::new(), Vec::new());
        for _ in 0..header.ncmds {
            if cursor.checked_add(8).ok_or(KernelMachOError::CommandOverflow)? > cmds_end {
                return Err(KernelMachOError::CommandOverflow);
            }
            let cmd = read_u32_le(bytes, cursor)?;
            let cmdsize = read_u32_le(bytes, cursor + 4)? as usize;
            let next = cursor.checked_add(cmdsize).ok_or(KernelMachOError::CommandOverflow)?;
            if cmdsize < 8 || next > cmds_end { return Err(KernelMachOError::InvalidCommandSize); }
            if cmd == LC_SEGMENT_KERNEL {
                if cmdsize < KERNEL_SEGMENT_CMD_64_SIZE {
                    return Err(KernelMachOError::InvalidCommandSize);
                }
                let seg = KernelSegmentCommand64 {
                    cmd, cmdsize: cmdsize as u32, segname: read_name16(bytes, cursor + 8)?,
                    vmaddr: read_u64_le(bytes, cursor + 24)?, vmsize: read_u64_le(bytes, cursor + 32)?,
                    fileoff: read_u64_le(bytes, cursor + 40)?, filesize: read_u64_le(bytes, cursor + 48)?,
                    maxprot: read_u32_le(bytes, cursor + 56)?, initprot: read_u32_le(bytes, cursor + 60)?,
                    nsects: read_u32_le(bytes, cursor + 64)?, flags: read_u32_le(bytes, cursor + 68)?,
                    cmd_offset: cursor,
                };
                let needed = (seg.nsects as usize).checked_mul(KERNEL_SECTION_64_SIZE)
                    .and_then(|n| n.checked_add(KERNEL_SEGMENT_CMD_64_SIZE))
                    .ok_or(KernelMachOError::CommandOverflow)?;
                if needed > cmdsize { return Err(KernelMachOError::InvalidCommandSize); }
                let seg_end_vm = seg.vmaddr.checked_add(seg.vmsize)
                    .ok_or(KernelMachOError::SegmentBoundsOverflow)?;
                let seg_end_file = seg.fileoff.checked_add(seg.filesize)
                    .ok_or(KernelMachOError::SegmentBoundsOverflow)?;
                if seg_end_file > bytes.len() as u64 {
                    return Err(KernelMachOError::SegmentBoundsOverflow);
                }
                for s_idx in 0..seg.nsects as usize {
                    let soff = cursor + KERNEL_SEGMENT_CMD_64_SIZE + s_idx * KERNEL_SECTION_64_SIZE;
                    let sect = KernelSection64 {
                        sectname: read_name16(bytes, soff)?, segname: read_name16(bytes, soff + 16)?,
                        addr: read_u64_le(bytes, soff + 32)?, size: read_u64_le(bytes, soff + 40)?,
                        offset: read_u32_le(bytes, soff + 48)?, align: read_u32_le(bytes, soff + 52)?,
                        reloff: read_u32_le(bytes, soff + 56)?, nreloc: read_u32_le(bytes, soff + 60)?,
                        flags: read_u32_le(bytes, soff + 64)?,
                    };
                    let sect_end_vm = sect.addr.checked_add(sect.size)
                        .ok_or(KernelMachOError::SectionOutOfSegment)?;
                    if sect.addr < seg.vmaddr || sect_end_vm > seg_end_vm {
                        return Err(KernelMachOError::SectionOutOfSegment);
                    }
                    if sect.offset != 0 {
                        let f_end = (sect.offset as u64).checked_add(sect.size)
                            .ok_or(KernelMachOError::SectionFileOutOfBounds)?;
                        if f_end > bytes.len() as u64 {
                            return Err(KernelMachOError::SectionFileOutOfBounds);
                        }
                    }
                    sections.push(sect);
                }
                segments.push(seg);
            }
            cursor = next;
        }
        Ok(Self { bytes, header, segments, sections })
    }

    pub const fn header(&self) -> KernelMachHeader64 { self.header }
    pub fn raw_len(&self) -> usize { self.bytes.len() }
    pub fn firstsegfromheader(&self) -> Option<KernelSegmentCommand64> { self.segments.first().copied() }
    pub fn getsegbynamefromheader(&self, seg_name: &str) -> Option<KernelSegmentCommand64> {
        self.segments.iter().copied().find(|s| s.seg_name_str() == seg_name)
    }
    pub fn getsectbynamefromheader(&self, seg_name: &str, sect_name: &str) -> Option<KernelSection64> {
        self.sections.iter().copied().find(|s| s.seg_name_str() == seg_name && s.sect_name_str() == sect_name)
    }
    pub fn getsectoffsetfromheader(&self, seg_name: &str, sect_name: &str) -> Option<u32> {
        self.getsectbynamefromheader(seg_name, sect_name).map(|s| s.offset)
    }
    pub fn getlastaddr(&self) -> u64 {
        self.segments.iter().map(|s| s.vmaddr.saturating_add(s.vmsize)).max().unwrap_or(0)
    }
    pub fn kernel_text_contains(&self, addr: u64) -> bool {
        self.getsegbynamefromheader(KERNEL_SEG_TEXT)
            .map(|seg| addr >= seg.vmaddr && addr < seg.vmaddr.saturating_add(seg.vmsize))
            .unwrap_or(false)
    }
}

// ===========================================================================
// 2. `libkern/libkern/ptrauth_utils.h`
// ===========================================================================

pub const PTRAUTH_ADDR_DIVERSIFY: u32 = 0x0001;
pub const PTRAUTH_NON_NULL: u32 = 0x0002;
pub const ARM64_VA_LOW_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
pub const ARM64_KERNEL_UPPER_BITS: u64 = 0xFFFF_0000_0000_0000;
pub const PTRAUTH_AUTH_FAIL_ERR_MASK: u64 = 0x6000_0000_0000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtrauthError { NullPointer, SignatureMismatch, AuthFailureSentinel }

#[inline]
pub const fn strip_pac_canonical(ptr: u64, is_kernel_va: bool) -> u64 {
    let low = ptr & ARM64_VA_LOW_MASK;
    if is_kernel_va { low | ARM64_KERNEL_UPPER_BITS } else { low }
}

#[inline]
pub const fn is_pac_auth_failure_sentinel(ptr: u64, is_kernel_va: bool) -> bool {
    let upper = ptr & ARM64_KERNEL_UPPER_BITS;
    if is_kernel_va {
        let cleared = upper ^ ARM64_KERNEL_UPPER_BITS;
        (cleared & PTRAUTH_AUTH_FAIL_ERR_MASK) != 0 && cleared != 0
    } else {
        (upper & PTRAUTH_AUTH_FAIL_ERR_MASK) != 0
    }
}

pub fn ptrauth_string_discriminator(label: &str) -> u16 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in label.as_bytes() { h ^= b as u64; h = h.wrapping_mul(0x0000_0100_0000_01b3); }
    ((h >> 32) ^ h) as u16
}

#[inline]
pub const fn ptrauth_blend_diversifier(storage_addr: u64, disc16: u16) -> u64 {
    ((disc16 as u64) << 48) | (storage_addr & ARM64_VA_LOW_MASK)
}

/// Models `ptrauth_utils_sign_blob_generic` (lower 32 bits are always zero per XNU).
pub fn ptrauth_utils_sign_blob_generic(
    blob: &[u8], storage_addr: u64, salt: u64, flags: u32,
) -> Result<u64, PtrauthError> {
    if (flags & PTRAUTH_NON_NULL) != 0 && storage_addr == 0 {
        return Err(PtrauthError::NullPointer);
    }
    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15 ^ salt;
    if (flags & PTRAUTH_ADDR_DIVERSIFY) != 0 {
        acc = acc.rotate_left(13) ^ strip_pac_canonical(storage_addr, true);
    }
    for &b in blob { acc ^= b as u64; acc = acc.wrapping_mul(0xbf58_476d_1ce4_e5b9); acc ^= acc >> 27; }
    acc = acc.wrapping_mul(0x94d0_49bb_1331_11eb);
    acc ^= acc >> 31;
    Ok(acc & 0xFFFF_FFFF_0000_0000)
}

pub fn ptrauth_utils_auth_blob_generic(
    blob: &[u8], storage_addr: u64, salt: u64, flags: u32, signature: u64,
) -> Result<(), PtrauthError> {
    if ptrauth_utils_sign_blob_generic(blob, storage_addr, salt, flags)? == signature {
        Ok(())
    } else {
        Err(PtrauthError::SignatureMismatch)
    }
}

// ===========================================================================
// 3. `libkern/libkern/tree.h` (BSD Red-Black Tree Arena + Invariant Auditor)
// ===========================================================================

pub const RB_BLACK: u8 = 0;
pub const RB_RED: u8 = 1;
pub const RB_NONE: usize = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbAuditError {
    InvalidIndex(usize),
    CycleDetected(usize),
    RootNotBlack,
    RedRedViolation { parent: usize, child: usize },
    BlackHeightMismatch { left_bh: usize, right_bh: usize },
    BstOrderViolation(usize),
    ParentBacklinkMismatch { parent: usize, child: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RbNode<K: Ord + Copy> {
    pub key: K, pub value: u64,
    pub left: usize, pub right: usize, pub parent: usize, pub color: u8,
}

pub struct RbTreeArena<K: Ord + Copy> { root: usize, nodes: Vec<RbNode<K>> }

impl<K: Ord + Copy> Default for RbTreeArena<K> { fn default() -> Self { Self::new() } }

impl<K: Ord + Copy> RbTreeArena<K> {
    pub const fn new() -> Self { Self { root: RB_NONE, nodes: Vec::new() } }
    pub fn len(&self) -> usize { self.nodes.len() }
    pub fn is_empty(&self) -> bool { self.root == RB_NONE }
    pub fn root(&self) -> usize { self.root }

    pub fn set_node_color(&mut self, idx: usize, color: u8) -> Result<(), RbAuditError> {
        self.nodes.get_mut(idx).ok_or(RbAuditError::InvalidIndex(idx))?.color = color;
        Ok(())
    }

    pub fn find(&self, key: K) -> Option<u64> {
        let mut cur = self.root;
        while cur != RB_NONE {
            let n = &self.nodes[cur];
            match key.cmp(&n.key) {
                Ordering::Less => cur = n.left,
                Ordering::Greater => cur = n.right,
                Ordering::Equal => return Some(n.value),
            }
        }
        None
    }

    pub fn insert(&mut self, key: K, value: u64) -> Option<u64> {
        let (mut tmp, mut parent, mut last_ord) = (self.root, RB_NONE, Ordering::Equal);
        while tmp != RB_NONE {
            parent = tmp;
            last_ord = key.cmp(&self.nodes[parent].key);
            match last_ord {
                Ordering::Less => tmp = self.nodes[tmp].left,
                Ordering::Greater => tmp = self.nodes[tmp].right,
                Ordering::Equal => return Some(self.nodes[tmp].value),
            }
        }
        let elm = self.nodes.len();
        self.nodes.push(RbNode { key, value, left: RB_NONE, right: RB_NONE, parent, color: RB_RED });
        if parent != RB_NONE {
            if last_ord == Ordering::Less { self.nodes[parent].left = elm; }
            else { self.nodes[parent].right = elm; }
        } else { self.root = elm; }
        self.insert_color(elm);
        None
    }

    fn rotate(&mut self, elm: usize, left_dir: bool) {
        let tmp = if left_dir { self.nodes[elm].right } else { self.nodes[elm].left };
        let moved = if left_dir { self.nodes[tmp].left } else { self.nodes[tmp].right };
        if left_dir { self.nodes[elm].right = moved; } else { self.nodes[elm].left = moved; }
        if moved != RB_NONE { self.nodes[moved].parent = elm; }
        let p = self.nodes[elm].parent;
        self.nodes[tmp].parent = p;
        if p != RB_NONE {
            if self.nodes[p].left == elm { self.nodes[p].left = tmp; } else { self.nodes[p].right = tmp; }
        } else { self.root = tmp; }
        if left_dir { self.nodes[tmp].left = elm; } else { self.nodes[tmp].right = elm; }
        self.nodes[elm].parent = tmp;
    }

    fn insert_color(&mut self, mut elm: usize) {
        while self.nodes[elm].parent != RB_NONE && self.nodes[self.nodes[elm].parent].color == RB_RED {
            let mut p = self.nodes[elm].parent;
            let gp = self.nodes[p].parent;
            if gp == RB_NONE { break; }
            let p_is_left = p == self.nodes[gp].left;
            let uncle = if p_is_left { self.nodes[gp].right } else { self.nodes[gp].left };
            if uncle != RB_NONE && self.nodes[uncle].color == RB_RED {
                self.nodes[uncle].color = RB_BLACK;
                self.nodes[p].color = RB_BLACK;
                self.nodes[gp].color = RB_RED;
                elm = gp;
                continue;
            }
            let inner = if p_is_left { self.nodes[p].right == elm } else { self.nodes[p].left == elm };
            if inner { self.rotate(p, p_is_left); core::mem::swap(&mut p, &mut elm); }
            self.nodes[p].color = RB_BLACK;
            self.nodes[gp].color = RB_RED;
            self.rotate(gp, !p_is_left);
        }
        if self.root != RB_NONE { self.nodes[self.root].color = RB_BLACK; }
    }

    /// Audits root-black, BST order, parent backlinks, no red-red, and equal black-height.
    pub fn audit_invariants(&self) -> Result<usize, RbAuditError> {
        if self.root == RB_NONE { return Ok(1); }
        let rn = self.nodes.get(self.root).ok_or(RbAuditError::InvalidIndex(self.root))?;
        if rn.color != RB_BLACK { return Err(RbAuditError::RootNotBlack); }
        if rn.parent != RB_NONE {
            return Err(RbAuditError::ParentBacklinkMismatch { parent: rn.parent, child: self.root });
        }
        let mut visited = alloc::vec![false; self.nodes.len()];
        self.audit_subtree(self.root, None, None, &mut visited)
    }

    fn audit_subtree(
        &self, idx: usize, min_k: Option<K>, max_k: Option<K>, visited: &mut [bool],
    ) -> Result<usize, RbAuditError> {
        if idx == RB_NONE { return Ok(1); }
        if idx >= self.nodes.len() { return Err(RbAuditError::InvalidIndex(idx)); }
        if visited[idx] { return Err(RbAuditError::CycleDetected(idx)); }
        visited[idx] = true;
        let node = &self.nodes[idx];
        if min_k.map_or(false, |m| node.key <= m) || max_k.map_or(false, |m| node.key >= m) {
            return Err(RbAuditError::BstOrderViolation(idx));
        }
        for child in [node.left, node.right] {
            if child != RB_NONE {
                let c = self.nodes.get(child).ok_or(RbAuditError::InvalidIndex(child))?;
                if c.parent != idx { return Err(RbAuditError::ParentBacklinkMismatch { parent: idx, child }); }
                if node.color == RB_RED && c.color == RB_RED {
                    return Err(RbAuditError::RedRedViolation { parent: idx, child });
                }
            }
        }
        let left_bh = self.audit_subtree(node.left, min_k, Some(node.key), visited)?;
        let right_bh = self.audit_subtree(node.right, Some(node.key), max_k, visited)?;
        if left_bh != right_bh { return Err(RbAuditError::BlackHeightMismatch { left_bh, right_bh }); }
        Ok(left_bh + usize::from(node.color == RB_BLACK))
    }
}

// ===========================================================================
// 4. `osfmk/mach/mig_errors.h` & `osfmk/mach/mig_voucher_support.h`
// ===========================================================================

pub const MIG_TYPE_ERROR: i32 = -300;
pub const MIG_REPLY_MISMATCH: i32 = -301;
pub const MIG_REMOTE_ERROR: i32 = -302;
pub const MIG_BAD_ID: i32 = -303;
pub const MIG_BAD_ARGUMENTS: i32 = -304;
pub const MIG_NO_REPLY: i32 = -305;
pub const MIG_EXCEPTION: i32 = -306;
pub const MIG_ARRAY_TOO_LARGE: i32 = -307;
pub const MIG_SERVER_DIED: i32 = -308;
pub const MIG_TRAILER_ERROR: i32 = -309;
pub const MIG_REPLY_ERROR_WIRE_SIZE: usize = 36;
pub const MIG_VOUCHER_SUPPORT_ENABLED: bool = true;
pub const NDR_INT_LITTLE_ENDIAN: u8 = 1;
pub const NDR_INT_BIG_ENDIAN: u8 = 0;
pub const MACH_MSG_BITS_VOUCHER_MASK: u32 = 0x001F_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigErrorCode {
    TypeError, ReplyMismatch, RemoteError, BadId, BadArguments,
    NoReply, Exception, ArrayTooLarge, ServerDied, TrailerError,
}

impl MigErrorCode {
    pub const fn from_raw(code: i32) -> Option<Self> {
        match code {
            MIG_TYPE_ERROR => Some(Self::TypeError), MIG_REPLY_MISMATCH => Some(Self::ReplyMismatch),
            MIG_REMOTE_ERROR => Some(Self::RemoteError), MIG_BAD_ID => Some(Self::BadId),
            MIG_BAD_ARGUMENTS => Some(Self::BadArguments), MIG_NO_REPLY => Some(Self::NoReply),
            MIG_EXCEPTION => Some(Self::Exception), MIG_ARRAY_TOO_LARGE => Some(Self::ArrayTooLarge),
            MIG_SERVER_DIED => Some(Self::ServerDied), MIG_TRAILER_ERROR => Some(Self::TrailerError),
            _ => None,
        }
    }
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::TypeError => MIG_TYPE_ERROR, Self::ReplyMismatch => MIG_REPLY_MISMATCH,
            Self::RemoteError => MIG_REMOTE_ERROR, Self::BadId => MIG_BAD_ID,
            Self::BadArguments => MIG_BAD_ARGUMENTS, Self::NoReply => MIG_NO_REPLY,
            Self::Exception => MIG_EXCEPTION, Self::ArrayTooLarge => MIG_ARRAY_TOO_LARGE,
            Self::ServerDied => MIG_SERVER_DIED, Self::TrailerError => MIG_TRAILER_ERROR,
        }
    }
}

/// LP64 36-byte wire representation of `mig_reply_error_t` (`osfmk/mach/mig_errors.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigReplyError {
    pub msgh_bits: u32, pub msgh_size: u32, pub msgh_remote_port: u32,
    pub msgh_local_port: u32, pub msgh_voucher_port: u32, pub msgh_id: i32,
    pub ndr: [u8; 8], pub ret_code: i32,
}

impl MigReplyError {
    pub fn encode_le(&self) -> [u8; MIG_REPLY_ERROR_WIRE_SIZE] {
        let mut out = [0u8; MIG_REPLY_ERROR_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.msgh_bits.to_le_bytes());
        out[4..8].copy_from_slice(&self.msgh_size.to_le_bytes());
        out[8..12].copy_from_slice(&self.msgh_remote_port.to_le_bytes());
        out[12..16].copy_from_slice(&self.msgh_local_port.to_le_bytes());
        out[16..20].copy_from_slice(&self.msgh_voucher_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.msgh_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.ndr);
        out[32..36].copy_from_slice(&self.ret_code.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, KernelMachOError> {
        if buf.len() < MIG_REPLY_ERROR_WIRE_SIZE { return Err(KernelMachOError::BufferTooShort); }
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&buf[24..32]);
        let r = [buf[32], buf[33], buf[34], buf[35]];
        let ret_code = if ndr[4] == NDR_INT_BIG_ENDIAN { i32::from_be_bytes(r) } else { i32::from_le_bytes(r) };
        Ok(Self {
            msgh_bits: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            msgh_size: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            msgh_remote_port: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            msgh_local_port: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            msgh_voucher_port: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            msgh_id: i32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            ndr, ret_code,
        })
    }

    pub const fn carry_voucher_from_request(req_bits: u32, req_voucher_port: u32) -> (u32, u32) {
        if !MIG_VOUCHER_SUPPORT_ENABLED || req_voucher_port == 0 { return (0, 0); }
        (req_bits & MACH_MSG_BITS_VOUCHER_MASK, req_voucher_port)
    }
}
