#![forbid(unsafe_code)]

//! Wave 44 Track 5 (Phase 323): Apple TN1150 HFS+ Symbolic-Link (`slnk`/`rhap`) Validator,
//! Extended Finder Flags view, and Darwin `com.apple.system.Security` `kauth_filesec` ACL
//! binary wire codec & permission evaluator.

use alloc::vec::Vec;

pub use crate::consts::{S_IFLNK, S_IFMT};
pub use crate::finder_info_posix_perm_spec::{
    K_EXTENDED_FLAGS_ARE_INVALID, K_EXTENDED_FLAG_HAS_CUSTOM_BADGE,
    K_EXTENDED_FLAG_HAS_ROUTING_INFO, K_HAS_BUNDLE, K_HAS_CUSTOM_ICON, K_IS_ALIAS, K_IS_INVISIBLE,
    K_IS_ON_DESK,
};

pub const HFS_SYMLINK_FILE_TYPE: [u8; 4] = *b"slnk";
pub const HFS_SYMLINK_CREATOR: [u8; 4] = *b"rhap";
pub const HFS_PATH_MAX: usize = 1024;
pub const K_EXTENDED_FLAG_OBJECT_IS_BUSY: u16 = 0x0080;

pub const KAUTH_FILESEC_XATTR_NAME: &str = "com.apple.system.Security";
pub const KAUTH_FILESEC_MAGIC: u32 = 0x012C_C16D;
pub const KAUTH_FILESEC_NOACL: u32 = u32::MAX;
pub const KAUTH_FILESEC_NOACL_WIRE_SIZE: usize = 40;
pub const KAUTH_FILESEC_ACL_HDR_SIZE: usize = 44;
pub const KAUTH_ACE_WIRE_SIZE: usize = 24;
pub const KAUTH_ACL_MAX_ENTRIES: u32 = 128;

pub const KAUTH_ACE_KINDMASK: u32 = 0x0000_000F;
pub const KAUTH_ACE_PERMIT: u32 = 1;
pub const KAUTH_ACE_DENY: u32 = 2;
pub const KAUTH_ACE_AUDIT: u32 = 3;
pub const KAUTH_ACE_ALARM: u32 = 4;

pub const KAUTH_ACE_INHERITED: u32 = 0x0000_0010;
pub const KAUTH_ACE_FILE_INHERIT: u32 = 0x0000_0020;
pub const KAUTH_ACE_DIRECTORY_INHERIT: u32 = 0x0000_0040;
pub const KAUTH_ACE_LIMIT_INHERIT: u32 = 0x0000_0080;
pub const KAUTH_ACE_ONLY_INHERIT: u32 = 0x0000_0100;
pub const KAUTH_ACE_SUCCESS: u32 = 0x0000_0200;
pub const KAUTH_ACE_FAILURE: u32 = 0x0000_0400;

pub const KAUTH_VNODE_READ_DATA: u32 = 1 << 1;
pub const KAUTH_VNODE_WRITE_DATA: u32 = 1 << 2;
pub const KAUTH_VNODE_EXECUTE: u32 = 1 << 3;
pub const KAUTH_VNODE_DELETE: u32 = 1 << 4;
pub const KAUTH_VNODE_APPEND_DATA: u32 = 1 << 5;
pub const KAUTH_VNODE_DELETE_CHILD: u32 = 1 << 6;
pub const KAUTH_VNODE_READ_ATTRIBUTES: u32 = 1 << 7;
pub const KAUTH_VNODE_WRITE_ATTRIBUTES: u32 = 1 << 8;
pub const KAUTH_VNODE_READ_EXTATTRIBUTES: u32 = 1 << 9;
pub const KAUTH_VNODE_WRITE_EXTATTRIBUTES: u32 = 1 << 10;
pub const KAUTH_VNODE_READ_SECURITY: u32 = 1 << 11;
pub const KAUTH_VNODE_WRITE_SECURITY: u32 = 1 << 12;
pub const KAUTH_VNODE_CHANGE_OWNER: u32 = 1 << 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsSymlinkFilesecError {
    NotSymlinkMode(u16),
    BadSymlinkType([u8; 4]),
    BadSymlinkCreator([u8; 4]),
    EmptyTarget,
    TargetExceedsPathMax(usize),
    TargetContainsNul,
    InvalidUtf8Target,
    BufferTooShort,
    InvalidFilesecMagic(u32),
    TooManyAclEntries(u32),
    TrailingBytes(usize),
}

/// View over HFS+ Classic Finder Flags and Extended Finder Flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinderFlagsView {
    pub finder_flags: u16,
    pub extended_finder_flags: u16,
}

impl FinderFlagsView {
    pub const fn new(finder_flags: u16, extended_finder_flags: u16) -> Self {
        Self {
            finder_flags,
            extended_finder_flags,
        }
    }

    pub const fn is_on_desk(self) -> bool {
        (self.finder_flags & K_IS_ON_DESK) != 0
    }

    pub const fn has_custom_icon(self) -> bool {
        (self.finder_flags & K_HAS_CUSTOM_ICON) != 0
    }

    pub const fn has_bundle(self) -> bool {
        (self.finder_flags & K_HAS_BUNDLE) != 0
    }

    pub const fn is_invisible(self) -> bool {
        (self.finder_flags & K_IS_INVISIBLE) != 0
    }

    pub const fn is_alias(self) -> bool {
        (self.finder_flags & K_IS_ALIAS) != 0
    }

    pub const fn extended_flags_valid(self) -> bool {
        (self.extended_finder_flags & K_EXTENDED_FLAGS_ARE_INVALID) == 0
    }

    pub const fn has_custom_badge(self) -> bool {
        self.extended_flags_valid()
            && (self.extended_finder_flags & K_EXTENDED_FLAG_HAS_CUSTOM_BADGE) != 0
    }

    pub const fn has_routing_info(self) -> bool {
        self.extended_flags_valid()
            && (self.extended_finder_flags & K_EXTENDED_FLAG_HAS_ROUTING_INFO) != 0
    }

    pub const fn is_busy(self) -> bool {
        self.extended_flags_valid()
            && (self.extended_finder_flags & K_EXTENDED_FLAG_OBJECT_IS_BUSY) != 0
    }
}

/// Apple TN1150 HFS+ Symbolic-Link Catalog Record + Data Fork target bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsSymlinkRecord {
    pub file_mode: u16,
    pub fd_type: [u8; 4],
    pub fd_creator: [u8; 4],
    pub finder_flags: u16,
    pub extended_finder_flags: u16,
    pub target_bytes: Vec<u8>,
}

impl HfsSymlinkRecord {
    pub fn finder_view(&self) -> FinderFlagsView {
        FinderFlagsView::new(self.finder_flags, self.extended_finder_flags)
    }

    pub fn validate(&self) -> Result<&str, HfsSymlinkFilesecError> {
        if (self.file_mode & S_IFMT) != S_IFLNK {
            return Err(HfsSymlinkFilesecError::NotSymlinkMode(self.file_mode));
        }
        if self.fd_type != HFS_SYMLINK_FILE_TYPE {
            return Err(HfsSymlinkFilesecError::BadSymlinkType(self.fd_type));
        }
        if self.fd_creator != HFS_SYMLINK_CREATOR {
            return Err(HfsSymlinkFilesecError::BadSymlinkCreator(self.fd_creator));
        }
        if self.target_bytes.is_empty() {
            return Err(HfsSymlinkFilesecError::EmptyTarget);
        }
        if self.target_bytes.len() > HFS_PATH_MAX {
            return Err(HfsSymlinkFilesecError::TargetExceedsPathMax(
                self.target_bytes.len(),
            ));
        }
        if self.target_bytes.iter().any(|&b| b == 0) {
            return Err(HfsSymlinkFilesecError::TargetContainsNul);
        }
        core::str::from_utf8(&self.target_bytes)
            .map_err(|_| HfsSymlinkFilesecError::InvalidUtf8Target)
    }
}

/// Darwin `kauth_ace` (`24` bytes on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KauthAce {
    pub ace_applicable: [u8; 16],
    pub ace_flags: u32,
    pub ace_rights: u32,
}

impl KauthAce {
    pub const fn kind(self) -> u32 {
        self.ace_flags & KAUTH_ACE_KINDMASK
    }

    pub const fn is_only_inherit(self) -> bool {
        (self.ace_flags & KAUTH_ACE_ONLY_INHERIT) != 0
    }
}

/// Darwin `kauth_acl` (`acl_entrycount`, `acl_flags`, and variable `ace` entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KauthAcl {
    pub acl_flags: u32,
    pub entries: Vec<KauthAce>,
}

/// Darwin `com.apple.system.Security` `kauth_filesec` representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KauthFilesec {
    pub owner_guid: [u8; 16],
    pub group_guid: [u8; 16],
    pub acl: Option<KauthAcl>,
}

fn rd_u32(buf: &[u8], off: usize, big_endian: bool) -> u32 {
    let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    if big_endian {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

fn wr_u32(out: &mut Vec<u8>, v: u32, big_endian: bool) {
    if big_endian {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

impl KauthFilesec {
    pub fn encode(&self, big_endian: bool) -> Result<Vec<u8>, HfsSymlinkFilesecError> {
        let mut out = Vec::with_capacity(KAUTH_FILESEC_ACL_HDR_SIZE);
        wr_u32(&mut out, KAUTH_FILESEC_MAGIC, big_endian);
        out.extend_from_slice(&self.owner_guid);
        out.extend_from_slice(&self.group_guid);
        match &self.acl {
            None => {
                wr_u32(&mut out, KAUTH_FILESEC_NOACL, big_endian);
            }
            Some(acl) => {
                let count = acl.entries.len() as u32;
                if count > KAUTH_ACL_MAX_ENTRIES {
                    return Err(HfsSymlinkFilesecError::TooManyAclEntries(count));
                }
                wr_u32(&mut out, count, big_endian);
                wr_u32(&mut out, acl.acl_flags, big_endian);
                for ace in &acl.entries {
                    out.extend_from_slice(&ace.ace_applicable);
                    wr_u32(&mut out, ace.ace_flags, big_endian);
                    wr_u32(&mut out, ace.ace_rights, big_endian);
                }
            }
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8], big_endian: bool) -> Result<Self, HfsSymlinkFilesecError> {
        if buf.len() < KAUTH_FILESEC_NOACL_WIRE_SIZE {
            return Err(HfsSymlinkFilesecError::BufferTooShort);
        }
        let magic = rd_u32(buf, 0, big_endian);
        if magic != KAUTH_FILESEC_MAGIC {
            return Err(HfsSymlinkFilesecError::InvalidFilesecMagic(magic));
        }
        let mut owner_guid = [0u8; 16];
        let mut group_guid = [0u8; 16];
        owner_guid.copy_from_slice(&buf[4..20]);
        group_guid.copy_from_slice(&buf[20..36]);
        let entry_count = rd_u32(buf, 36, big_endian);

        if entry_count == KAUTH_FILESEC_NOACL {
            if buf.len() > KAUTH_FILESEC_NOACL_WIRE_SIZE {
                return Err(HfsSymlinkFilesecError::TrailingBytes(
                    buf.len() - KAUTH_FILESEC_NOACL_WIRE_SIZE,
                ));
            }
            return Ok(Self {
                owner_guid,
                group_guid,
                acl: None,
            });
        }
        if entry_count > KAUTH_ACL_MAX_ENTRIES {
            return Err(HfsSymlinkFilesecError::TooManyAclEntries(entry_count));
        }
        let expected_len =
            KAUTH_FILESEC_ACL_HDR_SIZE + (entry_count as usize) * KAUTH_ACE_WIRE_SIZE;
        if buf.len() < expected_len {
            return Err(HfsSymlinkFilesecError::BufferTooShort);
        }
        if buf.len() > expected_len {
            return Err(HfsSymlinkFilesecError::TrailingBytes(
                buf.len() - expected_len,
            ));
        }
        let acl_flags = rd_u32(buf, 40, big_endian);
        let mut entries = Vec::with_capacity(entry_count as usize);
        let mut off = KAUTH_FILESEC_ACL_HDR_SIZE;
        for _ in 0..entry_count {
            let mut ace_applicable = [0u8; 16];
            ace_applicable.copy_from_slice(&buf[off..off + 16]);
            let ace_flags = rd_u32(buf, off + 16, big_endian);
            let ace_rights = rd_u32(buf, off + 20, big_endian);
            entries.push(KauthAce {
                ace_applicable,
                ace_flags,
                ace_rights,
            });
            off += KAUTH_ACE_WIRE_SIZE;
        }
        Ok(Self {
            owner_guid,
            group_guid,
            acl: Some(KauthAcl { acl_flags, entries }),
        })
    }

    pub fn encode_le(&self) -> Result<Vec<u8>, HfsSymlinkFilesecError> {
        self.encode(false)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, HfsSymlinkFilesecError> {
        Self::decode(buf, false)
    }

    pub fn encode_be(&self) -> Result<Vec<u8>, HfsSymlinkFilesecError> {
        self.encode(true)
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, HfsSymlinkFilesecError> {
        Self::decode(buf, true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalIdentity {
    pub user_guid: [u8; 16],
    pub group_guids: Vec<[u8; 16]>,
}

impl PrincipalIdentity {
    pub fn matches_guid(&self, guid: &[u8; 16]) -> bool {
        if &self.user_guid == guid {
            return true;
        }
        self.group_guids.iter().any(|g| g == guid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclDecision {
    Allow,
    Deny,
    Indeterminate,
}

/// Evaluates Darwin `kauth_filesec` ACL rights in ACE order.
/// Returns `Allow` once every requested right is granted, `Deny` on the first
/// matching `DENY` for an undecided requested right, or `Indeterminate` if some
/// requested rights remain undecided (caller falls back to POSIX mode bits).
pub fn evaluate_filesec_acl(
    filesec: &KauthFilesec,
    principal: &PrincipalIdentity,
    requested_rights: u32,
) -> AclDecision {
    if requested_rights == 0 {
        return AclDecision::Allow;
    }
    let Some(acl) = &filesec.acl else {
        return AclDecision::Indeterminate;
    };
    let mut granted: u32 = 0;
    for ace in &acl.entries {
        if ace.is_only_inherit() {
            continue;
        }
        if !principal.matches_guid(&ace.ace_applicable) {
            continue;
        }
        let undecided = requested_rights & !granted;
        if undecided == 0 {
            return AclDecision::Allow;
        }
        match ace.kind() {
            KAUTH_ACE_PERMIT => {
                granted |= undecided & ace.ace_rights;
                if (requested_rights & !granted) == 0 {
                    return AclDecision::Allow;
                }
            }
            KAUTH_ACE_DENY => {
                if (undecided & ace.ace_rights) != 0 {
                    return AclDecision::Deny;
                }
            }
            _ => {}
        }
    }
    AclDecision::Indeterminate
}
