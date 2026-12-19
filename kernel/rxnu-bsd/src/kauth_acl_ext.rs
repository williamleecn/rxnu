#![forbid(unsafe_code)]

//! Stage M102 (`v19.2.0`) — Darwin XNU Extended ACL / `xsecurity` File Security Subsystem:
//! `#277 open_extended`, `#278 umask_extended`, `#279..#284 stat/lstat/fstat/chmod/fchmod/access_extended`,
//! `#291 mkfifo_extended`, `#292 mkdir_extended`, & `sysctl kern.kauth_acl_ext_summary` (`[1, 183]`).

#[path = "kauth_acl_ext_helpers.rs"]
mod kauth_acl_ext_helpers;

#[path = "kauth_acl_ext_p64.rs"]
mod kauth_acl_ext_p64;

pub use crate::kauth_acl_ext_consts::*;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::Errno;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path};

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Single 24-byte Darwin `struct kauth_ace` Access Control Entry (`xnu/bsd/sys/kauth.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KauthAce {
    pub ace_applicable: [u8; KAUTH_GUID_SIZE],
    pub ace_flags: u32,
    pub ace_rights: u32,
}

const _: () = assert!(core::mem::size_of::<KauthAce>() == KAUTH_ACE_SIZE);

impl KauthAce {
    #[inline]
    pub const fn new(ace_applicable: [u8; KAUTH_GUID_SIZE], ace_flags: u32, ace_rights: u32) -> Self {
        Self { ace_applicable, ace_flags, ace_rights }
    }

    #[inline]
    pub const fn kind(&self) -> u32 { self.ace_flags & KAUTH_ACE_KINDMASK }

    #[inline]
    pub fn encode(&self) -> [u8; KAUTH_ACE_SIZE] {
        let mut out = [0u8; KAUTH_ACE_SIZE];
        out[0..16].copy_from_slice(&self.ace_applicable);
        out[16..20].copy_from_slice(&self.ace_flags.to_le_bytes());
        out[20..24].copy_from_slice(&self.ace_rights.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        if raw.len() < KAUTH_ACE_SIZE { return Err(Errno::Einval); }
        let mut ace_applicable = [0u8; KAUTH_GUID_SIZE];
        ace_applicable.copy_from_slice(&raw[0..16]);
        let (ace_flags, ace_rights) = (read_u32_le(raw, 16), read_u32_le(raw, 20));
        if !matches!(ace_flags & KAUTH_ACE_KINDMASK, KAUTH_ACE_PERMIT | KAUTH_ACE_DENY | KAUTH_ACE_AUDIT | KAUTH_ACE_ALARM) {
            return Err(Errno::Einval);
        }
        Ok(Self { ace_applicable, ace_flags, ace_rights })
    }
}

/// Parsed Darwin `struct kauth_filesec` (`KAUTH_FILESEC_HDR_SIZE = 44` header + variable ACE array).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KauthFileSec {
    pub fsec_magic: u32,
    pub fsec_owner: [u8; KAUTH_GUID_SIZE],
    pub fsec_group: [u8; KAUTH_GUID_SIZE],
    pub acl_entrycount: u32,
    pub acl_flags: u32,
    pub acl_entries: Vec<KauthAce>,
}

impl KauthFileSec {
    pub fn new(fsec_owner: [u8; KAUTH_GUID_SIZE], fsec_group: [u8; KAUTH_GUID_SIZE], acl_flags: u32, acl_entries: Vec<KauthAce>) -> Self {
        let acl_entrycount = acl_entries.len() as u32;
        Self { fsec_magic: KAUTH_FILESEC_MAGIC, fsec_owner, fsec_group, acl_entrycount, acl_flags, acl_entries }
    }

    pub fn from_uid_gid(uid: u32, gid: u32, acl_flags: u32, acl_entries: Vec<KauthAce>) -> Self {
        Self::new(uid_to_darwin_guid(uid), uid_to_darwin_guid(gid), acl_flags, acl_entries)
    }

    #[inline]
    pub const fn uid_to_darwin_guid(uid: u32) -> [u8; KAUTH_GUID_SIZE] {
        crate::kauth_acl_ext_consts::uid_to_darwin_guid(uid)
    }

    #[inline]
    pub fn wire_len(&self) -> usize {
        if self.acl_entrycount == KAUTH_FILESEC_NOACL && self.acl_entries.is_empty() {
            KAUTH_FILESEC_HDR_SIZE
        } else {
            KAUTH_FILESEC_HDR_SIZE + (self.acl_entries.len() * KAUTH_ACE_SIZE)
        }
    }

    pub fn parse_from_bytes(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < KAUTH_FILESEC_HDR_SIZE || read_u32_le(bytes, 0) != KAUTH_FILESEC_MAGIC {
            return Err(Errno::Einval);
        }
        let (mut fsec_owner, mut fsec_group) = ([0u8; KAUTH_GUID_SIZE], [0u8; KAUTH_GUID_SIZE]);
        fsec_owner.copy_from_slice(&bytes[4..20]);
        fsec_group.copy_from_slice(&bytes[20..36]);
        let (acl_entrycount, acl_flags) = (read_u32_le(bytes, 36), read_u32_le(bytes, 40));
        if acl_entrycount == KAUTH_FILESEC_NOACL {
            return Ok(Self { fsec_magic: KAUTH_FILESEC_MAGIC, fsec_owner, fsec_group, acl_entrycount, acl_flags, acl_entries: Vec::new() });
        }
        let count = acl_entrycount as usize;
        if count > KAUTH_ACL_MAX_ENTRIES || bytes.len() < KAUTH_FILESEC_HDR_SIZE + count * KAUTH_ACE_SIZE {
            return Err(Errno::Einval);
        }
        let mut acl_entries = Vec::with_capacity(count);
        for idx in 0..count {
            let start = KAUTH_FILESEC_HDR_SIZE + idx * KAUTH_ACE_SIZE;
            acl_entries.push(KauthAce::decode(&bytes[start..start + KAUTH_ACE_SIZE])?);
        }
        Ok(Self { fsec_magic: KAUTH_FILESEC_MAGIC, fsec_owner, fsec_group, acl_entrycount, acl_flags, acl_entries })
    }

    pub fn encode_to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        out.extend_from_slice(&self.fsec_magic.to_le_bytes());
        out.extend_from_slice(&self.fsec_owner);
        out.extend_from_slice(&self.fsec_group);
        let wire_count = if self.acl_entrycount == KAUTH_FILESEC_NOACL && self.acl_entries.is_empty() {
            KAUTH_FILESEC_NOACL
        } else {
            self.acl_entries.len() as u32
        };
        out.extend_from_slice(&wire_count.to_le_bytes());
        out.extend_from_slice(&self.acl_flags.to_le_bytes());
        for ace in &self.acl_entries {
            out.extend_from_slice(&ace.encode());
        }
        out
    }
}

/// Per-node POSIX + Darwin `kauth_filesec` extended security state tracked on `RamFs` paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedSecurityAttr {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub filesec: Option<KauthFileSec>,
}

/// Per-process `umask_extended` (`#278`) mask and optional default inherited `KauthFileSec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessUmaskExt {
    pub umask: u16,
    pub default_filesec: Option<KauthFileSec>,
}

#[inline]
fn canonical_sec_key(path: &str) -> String {
    if path.is_empty() {
        String::new()
    } else if path.starts_with('/') {
        normalize_vfs_path(path).unwrap_or_else(|_| String::from(path))
    } else {
        resolve_cwd_path("/", path).unwrap_or_else(|_| String::from(path))
    }
}

/// Kernel-wide Darwin Kauth Extended ACL / `xsecurity` Subsystem (`#277..#284`, `#291`, `#292`).
pub struct KauthAclExtSubsystem {
    entries: IrqRwLock<BTreeMap<String, ExtendedSecurityAttr>>,
    proc_umasks: IrqRwLock<BTreeMap<u32, ProcessUmaskExt>>,
    acl_nodes: AtomicU64,
    filesec_sets: AtomicU64,
    filesec_gets: AtomicU64,
    accessx_calls: AtomicU64,
    ace_permits: AtomicU64,
    ace_denies: AtomicU64,
}

impl Default for KauthAclExtSubsystem {
    fn default() -> Self { Self::new() }
}

impl KauthAclExtSubsystem {
    pub const fn new() -> Self {
        Self {
            entries: IrqRwLock::new(BTreeMap::new()),
            proc_umasks: IrqRwLock::new(BTreeMap::new()),
            acl_nodes: AtomicU64::new(0),
            filesec_sets: AtomicU64::new(0),
            filesec_gets: AtomicU64::new(0),
            accessx_calls: AtomicU64::new(0),
            ace_permits: AtomicU64::new(0),
            ace_denies: AtomicU64::new(0),
        }
    }

    #[inline] pub fn acl_nodes_count(&self) -> u64 { self.acl_nodes.load(Ordering::Acquire) }
    #[inline] pub fn filesec_sets_count(&self) -> u64 { self.filesec_sets.load(Ordering::Relaxed) }
    #[inline] pub fn filesec_gets_count(&self) -> u64 { self.filesec_gets.load(Ordering::Relaxed) }
    #[inline] pub fn accessx_calls_count(&self) -> u64 { self.accessx_calls.load(Ordering::Relaxed) }
    #[inline] pub fn ace_permits_count(&self) -> u64 { self.ace_permits.load(Ordering::Relaxed) }
    #[inline] pub fn ace_denies_count(&self) -> u64 { self.ace_denies.load(Ordering::Relaxed) }

    #[inline]
    pub fn process_umask(&self, pid: u32) -> u16 {
        self.proc_umasks.read().get(&pid).map(|u| u.umask).unwrap_or(KAUTH_DEFAULT_UMASK)
    }

    #[inline]
    pub fn process_default_filesec(&self, pid: u32) -> Option<KauthFileSec> {
        self.proc_umasks.read().get(&pid).and_then(|u| u.default_filesec.clone())
    }

    #[inline]
    pub fn get_path_security(&self, path: &str) -> Option<ExtendedSecurityAttr> {
        self.entries.read().get(&canonical_sec_key(path)).cloned()
    }

    #[inline]
    fn refresh_acl_node_count(&self, map: &BTreeMap<String, ExtendedSecurityAttr>) {
        let count = map.values().filter(|a| a.filesec.is_some()).count() as u64;
        self.acl_nodes.store(count, Ordering::Release);
    }

    /// Stores `(uid, gid, mode, filesec)` for normalized `path`, updating `acl_nodes` and `filesec_sets`.
    pub fn set_path_security(&self, path: &str, uid: u32, gid: u32, mode: u16, filesec: Option<KauthFileSec>) {
        let key = canonical_sec_key(path);
        if key.is_empty() { return; }
        let has_fsec = filesec.is_some();
        {
            let mut map = self.entries.write();
            map.insert(key, ExtendedSecurityAttr { uid, gid, mode: mode & KAUTH_POSIX_PERMS_MASK, filesec });
            self.refresh_acl_node_count(&map);
        }
        if has_fsec { self.filesec_sets.fetch_add(1, Ordering::Relaxed); }
    }

    fn update_posix_attrs_preserving_acl(&self, path: &str, uid: u32, gid: u32, mode: u16) {
        let key = canonical_sec_key(path);
        if key.is_empty() { return; }
        let mut map = self.entries.write();
        let existing_fsec = map.get(&key).and_then(|a| a.filesec.clone());
        map.insert(key, ExtendedSecurityAttr { uid, gid, mode: mode & KAUTH_POSIX_PERMS_MASK, filesec: existing_fsec });
        self.refresh_acl_node_count(&map);
    }

    /// Serializes the `KauthFileSec` attached to `path`, incrementing `filesec_gets` when present.
    pub fn get_path_filesec_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let key = canonical_sec_key(path);
        if key.is_empty() { return None; }
        let bytes = self.entries.read().get(&key).and_then(|a| a.filesec.as_ref().map(KauthFileSec::encode_to_bytes))?;
        self.filesec_gets.fetch_add(1, Ordering::Relaxed);
        Some(bytes)
    }

    /// Removes any `KauthFileSec` ACL attached to `path`, returning `true` if an ACL was removed.
    pub fn remove_path_acl(&self, path: &str) -> bool {
        let key = canonical_sec_key(path);
        if key.is_empty() { return false; }
        let mut map = self.entries.write();
        let removed = match map.get_mut(&key) {
            Some(attr) if attr.filesec.is_some() => { attr.filesec = None; true }
            _ => false,
        };
        if removed { self.refresh_acl_node_count(&map); }
        removed
    }
}
