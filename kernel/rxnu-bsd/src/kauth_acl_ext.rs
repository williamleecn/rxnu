#![forbid(unsafe_code)]

//! Stage M102 (`v19.2.0`) — Darwin XNU Extended ACL / `xsecurity` File Security Subsystem:
//! `#277 open_extended`, `#278 umask_extended`, `#279..#284 stat/lstat/fstat/chmod/fchmod/access_extended`,
//! `#291 mkfifo_extended`, `#292 mkdir_extended`, & `sysctl kern.kauth_acl_ext_summary` (`[1, 183]`).

pub use crate::kauth_acl_ext_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path, VfsEntry, O_CREAT};

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn vm_read_bytes(proc: &BsdProcess, va: u64, len: usize) -> BsdResult<Vec<u8>> {
    proc.task.vm.lock().read_user_bytes(va, len).map_err(Errno::from_kern_return)
}

#[inline]
fn vm_write_bytes(proc: &BsdProcess, va: u64, data: &[u8]) -> BsdResult<()> {
    proc.task.vm.lock().write_user_bytes(va, data).map_err(Errno::from_kern_return)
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

#[inline]
fn parent_vfs_dir(norm_path: &str) -> &str {
    match norm_path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &norm_path[..idx],
    }
}

fn read_resolved_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
    if path_va == 0 { return Err(Errno::Efault); }
    let raw = proc.task.vm.lock().read_user_cstring(path_va, KAUTH_PATH_MAX_LEN).map_err(Errno::from_kern_return)?;
    if raw.is_empty() { return Err(Errno::Enoent); }
    let cwd = proc.cwd.lock().clone();
    resolve_cwd_path(&cwd, &raw)
}

fn read_user_filesec(proc: &BsdProcess, xsec_va: u64) -> BsdResult<KauthFileSec> {
    let hdr = vm_read_bytes(proc, xsec_va, KAUTH_FILESEC_HDR_SIZE)?;
    if read_u32_le(&hdr, 0) != KAUTH_FILESEC_MAGIC { return Err(Errno::Einval); }
    let entry_count = read_u32_le(&hdr, 36);
    if entry_count == KAUTH_FILESEC_NOACL || entry_count == 0 {
        return KauthFileSec::parse_from_bytes(&hdr);
    }
    let count = entry_count as usize;
    if count > KAUTH_ACL_MAX_ENTRIES { return Err(Errno::Einval); }
    let full = vm_read_bytes(proc, xsec_va, KAUTH_FILESEC_HDR_SIZE + count * KAUTH_ACE_SIZE)?;
    KauthFileSec::parse_from_bytes(&full)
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

    /// Relocates extended security attributes for `old_norm` and all `old_norm/...` descendants to `new_norm`.
    pub fn relocate_path_prefix(&self, old_norm: &str, new_norm: &str) {
        let (old_key, new_key) = (canonical_sec_key(old_norm), canonical_sec_key(new_norm));
        if old_key.is_empty() || new_key.is_empty() || old_key == new_key {
            return;
        }
        let old_prefix = format!("{}/", old_key);
        let new_prefix = format!("{}/", new_key);
        let mut map = self.entries.write();
        if map.is_empty() {
            return;
        }
        let stale: Vec<String> = map
            .keys()
            .filter(|k| *k == &new_key || k.starts_with(&new_prefix))
            .cloned()
            .collect();
        for k in stale {
            map.remove(&k);
        }
        let moved: Vec<String> = map
            .keys()
            .filter(|k| *k == &old_key || k.starts_with(&old_prefix))
            .cloned()
            .collect();
        if moved.is_empty() {
            self.refresh_acl_node_count(&map);
            return;
        }
        for k in moved {
            if let Some(val) = map.remove(&k) {
                let dst = if k == old_key {
                    new_key.clone()
                } else {
                    format!("{}{}", new_prefix, &k[old_prefix.len()..])
                };
                map.insert(dst, val);
            }
        }
        self.refresh_acl_node_count(&map);
    }

    /// Strictly evaluates Darwin XNU Kauth + POSIX file access authorization on `path`.
    pub fn evaluate_access(
        &self,
        path: &str,
        caller_uid: u32,
        caller_gid: u32,
        requested_rights: u32,
        fallback_mode: Option<(u32, u32, u16)>,
    ) -> Result<(), Errno> {
        let stored = self.entries.read().get(&canonical_sec_key(path)).cloned();
        let (owner_uid, owner_gid, mode, filesec_opt) = match stored {
            Some(attr) => (attr.uid, attr.gid, attr.mode, attr.filesec),
            None => match fallback_mode {
                Some((fb_uid, fb_gid, fb_mode)) => (fb_uid, fb_gid, fb_mode & KAUTH_POSIX_PERMS_MASK, None),
                None => return Err(Errno::Enoent),
            },
        };
        if requested_rights == 0 { return Ok(()); }

        let (caller_uid_guid, caller_gid_guid) = (uid_to_darwin_guid(caller_uid), uid_to_darwin_guid(caller_gid));
        let mut undecided = requested_rights;

        if let Some(ref fsec) = filesec_opt {
            if fsec.acl_entrycount != KAUTH_FILESEC_NOACL {
                for ace in &fsec.acl_entries {
                    if (ace.ace_flags & KAUTH_ACE_ONLY_INHERIT) != 0 { continue; }
                    if ace.ace_applicable != caller_uid_guid && ace.ace_applicable != caller_gid_guid { continue; }
                    match ace.kind() {
                        KAUTH_ACE_DENY if (ace.ace_rights & undecided) != 0 => {
                            self.ace_denies.fetch_add(1, Ordering::Relaxed);
                            return Err(Errno::Eacces);
                        }
                        KAUTH_ACE_PERMIT if (ace.ace_rights & undecided) != 0 => {
                            undecided &= !ace.ace_rights;
                            if undecided == 0 {
                                self.ace_permits.fetch_add(1, Ordering::Relaxed);
                                return Ok(());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if caller_uid == 0 {
            return if (undecided & KAUTH_VNODE_GENERIC_EXECUTE_BITS) != 0 && (mode & KAUTH_POSIX_EXEC_ANY) == 0 {
                Err(Errno::Eacces)
            } else {
                Ok(())
            };
        }

        let perm_slice = if caller_uid == owner_uid {
            (mode >> 6) & 0o7
        } else if caller_gid == owner_gid {
            (mode >> 3) & 0o7
        } else {
            mode & 0o7
        };
        let mut posix_granted = 0u32;
        if (perm_slice & 0o4) != 0 { posix_granted |= KAUTH_VNODE_GENERIC_READ_BITS; }
        if (perm_slice & 0o2) != 0 { posix_granted |= KAUTH_VNODE_GENERIC_WRITE_BITS; }
        if (perm_slice & 0o1) != 0 { posix_granted |= KAUTH_VNODE_GENERIC_EXECUTE_BITS; }
        if (undecided & !posix_granted) == 0 { Ok(()) } else { Err(Errno::Eacces) }
    }

    /// Evaluates an `#284 access_extended` `accessx_descriptor` array + trailing string table.
    pub fn evaluate_accessx_batch(
        &self,
        base_cwd: &str,
        raw_buf: &[u8],
        caller_uid: u32,
        caller_gid: u32,
        path_exists_fn: impl Fn(&str) -> Option<(u32, u32, u16)>,
    ) -> Result<Vec<i32>, Errno> {
        if raw_buf.len() < ACCESSX_DESCRIPTOR_SIZE || raw_buf.len() > ACCESSX_MAX_TABLESIZE {
            return Err(Errno::Einval);
        }
        let first_off = read_u32_le(raw_buf, 0) as usize;
        if first_off < ACCESSX_DESCRIPTOR_SIZE || first_off > raw_buf.len() {
            return Err(Errno::Einval);
        }

        let (mut nent, mut cursor, mut min_str_off) = (0usize, 0usize, first_off);
        while cursor + ACCESSX_DESCRIPTOR_SIZE <= min_str_off && cursor + ACCESSX_DESCRIPTOR_SIZE <= raw_buf.len() {
            let off = read_u32_le(raw_buf, cursor) as usize;
            let after_this = cursor + ACCESSX_DESCRIPTOR_SIZE;
            if off >= after_this && off < min_str_off { min_str_off = off; }
            nent += 1;
            cursor = after_this;
            if nent > ACCESSX_MAX_DESCRIPTORS { return Err(Errno::Einval); }
        }
        if nent == 0 || min_str_off != cursor { return Err(Errno::Einval); }

        self.accessx_calls.fetch_add(1, Ordering::Relaxed);
        let string_table_start = cursor;
        let mut results = Vec::with_capacity(nent);
        let mut prev_raw_path: Option<&str> = None;
        let einval = Errno::Einval.code() as i32;
        let enoent = Errno::Enoent.code() as i32;

        for idx in 0..nent {
            let base = idx * ACCESSX_DESCRIPTOR_SIZE;
            let Some(desc) = AccessxDescriptor::decode(&raw_buf[base..base + ACCESSX_DESCRIPTOR_SIZE]) else {
                results.push(einval); continue;
            };
            let raw_name = if desc.ad_name_offset == 0 {
                let Some(prev) = prev_raw_path else { results.push(einval); continue; };
                prev
            } else {
                let off = desc.ad_name_offset as usize;
                if off < string_table_start || off >= raw_buf.len() { results.push(einval); continue; }
                let Some(nul_rel) = raw_buf[off..].iter().position(|&b| b == 0) else { results.push(einval); continue; };
                let Ok(s) = core::str::from_utf8(&raw_buf[off..off + nul_rel]) else { results.push(einval); continue; };
                prev_raw_path = Some(s);
                s
            };
            if desc.ad_flags < 0 || (desc.ad_flags & !AD_ALL_OK_MASK) != 0 { results.push(einval); continue; }
            if raw_name.is_empty() { results.push(enoent); continue; }
            let norm_path = match resolve_cwd_path(base_cwd, raw_name) {
                Ok(p) => p,
                Err(e) => { results.push(e.code() as i32); continue; }
            };
            let Some(fb) = path_exists_fn(&norm_path) else { results.push(enoent); continue; };

            let mut rights = 0u32;
            if (desc.ad_flags & AD_R_OK) != 0 { rights |= KAUTH_VNODE_READ_DATA; }
            if (desc.ad_flags & AD_W_OK) != 0 { rights |= KAUTH_VNODE_WRITE_DATA; }
            if (desc.ad_flags & AD_X_OK) != 0 { rights |= KAUTH_VNODE_EXECUTE; }

            match self.evaluate_access(&norm_path, caller_uid, caller_gid, rights, Some(fb)) {
                Ok(()) => results.push(0),
                Err(e) => results.push(e.code() as i32),
            }
        }
        Ok(results)
    }

    fn resolve_create_ids_and_fsec(&self, proc: &BsdProcess, raw_uid: u32, raw_gid: u32, xsec_va: u64) -> BsdResult<(u32, u32, Option<KauthFileSec>)> {
        let (caller_uid, caller_gid) = (proc.euid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire));
        let eff_uid = if raw_uid == KAUTH_ID_UNCHANGED { caller_uid } else { raw_uid };
        let eff_gid = if raw_gid == KAUTH_ID_UNCHANGED { caller_gid } else { raw_gid };
        if caller_uid != 0 && eff_uid != caller_uid { return Err(Errno::Eperm); }
        let filesec = if xsec_va == KAUTH_FILESEC_NONE {
            self.process_default_filesec(proc.pid)
        } else if xsec_va == KAUTH_FILESEC_REMOVEACL {
            None
        } else {
            Some(read_user_filesec(proc, xsec_va)?)
        };
        Ok((eff_uid, eff_gid, filesec))
    }

    fn vfs_fallback_attrs(&self, proc: &BsdProcess, norm_path: &str, follow_leaf: bool) -> BsdResult<(u32, u32, u16)> {
        let st = proc.vfs.stat_path_ex(norm_path, follow_leaf)?;
        if let Some(attr) = self.get_path_security(norm_path) {
            return Ok((attr.uid, attr.gid, attr.mode));
        }
        let is_dir_or_root = (st.mode & KAUTH_S_IFMT) == KAUTH_S_IFDIR || st.mode == KAUTH_SYS_ROOT_FILE_MODE;
        let def_uid = if is_dir_or_root { 0 } else { proc.euid.load(Ordering::Acquire) };
        let def_gid = if is_dir_or_root { 0 } else { proc.egid.load(Ordering::Acquire) };
        Ok((def_uid, def_gid, st.mode & KAUTH_POSIX_PERMS_MASK))
    }

    /// Handles `#278 umask_extended(int newmask, user_addr_t xsecurity)`.
    pub fn handle_sys_umask_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (newmask, xsec_va) = ((frame.arg0_rdi as u16) & KAUTH_POSIX_UMASK_BITS, frame.arg1_rsi);
        let default_filesec = if xsec_va == KAUTH_FILESEC_NONE || xsec_va == KAUTH_FILESEC_REMOVEACL {
            None
        } else {
            let parsed = read_user_filesec(proc, xsec_va)?;
            self.filesec_sets.fetch_add(1, Ordering::Relaxed);
            Some(parsed)
        };
        let mut map = self.proc_umasks.write();
        let old = map.get(&proc.pid).map(|u| u.umask).unwrap_or(KAUTH_DEFAULT_UMASK);
        map.insert(proc.pid, ProcessUmaskExt { umask: newmask, default_filesec });
        Ok(old as i64)
    }

    /// Handles `#292 mkdir_extended(user_addr_t path, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_mkdir_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm_path = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let raw_mode = (frame.arg3_r10 as u16) & KAUTH_POSIX_PERMS_MASK;
        let (eff_uid, eff_gid, filesec) =
            self.resolve_create_ids_and_fsec(proc, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg4_r8)?;
        proc.vfs.mkdir(&norm_path)?;
        let _ = proc.vfs.chmod_path(&norm_path, raw_mode, false);
        self.set_path_security(&norm_path, eff_uid, eff_gid, raw_mode, filesec);
        Ok(0)
    }

    /// Handles `#291 mkfifo_extended(user_addr_t path, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_mkfifo_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm_path = read_resolved_user_path(proc, frame.arg0_rdi)?;
        if !matches!(proc.vfs.lookup_ex(parent_vfs_dir(&norm_path), true)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }
        if proc.vfs.lookup_ex(&norm_path, false).is_ok() { return Err(Errno::Eexist); }
        let raw_mode = (frame.arg3_r10 as u16) & KAUTH_POSIX_PERMS_MASK;
        let (eff_uid, eff_gid, filesec) =
            self.resolve_create_ids_and_fsec(proc, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg4_r8)?;
        proc.vfs.insert_file_with_mode(&norm_path, raw_mode, Vec::new())?;
        self.set_path_security(&norm_path, eff_uid, eff_gid, raw_mode, filesec);
        Ok(0)
    }

    fn apply_chmod_extended_on_path(&self, proc: &BsdProcess, norm_path: &str, raw_uid: u32, raw_gid: u32, raw_mode: i32, xsec_va: u64, follow_leaf: bool) -> BsdResult<()> {
        let (cur_uid, cur_gid, cur_mode) = self.vfs_fallback_attrs(proc, norm_path, follow_leaf)?;
        let caller_uid = proc.euid.load(Ordering::Acquire);
        if caller_uid != 0 && (caller_uid != cur_uid || (raw_uid != KAUTH_ID_UNCHANGED && raw_uid != cur_uid)) {
            return Err(Errno::Eperm);
        }
        let new_uid = if raw_uid == KAUTH_ID_UNCHANGED { cur_uid } else { raw_uid };
        let new_gid = if raw_gid == KAUTH_ID_UNCHANGED { cur_gid } else { raw_gid };
        let new_mode = if raw_mode == KAUTH_MODE_UNCHANGED { cur_mode } else { (raw_mode as u16) & KAUTH_POSIX_PERMS_MASK };

        if xsec_va == KAUTH_FILESEC_NONE {
            self.update_posix_attrs_preserving_acl(norm_path, new_uid, new_gid, new_mode);
        } else if xsec_va == KAUTH_FILESEC_REMOVEACL {
            let _ = self.remove_path_acl(norm_path);
            self.update_posix_attrs_preserving_acl(norm_path, new_uid, new_gid, new_mode);
        } else {
            let fsec = read_user_filesec(proc, xsec_va)?;
            self.set_path_security(norm_path, new_uid, new_gid, new_mode, Some(fsec));
        }
        if raw_mode != KAUTH_MODE_UNCHANGED {
            let _ = proc.vfs.chmod_path(norm_path, new_mode, follow_leaf);
        }
        Ok(())
    }

    /// Handles `#282 chmod_extended(user_addr_t path, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_chmod_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let raw_norm = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let norm_path = proc.vfs.resolve_path_with_symlinks(&raw_norm, true)?;
        self.apply_chmod_extended_on_path(proc, &norm_path, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg3_r10 as i32, frame.arg4_r8, true)?;
        Ok(0)
    }

    /// Handles `#283 fchmod_extended(int fd, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_fchmod_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let fd_path = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
        let norm_path = proc.vfs.resolve_path_with_symlinks(&fd_path, false).unwrap_or(fd_path);
        self.apply_chmod_extended_on_path(proc, &norm_path, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg3_r10 as i32, frame.arg4_r8, false)?;
        Ok(0)
    }

    /// Helper for `#279/#280/#281` `stat_extended/lstat_extended/fstat_extended` `xsecurity` readout.
    pub fn handle_sys_xsecurity_readout(&self, proc: &BsdProcess, norm_path: &str, xsecurity_va: u64, xsecurity_size_va: u64) -> BsdResult<()> {
        if xsecurity_size_va == 0 {
            return if xsecurity_va == 0 { Ok(()) } else { Err(Errno::Einval) };
        }
        let raw_cap = vm_read_bytes(proc, xsecurity_size_va, KAUTH_SIZE_T_WIRE_LEN)?;
        let buf_cap = u64::from_le_bytes([raw_cap[0], raw_cap[1], raw_cap[2], raw_cap[3], raw_cap[4], raw_cap[5], raw_cap[6], raw_cap[7]]) as usize;

        let Some(fsec_bytes) = self.get_path_filesec_bytes(norm_path) else {
            return vm_write_bytes(proc, xsecurity_size_va, &0u64.to_le_bytes());
        };
        let req_len = fsec_bytes.len();
        vm_write_bytes(proc, xsecurity_size_va, &(req_len as u64).to_le_bytes())?;
        if buf_cap < req_len { return Err(Errno::Erange); }
        if xsecurity_va == 0 { return Err(Errno::Efault); }
        vm_write_bytes(proc, xsecurity_va, &fsec_bytes)
    }

    /// Attaches or updates `xsecurity` metadata on `#277 open_extended`.
    pub fn handle_sys_open_extended_xsec(&self, proc: &BsdProcess, norm_path: &str, frame: &SyscallFrame) -> BsdResult<()> {
        let (flags, raw_uid, raw_gid, raw_mode, xsec_va) = (
            frame.arg1_rsi as i32, frame.arg2_rdx as u32, frame.arg3_r10 as u32,
            (frame.arg4_r8 as u16) & KAUTH_POSIX_PERMS_MASK, frame.arg5_r9,
        );
        let resolved = proc.vfs.resolve_path_with_symlinks(norm_path, true).unwrap_or_else(|_| String::from(norm_path));
        if xsec_va == KAUTH_FILESEC_REMOVEACL {
            let _ = self.remove_path_acl(&resolved);
            return Ok(());
        }
        if xsec_va == KAUTH_FILESEC_NONE && ((flags & O_CREAT) == 0 || self.get_path_security(&resolved).is_some()) {
            return Ok(());
        }
        let (eff_uid, eff_gid, filesec) = self.resolve_create_ids_and_fsec(proc, raw_uid, raw_gid, xsec_va)?;
        if filesec.is_none() && raw_uid == KAUTH_ID_UNCHANGED && raw_gid == KAUTH_ID_UNCHANGED && raw_mode == 0 {
            return Ok(());
        }
        let eff_mode = if raw_mode != 0 {
            let _ = proc.vfs.chmod_path(&resolved, raw_mode, false);
            raw_mode
        } else {
            proc.vfs.stat_path_ex(&resolved, false).map(|st| st.mode & KAUTH_POSIX_PERMS_MASK).unwrap_or(KAUTH_DEFAULT_FILE_MODE)
        };
        self.set_path_security(&resolved, eff_uid, eff_gid, eff_mode, filesec);
        Ok(())
    }

    /// Handles `#284 access_extended(user_addr_t entries, size_t size, user_addr_t results, uid_t uid)`.
    pub fn handle_sys_access_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (entries_va, size, results_va, req_uid) = (frame.arg0_rdi, frame.arg1_rsi as usize, frame.arg2_rdx, frame.arg3_r10 as u32);
        if entries_va == 0 || results_va == 0 { return Err(Errno::Efault); }
        if size < ACCESSX_DESCRIPTOR_SIZE || size > ACCESSX_MAX_TABLESIZE { return Err(Errno::Einval); }

        let (caller_euid, caller_ruid, caller_egid) = (
            proc.euid.load(Ordering::Acquire), proc.ruid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire),
        );
        let (check_uid, check_gid) = if caller_euid == 0 {
            if req_uid == 0 || req_uid == KAUTH_ID_UNCHANGED { (0, caller_egid) } else { (req_uid, KAUTH_DEFAULT_NONROOT_GID) }
        } else if req_uid == 0 || req_uid == KAUTH_ID_UNCHANGED || req_uid == caller_euid {
            (caller_euid, caller_egid)
        } else if req_uid == caller_ruid {
            (caller_ruid, proc.gid.load(Ordering::Acquire))
        } else {
            return Err(Errno::Eperm);
        };

        let raw_buf = vm_read_bytes(proc, entries_va, size)?;
        let base_cwd = proc.cwd.lock().clone();
        let results = self.evaluate_accessx_batch(&base_cwd, &raw_buf, check_uid, check_gid, |p| {
            self.vfs_fallback_attrs(proc, p, true).ok()
        })?;

        let mut out_bytes = Vec::with_capacity(results.len() * 4);
        for code in results { out_bytes.extend_from_slice(&code.to_le_bytes()); }
        vm_write_bytes(proc, results_va, &out_bytes)?;
        Ok(0)
    }

    /// Formats `sysctl kern.kauth_acl_ext_summary` (`[1, 183]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "acl_nodes={} filesec_sets={} filesec_gets={} accessx_calls={} ace_permits={} ace_denies={}",
            self.acl_nodes.load(Ordering::Acquire),
            self.filesec_sets.load(Ordering::Relaxed),
            self.filesec_gets.load(Ordering::Relaxed),
            self.accessx_calls.load(Ordering::Relaxed),
            self.ace_permits.load(Ordering::Relaxed),
            self.ace_denies.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub fn telemetry_summary(&self) -> String { self.format_summary() }
}
