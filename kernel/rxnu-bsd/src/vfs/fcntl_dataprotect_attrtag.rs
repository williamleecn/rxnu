#![forbid(unsafe_code)]

//! Phase LXIII (`M311`, `v62.0.0` GA) — Darwin 25 `fcntl` Data Protection Classes
//! (`F_GETPROTECTIONCLASS = 63`, `F_SETPROTECTIONCLASS = 64`, `F_GETPROTECTIONLEVEL = 77`)
//! & `F_ATTRIBUTION_TAG` (`111`, 272-byte `x86_64` Darwin `struct fattributiontag`) Engine
//! for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use super::*;
use crate::proc::BsdProcess;

/// `fcntl` command numbers (`<sys/fcntl.h>`).
pub const F_GETPROTECTIONCLASS: i32 = 63;
pub const F_SETPROTECTIONCLASS: i32 = 64;
pub const F_GETPROTECTIONLEVEL: i32 = 77;
pub const F_ATTRIBUTION_TAG: i32 = 111;
pub const F_NOCACHE_EXT: i32 = 112;
pub const F_ADDSIGS_MAIN_BINARY: i32 = 113;
pub const F_DIRLSEEK: i32 = 114;

/// Darwin / APFS Data Protection classes (`<sys/fcntl.h>` / `<sys/cprotect.h>`).
pub const PROTECTION_CLASS_DEFAULT: i32 = 0;
pub const PROTECTION_CLASS_A: i32 = 1;
pub const PROTECTION_CLASS_B: i32 = 2;
pub const PROTECTION_CLASS_C: i32 = 3;
pub const PROTECTION_CLASS_D: i32 = 4;
pub const PROTECTION_CLASS_E: i32 = 5;
pub const PROTECTION_CLASS_F: i32 = 6;
pub const PROTECTION_CLASS_CX: i32 = 7;

/// Darwin volume Data Protection tier (`F_GETPROTECTIONLEVEL = 77`).
pub const PROTECTION_LEVEL_TIER2: i32 = 2;

/// `F_ATTRIBUTION_TAG` (`111`) operation & inheritance flags (`<sys/fcntl.h>`).
pub const ATTRIBUTION_TAG_CREATE: u32 = 0x0000_0001;
pub const ATTRIBUTION_TAG_DELETE: u32 = 0x0000_0002;
pub const ATTRIBUTION_TAG_QUERY: u32 = 0x0000_0004;
pub const ATTRIBUTION_TAG_NO_INHERIT: u32 = 0x0000_0008;

const ATTRIBUTION_TAG_ACTION_MASK: u32 =
    ATTRIBUTION_TAG_CREATE | ATTRIBUTION_TAG_DELETE | ATTRIBUTION_TAG_QUERY;
const ATTRIBUTION_TAG_VALID_FLAGS_MASK: u32 =
    ATTRIBUTION_TAG_ACTION_MASK | ATTRIBUTION_TAG_NO_INHERIT;

/// Maximum `ft_attribution_name` buffer capacity in `struct fattributiontag` (`char[255]`).
pub const ATTRIBUTION_NAME_MAX: usize = 255;

/// 64-bit `x86_64` Darwin C ABI size of `struct fattributiontag` (`272` bytes):
/// `ft_flags: u32` (`0..4`), pad (`4..8`), `ft_hash: u64` (`8..16`),
/// `ft_attribution_name: [u8; 255]` (`16..271`), trailing pad (`271..272`).
pub const FATTRIBUTIONTAG_WIRE_SIZE: usize = 272;

/// 272-byte 64-bit Darwin `struct fattributiontag` wire representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FAttributionTagWire {
    pub ft_flags: u32,
    pub ft_hash: u64,
    pub ft_attribution_name: [u8; ATTRIBUTION_NAME_MAX],
}

impl Default for FAttributionTagWire {
    fn default() -> Self {
        Self {
            ft_flags: 0,
            ft_hash: 0,
            ft_attribution_name: [0u8; ATTRIBUTION_NAME_MAX],
        }
    }
}

impl FAttributionTagWire {
    pub const SIZE: usize = FATTRIBUTIONTAG_WIRE_SIZE;

    pub fn with_name(ft_flags: u32, name: &str) -> BsdResult<Self> {
        let bytes = name.as_bytes();
        if bytes.len() >= ATTRIBUTION_NAME_MAX || bytes.contains(&0) {
            return Err(Errno::Einval);
        }
        let mut buf = [0u8; ATTRIBUTION_NAME_MAX];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            ft_flags,
            ft_hash: 0,
            ft_attribution_name: buf,
        })
    }

    pub fn encode_le(&self) -> [u8; FATTRIBUTIONTAG_WIRE_SIZE] {
        let mut out = [0u8; FATTRIBUTIONTAG_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.ft_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.ft_hash.to_le_bytes());
        out[16..271].copy_from_slice(&self.ft_attribution_name);
        out
    }

    pub fn decode_le(raw: &[u8]) -> Option<Self> {
        if raw.len() < FATTRIBUTIONTAG_WIRE_SIZE {
            return None;
        }
        let ft_flags = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let ft_hash = u64::from_le_bytes(raw[8..16].try_into().ok()?);
        let mut ft_attribution_name = [0u8; ATTRIBUTION_NAME_MAX];
        ft_attribution_name.copy_from_slice(&raw[16..271]);
        Some(Self {
            ft_flags,
            ft_hash,
            ft_attribution_name,
        })
    }

    pub fn decode_cstr_name(&self) -> BsdResult<&str> {
        let Some(nul_pos) = self.ft_attribution_name.iter().position(|&b| b == 0) else {
            return Err(Errno::Einval);
        };
        core::str::from_utf8(&self.ft_attribution_name[..nul_pos]).map_err(|_| Errno::Einval)
    }
}

/// Computes deterministic non-zero 64-bit FNV-1a hash for a Darwin attribution tag name.
pub fn compute_attribution_tag_fnv1a64(name: &str) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in name.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    if h == 0 { 1 } else { h }
}

/// Stored per-vnode Darwin attribution tag metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAttributionTag {
    pub name: String,
    pub hash: u64,
    pub no_inherit: bool,
}

const DATAPROTECT_SHARDS: usize = 16;

#[repr(align(64))]
struct ProtectionClassShard(IrqRwLock<BTreeMap<String, i32>>);

impl ProtectionClassShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct AttributionTagShard(IrqRwLock<BTreeMap<String, StoredAttributionTag>>);

impl AttributionTagShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn dataprotect_shard_index(canon_path: &str) -> usize {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in canon_path.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    let mut x = h.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x as usize) & (DATAPROTECT_SHARDS - 1)
}

/// Safe-Rust 16-shard 64B-aligned per-vnode Data Protection class & `F_ATTRIBUTION_TAG` store attached to `RamFs`.
pub struct VfsDataProtectAttrTagEngine {
    protection_class_count: core::sync::atomic::AtomicUsize,
    attribution_tag_count: core::sync::atomic::AtomicUsize,
    protection_classes: [ProtectionClassShard; DATAPROTECT_SHARDS],
    attribution_tags: [AttributionTagShard; DATAPROTECT_SHARDS],
}

impl Default for VfsDataProtectAttrTagEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsDataProtectAttrTagEngine {
    pub fn new() -> Self {
        Self {
            protection_class_count: core::sync::atomic::AtomicUsize::new(0),
            attribution_tag_count: core::sync::atomic::AtomicUsize::new(0),
            protection_classes: core::array::from_fn(|_| ProtectionClassShard::new()),
            attribution_tags: core::array::from_fn(|_| AttributionTagShard::new()),
        }
    }

    #[inline]
    pub fn protection_class_entry_count(&self) -> usize {
        self.protection_class_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn attribution_tag_entry_count(&self) -> usize {
        self.attribution_tag_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn shard_alignment_bytes() -> usize {
        core::mem::align_of::<ProtectionClassShard>()
            .min(core::mem::align_of::<AttributionTagShard>())
    }

    pub fn get_protection_class_for_canon(&self, canon_path: &str) -> i32 {
        if self.protection_class_count.load(Ordering::Acquire) == 0 {
            return PROTECTION_CLASS_D;
        }
        let idx = dataprotect_shard_index(canon_path);
        self.protection_classes[idx]
            .0
            .read()
            .get(canon_path)
            .copied()
            .unwrap_or(PROTECTION_CLASS_D)
    }

    pub fn set_protection_class_for_canon(&self, canon_path: &str, raw_class: i32) -> BsdResult<()> {
        if !(PROTECTION_CLASS_DEFAULT..=PROTECTION_CLASS_CX).contains(&raw_class) {
            return Err(Errno::Einval);
        }
        let effective = if raw_class == PROTECTION_CLASS_DEFAULT {
            PROTECTION_CLASS_D
        } else {
            raw_class
        };
        let idx = dataprotect_shard_index(canon_path);
        let mut g = self.protection_classes[idx].0.write();
        if g.insert(String::from(canon_path), effective).is_none() {
            self.protection_class_count.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub fn create_attribution_tag_for_canon(
        &self,
        canon_path: &str,
        name: &str,
        no_inherit: bool,
    ) -> BsdResult<u64> {
        if name.is_empty() || name.len() >= ATTRIBUTION_NAME_MAX || name.as_bytes().contains(&0) {
            return Err(Errno::Einval);
        }
        let hash = compute_attribution_tag_fnv1a64(name);
        let idx = dataprotect_shard_index(canon_path);
        let mut g = self.attribution_tags[idx].0.write();
        if g.insert(
            String::from(canon_path),
            StoredAttributionTag {
                name: String::from(name),
                hash,
                no_inherit,
            },
        )
        .is_none()
        {
            self.attribution_tag_count.fetch_add(1, Ordering::Release);
        }
        Ok(hash)
    }

    pub fn query_attribution_tag_for_canon(&self, canon_path: &str) -> Option<StoredAttributionTag> {
        if self.attribution_tag_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let idx = dataprotect_shard_index(canon_path);
        self.attribution_tags[idx].0.read().get(canon_path).cloned()
    }

    pub fn delete_attribution_tag_for_canon(
        &self,
        canon_path: &str,
        expected_name: &str,
    ) -> BsdResult<()> {
        if self.attribution_tag_count.load(Ordering::Acquire) == 0 {
            return if !expected_name.is_empty() {
                Err(Errno::Enoattr)
            } else {
                Ok(())
            };
        }
        let idx = dataprotect_shard_index(canon_path);
        let mut g = self.attribution_tags[idx].0.write();
        match g.get(canon_path) {
            Some(existing) => {
                if !expected_name.is_empty() && existing.name != expected_name {
                    return Err(Errno::Enoattr);
                }
                g.remove(canon_path);
                self.attribution_tag_count.fetch_sub(1, Ordering::Release);
                Ok(())
            }
            None => {
                if !expected_name.is_empty() {
                    Err(Errno::Enoattr)
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn resolve_canonical_vnode_fd_path(proc: &BsdProcess, fd: i32) -> BsdResult<String> {
    let (mode, raw_path_opt) = {
        let fds = proc.fds.read();
        let st = fds.stat_fd_ex(fd)?;
        (st.mode, fds.get_fd_path(fd).ok())
    };
    let raw_path = raw_path_opt.ok_or(Errno::Einval)?;
    let follow = (mode & 0o170000) != 0o120000;
    let resolved = proc
        .vfs
        .resolve_path_with_symlinks(&raw_path, follow)
        .unwrap_or(raw_path);
    Ok(proc.vfs.fold_firmlink_path(&resolved))
}

/// Evaluates `F_GETPROTECTIONCLASS` (`63`), `F_SETPROTECTIONCLASS` (`64`),
/// `F_GETPROTECTIONLEVEL` (`77`), and `F_ATTRIBUTION_TAG` (`111`) on `fd`.
pub fn handle_fcntl_dataprotect_or_attrtag(
    proc: &BsdProcess,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    match cmd {
        F_GETPROTECTIONLEVEL => {
            let _ = proc.fds.read().stat_fd_ex(fd)?;
            Ok(i64::from(PROTECTION_LEVEL_TIER2))
        }
        F_GETPROTECTIONCLASS => {
            let canon = resolve_canonical_vnode_fd_path(proc, fd)?;
            let cls = proc.vfs.dataprotect_attrtag.get_protection_class_for_canon(&canon);
            Ok(i64::from(cls))
        }
        F_SETPROTECTIONCLASS => {
            let canon = resolve_canonical_vnode_fd_path(proc, fd)?;
            proc.vfs
                .dataprotect_attrtag
                .set_protection_class_for_canon(&canon, arg as i32)?;
            Ok(0)
        }
        F_ATTRIBUTION_TAG => {
            let canon = resolve_canonical_vnode_fd_path(proc, fd)?;
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg, FATTRIBUTIONTAG_WIRE_SIZE)
                .map_err(Errno::from_kern_return)?;
            let mut wire = FAttributionTagWire::decode_le(&raw).ok_or(Errno::Efault)?;
            if (wire.ft_flags & !ATTRIBUTION_TAG_VALID_FLAGS_MASK) != 0 {
                return Err(Errno::Einval);
            }
            let action = wire.ft_flags & ATTRIBUTION_TAG_ACTION_MASK;
            if action.count_ones() != 1 {
                return Err(Errno::Einval);
            }
            match action {
                ATTRIBUTION_TAG_CREATE => {
                    let name = wire.decode_cstr_name()?;
                    let no_inherit = (wire.ft_flags & ATTRIBUTION_TAG_NO_INHERIT) != 0;
                    let hash = proc
                        .vfs
                        .dataprotect_attrtag
                        .create_attribution_tag_for_canon(&canon, name, no_inherit)?;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg + 8, &hash.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                    Ok(0)
                }
                ATTRIBUTION_TAG_QUERY => {
                    wire.ft_attribution_name = [0u8; ATTRIBUTION_NAME_MAX];
                    if let Some(stored) = proc
                        .vfs
                        .dataprotect_attrtag
                        .query_attribution_tag_for_canon(&canon)
                    {
                        wire.ft_hash = stored.hash;
                        let nb = stored.name.as_bytes();
                        let take = nb.len().min(ATTRIBUTION_NAME_MAX - 1);
                        wire.ft_attribution_name[..take].copy_from_slice(&nb[..take]);
                    } else {
                        wire.ft_hash = 0;
                    }
                    let encoded = wire.encode_le();
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg + 8, &encoded[8..FATTRIBUTIONTAG_WIRE_SIZE])
                        .map_err(Errno::from_kern_return)?;
                    Ok(0)
                }
                ATTRIBUTION_TAG_DELETE => {
                    let req_name = wire.decode_cstr_name()?;
                    proc.vfs
                        .dataprotect_attrtag
                        .delete_attribution_tag_for_canon(&canon, req_name)?;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg + 8, &0u64.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                    Ok(0)
                }
                _ => Err(Errno::Einval),
            }
        }
        _ => Err(Errno::Einval),
    }
}

impl RamFs {
    pub fn format_proc_table(&self) -> Vec<u8> {
        let g = self.proc_signals.read();
        let mut out = String::from("PID\tPGID\tUID\tCMD\n");
        if g.values().any(|m| m.sigs.strong_count() == 0) {
            drop(g);
            let mut gw = self.proc_signals.write();
            gw.retain(|_, m| m.sigs.strong_count() > 0);
            for (&pid, m) in gw.iter() {
                let pgid = m.pgid.load(Ordering::Acquire);
                let uid = m.uid.load(Ordering::Acquire);
                let name = m.comm.read().clone();
                out.push_str(&format!("{}\t{}\t{}\t{}\n", pid, pgid, uid, name));
            }
        } else {
            for (&pid, m) in g.iter() {
                let pgid = m.pgid.load(Ordering::Acquire);
                let uid = m.uid.load(Ordering::Acquire);
                let name = m.comm.read().clone();
                out.push_str(&format!("{}\t{}\t{}\t{}\n", pid, pgid, uid, name));
            }
        }
        out.into_bytes()
    }

    pub fn encode_darwin_kinfo_procs(&self, what: i32, flag: i32) -> Vec<u8> {
        crate::macos_cli_top_ps::encode_kern_proc_kinfo_list(self, what, flag)
    }

    pub fn encode_darwin_procargs2(&self, target_pid: u32) -> BsdResult<Vec<u8>> {
        crate::macos_cli_top_ps::encode_kern_procargs2(self, target_pid)
    }
}
