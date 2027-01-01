#![forbid(unsafe_code)]

//! Path-prefix ACL relocation and Darwin `ALLOW`/`DENY` ACE + POSIX fallback
//! `evaluate_access` / `evaluate_accessx_batch` engines for `KauthAclExtSubsystem`.

use super::*;
use alloc::format;

impl KauthAclExtSubsystem {
    /// Relocates extended security attributes for `old_norm` and all `old_norm/...` descendants to `new_norm`.
    pub fn relocate_path_prefix(&self, old_norm: &str, new_norm: &str) {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return;
        }
        let (old_key, new_key) = (canonical_sec_key(old_norm), canonical_sec_key(new_norm));
        if old_key.is_empty() || new_key.is_empty() || old_key == new_key {
            return;
        }
        let old_prefix = format!("{}/", old_key);
        let new_prefix = format!("{}/", new_key);
        let mut relocated: Vec<(String, ExtendedSecurityAttr)> = Vec::new();
        for idx in 0..KAUTH_ACL_EXT_SHARDS {
            let mut map = self.write_entry_shard_idx(idx);
            if map.is_empty() {
                continue;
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
            for k in moved {
                if let Some(val) = map.remove(&k) {
                    let dst = if k == old_key {
                        new_key.clone()
                    } else {
                        format!("{}{}", new_prefix, &k[old_prefix.len()..])
                    };
                    relocated.push((dst, val));
                }
            }
        }
        for (dst, val) in relocated {
            let mut map = self.write_entry_shard(&dst);
            map.insert(dst, val);
        }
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
        let stored = if self.active_entries.load(Ordering::Acquire) == 0 {
            None
        } else {
            let key = canonical_sec_key(path);
            let idx = kauth_acl_ext_shard_index(&key);
            self.entries[idx].0.read().get(&key).cloned()
        };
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
                    if ace.ace_applicable == KAUTH_WKG_NOBODY_GUID {
                        continue;
                    }
                    let matches_wkg = (ace.ace_applicable == KAUTH_WKG_EVERYBODY_GUID)
                        || (ace.ace_applicable == KAUTH_WKG_OWNER_GUID && caller_uid == owner_uid)
                        || (ace.ace_applicable == KAUTH_WKG_GROUP_GUID && caller_gid == owner_gid);
                    if ace.ace_applicable != caller_uid_guid
                        && ace.ace_applicable != caller_gid_guid
                        && !matches_wkg
                    {
                        continue;
                    }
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

    /// Computes inherited child `KauthFileSec` from parent directory `FILE_INHERIT`/`DIRECTORY_INHERIT` ACEs.
    pub fn inherit_parent_acl_for_child(&self, parent_path: &str, is_dir: bool) -> Option<KauthFileSec> {
        if self.acl_nodes.load(Ordering::Acquire) == 0 {
            return None;
        }
        let key = canonical_sec_key(parent_path);
        let idx = kauth_acl_ext_shard_index(&key);
        let parent_fsec = self.entries[idx].0.read().get(&key)?.filesec.clone()?;
        if parent_fsec.acl_entrycount == KAUTH_FILESEC_NOACL || (parent_fsec.acl_flags & KAUTH_ACL_DEFER_INHERIT) != 0 {
            return None;
        }
        let mut child_aces = Vec::new();
        for ace in &parent_fsec.acl_entries {
            let want = if is_dir { KAUTH_ACE_DIRECTORY_INHERIT } else { KAUTH_ACE_FILE_INHERIT };
            if (ace.ace_flags & want) == 0 { continue; }
            let mut flags = (ace.ace_flags | KAUTH_ACE_INHERITED) & !KAUTH_ACE_ONLY_INHERIT;
            if !is_dir || (ace.ace_flags & KAUTH_ACE_LIMIT_INHERIT) != 0 {
                flags &= !(KAUTH_ACE_FILE_INHERIT | KAUTH_ACE_DIRECTORY_INHERIT | KAUTH_ACE_LIMIT_INHERIT);
            }
            let mut inherited = *ace;
            inherited.ace_flags = flags;
            child_aces.push(inherited);
            if child_aces.len() >= KAUTH_ACL_MAX_ENTRIES { break; }
        }
        if child_aces.is_empty() { return None; }
        Some(KauthFileSec {
            fsec_magic: KAUTH_FILESEC_MAGIC,
            fsec_owner: parent_fsec.fsec_owner,
            fsec_group: parent_fsec.fsec_group,
            acl_entrycount: child_aces.len() as u32,
            acl_flags: 0,
            acl_entries: child_aces,
        })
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
        self.evaluate_accessx_batch_with_flags(base_cwd, raw_buf, caller_uid, caller_gid, path_exists_fn, |_| 0)
    }

    /// Evaluates `#284 access_extended` with BSD immutable/append flag checks (`UF_*`/`SF_*`).
    pub fn evaluate_accessx_batch_with_flags(
        &self,
        base_cwd: &str,
        raw_buf: &[u8],
        caller_uid: u32,
        caller_gid: u32,
        path_exists_fn: impl Fn(&str) -> Option<(u32, u32, u16)>,
        path_bsd_flags_fn: impl Fn(&str) -> u32,
    ) -> Result<Vec<i32>, Errno> {
        if raw_buf.len() > ACCESSX_MAX_TABLESIZE {
            return Err(Errno::Enomem);
        }
        if raw_buf.len() < ACCESSX_DESCRIPTOR_SIZE + 2 {
            return Err(Errno::Einval);
        }
        let first_off = read_u32_le(raw_buf, 0) as usize;
        if first_off < ACCESSX_DESCRIPTOR_SIZE || first_off >= raw_buf.len() {
            return Err(Errno::Einval);
        }

        let (mut nent, mut cursor, mut min_str_off) = (0usize, 0usize, first_off);
        while nent < ACCESSX_MAX_DESCRIPTORS
            && cursor + ACCESSX_DESCRIPTOR_SIZE <= min_str_off
            && cursor + ACCESSX_DESCRIPTOR_SIZE <= raw_buf.len()
        {
            let off = read_u32_le(raw_buf, cursor) as usize;
            let after_this = cursor + ACCESSX_DESCRIPTOR_SIZE;
            if off != 0 {
                if off < after_this || off >= raw_buf.len() {
                    break;
                }
                if off < min_str_off {
                    min_str_off = off;
                }
            }
            nent += 1;
            cursor = after_this;
        }
        if nent == 0 || cursor > min_str_off {
            return Err(Errno::Einval);
        }

        self.accessx_calls.fetch_add(1, Ordering::Relaxed);
        let string_table_start = cursor;
        let mut descs = Vec::with_capacity(nent);
        for idx in 0..nent {
            let base = idx * ACCESSX_DESCRIPTOR_SIZE;
            descs.push(AccessxDescriptor::decode(&raw_buf[base..base + ACCESSX_DESCRIPTOR_SIZE]));
        }

        let mut results = Vec::with_capacity(nent);
        let mut prev_raw_path: Option<&str> = None;
        let einval = Errno::Einval.code() as i32;
        let enoent = Errno::Enoent.code() as i32;
        let eacces = Errno::Eacces.code() as i32;

        for idx in 0..nent {
            let Some(desc) = descs[idx] else {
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
            if desc.ad_flags < 0 || (desc.ad_flags & !ACCESSX_VALID_MASK) != 0 { results.push(einval); continue; }
            if raw_name.is_empty() { results.push(enoent); continue; }
            let norm_path = match resolve_cwd_path(base_cwd, raw_name) {
                Ok(p) => p,
                Err(e) => { results.push(e.code() as i32); continue; }
            };
            let Some(fb) = path_exists_fn(&norm_path) else { results.push(enoent); continue; };

            let mut want_parent_delete = (desc.ad_flags & AD_DELETE_OK) != 0;
            if !want_parent_delete && desc.ad_name_offset != 0 {
                for next in &descs[idx + 1..] {
                    if let Some(nd) = next {
                        if nd.ad_name_offset != 0 { break; }
                        if (nd.ad_flags & AD_DELETE_OK) != 0 { want_parent_delete = true; break; }
                    }
                }
            }

            let bflags = path_bsd_flags_fn(&norm_path);
            let imm_mask = crate::vfs::consts::UF_IMMUTABLE_DARWIN | crate::vfs::consts::SF_IMMUTABLE_DARWIN;
            let app_mask = crate::vfs::consts::UF_APPEND_DARWIN | crate::vfs::consts::SF_APPEND_DARWIN;
            let mut_flags = AD_W_OK | AD_WRITE_OK | AD_APPEND_OK | AD_DELETE_OK | AD_WATTR_OK | AD_WEXT_OK | AD_WPERM_OK | AD_CHOWN_OK;
            if (bflags & imm_mask) != 0 && (desc.ad_flags & mut_flags) != 0 {
                results.push(Errno::Eperm.code() as i32); continue;
            }
            if (bflags & app_mask) != 0 && (desc.ad_flags & (AD_W_OK | AD_WRITE_OK | AD_DELETE_OK)) != 0 {
                results.push(Errno::Eperm.code() as i32); continue;
            }

            let mut rights = 0u32;
            if (desc.ad_flags & ACCESS_EXTENDED_MASK) != 0 {
                rights |= ((desc.ad_flags & ACCESS_EXTENDED_MASK) as u32) >> 8;
            }
            if (desc.ad_flags & AD_R_OK) != 0 { rights |= KAUTH_VNODE_READ_DATA; }
            if (desc.ad_flags & AD_W_OK) != 0 { rights |= KAUTH_VNODE_WRITE_DATA; }
            if (desc.ad_flags & AD_X_OK) != 0 { rights |= KAUTH_VNODE_EXECUTE; }

            if (desc.ad_flags & AD_CHOWN_OK) != 0 && caller_uid != 0 && caller_uid != fb.0 {
                results.push(eacces); continue;
            }
            if want_parent_delete && (desc.ad_flags & AD_DELETE_OK) != 0 {
                let parent = match norm_path.rfind('/') {
                    Some(0) | None => "/",
                    Some(pos) => &norm_path[..pos],
                };
                if let Some(pfb) = path_exists_fn(parent) {
                    let sticky_blocked = (pfb.2 & 0o1000) != 0 && caller_uid != 0 && caller_uid != pfb.0 && caller_uid != fb.0;
                    if sticky_blocked {
                        results.push(eacces); continue;
                    }
                    if let Err(e) = self.evaluate_access(parent, caller_uid, caller_gid, KAUTH_VNODE_DELETE_CHILD, Some(pfb)) {
                        results.push(e.code() as i32); continue;
                    }
                }
            }

            match self.evaluate_access(&norm_path, caller_uid, caller_gid, rights, Some(fb)) {
                Ok(()) => results.push(0),
                Err(e) => results.push(e.code() as i32),
            }
        }
        Ok(results)
    }
}
