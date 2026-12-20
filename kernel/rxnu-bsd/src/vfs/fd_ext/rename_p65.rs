#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — rename_with_flags implementation.

use super::*;

impl RamFs {
    pub fn rename_with_flags(&self, old_path: &str, new_path: &str, flags: u32) -> BsdResult<()> {
        let known = RENAME_SECLUDE_DARWIN
            | RENAME_SWAP_DARWIN
            | RENAME_EXCL_DARWIN
            | RENAME_NOFOLLOW_ANY_DARWIN
            | RENAME_RESOLVE_BENEATH_DARWIN;
        if (flags & !known) != 0
            || (flags & (RENAME_SWAP_DARWIN | RENAME_EXCL_DARWIN))
                == (RENAME_SWAP_DARWIN | RENAME_EXCL_DARWIN)
        {
            return Err(Errno::Einval);
        }
        if (flags & RENAME_NOFOLLOW_ANY_DARWIN) != 0 {
            self.check_nofollow_any_path(old_path)?;
            self.check_nofollow_any_path(new_path)?;
        }
        let (old_folded, new_folded) = {
            let g = self.files.lock();
            (
                self.resolve_with_mounts(&g, old_path, false)?,
                self.resolve_with_mounts(&g, new_path, false)?,
            )
        };
        if old_folded == "/" || new_folded == "/" {
            return Err(Errno::Einval);
        }
        let imm_flags = UF_IMMUTABLE_DARWIN | SF_IMMUTABLE_DARWIN;
        if (self.get_path_bsd_flags(&old_folded, false) & imm_flags) != 0 {
            return Err(Errno::Eperm);
        }
        let old_st = self.stat_path_ex(&old_folded, false)?;
        let dst_st_opt = self.stat_path_ex(&new_folded, false).ok();
        let dst_block_flags = imm_flags | SF_NOUNLINK_DARWIN;
        if dst_st_opt.is_some() && (self.get_path_bsd_flags(&new_folded, false) & dst_block_flags) != 0 {
            return Err(Errno::Eperm);
        }
        if (flags & RENAME_EXCL_DARWIN) != 0 && dst_st_opt.is_some() {
            return Err(Errno::Eexist);
        }
        let old_slash = format!("{}/", old_folded);
        let new_slash = format!("{}/", new_folded);
        if (flags & RENAME_SWAP_DARWIN) != 0 {
            if dst_st_opt.is_none() {
                return Err(Errno::Enoent);
            }
            if old_folded == new_folded {
                return Ok(());
            }
            if new_folded.starts_with(&old_slash) || old_folded.starts_with(&new_slash) {
                return Err(Errno::Einval);
            }
            let tmp = format!("{}.__rxnu_swap__", old_folded);
            self.relocate_ramfs_subtree_once(&old_folded, &tmp)?;
            if let Err(e) = self.relocate_ramfs_subtree_once(&new_folded, &old_folded) {
                let _ = self.relocate_ramfs_subtree_once(&tmp, &old_folded);
                return Err(e);
            }
            self.relocate_ramfs_subtree_once(&tmp, &new_folded)?;
            return Ok(());
        }
        if old_folded == new_folded {
            return Ok(());
        }
        if new_folded.starts_with(&old_slash) {
            return Err(Errno::Einval);
        }
        let old_is_dir = (old_st.mode & 0o170000) == 0o040000;
        if let Some(dst_st) = dst_st_opt {
            let dst_is_dir = (dst_st.mode & 0o170000) == 0o040000;
            if old_is_dir && !dst_is_dir {
                return Err(Errno::Enotdir);
            }
            if !old_is_dir && dst_is_dir {
                return Err(Errno::Eisdir);
            }
            if old_is_dir && dst_is_dir && !self.list_dir_entries(&new_folded)?.is_empty() {
                return Err(Errno::Enotempty);
            }
        }
        self.relocate_ramfs_subtree_once(&old_folded, &new_folded)
    }
}
