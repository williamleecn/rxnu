#![forbid(unsafe_code)]
//! Phase LIX (`M291`) — APFS Copy-on-Write Extent Cloning (`clonefileat` / `fclonefileat`)
//! & `fs_snapshot` (`SYS_fs_snapshot = 518`) Point-in-Time Volume Snapshot Engine.

use crate::consts::{
    APFS_BLOCK_SIZE, INODE_WAS_CLONED, INODE_WAS_EVER_CLONED, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
};
use alloc::{boxed::Box, collections::BTreeMap, string::String, vec, vec::Vec};

pub type DarwinErrno = i32;
pub const ENOENT: DarwinErrno = 2;
pub const EBUSY: DarwinErrno = 16;
pub const EEXIST: DarwinErrno = 17;
pub const EINVAL: DarwinErrno = 22;
pub const ENOSPC: DarwinErrno = 28;
pub const ELOOP: DarwinErrno = 62;
pub const ENAMETOOLONG: DarwinErrno = 63;
pub const SYS_CLONEFILEAT: u32 = 462;
pub const SYS_FCLONEFILEAT: u32 = 517;
pub const SYS_FS_SNAPSHOT: u32 = 518;
pub const CLONE_NOFOLLOW: u32 = 0x0001;
pub const CLONE_NOOWNERCOPY: u32 = 0x0002;
pub const CLONE_ACL: u32 = 0x0004;
pub const CLONE_NOFOLLOW_ANY: u32 = 0x0008;
pub const CLONE_VALID_FLAGS_MASK: u32 =
    CLONE_NOFOLLOW | CLONE_NOOWNERCOPY | CLONE_ACL | CLONE_NOFOLLOW_ANY;

pub const SNAPSHOT_OP_CREATE: u32 = 0x01;
pub const SNAPSHOT_OP_DELETE: u32 = 0x02;
pub const SNAPSHOT_OP_RENAME: u32 = 0x03;
pub const SNAPSHOT_OP_MOUNT: u32 = 0x04;
pub const SNAPSHOT_OP_REVERT: u32 = 0x05;
pub const APFS_SNAPSHOT_MAX_NAME_LEN: usize = 255;
pub const MNT_RDONLY: u32 = 0x0000_0001;
pub const EXTENT_FLAG_SHARED_COW: u32 = 0x0000_0001;
const BLOCK_BYTES: u64 = APFS_BLOCK_SIZE as u64;
const SECURITY_ACL_XATTR: &str = "com.apple.system.Security";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysExtent {
    pub phys_block: u64,
    pub block_count: u64,
    pub logical_offset: u64,
    pub flags: u32,
}

impl PhysExtent {
    pub const fn logical_end(&self) -> u64 { self.logical_offset + self.block_count * BLOCK_BYTES }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloneInodeRecord {
    pub inode_id: u64,
    pub parent_id: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size_bytes: u64,
    pub mtime_ns: u64,
    pub bsd_flags: u32,
    pub internal_flags: u64,
    pub acl: Option<Vec<u8>>,
    pub symlink_target: Option<String>,
    pub xattrs: BTreeMap<String, Vec<u8>>,
    pub extents: Vec<PhysExtent>,
}

impl CloneInodeRecord {
    fn base(inode_id: u64, parent_id: u64, mode: u16, uid: u32, gid: u32, mtime_ns: u64, bsd_flags: u32) -> Self {
        Self { inode_id, parent_id, mode, uid, gid, mtime_ns, bsd_flags, ..Self::default() }
    }
}

#[derive(Default)]
pub struct CowExtentTable {
    pub capacity_blocks: u64,
    pub allocated_blocks: u64,
    pub freed_blocks_total: u64,
    pub xid: u64,
    next_fresh_block: u64,
    refcounts: BTreeMap<u64, u32>,
    run_lengths: BTreeMap<u64, u64>,
    free_runs: BTreeMap<u64, u64>,
    block_data: BTreeMap<u64, Box<[u8; APFS_BLOCK_SIZE]>>,
    inodes: BTreeMap<u64, CloneInodeRecord>,
    paths: BTreeMap<String, u64>,
}

impl CowExtentTable {
    pub fn new(capacity_blocks: u64) -> Self {
        Self { capacity_blocks, xid: 1, next_fresh_block: 1, ..Self::default() }
    }
    pub const fn free_blocks(&self) -> u64 { self.capacity_blocks.saturating_sub(self.allocated_blocks) }
    pub fn refcounts(&self) -> &BTreeMap<u64, u32> { &self.refcounts }
    pub fn get_inode(&self, inode_id: u64) -> Option<&CloneInodeRecord> { self.inodes.get(&inode_id) }
    pub fn block_refcount(&self, phys_block: u64) -> u32 {
        self.run_lengths.range(..=phys_block).next_back()
            .filter(|(&rs, &rl)| phys_block < rs + rl)
            .and_then(|(&rs, _)| self.refcounts.get(&rs).copied())
            .unwrap_or(0)
    }
    fn insert_inode(&mut self, rec: CloneInodeRecord) -> Result<(), DarwinErrno> {
        if rec.inode_id == 0 { return Err(EINVAL); }
        if self.inodes.contains_key(&rec.inode_id) { return Err(EEXIST); }
        self.inodes.insert(rec.inode_id, rec);
        self.xid += 1;
        Ok(())
    }
    pub fn create_regular_inode(&mut self, id: u64, parent: u64, mode: u16, uid: u32, gid: u32, mtime_ns: u64, bsd_flags: u32) -> Result<(), DarwinErrno> {
        self.insert_inode(CloneInodeRecord::base(id, parent, (mode & !S_IFMT) | S_IFREG, uid, gid, mtime_ns, bsd_flags))
    }
    pub fn create_symlink_inode(&mut self, id: u64, parent: u64, target: &str, uid: u32, gid: u32, mtime_ns: u64) -> Result<(), DarwinErrno> {
        if target.is_empty() { return Err(EINVAL); }
        let mut rec = CloneInodeRecord::base(id, parent, S_IFLNK | 0o777, uid, gid, mtime_ns, 0);
        rec.size_bytes = target.len() as u64;
        rec.symlink_target = Some(String::from(target));
        self.insert_inode(rec)
    }
    pub fn bind_path(&mut self, path: &str, inode_id: u64) -> Result<(), DarwinErrno> {
        let norm = normalize_path(path)?;
        if !self.inodes.contains_key(&inode_id) { return Err(ENOENT); }
        if self.paths.contains_key(&norm) { return Err(EEXIST); }
        self.paths.insert(norm, inode_id);
        Ok(())
    }
    pub fn set_xattr(&mut self, inode_id: u64, name: &str, val: Vec<u8>) -> Result<(), DarwinErrno> {
        if name.is_empty() { return Err(EINVAL); }
        self.inodes.get_mut(&inode_id).ok_or(ENOENT)?.xattrs.insert(String::from(name), val);
        self.xid += 1;
        Ok(())
    }
    pub fn set_acl(&mut self, inode_id: u64, acl: Vec<u8>) -> Result<(), DarwinErrno> {
        let ino = self.inodes.get_mut(&inode_id).ok_or(ENOENT)?;
        ino.xattrs.insert(String::from(SECURITY_ACL_XATTR), acl.clone());
        ino.acl = Some(acl);
        self.xid += 1;
        Ok(())
    }
    fn allocate_raw_blocks(&mut self, count: u64) -> Result<u64, DarwinErrno> {
        if count == 0 { return Err(EINVAL); }
        if self.free_blocks() < count { return Err(ENOSPC); }
        let reused = self.free_runs.iter().find(|(_, &l)| l >= count).map(|(&s, &l)| (s, l));
        let start = if let Some((s, len)) = reused {
            self.free_runs.remove(&s);
            if len > count { self.free_runs.insert(s + count, len - count); }
            s
        } else if self.next_fresh_block - 1 + count <= self.capacity_blocks {
            let s = self.next_fresh_block;
            self.next_fresh_block += count;
            s
        } else {
            return Err(ENOSPC);
        };
        self.allocated_blocks += count;
        self.refcounts.insert(start, 1);
        self.run_lengths.insert(start, count);
        Ok(start)
    }
    fn mark_blocks_free(&mut self, start: u64, count: u64) {
        for b in start..start + count { self.block_data.remove(&b); }
        self.allocated_blocks -= count;
        self.freed_blocks_total += count;
        let (mut ms, mut ml) = (start, count);
        if let Some((ps, pl)) = self.free_runs.range(..start).next_back().map(|(&s, &l)| (s, l)).filter(|&(s, l)| s + l == start) {
            self.free_runs.remove(&ps);
            (ms, ml) = (ps, ml + pl);
        }
        if let Some(nl) = self.free_runs.remove(&(ms + ml)) { ml += nl; }
        self.free_runs.insert(ms, ml);
    }
    pub(crate) fn adjust_phys_range(&mut self, start: u64, len: u64, delta: i32) -> u64 {
        if len == 0 || delta == 0 { return 0; }
        let end = start + len;
        let first = self.run_lengths.range(..=start).next_back().map_or(start, |(&k, _)| k);
        let hits: Vec<(u64, u64, u32)> = self.run_lengths.range(first..end)
            .filter(|(&rs, &rl)| rs + rl > start)
            .map(|(&rs, &rl)| (rs, rl, self.refcounts.get(&rs).copied().unwrap_or(1)))
            .collect();
        let mut freed = 0u64;
        for (rs, rl, rc) in hits {
            let re = rs + rl;
            self.run_lengths.remove(&rs);
            self.refcounts.remove(&rs);
            if rs < start { self.run_lengths.insert(rs, start - rs); self.refcounts.insert(rs, rc); }
            if re > end { self.run_lengths.insert(end, re - end); self.refcounts.insert(end, rc); }
            let (ms, me) = (rs.max(start), re.min(end));
            let new_rc = (rc as i64 + delta as i64).max(0) as u32;
            if new_rc == 0 {
                self.mark_blocks_free(ms, me - ms);
                freed += me - ms;
            } else {
                self.run_lengths.insert(ms, me - ms);
                self.refcounts.insert(ms, new_rc);
            }
        }
        freed
    }
    pub fn allocate_extent(&mut self, inode_id: u64, logical_offset: u64, block_count: u64, flags: u32) -> Result<PhysExtent, DarwinErrno> {
        if block_count == 0 || (logical_offset % BLOCK_BYTES) != 0 { return Err(EINVAL); }
        let end_off = logical_offset.checked_add(block_count.checked_mul(BLOCK_BYTES).ok_or(EINVAL)?).ok_or(EINVAL)?;
        let ino = self.inodes.get(&inode_id).ok_or(ENOENT)?;
        if (ino.mode & S_IFMT) != S_IFREG { return Err(EINVAL); }
        if ino.extents.iter().any(|e| logical_offset < e.logical_end() && end_off > e.logical_offset) { return Err(EEXIST); }
        let ext = PhysExtent { phys_block: self.allocate_raw_blocks(block_count)?, block_count, logical_offset, flags };
        let ino = self.inodes.get_mut(&inode_id).ok_or(ENOENT)?;
        ino.extents.push(ext);
        ino.extents.sort_by_key(|e| e.logical_offset);
        ino.size_bytes = ino.size_bytes.max(end_off);
        self.xid += 1;
        Ok(ext)
    }
    pub fn clone_inode(&mut self, src_id: u64, dst_id: u64, dst_parent: u64, flags: u32, uid: u32, gid: u32) -> Result<(), DarwinErrno> {
        if dst_id == 0 || (flags & !CLONE_VALID_FLAGS_MASK) != 0 { return Err(EINVAL); }
        if self.inodes.contains_key(&dst_id) { return Err(EEXIST); }
        let resolved = self.resolve_clone_source(src_id, flags)?;
        let mut dst = self.inodes.get(&resolved).ok_or(ENOENT)?.clone();
        if (dst.mode & S_IFMT) == S_IFDIR { return Err(EINVAL); }
        for ext in &dst.extents { self.adjust_phys_range(ext.phys_block, ext.block_count, 1); }
        if let Some(orig) = self.inodes.get_mut(&resolved) { orig.internal_flags |= INODE_WAS_EVER_CLONED; }
        (dst.inode_id, dst.parent_id) = (dst_id, dst_parent);
        if (flags & CLONE_NOOWNERCOPY) != 0 { (dst.uid, dst.gid) = (uid, gid); }
        if (flags & CLONE_ACL) == 0 { dst.acl = None; dst.xattrs.remove(SECURITY_ACL_XATTR); }
        dst.internal_flags = INODE_WAS_CLONED | INODE_WAS_EVER_CLONED;
        for e in &mut dst.extents { e.flags |= EXTENT_FLAG_SHARED_COW; }
        self.insert_inode(dst)
    }
    fn resolve_clone_source(&self, mut cur_id: u64, flags: u32) -> Result<u64, DarwinErrno> {
        for _ in 0..32 {
            let ino = self.inodes.get(&cur_id).ok_or(ENOENT)?;
            if (ino.mode & S_IFMT) != S_IFLNK { return Ok(cur_id); }
            if (flags & CLONE_NOFOLLOW_ANY) != 0 { return Err(ELOOP); }
            if (flags & CLONE_NOFOLLOW) != 0 { return Ok(cur_id); }
            let target = normalize_path(ino.symlink_target.as_deref().ok_or(ENOENT)?)?;
            cur_id = self.paths.get(&target).copied().ok_or(ENOENT)?;
        }
        Err(ELOOP)
    }
    fn check_path_symlinks(&self, norm_path: &str, flags: u32) -> Result<(), DarwinErrno> {
        if (flags & CLONE_NOFOLLOW_ANY) == 0 { return Ok(()); }
        let parts: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
        let mut prefix = String::new();
        for comp in parts.iter().take(parts.len().saturating_sub(1)) {
            prefix.push('/');
            prefix.push_str(comp);
            if self.paths.get(&prefix).and_then(|id| self.inodes.get(id)).is_some_and(|i| (i.mode & S_IFMT) == S_IFLNK) { return Err(ELOOP); }
        }
        Ok(())
    }
    pub fn clonefileat(&mut self, src_path: &str, dst_path: &str, dst_id: u64, flags: u32, uid: u32, gid: u32) -> Result<u64, DarwinErrno> {
        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 { return Err(EINVAL); }
        let src_norm = normalize_path(src_path)?;
        self.check_path_symlinks(&src_norm, flags)?;
        let src_id = self.paths.get(&src_norm).copied().ok_or(ENOENT)?;
        self.fclonefileat(src_id, dst_path, dst_id, flags, uid, gid)
    }
    pub fn fclonefileat(&mut self, src_id: u64, dst_path: &str, dst_id: u64, flags: u32, uid: u32, gid: u32) -> Result<u64, DarwinErrno> {
        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 { return Err(EINVAL); }
        let dst_norm = normalize_path(dst_path)?;
        if self.paths.contains_key(&dst_norm) || self.inodes.contains_key(&dst_id) { return Err(EEXIST); }
        self.check_path_symlinks(&dst_norm, flags)?;
        self.clone_inode(src_id, dst_id, 2, flags, uid, gid)?;
        self.paths.insert(dst_norm, dst_id);
        Ok(dst_id)
    }
    fn lookup_phys_blk(&self, extents: &[PhysExtent], lblk: u64) -> Option<u64> {
        let off = lblk * BLOCK_BYTES;
        extents.iter().find(|e| off >= e.logical_offset && off < e.logical_end()).map(|e| e.phys_block + (off - e.logical_offset) / BLOCK_BYTES)
    }
    pub fn cow_write_range(&mut self, inode_id: u64, offset: u64, data: &[u8]) -> Result<usize, DarwinErrno> {
        let end_off = offset.checked_add(data.len() as u64).ok_or(EINVAL)?;
        let ino_ref = self.inodes.get(&inode_id).ok_or(ENOENT)?;
        if (ino_ref.mode & S_IFMT) != S_IFREG { return Err(EINVAL); }
        if data.is_empty() { return Ok(0); }
        let mut extents = ino_ref.extents.clone();
        let (first_lblk, last_lblk) = (offset / BLOCK_BYTES, (end_off - 1) / BLOCK_BYTES);
        let (mut plan, mut needed) = (Vec::with_capacity((last_lblk - first_lblk + 1) as usize), 0u64);
        for lblk in first_lblk..=last_lblk {
            let pblk = self.lookup_phys_blk(&extents, lblk);
            let cow = pblk.map_or(true, |p| self.block_refcount(p) > 1);
            needed += u64::from(cow);
            plan.push((lblk, pblk, cow));
        }
        if needed > self.free_blocks() { return Err(ENOSPC); }
        let mut idx = 0usize;
        while idx < plan.len() {
            let (lblk_s, pblk_opt, needs_alloc) = plan[idx];
            if !needs_alloc {
                self.write_subblock(lblk_s, pblk_opt.unwrap_or(0), None, offset, data);
                idx += 1;
                continue;
            }
            let begin = idx;
            while idx < plan.len() && plan[idx].2 { idx += 1; }
            let count = (idx - begin) as u64;
            let new_phys = self.allocate_raw_blocks(count)?;
            for (step, &(_, old_p, _)) in plan[begin..idx].iter().enumerate() {
                self.write_subblock(lblk_s + step as u64, new_phys + step as u64, old_p, offset, data);
                if let Some(sp) = old_p { self.adjust_phys_range(sp, 1, -1); }
            }
            replace_extent_window(&mut extents, lblk_s * BLOCK_BYTES, count, new_phys);
        }
        if let Some(ino) = self.inodes.get_mut(&inode_id) {
            ino.extents = extents;
            ino.size_bytes = ino.size_bytes.max(end_off);
        }
        self.xid += 1;
        Ok(data.len())
    }
    fn write_subblock(&mut self, lblk: u64, dst: u64, src: Option<u64>, w_off: u64, data: &[u8]) {
        let blk_s = lblk * BLOCK_BYTES;
        let (ov_s, ov_e) = (blk_s.max(w_off), (blk_s + BLOCK_BYTES).min(w_off + data.len() as u64));
        let (in_s, in_e, d_s) = ((ov_s - blk_s) as usize, (ov_e - blk_s) as usize, (ov_s - w_off) as usize);
        if (in_s > 0 || in_e < APFS_BLOCK_SIZE) && Some(dst) != src {
            if let Some(prev) = src.and_then(|s| self.block_data.get(&s)).cloned() { self.block_data.insert(dst, prev); }
        }
        self.block_data.entry(dst).or_insert_with(|| Box::new([0u8; APFS_BLOCK_SIZE]))[in_s..in_e]
            .copy_from_slice(&data[d_s..d_s + (in_e - in_s)]);
    }
    pub fn read_inode(&self, inode_id: u64) -> Result<Vec<u8>, DarwinErrno> { self.read_inode_range(inode_id, 0, usize::MAX) }
    pub fn read_inode_range(&self, inode_id: u64, offset: u64, len: usize) -> Result<Vec<u8>, DarwinErrno> {
        self.read_from_record(self.inodes.get(&inode_id).ok_or(ENOENT)?, offset, len)
    }
    pub(crate) fn read_from_record(&self, ino: &CloneInodeRecord, offset: u64, len: usize) -> Result<Vec<u8>, DarwinErrno> {
        if (ino.mode & S_IFMT) != S_IFREG { return Err(EINVAL); }
        if offset >= ino.size_bytes || len == 0 { return Ok(Vec::new()); }
        let avail = (ino.size_bytes - offset).min(len as u64) as usize;
        let (mut out, mut pos) = (vec![0u8; avail], 0usize);
        while pos < avail {
            let cur = offset + pos as u64;
            let (lblk, in_blk) = (cur / BLOCK_BYTES, (cur % BLOCK_BYTES) as usize);
            let chunk = (APFS_BLOCK_SIZE - in_blk).min(avail - pos);
            if let Some(blk) = self.lookup_phys_blk(&ino.extents, lblk).and_then(|p| self.block_data.get(&p)) {
                out[pos..pos + chunk].copy_from_slice(&blk[in_blk..in_blk + chunk]);
            }
            pos += chunk;
        }
        Ok(out)
    }
    pub fn unlink_inode(&mut self, inode_id: u64) -> Result<u64, DarwinErrno> {
        let ino = self.inodes.remove(&inode_id).ok_or(ENOENT)?;
        self.paths.retain(|_, &mut id| id != inode_id);
        let freed = ino.extents.iter().map(|e| self.adjust_phys_range(e.phys_block, e.block_count, -1)).sum();
        self.xid += 1;
        Ok(freed)
    }
    pub fn truncate_inode(&mut self, inode_id: u64, new_size: u64) -> Result<u64, DarwinErrno> {
        let ino_ref = self.inodes.get(&inode_id).ok_or(ENOENT)?;
        if (ino_ref.mode & S_IFMT) != S_IFREG { return Err(EINVAL); }
        if new_size >= ino_ref.size_bytes {
            self.inodes.get_mut(&inode_id).ok_or(ENOENT)?.size_bytes = new_size;
            self.xid += 1;
            return Ok(0);
        }
        let (rem, has_tail) = ((new_size % BLOCK_BYTES) as usize, self.lookup_phys_blk(&ino_ref.extents, new_size / BLOCK_BYTES).is_some());
        if rem != 0 && has_tail { self.cow_write_range(inode_id, new_size, &vec![0u8; APFS_BLOCK_SIZE - rem])?; }
        let keep_end = ((new_size + BLOCK_BYTES - 1) / BLOCK_BYTES) * BLOCK_BYTES;
        let cur = self.inodes.get(&inode_id).map(|i| i.extents.clone()).unwrap_or_default();
        let (mut kept, mut freed) = (Vec::new(), 0u64);
        for ext in cur {
            if ext.logical_end() <= keep_end {
                kept.push(ext);
            } else if ext.logical_offset >= keep_end {
                freed += self.adjust_phys_range(ext.phys_block, ext.block_count, -1);
            } else {
                let keep_b = (keep_end - ext.logical_offset) / BLOCK_BYTES;
                freed += self.adjust_phys_range(ext.phys_block + keep_b, ext.block_count - keep_b, -1);
                kept.push(PhysExtent { block_count: keep_b, ..ext });
            }
        }
        let ino = self.inodes.get_mut(&inode_id).ok_or(ENOENT)?;
        (ino.extents, ino.size_bytes) = (kept, new_size);
        self.xid += 1;
        Ok(freed)
    }
}

fn replace_extent_window(extents: &mut Vec<PhysExtent>, off: u64, blks: u64, new_phys: u64) {
    let end = off + blks * BLOCK_BYTES;
    let mut out = Vec::with_capacity(extents.len() + 2);
    for ext in extents.iter() {
        if ext.logical_end() <= off || ext.logical_offset >= end {
            out.push(*ext);
            continue;
        }
        if ext.logical_offset < off { out.push(PhysExtent { block_count: (off - ext.logical_offset) / BLOCK_BYTES, ..*ext }); }
        if ext.logical_end() > end {
            let used = (end - ext.logical_offset) / BLOCK_BYTES;
            out.push(PhysExtent { phys_block: ext.phys_block + used, block_count: ext.block_count - used, logical_offset: end, flags: ext.flags });
        }
    }
    out.push(PhysExtent { phys_block: new_phys, block_count: blks, logical_offset: off, flags: 0 });
    out.sort_by_key(|e| e.logical_offset);
    *extents = out;
}

fn adjust_inodes_extents(table: &mut CowExtentTable, inodes: &BTreeMap<u64, CloneInodeRecord>, delta: i32) {
    for ext in inodes.values().flat_map(|i| i.extents.iter()) {
        table.adjust_phys_range(ext.phys_block, ext.block_count, delta);
    }
}

fn normalize_path(path: &str) -> Result<String, DarwinErrno> {
    if path.is_empty() || path.as_bytes().contains(&0) { return Err(EINVAL); }
    let mut out = String::from("/");
    for (i, comp) in path.split('/').filter(|c| !c.is_empty() && *c != ".").enumerate() {
        if comp.len() > APFS_SNAPSHOT_MAX_NAME_LEN { return Err(ENAMETOOLONG); }
        if i > 0 { out.push('/'); }
        out.push_str(comp);
    }
    Ok(out)
}

fn validate_snap_name(name: &str) -> Result<(), DarwinErrno> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') { return Err(EINVAL); }
    if name.len() > APFS_SNAPSHOT_MAX_NAME_LEN { return Err(ENAMETOOLONG); }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsSnapshot {
    pub snap_xid: u64,
    pub name: String,
    pub create_time_ns: u64,
    pub flags: u32,
    pub mounted: bool,
    pub mount_point: Option<String>,
    pub pinned_inodes: BTreeMap<u64, CloneInodeRecord>,
    pub pinned_paths: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotListEntry {
    pub snap_xid: u64,
    pub name: String,
    pub create_time_ns: u64,
    pub flags: u32,
    pub mounted: bool,
    pub pinned_inode_count: usize,
    pub pinned_block_count: u64,
}

#[derive(Debug, Default)]
pub struct ApfsSnapshotRegistry {
    snapshots: BTreeMap<String, ApfsSnapshot>,
}

impl ApfsSnapshotRegistry {
    pub fn new() -> Self { Self::default() }
    pub fn get_snapshot(&self, name: &str) -> Option<&ApfsSnapshot> { self.snapshots.get(name) }
    pub fn fs_snapshot(&mut self, op: u32, table: &mut CowExtentTable, name: &str, name2: Option<&str>, flags: u32, ts_ns: u64) -> Result<u64, DarwinErrno> {
        match op {
            SNAPSHOT_OP_CREATE => self.create_snapshot(table, name, ts_ns),
            SNAPSHOT_OP_DELETE => self.delete_snapshot(table, name).map(|()| 0),
            SNAPSHOT_OP_RENAME => self.rename_snapshot(name, name2.ok_or(EINVAL)?).map(|()| 0),
            SNAPSHOT_OP_MOUNT => self.mount_snapshot(name, name2.unwrap_or("/Volumes/.timemachine"), flags),
            SNAPSHOT_OP_REVERT => self.revert_to_snapshot(table, name),
            _ => Err(EINVAL),
        }
    }
    pub fn create_snapshot(&mut self, table: &mut CowExtentTable, name: &str, ts_ns: u64) -> Result<u64, DarwinErrno> {
        validate_snap_name(name)?;
        if self.snapshots.contains_key(name) { return Err(EEXIST); }
        let snap_xid = table.xid;
        table.xid += 1;
        let (pinned_inodes, pinned_paths) = (table.inodes.clone(), table.paths.clone());
        adjust_inodes_extents(table, &pinned_inodes, 1);
        self.snapshots.insert(
            String::from(name),
            ApfsSnapshot { snap_xid, name: String::from(name), create_time_ns: ts_ns, flags: 0, mounted: false, mount_point: None, pinned_inodes, pinned_paths },
        );
        Ok(snap_xid)
    }
    pub fn delete_snapshot(&mut self, table: &mut CowExtentTable, name: &str) -> Result<(), DarwinErrno> {
        validate_snap_name(name)?;
        if self.snapshots.get(name).ok_or(ENOENT)?.mounted { return Err(EBUSY); }
        let snap = self.snapshots.remove(name).ok_or(ENOENT)?;
        adjust_inodes_extents(table, &snap.pinned_inodes, -1);
        table.xid += 1;
        Ok(())
    }
    pub fn rename_snapshot(&mut self, old_name: &str, new_name: &str) -> Result<(), DarwinErrno> {
        validate_snap_name(old_name)?;
        validate_snap_name(new_name)?;
        if !self.snapshots.contains_key(old_name) { return Err(ENOENT); }
        if self.snapshots.contains_key(new_name) { return Err(EEXIST); }
        if let Some(mut snap) = self.snapshots.remove(old_name) {
            snap.name = String::from(new_name);
            self.snapshots.insert(String::from(new_name), snap);
        }
        Ok(())
    }
    pub fn mount_snapshot(&mut self, name: &str, mount_point: &str, flags: u32) -> Result<u64, DarwinErrno> {
        validate_snap_name(name)?;
        if mount_point.is_empty() { return Err(EINVAL); }
        let snap = self.snapshots.get_mut(name).ok_or(ENOENT)?;
        if snap.mounted { return Err(EBUSY); }
        (snap.mounted, snap.flags, snap.mount_point) = (true, flags | MNT_RDONLY, Some(String::from(mount_point)));
        Ok(snap.snap_xid)
    }
    pub fn unmount_snapshot(&mut self, name: &str) -> Result<(), DarwinErrno> {
        validate_snap_name(name)?;
        let snap = self.snapshots.get_mut(name).ok_or(ENOENT)?;
        if !snap.mounted { return Err(EINVAL); }
        (snap.mounted, snap.mount_point) = (false, None);
        Ok(())
    }
    pub fn revert_to_snapshot(&mut self, table: &mut CowExtentTable, name: &str) -> Result<u64, DarwinErrno> {
        validate_snap_name(name)?;
        let snap = self.snapshots.get(name).ok_or(ENOENT)?.clone();
        adjust_inodes_extents(table, &snap.pinned_inodes, 1);
        let prev = core::mem::replace(&mut table.inodes, snap.pinned_inodes);
        adjust_inodes_extents(table, &prev, -1);
        table.paths = snap.pinned_paths;
        table.xid += 1;
        Ok(snap.snap_xid)
    }
    pub fn read_snapshot_inode(&self, table: &CowExtentTable, snap_name: &str, inode_id: u64) -> Result<Vec<u8>, DarwinErrno> {
        validate_snap_name(snap_name)?;
        let snap = self.snapshots.get(snap_name).ok_or(ENOENT)?;
        table.read_from_record(snap.pinned_inodes.get(&inode_id).ok_or(ENOENT)?, 0, usize::MAX)
    }
    pub fn list_snapshots(&self) -> Vec<SnapshotListEntry> {
        let mut list: Vec<SnapshotListEntry> = self.snapshots.values().map(|s| SnapshotListEntry {
            snap_xid: s.snap_xid, name: s.name.clone(), create_time_ns: s.create_time_ns, flags: s.flags, mounted: s.mounted,
            pinned_inode_count: s.pinned_inodes.len(),
            pinned_block_count: s.pinned_inodes.values().flat_map(|i| i.extents.iter()).map(|e| e.block_count).sum(),
        }).collect();
        list.sort_by_key(|e| e.snap_xid);
        list
    }
}
