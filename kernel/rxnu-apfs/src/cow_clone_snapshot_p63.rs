#![forbid(unsafe_code)]
//! Phase LXIII (`M315`) — APFS `fs_snapshot` (`SYS_fs_snapshot = 518`) Point-in-Time
//! Snapshot Registry & Reference-Counted Revert Engine (extracted from `cow_clone_snapshot.rs`).

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use super::{
    CloneInodeRecord, CowExtentTable, DarwinErrno, APFS_SNAPSHOT_MAX_NAME_LEN, EBUSY, EEXIST,
    EINVAL, ENAMETOOLONG, ENOENT, MNT_RDONLY, SNAPSHOT_OP_CREATE, SNAPSHOT_OP_DELETE,
    SNAPSHOT_OP_MOUNT, SNAPSHOT_OP_RENAME, SNAPSHOT_OP_REVERT,
};

fn adjust_inodes_extents(
    table: &mut CowExtentTable,
    inodes: &BTreeMap<u64, CloneInodeRecord>,
    delta: i32,
) {
    for ext in inodes.values().flat_map(|i| i.extents.iter()) {
        table.adjust_phys_range(ext.phys_block, ext.block_count, delta);
    }
}

fn validate_snap_name(name: &str) -> Result<(), DarwinErrno> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(EINVAL);
    }
    if name.len() > APFS_SNAPSHOT_MAX_NAME_LEN {
        return Err(ENAMETOOLONG);
    }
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
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get_snapshot(&self, name: &str) -> Option<&ApfsSnapshot> {
        self.snapshots.get(name)
    }
    pub fn fs_snapshot(
        &mut self,
        op: u32,
        table: &mut CowExtentTable,
        name: &str,
        name2: Option<&str>,
        flags: u32,
        ts_ns: u64,
    ) -> Result<u64, DarwinErrno> {
        match op {
            SNAPSHOT_OP_CREATE => self.create_snapshot(table, name, ts_ns),
            SNAPSHOT_OP_DELETE => self.delete_snapshot(table, name).map(|()| 0),
            SNAPSHOT_OP_RENAME => self.rename_snapshot(name, name2.ok_or(EINVAL)?).map(|()| 0),
            SNAPSHOT_OP_MOUNT => {
                self.mount_snapshot(name, name2.unwrap_or("/Volumes/.timemachine"), flags)
            }
            SNAPSHOT_OP_REVERT => self.revert_to_snapshot(table, name),
            _ => Err(EINVAL),
        }
    }
    pub fn create_snapshot(
        &mut self,
        table: &mut CowExtentTable,
        name: &str,
        ts_ns: u64,
    ) -> Result<u64, DarwinErrno> {
        validate_snap_name(name)?;
        if self.snapshots.contains_key(name) {
            return Err(EEXIST);
        }
        let snap_xid = table.xid;
        table.xid += 1;
        let (pinned_inodes, pinned_paths) = (table.inodes.clone(), table.paths.clone());
        adjust_inodes_extents(table, &pinned_inodes, 1);
        self.snapshots.insert(
            String::from(name),
            ApfsSnapshot {
                snap_xid,
                name: String::from(name),
                create_time_ns: ts_ns,
                flags: 0,
                mounted: false,
                mount_point: None,
                pinned_inodes,
                pinned_paths,
            },
        );
        Ok(snap_xid)
    }
    pub fn delete_snapshot(
        &mut self,
        table: &mut CowExtentTable,
        name: &str,
    ) -> Result<(), DarwinErrno> {
        validate_snap_name(name)?;
        if self.snapshots.get(name).ok_or(ENOENT)?.mounted {
            return Err(EBUSY);
        }
        let snap = self.snapshots.remove(name).ok_or(ENOENT)?;
        adjust_inodes_extents(table, &snap.pinned_inodes, -1);
        table.xid += 1;
        Ok(())
    }
    pub fn rename_snapshot(&mut self, old_name: &str, new_name: &str) -> Result<(), DarwinErrno> {
        validate_snap_name(old_name)?;
        validate_snap_name(new_name)?;
        if !self.snapshots.contains_key(old_name) {
            return Err(ENOENT);
        }
        if self.snapshots.contains_key(new_name) {
            return Err(EEXIST);
        }
        if let Some(mut snap) = self.snapshots.remove(old_name) {
            snap.name = String::from(new_name);
            self.snapshots.insert(String::from(new_name), snap);
        }
        Ok(())
    }
    pub fn mount_snapshot(
        &mut self,
        name: &str,
        mount_point: &str,
        flags: u32,
    ) -> Result<u64, DarwinErrno> {
        validate_snap_name(name)?;
        if mount_point.is_empty() {
            return Err(EINVAL);
        }
        let snap = self.snapshots.get_mut(name).ok_or(ENOENT)?;
        if snap.mounted {
            return Err(EBUSY);
        }
        (snap.mounted, snap.flags, snap.mount_point) =
            (true, flags | MNT_RDONLY, Some(String::from(mount_point)));
        Ok(snap.snap_xid)
    }
    pub fn unmount_snapshot(&mut self, name: &str) -> Result<(), DarwinErrno> {
        validate_snap_name(name)?;
        let snap = self.snapshots.get_mut(name).ok_or(ENOENT)?;
        if !snap.mounted {
            return Err(EINVAL);
        }
        (snap.mounted, snap.mount_point) = (false, None);
        Ok(())
    }
    pub fn revert_to_snapshot(
        &mut self,
        table: &mut CowExtentTable,
        name: &str,
    ) -> Result<u64, DarwinErrno> {
        validate_snap_name(name)?;
        let snap = self.snapshots.get(name).ok_or(ENOENT)?.clone();
        adjust_inodes_extents(table, &snap.pinned_inodes, 1);
        let prev = core::mem::replace(&mut table.inodes, snap.pinned_inodes);
        adjust_inodes_extents(table, &prev, -1);
        table.paths = snap.pinned_paths;
        table.xid += 1;
        Ok(snap.snap_xid)
    }
    pub fn read_snapshot_inode(
        &self,
        table: &CowExtentTable,
        snap_name: &str,
        inode_id: u64,
    ) -> Result<Vec<u8>, DarwinErrno> {
        validate_snap_name(snap_name)?;
        let snap = self.snapshots.get(snap_name).ok_or(ENOENT)?;
        table.read_from_record(snap.pinned_inodes.get(&inode_id).ok_or(ENOENT)?, 0, usize::MAX)
    }
    pub fn list_snapshots(&self) -> Vec<SnapshotListEntry> {
        let mut list: Vec<SnapshotListEntry> = self
            .snapshots
            .values()
            .map(|s| SnapshotListEntry {
                snap_xid: s.snap_xid,
                name: s.name.clone(),
                create_time_ns: s.create_time_ns,
                flags: s.flags,
                mounted: s.mounted,
                pinned_inode_count: s.pinned_inodes.len(),
                pinned_block_count: s
                    .pinned_inodes
                    .values()
                    .flat_map(|i| i.extents.iter())
                    .map(|e| e.block_count)
                    .sum(),
            })
            .collect();
        list.sort_by_key(|e| e.snap_xid);
        list
    }
}
