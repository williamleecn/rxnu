#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-apfs` — 100% `#![forbid(unsafe_code)]` Apple File System (APFS) read-only volume driver
//! and deterministic container image builder.
//!
//! Implements core APFS specification structures:
//! - `obj_phys_t` (32-byte header with live **Fletcher-64** checksum over `[8..4096]`)
//! - `nx_superblock_t` (`NX_MAGIC = 0x4253_584E` `"NXSB"`, block 0)
//! - `omap_phys_t` + leaf B-Tree (`(oid, xid) -> paddr` object map resolution)
//! - `apfs_superblock_t` (`APFS_MAGIC = 0x4253_5041` `"APSB"`, volume name at `+0x2C0`)
//! - FS Root B-Tree (`j_key_t` top-4-bit record types: `INODE = 3`, `FILE_EXTENT = 8`, `DIR_REC = 9`)

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const APFS_BLOCK_SIZE: usize = 4096;
pub const NX_MAGIC: u32 = 0x4253_584E;   // 'BSXN' LE ("NXSB")
pub const APFS_MAGIC: u32 = 0x4253_5041; // 'BSPA' LE ("APSB")

pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x8000_0001;
pub const OBJECT_TYPE_BTREE: u32 = 0x8000_0002;
pub const OBJECT_TYPE_OMAP: u32 = 0x8000_000B;
pub const OBJECT_TYPE_FS: u32 = 0x0000_000D;

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;

pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;

pub const APFS_ROOT_DIR_OID: u64 = 2;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFREG: u16 = 0o100000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApfsError {
    InvalidImageSize,
    ChecksumMismatch { block: u64 },
    BadContainerMagic,
    BadVolumeMagic,
    ObjectNotFound { oid: u64 },
    CorruptBTree,
    NotFound,
    NotADirectory,
    NotARegularFile,
}

/// Computes the exact APFS Fletcher-64 checksum over `data` (normally `&block[8..4096]`).
pub fn fletcher64_apfs(data: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    let modulus: u64 = 0xFFFF_FFFF;

    for chunk in data.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        sum1 = (sum1 + word) % modulus;
        sum2 = (sum2 + sum1) % modulus;
    }

    let ck_low = modulus - ((sum1 + sum2) % modulus);
    let ck_high = modulus - ((sum1 + ck_low) % modulus);
    (ck_high << 32) | ck_low
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, ApfsError> {
    let s = b.get(off..off + 2).ok_or(ApfsError::CorruptBTree)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, ApfsError> {
    let s = b.get(off..off + 4).ok_or(ApfsError::CorruptBTree)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, ApfsError> {
    let s = b.get(off..off + 8).ok_or(ApfsError::CorruptBTree)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn write_obj_header_and_sign(block: &mut [u8; APFS_BLOCK_SIZE], oid: u64, xid: u64, o_type: u32) {
    block[8..16].copy_from_slice(&oid.to_le_bytes());
    block[16..24].copy_from_slice(&xid.to_le_bytes());
    block[24..28].copy_from_slice(&o_type.to_le_bytes());
    block[28..32].copy_from_slice(&0u32.to_le_bytes());
    let cksum = fletcher64_apfs(&block[8..]);
    block[0..8].copy_from_slice(&cksum.to_le_bytes());
}

#[derive(Debug, Clone)]
pub struct ApfsInode {
    pub oid: u64,
    pub parent_id: u64,
    pub mode: u16,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct FileExtent {
    logical_off: u64,
    length_bytes: u64,
    phys_block: u64,
}

/// Mounted read-only APFS Volume backed by an in-memory block slice (`Vec<u8>`).
pub struct ApfsVolume {
    blocks: Vec<u8>,
    block_count: u64,
    volume_name: String,
    xid: u64,
    inodes: BTreeMap<u64, ApfsInode>,
    dir_entries: BTreeMap<(u64, String), u64>,
    extents: BTreeMap<u64, Vec<FileExtent>>,
}

impl ApfsVolume {
    fn get_verified_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        if paddr >= self.block_count {
            return Err(ApfsError::InvalidImageSize);
        }
        let start = (paddr as usize) * APFS_BLOCK_SIZE;
        let blk = &self.blocks[start..start + APFS_BLOCK_SIZE];
        let stored = read_u64(blk, 0)?;
        let calc = fletcher64_apfs(&blk[8..]);
        if stored != calc {
            return Err(ApfsError::ChecksumMismatch { block: paddr });
        }
        Ok(blk)
    }

    fn get_raw_data_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        if paddr >= self.block_count {
            return Err(ApfsError::InvalidImageSize);
        }
        let start = (paddr as usize) * APFS_BLOCK_SIZE;
        Ok(&self.blocks[start..start + APFS_BLOCK_SIZE])
    }

    /// Mounts Volume `0` from a 4KiB-block APFS container image, verifying Fletcher-64 checksums
    /// across `NXSB`, container `omap`, `APSB`, volume `omap`, and the FS Root B-Tree!
    pub fn mount_container_volume0(image: Vec<u8>) -> Result<Self, ApfsError> {
        if image.len() < APFS_BLOCK_SIZE || (image.len() % APFS_BLOCK_SIZE) != 0 {
            return Err(ApfsError::InvalidImageSize);
        }
        let block_count = (image.len() / APFS_BLOCK_SIZE) as u64;
        let mut vol = Self {
            blocks: image,
            block_count,
            volume_name: String::new(),
            xid: 0,
            inodes: BTreeMap::new(),
            dir_entries: BTreeMap::new(),
            extents: BTreeMap::new(),
        };

        // 1. Verify Block 0 (`nx_superblock_t`)
        let nxsb = vol.get_verified_block(0)?;
        if read_u32(nxsb, 32)? != NX_MAGIC || read_u32(nxsb, 36)? != (APFS_BLOCK_SIZE as u32) {
            return Err(ApfsError::BadContainerMagic);
        }
        let xid = read_u64(nxsb, 16)?;
        let nx_omap_paddr = read_u64(nxsb, 160)?;
        let fs0_virt_oid = read_u64(nxsb, 184)?;

        // 2. Resolve `fs0_virt_oid` through container `omap` -> `apfs_superblock_t` physical block
        let apsb_paddr = vol.lookup_omap(nx_omap_paddr, fs0_virt_oid)?;

        // 3. Verify `apfs_superblock_t` (`APSB`)
        let apsb = vol.get_verified_block(apsb_paddr)?;
        if read_u32(apsb, 32)? != APFS_MAGIC {
            return Err(ApfsError::BadVolumeMagic);
        }
        let vol_omap_paddr = read_u64(apsb, 128)?;
        let root_tree_virt_oid = read_u64(apsb, 136)?;
        let raw_name = &apsb[704..960];
        let name_end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
        let vol_name =
            String::from(core::str::from_utf8(&raw_name[..name_end]).unwrap_or("APFSVolume"));

        // 4. Resolve `root_tree_virt_oid` through volume `omap` -> FS Root B-Tree physical block
        let root_tree_paddr = vol.lookup_omap(vol_omap_paddr, root_tree_virt_oid)?;
        vol.volume_name = vol_name;
        vol.xid = xid;
        vol.parse_fs_root_btree_leaf(root_tree_paddr)?;

        Ok(vol)
    }

    fn lookup_omap(&self, omap_paddr: u64, target_oid: u64) -> Result<u64, ApfsError> {
        let omap_blk = self.get_verified_block(omap_paddr)?;
        let tree_paddr = read_u64(omap_blk, 48)?;
        let btree_blk = self.get_verified_block(tree_paddr)?;
        let btn_flags = read_u16(btree_blk, 32)?;
        if (btn_flags & BTNODE_LEAF) == 0 {
            return Err(ApfsError::CorruptBTree);
        }
        let nkeys = read_u32(btree_blk, 36)? as usize;
        // Fixed KV table starting at offset 56 (`omap_key_t` 16B: oid, xid + `omap_val_t` 16B: flags, size, paddr = 32B/entry)
        let mut off = 56usize;
        for _ in 0..nkeys {
            if off + 32 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let oid = read_u64(btree_blk, off)?;
            let paddr = read_u64(btree_blk, off + 24)?;
            if oid == target_oid {
                return Ok(paddr);
            }
            off += 32;
        }
        Err(ApfsError::ObjectNotFound { oid: target_oid })
    }

    fn parse_fs_root_btree_leaf(&mut self, root_paddr: u64) -> Result<(), ApfsError> {
        let blk = self.get_verified_block(root_paddr)?.to_vec();
        let flags = read_u16(&blk, 32)?;
        if (flags & (BTNODE_ROOT | BTNODE_LEAF)) != (BTNODE_ROOT | BTNODE_LEAF) {
            return Err(ApfsError::CorruptBTree);
        }
        let nkeys = read_u32(&blk, 36)? as usize;
        let mut pos = 56usize;

        for _ in 0..nkeys {
            if pos + 12 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key_len = read_u16(&blk, pos)? as usize;
            let val_len = read_u16(&blk, pos + 2)? as usize;
            pos += 4;
            if key_len < 8 || pos + key_len + val_len > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &blk[pos..pos + key_len];
            let val = &blk[pos + key_len..pos + key_len + val_len];
            pos += key_len + val_len;

            let obj_id_and_type = read_u64(key, 0)?;
            let oid = obj_id_and_type & 0x0FFF_FFFF_FFFF_FFFF;
            let rec_type = (obj_id_and_type >> 60) as u8;

            match rec_type {
                APFS_TYPE_INODE => {
                    if val.len() < 26 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let parent_id = read_u64(val, 0)?;
                    let mode = read_u16(val, 16)?;
                    let size_bytes = read_u64(val, 18)?;
                    self.inodes.insert(
                        oid,
                        ApfsInode {
                            oid,
                            parent_id,
                            mode,
                            size_bytes,
                        },
                    );
                }
                APFS_TYPE_DIR_REC => {
                    if key.len() < 10 || val.len() < 8 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let name_raw = &key[8..];
                    let end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
                    let name =
                        String::from(core::str::from_utf8(&name_raw[..end]).map_err(|_| ApfsError::CorruptBTree)?);
                    let child_oid = read_u64(val, 0)?;
                    self.dir_entries.insert((oid, name), child_oid);
                }
                APFS_TYPE_FILE_EXTENT => {
                    if key.len() < 16 || val.len() < 16 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let logical_off = read_u64(key, 8)?;
                    let length_bytes = read_u64(val, 0)?;
                    let phys_block = read_u64(val, 8)?;
                    self.extents.entry(oid).or_default().push(FileExtent {
                        logical_off,
                        length_bytes,
                        phys_block,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    #[inline]
    pub const fn transaction_xid(&self) -> u64 {
        self.xid
    }

    pub fn stat_path(&self, path: &str) -> Result<&ApfsInode, ApfsError> {
        let mut cur_oid = APFS_ROOT_DIR_OID;
        for comp in path.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            let dir_inode = self.inodes.get(&cur_oid).ok_or(ApfsError::NotFound)?;
            if (dir_inode.mode & 0o170000) != S_IFDIR {
                return Err(ApfsError::NotADirectory);
            }
            cur_oid = *self
                .dir_entries
                .get(&(cur_oid, String::from(comp)))
                .ok_or(ApfsError::NotFound)?;
        }
        self.inodes.get(&cur_oid).ok_or(ApfsError::NotFound)
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, ApfsError> {
        let inode = self.stat_path(path)?;
        if (inode.mode & 0o170000) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }
        let total_size = inode.size_bytes as usize;
        if total_size == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; total_size];
        if let Some(ext_list) = self.extents.get(&inode.oid) {
            for ext in ext_list {
                let blocks = ((ext.length_bytes as usize) + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
                for b_idx in 0..blocks {
                    let dst_off = (ext.logical_off as usize) + b_idx * APFS_BLOCK_SIZE;
                    if dst_off >= total_size {
                        break;
                    }
                    let blk = self.get_raw_data_block(ext.phys_block + (b_idx as u64))?;
                    let copy_len = (total_size - dst_off).min(APFS_BLOCK_SIZE);
                    out[dst_off..dst_off + copy_len].copy_from_slice(&blk[..copy_len]);
                }
            }
        }
        Ok(out)
    }

    /// Exports all regular files inside this mounted APFS volume as `(full_posix_path, bytes)` pairs.
    pub fn export_all_files(&self) -> Result<Vec<(String, Vec<u8>)>, ApfsError> {
        let mut results = Vec::new();
        self.walk_export(APFS_ROOT_DIR_OID, "", &mut results)?;
        Ok(results)
    }

    fn walk_export(
        &self,
        dir_oid: u64,
        prefix: &str,
        out: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<(), ApfsError> {
        for ((parent, name), &child_oid) in &self.dir_entries {
            if *parent != dir_oid {
                continue;
            }
            let full_path = alloc::format!("{}/{}", prefix, name);
            let inode = self.inodes.get(&child_oid).ok_or(ApfsError::NotFound)?;
            if (inode.mode & 0o170000) == S_IFDIR {
                self.walk_export(child_oid, &full_path, out)?;
            } else if (inode.mode & 0o170000) == S_IFREG {
                let data = self.read_file(&full_path)?;
                out.push((full_path, data));
            }
        }
        Ok(())
    }
}

// --- Deterministic Fletcher-64 Signed APFS Container Builder ---

pub struct ApfsImageBuilder {
    volume_name: String,
    xid: u64,
    files: Vec<(String, Vec<u8>)>,
}

impl ApfsImageBuilder {
    pub fn new(volume_name: &str, xid: u64) -> Self {
        Self {
            volume_name: String::from(volume_name),
            xid,
            files: Vec::new(),
        }
    }

    pub fn add_file(&mut self, path: &str, data: Vec<u8>) {
        self.files.push((String::from(path), data));
    }

    /// Builds a complete 4KiB-block APFS container (`NXSB` + `omap` + `APSB` + `vol_omap` + `FS Root B-Tree` + data extents)
    /// signed with Fletcher-64 checksums on every metadata block!
    pub fn build(self) -> Vec<u8> {
        // Block assignments:
        //   0: `nx_superblock_t` (`NXSB`)
        //   1: Container `omap_phys_t` -> points to Block 2
        //   2: Container `omap` leaf B-Tree (`oid 0x400 -> paddr 3`)
        //   3: `apfs_superblock_t` (`APSB`, virtual oid `0x400`)
        //   4: Volume `omap_phys_t` -> points to Block 5
        //   5: Volume `omap` leaf B-Tree (`oid 0x402 -> paddr 6`)
        //   6: FS Root B-Tree leaf node (`oid 0x402`)
        //   7..N: Contiguous file extent data blocks!
        let mut data_blocks: Vec<[u8; APFS_BLOCK_SIZE]> = Vec::new();
        let mut next_oid: u64 = 16;
        let mut dirs: BTreeMap<(u64, String), u64> = BTreeMap::new();
        let mut inodes: Vec<ApfsInode> = vec![ApfsInode {
            oid: APFS_ROOT_DIR_OID,
            parent_id: 1,
            mode: S_IFDIR | 0o755,
            size_bytes: 0,
        }];
        let mut extents: Vec<(u64, FileExtent)> = Vec::new();

        for (path, bytes) in self.files {
            let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            let mut cur_dir = APFS_ROOT_DIR_OID;
            for &dir_name in &comps[..comps.len() - 1] {
                let key = (cur_dir, String::from(dir_name));
                cur_dir = if let Some(&existing) = dirs.get(&key) {
                    existing
                } else {
                    let d_oid = next_oid;
                    next_oid += 1;
                    dirs.insert(key, d_oid);
                    inodes.push(ApfsInode {
                        oid: d_oid,
                        parent_id: cur_dir,
                        mode: S_IFDIR | 0o755,
                        size_bytes: 0,
                    });
                    d_oid
                };
            }
            let file_name = comps[comps.len() - 1];
            let f_oid = next_oid;
            next_oid += 1;
            dirs.insert((cur_dir, String::from(file_name)), f_oid);
            inodes.push(ApfsInode {
                oid: f_oid,
                parent_id: cur_dir,
                mode: S_IFREG | 0o755,
                size_bytes: bytes.len() as u64,
            });

            if !bytes.is_empty() {
                let start_paddr = 7 + (data_blocks.len() as u64);
                let num_blks = (bytes.len() + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
                for i in 0..num_blks {
                    let mut dblk = [0u8; APFS_BLOCK_SIZE];
                    let s = i * APFS_BLOCK_SIZE;
                    let e = (s + APFS_BLOCK_SIZE).min(bytes.len());
                    dblk[..e - s].copy_from_slice(&bytes[s..e]);
                    data_blocks.push(dblk);
                }
                extents.push((
                    f_oid,
                    FileExtent {
                        logical_off: 0,
                        length_bytes: ((num_blks * APFS_BLOCK_SIZE) as u64),
                        phys_block: start_paddr,
                    },
                ));
            }
        }

        let total_blocks = 7 + data_blocks.len();
        let mut disk = vec![[0u8; APFS_BLOCK_SIZE]; total_blocks];

        // Block 0: `nx_superblock_t`
        disk[0][32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        disk[0][36..40].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        disk[0][40..48].copy_from_slice(&(total_blocks as u64).to_le_bytes());
        disk[0][160..168].copy_from_slice(&1u64.to_le_bytes()); // nx_omap_oid = paddr 1
        disk[0][184..192].copy_from_slice(&0x400u64.to_le_bytes()); // nx_fs_oid[0] = 0x400
        write_obj_header_and_sign(&mut disk[0], 1, self.xid, OBJECT_TYPE_NX_SUPERBLOCK);

        // Block 1 & 2: Container omap (`0x400 -> paddr 3`)
        disk[1][48..56].copy_from_slice(&2u64.to_le_bytes());
        write_obj_header_and_sign(&mut disk[1], 2, self.xid, OBJECT_TYPE_OMAP);

        disk[2][32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        disk[2][36..40].copy_from_slice(&1u32.to_le_bytes());
        disk[2][56..64].copy_from_slice(&0x400u64.to_le_bytes());
        disk[2][64..72].copy_from_slice(&self.xid.to_le_bytes());
        disk[2][76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        disk[2][80..88].copy_from_slice(&3u64.to_le_bytes());
        write_obj_header_and_sign(&mut disk[2], 3, self.xid, OBJECT_TYPE_BTREE);

        // Block 3: `apfs_superblock_t` (`APSB`)
        disk[3][32..36].copy_from_slice(&APFS_MAGIC.to_le_bytes());
        disk[3][128..136].copy_from_slice(&4u64.to_le_bytes()); // apfs_omap_oid = paddr 4
        disk[3][136..144].copy_from_slice(&0x402u64.to_le_bytes()); // apfs_root_tree_oid = 0x402
        let vnb = self.volume_name.as_bytes();
        let vn_len = vnb.len().min(255);
        disk[3][704..704 + vn_len].copy_from_slice(&vnb[..vn_len]);
        write_obj_header_and_sign(&mut disk[3], 0x400, self.xid, OBJECT_TYPE_FS);

        // Block 4 & 5: Volume omap (`0x402 -> paddr 6`)
        disk[4][48..56].copy_from_slice(&5u64.to_le_bytes());
        write_obj_header_and_sign(&mut disk[4], 4, self.xid, OBJECT_TYPE_OMAP);

        disk[5][32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        disk[5][36..40].copy_from_slice(&1u32.to_le_bytes());
        disk[5][56..64].copy_from_slice(&0x402u64.to_le_bytes());
        disk[5][64..72].copy_from_slice(&self.xid.to_le_bytes());
        disk[5][76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        disk[5][80..88].copy_from_slice(&6u64.to_le_bytes());
        write_obj_header_and_sign(&mut disk[5], 5, self.xid, OBJECT_TYPE_BTREE);

        // Block 6: FS Root B-Tree leaf records
        let mut cursor = 56usize;
        let mut nkeys = 0u32;
        let push_rec = |blk: &mut [u8; APFS_BLOCK_SIZE], cur: &mut usize, nk: &mut u32, k: &[u8], v: &[u8]| {
            assert!(*cur + 4 + k.len() + v.len() <= APFS_BLOCK_SIZE);
            blk[*cur..*cur + 2].copy_from_slice(&(k.len() as u16).to_le_bytes());
            blk[*cur + 2..*cur + 4].copy_from_slice(&(v.len() as u16).to_le_bytes());
            *cur += 4;
            blk[*cur..*cur + k.len()].copy_from_slice(k);
            *cur += k.len();
            blk[*cur..*cur + v.len()].copy_from_slice(v);
            *cur += v.len();
            *nk += 1;
        };

        for ino in &inodes {
            let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
            let k = hdr.to_le_bytes();
            let mut v = [0u8; 26];
            v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
            v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
            v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
            v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
            push_rec(&mut disk[6], &mut cursor, &mut nkeys, &k, &v);
        }

        for ((parent_oid, name), &child_oid) in &dirs {
            let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
            let mut k = Vec::with_capacity(9 + name.len());
            k.extend_from_slice(&hdr.to_le_bytes());
            k.extend_from_slice(name.as_bytes());
            k.push(0);
            let v = child_oid.to_le_bytes();
            push_rec(&mut disk[6], &mut cursor, &mut nkeys, &k, &v);
        }

        for &(f_oid, ext) in &extents {
            let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
            let mut k = [0u8; 16];
            k[0..8].copy_from_slice(&hdr.to_le_bytes());
            k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
            let mut v = [0u8; 16];
            v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
            v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
            push_rec(&mut disk[6], &mut cursor, &mut nkeys, &k, &v);
        }

        disk[6][32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        disk[6][36..40].copy_from_slice(&nkeys.to_le_bytes());
        write_obj_header_and_sign(&mut disk[6], 0x402, self.xid, OBJECT_TYPE_BTREE);

        for (i, dblk) in data_blocks.into_iter().enumerate() {
            disk[7 + i] = dblk;
        }

        let mut flat = Vec::with_capacity(total_blocks * APFS_BLOCK_SIZE);
        for blk in disk {
            flat.extend_from_slice(&blk);
        }
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apfs_mount_fletcher64_and_nested_read() {
        let mut builder = ApfsImageBuilder::new("Macintosh HD", 42);
        builder.add_file("/sbin/launchd", b"LAUNCHD_MACHO_PAYLOAD".to_vec());
        builder.add_file(
            "/Library/LaunchDaemons/org.rxnu.gfx.plist",
            b"<plist><string>/sbin/gfx_compositor</string></plist>".to_vec(),
        );
        let mut raw = builder.build();

        let vol = ApfsVolume::mount_container_volume0(raw.clone()).expect("mount APFS volume");
        assert_eq!(vol.volume_name(), "Macintosh HD");
        assert_eq!(vol.transaction_xid(), 42);
        assert_eq!(
            vol.read_file("/sbin/launchd").unwrap(),
            b"LAUNCHD_MACHO_PAYLOAD"
        );
        assert_eq!(vol.export_all_files().unwrap().len(), 2);

        // Corrupt 1 bit in Block 3 (`APSB`) -> must fail with `ChecksumMismatch { block: 3 }`!
        raw[3 * APFS_BLOCK_SIZE + 100] ^= 0x01;
        assert_eq!(
            ApfsVolume::mount_container_volume0(raw).err(),
            Some(ApfsError::ChecksumMismatch { block: 3 })
        );
    }
}
