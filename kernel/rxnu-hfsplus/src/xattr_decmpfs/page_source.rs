#![forbid(unsafe_code)]

//! Demand-Paged `DecmpfsPageSource` (`FilePageSource`) for Apple HFS+ `com.apple.decmpfs`.

use super::super::{
    parse_decmpfs_xattr_hdr, AtomicOrdering, DecmpfsCodec, DECMPFS_XATTR_NAME,
};
use crate::consts::DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES;
use crate::*;
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;

impl HfsPlusVolume {
    /// Creates either a zero-copy `HfsPlusPageSource` or a transparently decompressed `DecmpfsPageSource`
    /// using `DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES` (`256 KiB`).
    pub fn make_node_page_source(
        self: &Arc<Self>,
        info: &HfsNodeInfo,
    ) -> HfsResult<Arc<dyn FilePageSource>> {
        self.make_node_page_source_with_threshold(info, DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES)
    }

    /// Creates a `FilePageSource` with a configurable `lazy_threshold_bytes` split between
    /// `DecmpfsBacking::Eager` (`<= lazy_threshold_bytes`) and `DecmpfsBacking::LazyResourceFork` (`> lazy_threshold_bytes`).
    pub fn make_node_page_source_with_threshold(
        self: &Arc<Self>,
        info: &HfsNodeInfo,
        lazy_threshold_bytes: u64,
    ) -> HfsResult<Arc<dyn FilePageSource>> {
        match info.kind {
            HfsNodeKind::RegularFile {
                data_fork,
                resource_fork,
                is_decmpfs,
            } => {
                if !is_decmpfs {
                    return Ok(self.make_page_source(info.cnid, data_fork));
                }
                let cache_id = self.volume_cache_ns | 0x4000_0000u64 | (info.cnid as u64);
                if self.decmpfs_has_eager.load(AtomicOrdering::Acquire) {
                    if let Some(bytes) = self.decmpfs_cache.lock().get(info.cnid) {
                        return Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::Eager(bytes),
                        }));
                    }
                }
                if let Some((codec, uncomp_sz, chunks)) =
                    self.decmpfs_rsrc_tables.lock().get(&info.cnid).cloned()
                {
                    if (uncomp_sz as u64) > lazy_threshold_bytes {
                        return Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::LazyResourceFork {
                                vol: Arc::clone(self),
                                cnid: info.cnid,
                                rsrc_fork: resource_fork,
                                codec,
                                uncompressed_size: uncomp_sz,
                                chunks,
                            },
                        }));
                    }
                }

                let xattr = self
                    .get_xattr_by_cnid(info.cnid, DECMPFS_XATTR_NAME)?
                    .ok_or(HfsError::NotFound)?;
                let (comp_type, uncomp_sz_u64) = parse_decmpfs_xattr_hdr(&xattr)?;
                let uncomp_sz = uncomp_sz_u64 as usize;
                if uncomp_sz == 0 {
                    return Ok(Arc::new(DecmpfsPageSource {
                        cache_id,
                        backing: DecmpfsBacking::Eager(Arc::from(&[][..])),
                    }));
                }

                match comp_type {
                    3 | 7 | 4 | 8
                        if matches!(comp_type, 3 | 7) || uncomp_sz_u64 <= lazy_threshold_bytes =>
                    {
                        let arc_bytes: Arc<[u8]> = Arc::from(self.decompress_decmpfs_with_xattr(
                            info.cnid,
                            &xattr,
                            &resource_fork,
                        )?);
                        self.cache_eager_decmpfs(info.cnid, Arc::clone(&arc_bytes));
                        Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::Eager(arc_bytes),
                        }))
                    }
                    4 | 8 => {
                        let (codec, chunks) = self.parse_decmpfs_rsrc_chunk_table(
                            info.cnid,
                            &resource_fork,
                            comp_type,
                            uncomp_sz,
                        )?;
                        self.cache_rsrc_chunk_table(info.cnid, codec, uncomp_sz, Arc::clone(&chunks));
                        Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::LazyResourceFork {
                                vol: Arc::clone(self),
                                cnid: info.cnid,
                                rsrc_fork: resource_fork,
                                codec,
                                uncompressed_size: uncomp_sz,
                                chunks,
                            },
                        }))
                    }
                    _ => Err(HfsError::CorruptBTree),
                }
            }
            HfsNodeKind::Directory { .. } => Err(HfsError::IsADirectory),
            HfsNodeKind::Symlink { .. } => Err(HfsError::NotFound),
        }
    }
}

enum DecmpfsBacking {
    Eager(Arc<[u8]>),
    LazyResourceFork {
        vol: Arc<HfsPlusVolume>,
        cnid: u32,
        rsrc_fork: HfsForkData,
        codec: DecmpfsCodec,
        uncompressed_size: usize,
        chunks: Arc<[(u64, u32)]>,
    },
}

/// Demand-paged `FilePageSource` serving transparently decompressed `com.apple.decmpfs` file data
/// (either eager `<= 256 KiB` `Arc<[u8]>` or lazy `64 KiB`-chunk `> 256 KiB` Type 4/8 resource-fork decompression).
pub struct DecmpfsPageSource {
    cache_id: u64,
    backing: DecmpfsBacking,
}

impl FilePageSource for DecmpfsPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        match &self.backing {
            DecmpfsBacking::Eager(bytes) => bytes.len() as u64,
            DecmpfsBacking::LazyResourceFork { uncompressed_size, .. } => *uncompressed_size as u64,
        }
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() {
            return Ok(0);
        }
        match &self.backing {
            DecmpfsBacking::Eager(bytes) => {
                if file_offset >= (bytes.len() as u64) {
                    return Ok(0);
                }
                let off = file_offset as usize;
                let take = (bytes.len() - off).min(dst.len());
                dst[..take].copy_from_slice(&bytes[off..off + take]);
                Ok(take)
            }
            DecmpfsBacking::LazyResourceFork {
                vol,
                cnid,
                rsrc_fork,
                codec,
                uncompressed_size,
                chunks,
            } => {
                if file_offset >= (*uncompressed_size as u64) {
                    return Ok(0);
                }
                let off = file_offset as usize;
                let total_take = (*uncompressed_size - off).min(dst.len());

                if vol.decmpfs_has_eager.load(AtomicOrdering::Acquire) {
                    if let Some(full) = vol.decmpfs_cache.lock().get(*cnid) {
                        if off >= full.len() {
                            return Ok(0);
                        }
                        let take = (full.len() - off).min(total_take);
                        dst[..take].copy_from_slice(&full[off..off + take]);
                        return Ok(take);
                    }
                }

                vol.read_lazy_decmpfs_chunks(
                    *cnid,
                    rsrc_fork,
                    *codec,
                    *uncompressed_size,
                    chunks,
                    off,
                    &mut dst[..total_take],
                )
                .map_err(|_| KernReturn::Failure)
            }
        }
    }
}
