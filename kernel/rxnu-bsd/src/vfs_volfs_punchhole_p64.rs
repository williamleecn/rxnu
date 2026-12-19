#![forbid(unsafe_code)]

//! Phase LX (`M296` / `M320`) — Darwin 25 `fcntl` `F_PREALLOCATE(42)` (`DarwinFStore` 32B),
//! `F_PUNCHHOLE(99)` (`DarwinFPunchHole` 24B), and `F_TRIM_ACTIVE_FILE(100)`
//! (`DarwinFTrimActiveFile` 16B) Wire Codecs & Sparse Block Syscall Handler.

use alloc::sync::Arc;

use super::{
    DARWIN_SPARSE_BLOCK_SIZE, FPUNCHHOLE_WIRE_SIZE, FSTORE_WIRE_SIZE, FTRIMACTIVEFILE_WIRE_SIZE,
    F_PEOFPOSMODE, F_PREALLOCATE_DARWIN, F_PUNCHHOLE_DARWIN, F_TRIM_ACTIVE_FILE_DARWIN,
    F_VOLPOSMODE,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::consts::{MAX_RAMFS_FILE_BYTES, O_RDONLY};

/// Rounds `len` up to the next 4096-byte APFS/HFS+ allocation block boundary.
#[inline]
pub const fn align_up_4k(len: u64) -> u64 {
    if len == 0 {
        0
    } else {
        (len.saturating_add(DARWIN_SPARSE_BLOCK_SIZE - 1)) & !(DARWIN_SPARSE_BLOCK_SIZE - 1)
    }
}

/// 32-byte `struct fstore` (`x86_64` Darwin `sys/fcntl.h`) for `F_PREALLOCATE (42)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinFStore {
    pub fst_flags: u32,
    pub fst_posmode: i32,
    pub fst_offset: i64,
    pub fst_length: i64,
    pub fst_bytesalloc: i64,
}

impl DarwinFStore {
    #[inline]
    pub fn decode_le(b: &[u8; FSTORE_WIRE_SIZE]) -> Self {
        Self {
            fst_flags: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            fst_posmode: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            fst_offset: i64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            fst_length: i64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            fst_bytesalloc: i64::from_le_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; FSTORE_WIRE_SIZE] {
        let mut b = [0u8; FSTORE_WIRE_SIZE];
        b[0..4].copy_from_slice(&self.fst_flags.to_le_bytes());
        b[4..8].copy_from_slice(&self.fst_posmode.to_le_bytes());
        b[8..16].copy_from_slice(&self.fst_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.fst_length.to_le_bytes());
        b[24..32].copy_from_slice(&self.fst_bytesalloc.to_le_bytes());
        b
    }
}

/// 24-byte `struct fpunchhole` (`x86_64` Darwin `sys/fcntl.h`) for `F_PUNCHHOLE (99)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinFPunchHole {
    pub fp_flags: u32,
    pub reserved: u32,
    pub fp_offset: i64,
    pub fp_length: i64,
}

impl DarwinFPunchHole {
    #[inline]
    pub fn decode_le(b: &[u8; FPUNCHHOLE_WIRE_SIZE]) -> Self {
        Self {
            fp_flags: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            reserved: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            fp_offset: i64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            fp_length: i64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; FPUNCHHOLE_WIRE_SIZE] {
        let mut b = [0u8; FPUNCHHOLE_WIRE_SIZE];
        b[0..4].copy_from_slice(&self.fp_flags.to_le_bytes());
        b[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        b[8..16].copy_from_slice(&self.fp_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.fp_length.to_le_bytes());
        b
    }
}

/// 16-byte `ftrimactivefile_t` (`x86_64` Darwin `sys/fcntl.h`) for `F_TRIM_ACTIVE_FILE (100)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinFTrimActiveFile {
    pub fta_offset: i64,
    pub fta_length: i64,
}

impl DarwinFTrimActiveFile {
    #[inline]
    pub fn decode_le(b: &[u8; FTRIMACTIVEFILE_WIRE_SIZE]) -> Self {
        Self {
            fta_offset: i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            fta_length: i64::from_le_bytes([
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
            ]),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; FTRIMACTIVEFILE_WIRE_SIZE] {
        let mut b = [0u8; FTRIMACTIVEFILE_WIRE_SIZE];
        b[0..8].copy_from_slice(&self.fta_offset.to_le_bytes());
        b[8..16].copy_from_slice(&self.fta_length.to_le_bytes());
        b
    }
}

/// Dispatches Darwin `fcntl` `F_PREALLOCATE(42)`, `F_PUNCHHOLE(99)`, and `F_TRIM_ACTIVE_FILE(100)`.
pub fn handle_fcntl_sparse_block_op(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let flags = proc.fds.lock().get_fd_flags(fd)?;
    if arg < 0x1000 {
        return Err(Errno::Efault);
    }
    if (flags & 0x3) == O_RDONLY {
        return Err(Errno::Ebadf);
    }

    match cmd {
        F_PREALLOCATE_DARWIN => {
            let mut raw = [0u8; FSTORE_WIRE_SIZE];
            proc.task
                .vm
                .lock()
                .read_user_into(arg, &mut raw)
                .map_err(Errno::from_kern_return)?;
            let mut fst = DarwinFStore::decode_le(&raw);
            if fst.fst_offset < 0 || fst.fst_length < 0 {
                return Err(Errno::Einval);
            }
            if !matches!(fst.fst_posmode, 0 | F_PEOFPOSMODE | F_VOLPOSMODE) {
                return Err(Errno::Einval);
            }
            let raw_len = fst.fst_length as u64;
            if raw_len > (i64::MAX as u64) - (DARWIN_SPARSE_BLOCK_SIZE - 1) {
                return Err(Errno::Einval);
            }
            let (_, path, buf, _, _) = proc
                .fds
                .lock()
                .get_regular_file_backing(fd)
                .ok_or(Errno::Einval)?;
            let bytes_alloc = align_up_4k(raw_len);
            if bytes_alloc > 0 {
                let mut g = buf.lock();
                let target_cap = (bytes_alloc as usize).min(MAX_RAMFS_FILE_BYTES);
                let cur_len = g.len();
                if target_cap > cur_len {
                    let _ = g.try_reserve(target_cap - cur_len);
                }
            }
            fst.fst_bytesalloc = bytes_alloc as i64;
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg, &fst.encode_le())
                .map_err(Errno::from_kern_return)?;
            proc.vfs.volfs_sparse.record_preallocate(&path, bytes_alloc);
            Ok(0)
        }
        F_PUNCHHOLE_DARWIN => {
            let mut raw = [0u8; FPUNCHHOLE_WIRE_SIZE];
            proc.task
                .vm
                .lock()
                .read_user_into(arg, &mut raw)
                .map_err(Errno::from_kern_return)?;
            let fp = DarwinFPunchHole::decode_le(&raw);
            if fp.fp_flags != 0
                || fp.fp_offset < 0
                || fp.fp_length <= 0
                || fp.fp_offset.checked_add(fp.fp_length).is_none()
            {
                return Err(Errno::Einval);
            }
            let (off_u, len_u) = (fp.fp_offset as u64, fp.fp_length as u64);
            if (off_u % DARWIN_SPARSE_BLOCK_SIZE) != 0 || (len_u % DARWIN_SPARSE_BLOCK_SIZE) != 0 {
                return Err(Errno::Einval);
            }
            let (_, path, buf, cache_id, mode) = proc
                .fds
                .lock()
                .get_regular_file_backing(fd)
                .ok_or(Errno::Einval)?;
            let zeroed = {
                let mut g = buf.lock();
                let file_len = g.len() as u64;
                let start = off_u.min(file_len) as usize;
                let end = off_u.saturating_add(len_u).min(file_len) as usize;
                if start < end {
                    g[start..end].fill(0);
                    (end - start) as u64
                } else {
                    0
                }
            };
            proc.vfs.commit_sparse_punchhole(&path, mode, &cache_id, &buf);
            proc.vfs
                .volfs_sparse
                .record_punchhole(&path, off_u, len_u, zeroed);
            Ok(0)
        }
        F_TRIM_ACTIVE_FILE_DARWIN => {
            let mut raw = [0u8; FTRIMACTIVEFILE_WIRE_SIZE];
            proc.task
                .vm
                .lock()
                .read_user_into(arg, &mut raw)
                .map_err(Errno::from_kern_return)?;
            let fta = DarwinFTrimActiveFile::decode_le(&raw);
            if fta.fta_offset < 0
                || fta.fta_length < 0
                || fta.fta_offset.checked_add(fta.fta_length).is_none()
            {
                return Err(Errno::Einval);
            }
            let _ = proc
                .fds
                .lock()
                .get_regular_file_backing(fd)
                .ok_or(Errno::Einval)?;
            proc.vfs.volfs_sparse.record_trim(fta.fta_length as u64);
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}
