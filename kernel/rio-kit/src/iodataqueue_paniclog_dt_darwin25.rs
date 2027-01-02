#![forbid(unsafe_code)]

//! Wave 34 Track 3 (Phase 221): Darwin 25 (`xnu-12377.121.6`)
//! `iokit/IOKit/{IODataQueueShared,IOCircularDataQueue,IOExtensiblePaniclog,
//! IODeviceTreeSupport,IOCatalogue}.h` parity in `rio-kit`.

use alloc::vec::Vec;

// ============================================================================
// IODataQueueShared.h: Shared Memory DataQueue Ring Codec
// ============================================================================

/// Size of `IODataQueueEntry.size` (`sizeof(IODataQueueEntry) - 4`).
pub const DATA_QUEUE_ENTRY_HEADER_SIZE: usize = 4;
/// Size of `IODataQueueMemory` header (`queueSize`, `head`, `tail`).
pub const DATA_QUEUE_MEMORY_HEADER_SIZE: usize = 12;

/// Errors returned by [`IoDataQueueRing`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoDataQueueError {
    BufferTooSmall,
    QueueFull,
    EmptyPayload,
    InvalidHeader,
    PayloadTooLarge,
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) -> Option<()> {
    let end = off.checked_add(4)?;
    buf.get_mut(off..end)?.copy_from_slice(&val.to_le_bytes());
    Some(())
}

/// Pure-Rust shared-memory ring operating directly on an `IODataQueueMemory` slice.
pub struct IoDataQueueRing;

impl IoDataQueueRing {
    /// Initializes an `IODataQueueMemory` region and returns `queueSize`.
    pub fn init(mem: &mut [u8]) -> Result<u32, IoDataQueueError> {
        if mem.len() <= DATA_QUEUE_MEMORY_HEADER_SIZE + DATA_QUEUE_ENTRY_HEADER_SIZE {
            return Err(IoDataQueueError::BufferTooSmall);
        }
        let qsize = (mem.len() - DATA_QUEUE_MEMORY_HEADER_SIZE) as u32;
        write_u32_le(mem, 0, qsize).ok_or(IoDataQueueError::BufferTooSmall)?;
        write_u32_le(mem, 4, 0).ok_or(IoDataQueueError::BufferTooSmall)?;
        write_u32_le(mem, 8, 0).ok_or(IoDataQueueError::BufferTooSmall)?;
        Ok(qsize)
    }

    #[inline]
    pub fn queue_size(mem: &[u8]) -> Option<u32> {
        read_u32_le(mem, 0)
    }

    #[inline]
    pub fn head(mem: &[u8]) -> Option<u32> {
        read_u32_le(mem, 4)
    }

    #[inline]
    pub fn tail(mem: &[u8]) -> Option<u32> {
        read_u32_le(mem, 8)
    }

    /// Enqueues `payload` into `mem`. Returns `Ok(need_notification)` where
    /// `need_notification` is `true` when the queue transitioned empty -> non-empty.
    pub fn enqueue(mem: &mut [u8], payload: &[u8]) -> Result<bool, IoDataQueueError> {
        if payload.is_empty() {
            return Err(IoDataQueueError::EmptyPayload);
        }
        let qsize = Self::queue_size(mem).ok_or(IoDataQueueError::InvalidHeader)? as usize;
        let head = Self::head(mem).ok_or(IoDataQueueError::InvalidHeader)? as usize;
        let tail = Self::tail(mem).ok_or(IoDataQueueError::InvalidHeader)? as usize;
        if qsize == 0
            || DATA_QUEUE_MEMORY_HEADER_SIZE + qsize > mem.len()
            || head >= qsize
            || tail >= qsize
        {
            return Err(IoDataQueueError::InvalidHeader);
        }
        let entry_total = DATA_QUEUE_ENTRY_HEADER_SIZE
            .checked_add(payload.len())
            .ok_or(IoDataQueueError::PayloadTooLarge)?;
        if entry_total >= qsize {
            return Err(IoDataQueueError::PayloadTooLarge);
        }

        let need_notify = head == tail;
        let write_pos: usize;
        let new_tail: usize;

        if tail >= head {
            if tail + entry_total < qsize {
                write_pos = tail;
                new_tail = tail + entry_total;
            } else if head > entry_total {
                if tail + DATA_QUEUE_ENTRY_HEADER_SIZE <= qsize {
                    let _ = write_u32_le(mem, DATA_QUEUE_MEMORY_HEADER_SIZE + tail, 0);
                }
                write_pos = 0;
                new_tail = entry_total;
            } else {
                return Err(IoDataQueueError::QueueFull);
            }
        } else if tail + entry_total < head {
            write_pos = tail;
            new_tail = tail + entry_total;
        } else {
            return Err(IoDataQueueError::QueueFull);
        }

        let base = DATA_QUEUE_MEMORY_HEADER_SIZE + write_pos;
        write_u32_le(mem, base, payload.len() as u32).ok_or(IoDataQueueError::InvalidHeader)?;
        mem[base + DATA_QUEUE_ENTRY_HEADER_SIZE..base + entry_total].copy_from_slice(payload);
        write_u32_le(mem, 8, new_tail as u32).ok_or(IoDataQueueError::InvalidHeader)?;
        Ok(need_notify)
    }

    fn resolve_head(mem: &[u8]) -> Option<(usize, usize)> {
        let qsize = Self::queue_size(mem)? as usize;
        let head = Self::head(mem)? as usize;
        let tail = Self::tail(mem)? as usize;
        if qsize == 0 || head == tail || DATA_QUEUE_MEMORY_HEADER_SIZE + qsize > mem.len() {
            return None;
        }
        let mut eff_head = head;
        let mut size = if eff_head + DATA_QUEUE_ENTRY_HEADER_SIZE <= qsize {
            read_u32_le(mem, DATA_QUEUE_MEMORY_HEADER_SIZE + eff_head)? as usize
        } else {
            0
        };
        if size == 0 {
            eff_head = 0;
            size = read_u32_le(mem, DATA_QUEUE_MEMORY_HEADER_SIZE)? as usize;
        }
        if size == 0 || eff_head + DATA_QUEUE_ENTRY_HEADER_SIZE + size > qsize {
            return None;
        }
        Some((eff_head, size))
    }

    /// Returns a borrowed slice of the next entry payload without advancing `head`.
    pub fn peek(mem: &[u8]) -> Option<&[u8]> {
        let (eff_head, size) = Self::resolve_head(mem)?;
        let start = DATA_QUEUE_MEMORY_HEADER_SIZE + eff_head + DATA_QUEUE_ENTRY_HEADER_SIZE;
        mem.get(start..start + size)
    }

    /// Dequeues the next entry payload and advances `head`.
    pub fn dequeue(mem: &mut [u8]) -> Option<Vec<u8>> {
        let (eff_head, size) = Self::resolve_head(mem)?;
        let qsize = Self::queue_size(mem)? as usize;
        let start = DATA_QUEUE_MEMORY_HEADER_SIZE + eff_head + DATA_QUEUE_ENTRY_HEADER_SIZE;
        let out = mem.get(start..start + size)?.to_vec();
        let mut next_head = eff_head + DATA_QUEUE_ENTRY_HEADER_SIZE + size;
        if next_head >= qsize {
            next_head = 0;
        }
        write_u32_le(mem, 4, next_head as u32)?;
        Some(out)
    }
}

// ============================================================================
// IOCircularDataQueue.h: Generation-Stamped Lock-Free Circular Queue Codec
// ============================================================================

pub const CIRCULAR_QUEUE_HEADER_SIZE: usize = 16;
pub const CIRCULAR_SLOT_GEN_SIZE: usize = 8;

/// Errors returned by [`IoCircularDataQueueCodec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoCircularError {
    BufferTooSmall,
    InvalidCapacity,
    WrongEntrySize,
    Empty,
    Overwritten,
    TornRead,
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) -> Option<()> {
    let end = off.checked_add(8)?;
    buf.get_mut(off..end)?.copy_from_slice(&val.to_le_bytes());
    Some(())
}

/// Fixed-entry circular queue with per-slot sequence stamps for tear detection.
pub struct IoCircularDataQueueCodec;

impl IoCircularDataQueueCodec {
    pub fn required_size(capacity: u32, entry_size: u32) -> Option<usize> {
        let slot_stride = CIRCULAR_SLOT_GEN_SIZE.checked_add(entry_size as usize)?;
        CIRCULAR_QUEUE_HEADER_SIZE.checked_add((capacity as usize).checked_mul(slot_stride)?)
    }

    pub fn init(mem: &mut [u8], capacity: u32, entry_size: u32) -> Result<(), IoCircularError> {
        if capacity == 0 || entry_size == 0 {
            return Err(IoCircularError::InvalidCapacity);
        }
        let req = Self::required_size(capacity, entry_size).ok_or(IoCircularError::BufferTooSmall)?;
        if mem.len() < req {
            return Err(IoCircularError::BufferTooSmall);
        }
        mem[..req].fill(0);
        write_u32_le(mem, 0, capacity).ok_or(IoCircularError::BufferTooSmall)?;
        write_u32_le(mem, 4, entry_size).ok_or(IoCircularError::BufferTooSmall)?;
        write_u64_le(mem, 8, 0).ok_or(IoCircularError::BufferTooSmall)?;
        Ok(())
    }

    /// Writes `payload` into the next circular slot and returns its 1-based sequence number.
    pub fn push(mem: &mut [u8], payload: &[u8]) -> Result<u64, IoCircularError> {
        let capacity = read_u32_le(mem, 0).ok_or(IoCircularError::BufferTooSmall)? as u64;
        let entry_size = read_u32_le(mem, 4).ok_or(IoCircularError::BufferTooSmall)? as usize;
        if capacity == 0 || entry_size == 0 {
            return Err(IoCircularError::InvalidCapacity);
        }
        if payload.len() != entry_size {
            return Err(IoCircularError::WrongEntrySize);
        }
        let seq = read_u64_le(mem, 8)
            .ok_or(IoCircularError::BufferTooSmall)?
            .saturating_add(1);
        let slot_idx = ((seq - 1) % capacity) as usize;
        let stride = CIRCULAR_SLOT_GEN_SIZE + entry_size;
        let base = CIRCULAR_QUEUE_HEADER_SIZE + slot_idx * stride;
        if base + stride > mem.len() {
            return Err(IoCircularError::BufferTooSmall);
        }
        write_u64_le(mem, base, 0).ok_or(IoCircularError::BufferTooSmall)?;
        mem[base + CIRCULAR_SLOT_GEN_SIZE..base + stride].copy_from_slice(payload);
        write_u64_le(mem, base, seq).ok_or(IoCircularError::BufferTooSmall)?;
        write_u64_le(mem, 8, seq).ok_or(IoCircularError::BufferTooSmall)?;
        Ok(seq)
    }

    /// Reads entry `seq`, detecting overwritten or torn slots.
    pub fn read_seq(mem: &[u8], seq: u64) -> Result<Vec<u8>, IoCircularError> {
        let capacity = read_u32_le(mem, 0).ok_or(IoCircularError::BufferTooSmall)? as u64;
        let entry_size = read_u32_le(mem, 4).ok_or(IoCircularError::BufferTooSmall)? as usize;
        let latest = read_u64_le(mem, 8).ok_or(IoCircularError::BufferTooSmall)?;
        if latest == 0 || seq == 0 {
            return Err(IoCircularError::Empty);
        }
        if seq > latest || latest - seq >= capacity {
            return Err(IoCircularError::Overwritten);
        }
        let slot_idx = ((seq - 1) % capacity) as usize;
        let stride = CIRCULAR_SLOT_GEN_SIZE + entry_size;
        let base = CIRCULAR_QUEUE_HEADER_SIZE + slot_idx * stride;
        let gen = read_u64_le(mem, base).ok_or(IoCircularError::BufferTooSmall)?;
        if gen != seq {
            return Err(IoCircularError::TornRead);
        }
        let data = mem
            .get(base + CIRCULAR_SLOT_GEN_SIZE..base + stride)
            .ok_or(IoCircularError::BufferTooSmall)?
            .to_vec();
        let gen_after = read_u64_le(mem, base).ok_or(IoCircularError::BufferTooSmall)?;
        if gen_after != seq {
            return Err(IoCircularError::TornRead);
        }
        Ok(data)
    }

    pub fn read_latest(mem: &[u8]) -> Result<(u64, Vec<u8>), IoCircularError> {
        let latest = read_u64_le(mem, 8).ok_or(IoCircularError::BufferTooSmall)?;
        if latest == 0 {
            return Err(IoCircularError::Empty);
        }
        let data = Self::read_seq(mem, latest)?;
        Ok((latest, data))
    }
}

// ============================================================================
// IOExtensiblePaniclog.h / osfmk/kern/ext_paniclog.h
// ============================================================================

pub const EXT_PANICLOG_ENABLE: u32 = 1;
pub const EXT_PANICLOG_VERSION: u32 = 2;
pub const MAX_DATA_ID_SIZE: usize = 32;
pub const MAX_EXT_PANICLOG_SIZE: usize = 32 * 1024;
pub const MAX_EXT_PANICLOG_LOGS: usize = 100;
pub const OTHER_LOG_REQUIRED_SIZE: usize = 64 * 1024;
pub const PANIC_WITH_DATA_UUID: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
pub const PANIC_WITH_DATA_MAX_LEN: usize = 2048;
pub const PANIC_WITH_DATA_DATA_ID: &str = "Panic with Data Buffer";
pub const EXTPANICLOG_ENTITLEMENT: &str = "com.apple.private.allow-ext_paniclog";

pub const EXT_PANICLOG_FLAGS_NONE: u32 = 0x0;
pub const EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY: u32 = 0x1;
pub const EXT_PANICLOG_OPTIONS_NONE: u32 = 0x0;
pub const EXT_PANICLOG_OPTIONS_WITH_BUFFER: u32 = 0x1;
pub const EXT_PANICLOG_OPTIONS_ADD_SEPARATE_KEY: u32 = 0x2;

const EXT_ENTRY_HEADER_SIZE: usize = 4 + 16 + 4 + MAX_DATA_ID_SIZE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtPaniclogEntry {
    pub uuid: [u8; 16],
    pub data_id: [u8; MAX_DATA_ID_SIZE],
    pub flags: u32,
    pub payload: Vec<u8>,
}

/// Bounded extensible paniclog collector with UUID + NUL-padded `data_id` wire framing.
pub struct ExtPaniclogBuffer {
    max_bytes: usize,
    used_bytes: usize,
    entries: Vec<ExtPaniclogEntry>,
}

impl ExtPaniclogBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 8, // version (4) + entry_count (4)
            entries: Vec::new(),
        }
    }

    pub fn append(&mut self, uuid: [u8; 16], data_id: &str, flags: u32, payload: &[u8]) -> bool {
        if self.entries.len() >= MAX_EXT_PANICLOG_LOGS {
            return false;
        }
        let Some(needed) = EXT_ENTRY_HEADER_SIZE
            .checked_add(payload.len())
            .and_then(|e| self.used_bytes.checked_add(e))
        else {
            return false;
        };
        if needed > self.max_bytes {
            return false;
        }
        let mut id_buf = [0u8; MAX_DATA_ID_SIZE];
        let copy_len = data_id.len().min(MAX_DATA_ID_SIZE - 1);
        id_buf[..copy_len].copy_from_slice(&data_id.as_bytes()[..copy_len]);
        self.entries.push(ExtPaniclogEntry {
            uuid,
            data_id: id_buf,
            flags,
            payload: payload.to_vec(),
        });
        self.used_bytes = needed;
        true
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.used_bytes);
        out.extend_from_slice(&EXT_PANICLOG_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&(entry.payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&entry.uuid);
            out.extend_from_slice(&entry.flags.to_le_bytes());
            out.extend_from_slice(&entry.data_id);
            out.extend_from_slice(&entry.payload);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Vec<ExtPaniclogEntry>> {
        let version = read_u32_le(bytes, 0)?;
        if version != EXT_PANICLOG_VERSION {
            return None;
        }
        let count = read_u32_le(bytes, 4)? as usize;
        if count > MAX_EXT_PANICLOG_LOGS {
            return None;
        }
        let mut off = 8usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let len = read_u32_le(bytes, off)? as usize;
            off = off.checked_add(4)?;
            let uuid: [u8; 16] = bytes.get(off..off.checked_add(16)?)?.try_into().ok()?;
            off += 16;
            let flags = read_u32_le(bytes, off)?;
            off = off.checked_add(4)?;
            let data_id: [u8; MAX_DATA_ID_SIZE] = bytes
                .get(off..off.checked_add(MAX_DATA_ID_SIZE)?)?
                .try_into()
                .ok()?;
            off += MAX_DATA_ID_SIZE;
            let payload = bytes.get(off..off.checked_add(len)?)?.to_vec();
            off += len;
            out.push(ExtPaniclogEntry {
                uuid,
                data_id,
                flags,
                payload,
            });
        }
        Some(out)
    }
}

// ============================================================================
// IODeviceTreeSupport.h & IOCatalogue.h / IOKitServer.h
// ============================================================================

pub const K_IODT_ASSOCIATED_SERVICE_KEY: &str = "associated-service";
pub const K_IODT_RECURSIVE: u32 = 0x0000_0001;
pub const K_IODT_EXCLUSIVE: u32 = 0x0000_0002;
pub const K_IODT_INTERRUPT_SHARED: u32 = 0x0000_0001;

/// `IOCatalogueSendData` flags (`IOKitServer.h:69-80`).
pub const K_IO_CATALOG_ADD_DRIVERS: u32 = 1;
pub const K_IO_CATALOG_ADD_DRIVERS_NO_MATCH: u32 = 2;
pub const K_IO_CATALOG_REMOVE_DRIVERS: u32 = 3;
pub const K_IO_CATALOG_REMOVE_DRIVERS_NO_MATCH: u32 = 4;
pub const K_IO_CATALOG_START_MATCHING_REMOVED: u32 = 5;
pub const K_IO_CATALOG_REMOVE_KERNEL_LINKER_REMOVED: u32 = 6;
pub const K_IO_CATALOG_KEXTD_ACTIVE: u32 = 7;
pub const K_IO_CATALOG_KEXTD_FINISHED_LAUNCHING: u32 = 8;
pub const K_IO_CATALOG_RESET_DRIVERS: u32 = 9;
pub const K_IO_CATALOG_RESET_DRIVERS_NO_MATCH: u32 = 10;

/// `IOCatalogueGetData` flags (`IOKitServer.h:87-92`).
pub const K_IO_CATALOG_GET_CONTENTS: u32 = 1;
pub const K_IO_CATALOG_GET_MODULE_DEMAND_LIST: u32 = 2;
pub const K_IO_CATALOG_GET_CACHE_MISS_LIST: u32 = 3;
pub const K_IO_CATALOG_GET_ROM_MKEXT_LIST: u32 = 4;

/// `IOCatalogueReset` & `IOCatalogueTerminate` flags (`IOKitServer.h:99-114`).
pub const K_IO_CATALOG_RESET_DEFAULT: u32 = 1;
pub const K_IO_CATALOG_MODULE_UNLOAD: u32 = 1;
pub const K_IO_CATALOG_MODULE_TERMINATE: u32 = 2;
pub const K_IO_CATALOG_SERVICE_TERMINATE: u32 = 3;

/// Parses and normalizes an `IODeviceTree:/...` path into non-empty node segments.
/// Rejects relative paths lacking a leading `/` and any `..` traversal component.
pub fn parse_iodevicetree_path(path: &str) -> Option<Vec<&str>> {
    let rel = path.strip_prefix("IODeviceTree:").unwrap_or(path);
    if !rel.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts)
}
