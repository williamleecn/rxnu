//! Stage M42 (`v7.2.0`) — Darwin Unified Logging Kernel Subsystem (`#533 SYS_LOG_DATA`,
//! `/dev/oslog` Firehose `LOGBUFFERMAP` / `LOGFLUSHED` / `LOGREGISTER`, `/dev/oslog_stream`, `kern.msgbuf`).

use super::oslog_consts::*;
use super::types::RamFsPageSource;
use super::*;
use crate::proc::BsdProcess;
use alloc::collections::VecDeque;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsLogRecord {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub comm: String,
    pub log_type: u8,
    pub message: String,
}

struct OsLogMutableState {
    records: VecDeque<OsLogRecord>,
    stream_queue: VecDeque<u8>,
    msgbuf_text: Vec<u8>,
    msgbuf_limit: usize,
    mem_flushed_pos: u64,
    io_flushed_pos: u64,
}

pub struct OsLogSubsystem {
    firehose_cache_id: Arc<AtomicU64>,
    firehose_buf: Arc<IrqSpinLock<Vec<u8>>>,
    state: IrqSpinLock<OsLogMutableState>,
}

impl OsLogSubsystem {
    pub fn snapshot_ring_text(&self) -> Vec<u8> {
        self.state.lock().msgbuf_text.clone()
    }

    pub fn new() -> Self {
        let mut fh = vec![0u8; FIREHOSE_KERNEL_BUFFER_BYTES];
        // Initialize `firehose_buffer_header_s` (`libdispatch/src/firehose/firehose_buffer_internal.h`):
        // - `fbh_mem_ring[64]` (`0..128`), `fbh_io_ring[64]` (`128..256`)
        // - `fbh_ring_tail` (`256..264`, 64B-aligned) = 0
        // - `fbh_spi_version` (`264..268`) = `OS_FIREHOSE_SPI_VERSION`
        // - `fbh_ring_mem_head` (`320..322`, 64B-aligned) = 0
        // - `fbh_ring_io_head` (`384..386`, 64B-aligned) = 0
        // - `fbh_bank` (`448..512`, 64B-aligned): `fbs_mem_bank = 7`, `fbs_io_bank = 8`, `fbs_max_ref = 16`
        fh[264..268].copy_from_slice(&OS_FIREHOSE_SPI_VERSION.to_le_bytes());
        let mem_bank: u16 = (FIREHOSE_KERNEL_CHUNK_COUNT as u16 - 1) - FIREHOSE_KERNEL_IO_PAGES;
        let io_bank: u16 = FIREHOSE_KERNEL_IO_PAGES;
        let max_ref: u8 = FIREHOSE_KERNEL_CHUNK_COUNT as u8;
        let bank_state: u64 =
            (mem_bank as u64) | ((io_bank as u64) << 16) | ((max_ref as u64) << 32);
        fh[448..456].copy_from_slice(&bank_state.to_le_bytes()); // fbb_state
        let bitmap: u64 = (1u64 << FIREHOSE_KERNEL_CHUNK_COUNT) - 1;
        fh[512..520].copy_from_slice(&bitmap.to_le_bytes()); // fbb_bitmap
        fh[520..528].copy_from_slice(&bank_state.to_le_bytes()); // fbb_limits

        Self {
            firehose_cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
            firehose_buf: Arc::new(IrqSpinLock::new(fh)),
            state: IrqSpinLock::new(OsLogMutableState {
                records: VecDeque::new(),
                stream_queue: VecDeque::new(),
                msgbuf_text: Vec::new(),
                msgbuf_limit: DEFAULT_KERN_MSGBUF_BYTES as usize,
                mem_flushed_pos: 0,
                io_flushed_pos: 0,
            }),
        }
    }

    pub fn firehose_page_source(&self) -> Arc<dyn FilePageSource> {
        Arc::new(RamFsPageSource {
            cache_id: Arc::clone(&self.firehose_cache_id),
            buf: Arc::clone(&self.firehose_buf),
        })
    }

    pub fn append_log_data(
        &self,
        pid: u32,
        comm: &str,
        tag: u32,
        flags: u32,
        payload: &[u8],
    ) -> BsdResult<()> {
        if tag != 0 {
            return Err(Errno::Einval);
        }
        if !matches!(
            flags,
            OS_LOG_TYPE_DEFAULT
                | OS_LOG_TYPE_INFO
                | OS_LOG_TYPE_DEBUG
                | OS_LOG_TYPE_ERROR
                | OS_LOG_TYPE_FAULT
        ) {
            return Err(Errno::Einval);
        }
        if payload.is_empty() || payload.len() > MAX_SYS_LOG_DATA_BYTES {
            return Err(Errno::Einval);
        }
        let first_nul = payload.iter().position(|&b| b == 0);
        let msg = match first_nul {
            None => String::from_utf8_lossy(payload).into_owned(),
            Some(nul) if nul + 1 >= payload.len() && payload[..nul].iter().all(|&b| b >= 0x09) => {
                String::from_utf8_lossy(&payload[..nul]).into_owned()
            }
            Some(_) => {
                let mut runs: Vec<String> = Vec::new();
                let mut cur: Vec<u8> = Vec::new();
                for &b in payload {
                    if (0x20..=0x7E).contains(&b) || b == b'\t' {
                        cur.push(b);
                    } else {
                        if cur.len() >= 3 {
                            runs.push(String::from_utf8_lossy(&cur).into_owned());
                        }
                        cur.clear();
                    }
                }
                if cur.len() >= 3 {
                    runs.push(String::from_utf8_lossy(&cur).into_owned());
                }
                if runs.is_empty() {
                    String::from_utf8_lossy(&payload[..first_nul.unwrap_or(payload.len())]).into_owned()
                } else {
                    runs.join(" | ")
                }
            }
        };
        if comm.contains("configd") || comm.contains("scutil") || comm.contains("opendirectory") || comm.contains("dscl") {
        }
        let ts_ns = monotonic_ns();
        let line = format!(
            "[{} pid={} {} type=0x{:02x}] {}\n",
            ts_ns / 1_000_000,
            pid,
            comm,
            flags,
            msg
        );

        let mut g = self.state.lock();
        if g.records.len() >= MAX_OSLOG_RING_RECORDS {
            let _ = g.records.pop_front();
        }
        g.records.push_back(OsLogRecord {
            timestamp_ns: ts_ns,
            pid,
            comm: String::from(comm),
            log_type: flags as u8,
            message: msg,
        });
        g.msgbuf_text.extend_from_slice(line.as_bytes());
        if g.msgbuf_text.len() > g.msgbuf_limit {
            let drop_n = g.msgbuf_text.len() - g.msgbuf_limit;
            g.msgbuf_text.drain(..drop_n);
        }
        Ok(())
    }

    pub fn snapshot_records(&self) -> Vec<OsLogRecord> {
        self.state.lock().records.iter().cloned().collect()
    }

    pub fn snapshot_msgbuf_bytes(&self) -> Vec<u8> {
        self.state.lock().msgbuf_text.clone()
    }

    pub fn msgbuf_limit_i32(&self) -> i32 {
        self.state.lock().msgbuf_limit as i32
    }

    pub fn flushed_positions(&self) -> (u64, u64) {
        let g = self.state.lock();
        (g.mem_flushed_pos, g.io_flushed_pos)
    }

    pub fn poll_stream_readable(&self, is_stream: bool) -> usize {
        if !is_stream {
            return 0;
        }
        self.state.lock().stream_queue.len()
    }

    pub fn read_stream(&self, is_stream: bool, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !is_stream {
            return Err(Errno::Eagain);
        }
        let mut g = self.state.lock();
        if g.stream_queue.is_empty() {
            return Err(Errno::Eagain);
        }
        let take = dst.len().min(g.stream_queue.len());
        for slot in dst.iter_mut().take(take) {
            *slot = g.stream_queue.pop_front().unwrap_or(0);
        }
        Ok(take)
    }

    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_uptr: u64) -> BsdResult<i64> {
        match cmd {
            LOGBUFFERMAP_DARWIN => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let src = self.firehose_page_source();
                let mapped_va = proc
                    .task
                    .vm
                    .lock()
                    .map_mmap_file_lazy(
                        0,
                        false,
                        FIREHOSE_KERNEL_BUFFER_BYTES,
                        VmProt {
                            readable: true,
                            writable: false,
                            executable: false,
                        },
                        src,
                        0,
                        FIREHOSE_KERNEL_BUFFER_BYTES as u64,
                    )
                    .map_err(Errno::from_kern_return)?;
                let mut info = [0u8; 16];
                info[0..8].copy_from_slice(&mapped_va.to_le_bytes());
                info[8..16].copy_from_slice(&(FIREHOSE_KERNEL_BUFFER_BYTES as u64).to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &info)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            LOGREGISTER_DARWIN => {
                if arg_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            LOGFLUSHED_DARWIN => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, 16)
                    .map_err(Errno::from_kern_return)?;
                let mem_pos = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let io_pos = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                let mut g = self.state.lock();
                g.mem_flushed_pos = mem_pos;
                g.io_flushed_pos = io_pos;
                Ok(0)
            }
            _ => Err(Errno::Enotsup),
        }
    }
}

impl Default for OsLogSubsystem {
    fn default() -> Self {
        Self::new()
    }
}
