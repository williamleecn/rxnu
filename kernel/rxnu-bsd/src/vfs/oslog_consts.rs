//! Stage M42 (`v7.2.0`) — Darwin Unified Logging (`os_log`), Firehose `/dev/oslog` & `/dev/oslog_stream`
//! `ioctl` Constants (`xnu/libkern/firehose/ioctl_private.h`, `bsd/sys/msgbuf.h`, `bsd/kern/sys_generic.c`).

/// `_IOR('t', 79, firehose_buffer_map_info_t)` (`16` bytes: `u64 fbmi_addr`, `u64 fbmi_size`).
pub const LOGBUFFERMAP_DARWIN: u64 = 0x4010_744F;
/// `_IOR('t', 80, int)` (`4` bytes).
pub const LOGREGISTER_DARWIN: u64 = 0x4004_7450;
/// `_IOW('t', 81, firehose_push_reply_t)` (`16` bytes: `u64 fpr_mem_flushed_pos`, `u64 fpr_io_flushed_pos`).
pub const LOGFLUSHED_DARWIN: u64 = 0x8010_7451;

/// Kernel Firehose shared buffer geometry (`FIREHOSE_BUFFER_KERNEL_DEFAULT_CHUNK_COUNT = 16`, `4096` B/chunk).
pub const FIREHOSE_CHUNK_SIZE_BYTES: usize = 4096;
pub const FIREHOSE_KERNEL_CHUNK_COUNT: usize = 16;
pub const FIREHOSE_KERNEL_IO_PAGES: u16 = 8;
pub const FIREHOSE_KERNEL_BUFFER_BYTES: usize =
    FIREHOSE_KERNEL_CHUNK_COUNT * FIREHOSE_CHUNK_SIZE_BYTES;

/// `OS_FIREHOSE_SPI_VERSION` (`libdispatch/private/os/firehose_private.h`).
pub const OS_FIREHOSE_SPI_VERSION: u32 = 0x2016_0419;

/// `OS_LOG_TYPE_*` constants validated by `#533 SYS_LOG_DATA` (`bsd/kern/sys_generic.c:2444`).
pub const OS_LOG_TYPE_DEFAULT: u32 = 0x00;
pub const OS_LOG_TYPE_INFO: u32 = 0x01;
pub const OS_LOG_TYPE_DEBUG: u32 = 0x02;
pub const OS_LOG_TYPE_ERROR: u32 = 0x10;
pub const OS_LOG_TYPE_FAULT: u32 = 0x11;

/// Maximum payload length accepted by `#533 log_data` (`MAX_LOG_DATA_SIZE`).
pub const MAX_SYS_LOG_DATA_BYTES: usize = 4096;
/// Maximum retained structured log entries in the in-kernel unified log ring.
pub const MAX_OSLOG_RING_RECORDS: usize = 512;
/// Default Darwin `kern.msgbuf` size (`bsd/sys/msgbuf.h`).
pub const DEFAULT_KERN_MSGBUF_BYTES: i32 = 65_536;
