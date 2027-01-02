#![forbid(unsafe_code)]

//! Stage M106 (`v20.1.0`) & Wave 24 Track 7 (Phase 146) — BSD `#51 acct(path)` Process Exit
//! Accounting (`bsd/sys/acct.h`: `struct acct`, `comp_t` Base-8 Floating Point, `AHZ = 64`),
//! `#55 reboot(int howto)` flags (`bsd/sys/reboot.h` verbatim from `xnu-12377.121.6`),
//! Darwin `#67 oslog_coproc_reg` / `#68 oslog_coproc` Co-Processor Unified Firehose Bridge,
//! & `sysctl kern.acct_coproc_summary` (`[1, 187]`) ABI Constants, `comp_t` Codec, and Wire Structures.

/// Darwin BSD syscall `#51 acct(const char *path)`.
pub const SYS_ACCT: u32 = 51;

/// Darwin BSD syscall `#55 reboot(int howto)`.
pub const SYS_REBOOT: u32 = 55;

/// Darwin BSD syscall `#67 oslog_coproc_reg(const uuid_t uuid)`.
pub const SYS_OSLOG_COPROC_REG: u32 = 67;

/// Darwin BSD syscall `#68 oslog_coproc(uint32_t handle, uint32_t op, uint8_t level, const void *buf, size_t len)`.
pub const SYS_OSLOG_COPROC: u32 = 68;

/// `CTL_KERN` leaf OID for `sysctl kern.acct_coproc_summary` (`[1, 187]`).
pub const KERN_ACCT_COPROC_SUMMARY_OID: i32 = 187;

/// Alias for `CTL_KERN` leaf OID `187` (`kern.acct_coproc_summary`).
pub const CTL_KERN_ACCT_COPROC_SUMMARY: i32 = KERN_ACCT_COPROC_SUMMARY_OID;

/// BSD process accounting tick frequency (`64 Hz`, XNU `<sys/acct.h>` `AHZ`).
pub const AHZ: u32 = 64;

/// `ac_flag`: process forked, but never executed `execve` (`AFORK`).
pub const AFORK: u8 = 0x01;

/// `ac_flag`: process used superuser privileges (`uid == 0`, `ASU`).
pub const ASU: u8 = 0x02;

/// `ac_flag`: compatibility mode execution (`ACOMPAT`).
pub const ACOMPAT: u8 = 0x04;

/// `ac_flag`: process dumped core on termination (`ACORE`).
pub const ACORE: u8 = 0x08;

/// `ac_flag`: process was killed by an uncaught signal (`AXSIG`).
pub const AXSIG: u8 = 0x10;

/// Fixed byte width of `struct acct` `ac_comm` command name field (`10` bytes).
pub const ACCT_COMM_LEN: usize = 10;

/// Fixed wire size in bytes of an RXNU `AcctRecordWire` process exit accounting record (`64` bytes).
pub const ACCT_RECORD_WIRE_LEN: usize = 64;

/// Maximum user pathname C-string length accepted by `#51 acct(path)` (`1024` bytes).
pub const ACCT_PATH_MAX_LEN: usize = 1024;

/// 16-bit validation magic (`"AC"` -> `0x4143`) embedded at `[38..40]` of `AcctRecordWire`.
pub const ACCT_WIRE_MAGIC: u16 = 0x4143;

// ---- Darwin 25 `bsd/sys/reboot.h` (`#55 reboot(int howto)`) flags ----

/// `RB_AUTOBOOT`: flags for system auto-booting itself (`0`).
pub const RB_AUTOBOOT: i32 = 0;

/// `RB_ASKNAME`: ask for file name to reboot from (`0x01`).
pub const RB_ASKNAME: i32 = 0x01;

/// `RB_SINGLE`: reboot to single user only (`0x02`).
pub const RB_SINGLE: i32 = 0x02;

/// `RB_NOSYNC`: don't sync before reboot (`0x04`).
pub const RB_NOSYNC: i32 = 0x04;

/// `RB_HALT`: don't reboot, just halt (`0x08`).
pub const RB_HALT: i32 = 0x08;

/// `RB_INITNAME`: name given for `/etc/init` (`0x10`).
pub const RB_INITNAME: i32 = 0x10;

/// `RB_DFLTROOT`: use compiled-in rootdev (`0x20`).
pub const RB_DFLTROOT: i32 = 0x20;

/// `RB_ALTBOOT`: use `/boot.old` vs `/boot` (`0x40`).
pub const RB_ALTBOOT: i32 = 0x40;

/// `RB_UNIPROC`: don't start slaves (`0x80`).
pub const RB_UNIPROC: i32 = 0x80;

/// `RB_SAFEBOOT`: booting safe (`0x100`).
pub const RB_SAFEBOOT: i32 = 0x100;

/// `RB_UPSDELAY`: delays restart by 5 minutes (`0x200`).
pub const RB_UPSDELAY: i32 = 0x200;

/// `RB_QUICK`: quick and ungraceful reboot with file system caches flushed (`0x400`).
pub const RB_QUICK: i32 = 0x400;

/// `RB_PANIC`: panic the kernel (`0x800`).
pub const RB_PANIC: i32 = 0x800;

/// `RB_PANIC_ZPRINT`: add zprint info to panic string (`0x1000`).
pub const RB_PANIC_ZPRINT: i32 = 0x1000;

/// `RB_PANIC_FORCERESET`: do force-reset panic (`0x2000`).
pub const RB_PANIC_FORCERESET: i32 = 0x2000;

/// Returns `true` if `howto` requests halting the system (`RB_HALT`).
#[inline]
pub const fn reboot_howto_halts(howto: i32) -> bool {
    (howto & RB_HALT) != 0
}

/// Returns `true` if `howto` skips filesystem sync prior to reboot/halt (`RB_NOSYNC`).
#[inline]
pub const fn reboot_howto_skips_sync(howto: i32) -> bool {
    (howto & RB_NOSYNC) != 0
}

/// Returns `true` if `howto` requests a kernel panic (`RB_PANIC`).
#[inline]
pub const fn reboot_howto_is_panic(howto: i32) -> bool {
    (howto & RB_PANIC) != 0
}

/// Fixed byte length of a co-processor firmware `uuid_t` (`16` bytes).
pub const COPROC_UUID_LEN: usize = 16;

/// Circular kernel ring capacity for `#68 oslog_coproc` co-processor firehose entries (`32` slots).
pub const COPROC_RING_CAPACITY: usize = 32;

/// Maximum distinct co-processor UUID registrations permitted via `#67 oslog_coproc_reg` (`16`).
pub const COPROC_MAX_REGISTRATIONS: usize = 16;

/// Maximum single log message payload size accepted by `#68 oslog_coproc` (`256` bytes).
pub const COPROC_MAX_PAYLOAD_LEN: usize = 256;

/// `#68 oslog_coproc` operation `1`: write a co-processor firmware log message into the firehose ring.
pub const OSLOG_COPROC_OP_WRITE: u32 = 1;

/// `#68 oslog_coproc` operation `2`: flush pending co-processor firehose ring state.
pub const OSLOG_COPROC_OP_FLUSH: u32 = 2;

/// Superuser effective UID (`0`) required for `#51 acct` and `#67 oslog_coproc_reg`.
pub const SUPERUSER_EUID: u32 = 0;

/// Default 10-byte `ac_comm` tag recorded by `AcctCoprocSubsystem::on_process_exit`.
pub const DEFAULT_EXIT_ACCT_COMM: &[u8; ACCT_COMM_LEN] = b"rxnu_proc\0";

/// Default user CPU ticks (`AHZ = 64`) recorded on process exit when per-task tick counters are synthesized.
pub const DEFAULT_EXIT_UTICKS: u64 = 8;

/// Default system CPU ticks (`AHZ = 64`) recorded on process exit when per-task tick counters are synthesized.
pub const DEFAULT_EXIT_STICKS: u64 = 4;

/// Default elapsed ticks (`AHZ = 64`) recorded on process exit when per-task tick counters are synthesized.
pub const DEFAULT_EXIT_ETICKS: u64 = 12;

/// Encodes a 64-bit `AHZ` tick count into XNU's 16-bit base-8 floating-point `comp_t`
/// (`bsd/kern/kern_acct.c`: 13-bit mantissa `0..=0x1FFF` in bits `[0..13]`, 3-bit base-8
/// exponent `0..=7` in bits `[13..16]`, clamping to `0xFFFF` on overflow).
#[inline]
pub const fn encode_comp_t(mut ticks: u64) -> u16 {
    let mut exp: u32 = 0;
    while ticks > 0x1FFF && exp < 7 {
        ticks >>= 3;
        exp += 1;
    }
    if ticks > 0x1FFF {
        return 0xFFFF;
    }
    ((exp as u16) << 13) | ((ticks as u16) & 0x1FFF)
}

/// Decodes a 16-bit base-8 floating-point `comp_t` back into 64-bit `AHZ` ticks.
#[inline]
pub const fn decode_comp_t(c: u16) -> u64 {
    ((c & 0x1FFF) as u64) << (((c >> 13) & 0x7) as u32 * 3)
}

/// 64-byte BSD `#51 acct` process exit accounting wire record (`struct acct` + RXNU PID/magic extension):
/// - `[0..10]`  `ac_comm`: 10-byte NUL-padded command name
/// - `[10..12]` `ac_utime`: user CPU time (`comp_t`)
/// - `[12..14]` `ac_stime`: system CPU time (`comp_t`)
/// - `[14..16]` `ac_etime`: elapsed time (`comp_t`)
/// - `[16..20]` `ac_btime`: process start timestamp (seconds)
/// - `[20..24]` `ac_uid`: real user ID
/// - `[24..28]` `ac_gid`: real group ID
/// - `[28..30]` `ac_mem`: average memory usage
/// - `[30..32]` `ac_io`: count of I/O blocks
/// - `[32..36]` `ac_tty`: controlling tty `dev_t`
/// - `[36]`     `ac_flag`: accounting flags (`AFORK | ASU | ACOMPAT | ACORE | AXSIG`)
/// - `[37]`     `ac_stat`: exit status byte
/// - `[38..40]` `ac_magic`: `ACCT_WIRE_MAGIC` (`0x4143`)
/// - `[40..44]` `ac_pid`: exiting process ID
/// - `[44..64]` `reserved`: zeroed expansion padding
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcctRecordWire {
    pub ac_comm: [u8; ACCT_COMM_LEN],
    pub ac_utime: u16,
    pub ac_stime: u16,
    pub ac_etime: u16,
    pub ac_btime: u32,
    pub ac_uid: u32,
    pub ac_gid: u32,
    pub ac_mem: u16,
    pub ac_io: u16,
    pub ac_tty: u32,
    pub ac_flag: u8,
    pub ac_stat: u8,
    pub ac_magic: u16,
    pub ac_pid: u32,
    pub reserved: [u8; 20],
}

const _: () = assert!(core::mem::size_of::<AcctRecordWire>() == ACCT_RECORD_WIRE_LEN);

impl Default for AcctRecordWire {
    fn default() -> Self {
        Self {
            ac_comm: [0u8; ACCT_COMM_LEN],
            ac_utime: 0,
            ac_stime: 0,
            ac_etime: 0,
            ac_btime: 0,
            ac_uid: 0,
            ac_gid: 0,
            ac_mem: 0,
            ac_io: 0,
            ac_tty: 0,
            ac_flag: 0,
            ac_stat: 0,
            ac_magic: ACCT_WIRE_MAGIC,
            ac_pid: 0,
            reserved: [0u8; 20],
        }
    }
}

impl AcctRecordWire {
    /// Canonical wire size in bytes (`64`).
    pub const SIZE: usize = ACCT_RECORD_WIRE_LEN;

    /// Serializes `AcctRecordWire` into its canonical 64-byte little-endian wire representation.
    pub fn encode(&self) -> [u8; ACCT_RECORD_WIRE_LEN] {
        let mut out = [0u8; ACCT_RECORD_WIRE_LEN];
        out[0..10].copy_from_slice(&self.ac_comm);
        out[10..12].copy_from_slice(&self.ac_utime.to_le_bytes());
        out[12..14].copy_from_slice(&self.ac_stime.to_le_bytes());
        out[14..16].copy_from_slice(&self.ac_etime.to_le_bytes());
        out[16..20].copy_from_slice(&self.ac_btime.to_le_bytes());
        out[20..24].copy_from_slice(&self.ac_uid.to_le_bytes());
        out[24..28].copy_from_slice(&self.ac_gid.to_le_bytes());
        out[28..30].copy_from_slice(&self.ac_mem.to_le_bytes());
        out[30..32].copy_from_slice(&self.ac_io.to_le_bytes());
        out[32..36].copy_from_slice(&self.ac_tty.to_le_bytes());
        out[36] = self.ac_flag;
        out[37] = self.ac_stat;
        out[38..40].copy_from_slice(&self.ac_magic.to_le_bytes());
        out[40..44].copy_from_slice(&self.ac_pid.to_le_bytes());
        out[44..64].copy_from_slice(&self.reserved);
        out
    }

    /// Deserializes a 64-byte little-endian buffer into `AcctRecordWire`, verifying `ac_magic == ACCT_WIRE_MAGIC`.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ACCT_RECORD_WIRE_LEN {
            return None;
        }
        let ac_magic = u16::from_le_bytes([raw[38], raw[39]]);
        if ac_magic != ACCT_WIRE_MAGIC {
            return None;
        }
        let mut ac_comm = [0u8; ACCT_COMM_LEN];
        ac_comm.copy_from_slice(&raw[0..10]);
        let mut reserved = [0u8; 20];
        reserved.copy_from_slice(&raw[44..64]);

        Some(Self {
            ac_comm,
            ac_utime: u16::from_le_bytes([raw[10], raw[11]]),
            ac_stime: u16::from_le_bytes([raw[12], raw[13]]),
            ac_etime: u16::from_le_bytes([raw[14], raw[15]]),
            ac_btime: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            ac_uid: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            ac_gid: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            ac_mem: u16::from_le_bytes([raw[28], raw[29]]),
            ac_io: u16::from_le_bytes([raw[30], raw[31]]),
            ac_tty: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            ac_flag: raw[36],
            ac_stat: raw[37],
            ac_magic,
            ac_pid: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            reserved,
        })
    }
}

/// Co-processor firmware unified logging record stored in the 32-slot `#68 oslog_coproc` ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoprocLogEntry {
    pub seq: u64,
    pub handle_id: u32,
    pub uuid: [u8; COPROC_UUID_LEN],
    pub level: u8,
    pub msg_len: usize,
    pub msg: [u8; COPROC_MAX_PAYLOAD_LEN],
}
