#![forbid(unsafe_code)]

//! Phase LXVI (`M327`, `v65.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `vm.*` (`vm.loadavg`, `vm.swapusage`) wire encoders and `CTL_KERN`
//! introspection leaves (`[1, 307..=312]`).
//!
//! Keeps `syscall/sysctl/mod.rs` and `syscall/sysctl/net_hw_io.rs` strictly `<= 380` lines
//! with zero duplicate sysctl names or OIDs and zero regression on Phase LXV `[1, 300..=306]`.

use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Size in bytes of Darwin `struct loadavg` on x86_64 (`[u32; 3]` + 4 B pad + `u64 fscale`).
pub const SIZEOF_VM_LOADAVG: usize = 24;
/// Size in bytes of Darwin `struct xsw_usage` on x86_64.
pub const SIZEOF_VM_SWAPUSAGE: usize = 32;
/// Canonical Darwin fixed-point load-average scale factor (`FSCALE`).
pub const VM_LOADAVG_FSCALE: u64 = 2048;
/// Default Darwin 4 KiB page size reported in `xsw_usage.xsu_pagesize`.
pub const VM_SWAP_PAGESIZE: u32 = 4096;

pub(super) const KERN_AIOMAX: i32 = 512;
pub(super) const KERN_AIOPROCMAX: i32 = 128;
pub(super) const KERN_AIOTHREADS: i32 = 4;
pub(super) const KERN_MAXNBUF: i32 = 16_384;
pub(super) const KERN_NBUF: i32 = 4_096;
pub(super) const KERN_MAXLOCKSPERUID: i32 = 256;

/// Encodes Darwin `struct loadavg` (24 bytes) for `vm.loadavg` (`[2, 2]`).
///
/// Layout (little-endian x86_64):
/// - `0x00..0x04`: `ldavg[0]` (1-min average scaled by `VM_LOADAVG_FSCALE`)
/// - `0x04..0x08`: `ldavg[1]` (5-min average scaled by `VM_LOADAVG_FSCALE`)
/// - `0x08..0x0C`: `ldavg[2]` (15-min average scaled by `VM_LOADAVG_FSCALE`)
/// - `0x0C..0x10`: padding (0)
/// - `0x10..0x18`: `fscale` (`u64`, `2048`)
pub(super) fn encode_vm_loadavg() -> Vec<u8> {
    let mut la = [0u8; SIZEOF_VM_LOADAVG];
    la[0..4].copy_from_slice(&450u32.to_le_bytes());
    la[4..8].copy_from_slice(&368u32.to_le_bytes());
    la[8..12].copy_from_slice(&307u32.to_le_bytes());
    la[16..24].copy_from_slice(&VM_LOADAVG_FSCALE.to_le_bytes());
    la.to_vec()
}

/// Encodes Darwin `struct xsw_usage` (32 bytes) for `vm.swapusage` (`[2, 5]`).
///
/// Layout (little-endian x86_64):
/// - `0x00..0x08`: `xsu_total` (`u64`, 0 bytes on diskless/ramdisk Tahoe guest)
/// - `0x08..0x10`: `xsu_avail` (`u64`, 0)
/// - `0x10..0x18`: `xsu_used` (`u64`, 0)
/// - `0x18..0x1C`: `xsu_pagesize` (`u32`, 4096)
/// - `0x1C..0x20`: `xsu_encrypted` (`u32`, 1)
pub(super) fn encode_vm_swapusage() -> Vec<u8> {
    let mut sw = [0u8; SIZEOF_VM_SWAPUSAGE];
    sw[24..28].copy_from_slice(&VM_SWAP_PAGESIZE.to_le_bytes());
    sw[28..32].copy_from_slice(&1u32.to_le_bytes());
    sw.to_vec()
}

/// Evaluates `CTL_KERN` leaves `307..=312` added in Phase LXVI (`M327`).
///
/// All six leaves are genuine Darwin 25 `CTLTYPE_INT` (`"I"`) sysctls absent from
/// `darwin_ident_p63.rs` and `sysctl_phase25.rs`:
/// - `307`: `kern.aiomax` (`512`)
/// - `308`: `kern.aioprocmax` (`128`)
/// - `309`: `kern.aiothreads` (`4`)
/// - `310`: `kern.maxnbuf` (`16384`)
/// - `311`: `kern.nbuf` (`4096`)
/// - `312`: `kern.maxlocksperuid` (`256`)
pub(super) fn try_evaluate_kern_p66(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let val = match leaf {
        307 => KERN_AIOMAX,
        308 => KERN_AIOPROCMAX,
        309 => KERN_AIOTHREADS,
        310 => KERN_MAXNBUF,
        311 => KERN_NBUF,
        312 => KERN_MAXLOCKSPERUID,
        _ => return Err(Errno::Enoent),
    };
    Ok((val.to_le_bytes().to_vec(), true))
}
