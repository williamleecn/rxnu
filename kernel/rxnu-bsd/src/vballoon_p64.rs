#![forbid(unsafe_code)]

//! `/dev/vballoon0` Character Device `read` / `ioctl` Dispatch & Lock-Free `SeqLock` Telemetry (`sysctl [1, 165]`).

use alloc::string::String;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    has_hw_vballoon_pci, VballoonInfoWire, VballoonTelemetrySnapshot, VirtioBalloonSubsystem,
    VBALLOON_INFO_WIRE_LEN, VBALLOON_IOC_DEFLATE_PAGES, VBALLOON_IOC_GET_INFO,
    VBALLOON_IOC_INFLATE_PAGES, VBALLOON_IOC_JETSAM_RELIEF, VBALLOON_PAGE_BYTES,
    VBALLOON_U32_WIRE_LEN, VIRTIO_BALLOON_VTD_DOMAIN,
};

impl VirtioBalloonSubsystem {
    /// Builds the 24-byte `VballoonInfoWire` descriptor for `VBALLOON_IOC_GET_INFO` (`0x4018_4201`).
    pub fn info_wire(&self) -> VballoonInfoWire {
        let hw_hook = has_hw_vballoon_pci();
        let g = self.inner.lock();
        let hw_online = u32::from(g.hw_attached || hw_hook);
        let cur_pages = g.held_pages.len() as u32;
        let reclaimed_bytes = (cur_pages as u64).saturating_mul(VBALLOON_PAGE_BYTES);
        VballoonInfoWire::new(
            hw_online,
            VIRTIO_BALLOON_VTD_DOMAIN,
            cur_pages,
            g.peak_pages,
            reclaimed_bytes,
        )
    }

    /// Encodes the 24-byte `VballoonInfoWire` payload for `VBALLOON_IOC_GET_INFO`.
    #[inline]
    pub fn encode_info_wire(&self) -> [u8; VBALLOON_INFO_WIRE_LEN] {
        self.info_wire().encode()
    }

    /// Reads the 24-byte `VballoonInfoWire` snapshot when `/dev/vballoon0` is read via `SYS_READ`.
    pub fn read_bytes(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let wire = self.encode_info_wire();
        let take = dst.len().min(wire.len());
        dst[..take].copy_from_slice(&wire[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (VBALLOON_INFO_WIRE_LEN, true)
    }

    /// Handles Darwin character device `ioctl` commands on `/dev/vballoon0`:
    /// - `VBALLOON_IOC_GET_INFO` (`0x4018_4201`)
    /// - `VBALLOON_IOC_INFLATE_PAGES` (`0x8004_4202`)
    /// - `VBALLOON_IOC_DEFLATE_PAGES` (`0x8004_4203`)
    /// - `VBALLOON_IOC_JETSAM_RELIEF` (`0xC004_4204`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VBALLOON_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VBALLOON_IOC_INFLATE_PAGES => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VBALLOON_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let _ = self.inflate_pages(count)?;
                Ok(0)
            }
            VBALLOON_IOC_DEFLATE_PAGES => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VBALLOON_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let _ = self.deflate_pages(count)?;
                Ok(0)
            }
            VBALLOON_IOC_JETSAM_RELIEF => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VBALLOON_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let requested = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let reclaimed = self.jetsam_relief(requested)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &reclaimed.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `VirtioConsoleSubsystem::ioctl_dev_hvc0(cmd, arg_va, proc)` argument ordering.
    #[inline]
    pub fn ioctl_dev_vballoon0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VballoonTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read.
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 165]` (`kern.virtio_balloon_summary`).
    pub fn telemetry_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_vballoon_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }
}
