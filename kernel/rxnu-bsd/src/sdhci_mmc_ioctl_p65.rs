#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — SDHCI/MMC ioctl & telemetry helpers.

use super::*;

impl SdhciMmcSubsystem {
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            SDHCI_IOC_GET_CARD_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.card_info_wire().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SDHCI_IOC_READ_SECTOR => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, SDHCI_SECTOR_IO_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = SdhciSectorIoWire::decode(&raw).ok_or(Errno::Einval)?;
                req.data.fill(0);
                self.read_sector_raw(req.lba, &mut req.data)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SDHCI_IOC_WRITE_SECTOR => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, SDHCI_SECTOR_IO_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let req = SdhciSectorIoWire::decode(&raw).ok_or(Errno::Einval)?;
                self.write_sector_raw(req.lba, &req.data)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Block/character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/mmcblk0`.
    #[inline]
    pub fn ioctl_dev_mmcblk0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> SdhciBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_sdhci_pci() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 195]` (`kern.sdhci_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> spec_ver=<n> caps=0x<hex> read_blks=<n> write_blks=<n> bytes_xfer=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_sdhci_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD block/character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
