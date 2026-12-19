#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — PCI EHCI ioctl & telemetry helpers.

use super::*;

impl PciEhciSubsystem {
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            EHCI_IOC_GET_HC_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.query_hc_info_raw().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            EHCI_IOC_PORT_STATUS => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EHCI_PORT_STATUS_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = EhciPortStatusWire::decode(&raw).ok_or(Errno::Einval)?;
                let port_idx = u8::try_from(req.port_index).map_err(|_| Errno::Einval)?;
                req.status = self.query_port_status_raw(port_idx)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            EHCI_IOC_GET_DEV_DESC => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EHCI_DEV_DESC_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = EhciDevDescWire::decode(&raw).ok_or(Errno::Einval)?;
                let port_idx = u8::try_from(req.port_index).map_err(|_| Errno::Einval)?;
                req.desc = self.get_device_descriptor_raw(port_idx)?;
                req.status = EHCI_QTD_STATUS_OK;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/ehci0`.
    #[inline]
    pub fn ioctl_dev_ehci0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciEhciBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_ehci() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 210]` (`kern.pci_ehci_usb2_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> hci_ver=0x<hex> ports=<n> connected_mask=0x<hex> uframe_queries=<n> port_probes=<n> async_desc_xfers=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_ehci();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
