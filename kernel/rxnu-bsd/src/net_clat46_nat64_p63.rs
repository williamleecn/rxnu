#![forbid(unsafe_code)]

//! `/dev/clat46` character-device `ioctl` dispatcher, status/sysctl formatters,
//! process-exit cleanup, and telemetry counters for `NetClat46Nat64Subsystem`.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::proc::BsdProcess;

impl NetClat46Nat64Subsystem {
    /// Buffer-oriented `/dev/clat46` `ioctl` dispatcher supporting:
    /// - `CLAT46_IOC_CONFIG_PREFIX` (`0xC028_4301`, `40` bytes)
    /// - `CLAT46_IOC_XLAT_PACKET` (`0xC030_4302`, `48` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            CLAT46_IOC_CONFIG_PREFIX => {
                let mut req = Clat46PrefixConfigWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    CLAT46_OP_SET_PREFIX => {
                        self.set_prefix_raw(
                            caller_pid,
                            caller_euid,
                            req.if_index,
                            req.prefix_len,
                            req.clat_v4_addr,
                            req.nat64_prefix_hi64,
                            req.clat_v6_hi64,
                            req.clat_v6_lo64,
                        )?;
                    }
                    CLAT46_OP_GET_PREFIX => {
                        let snap = self.get_prefix_raw(req.if_index)?;
                        req.prefix_len = snap.prefix_len;
                        req.clat_v4_addr = snap.clat_v4_addr;
                        req.nat64_prefix_hi64 = snap.nat64_prefix_hi64;
                        req.clat_v6_hi64 = snap.clat_v6_hi64;
                        req.clat_v6_lo64 = snap.clat_v6_lo64;
                    }
                    CLAT46_OP_CLEAR_PREFIX => {
                        self.clear_prefix_raw(caller_euid, req.if_index)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..CLAT46_PREFIX_CONFIG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(CLAT46_PREFIX_CONFIG_WIRE_LEN)
            }
            CLAT46_IOC_XLAT_PACKET => {
                let mut probe = Clat46XlatProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.translate_packet_probe(&mut probe)?;
                arg_buf[..CLAT46_XLAT_PROBE_WIRE_LEN].copy_from_slice(&probe.encode());
                Ok(CLAT46_XLAT_PROBE_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/clat46` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_clat46(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            CLAT46_IOC_CONFIG_PREFIX => CLAT46_PREFIX_CONFIG_WIRE_LEN,
            CLAT46_IOC_XLAT_PACKET => CLAT46_XLAT_PROBE_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/clat46` status snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/clat46`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/clat46` character device status line.
    pub fn format_status(&self) -> String {
        format!("clat46_nat64 {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_clat46_nat64_summary` (`[1, 248]`) telemetry summary string:
    /// `active_ifaces={} v4_to_v6_pkts={} v6_to_v4_pkts={} l4s_ect1_preserved={} xlat_drops={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_ifaces={} v4_to_v6_pkts={} v6_to_v4_pkts={} l4s_ect1_preserved={} xlat_drops={}",
            self.active_ifaces_count(),
            self.v4_to_v6_pkts_count(),
            self.v6_to_v4_pkts_count(),
            self.l4s_ect1_preserved_count(),
            self.xlat_drops_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase33Hub` / `Phase34Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps any transient per-interface `CLAT46` / `NAT64` bindings owned by `pid` upon exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self
            .state
            .read()
            .slots
            .iter()
            .any(|slot| slot.active && slot.owner_pid == pid)
        {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = Clat46IfaceSlot::empty();
            }
        }
    }

    /// Resets all configured `CLAT46` / `NAT64` interfaces and telemetry counters for deterministic testing.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [Clat46IfaceSlot::empty(); CLAT46_MAX_IFACES];
        }
        self.v4_to_v6_pkts.store(0, Ordering::Relaxed);
        self.v6_to_v4_pkts.store(0, Ordering::Relaxed);
        self.l4s_ect1_preserved.store(0, Ordering::Relaxed);
        self.xlat_drops.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot vector of all currently active `CLAT46` / `NAT64` interface entries.
    pub fn snapshot_interfaces(&self) -> Vec<Clat46IfaceConfigSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(Clat46IfaceSlot::to_snapshot)
            .collect()
    }

    /// Count of currently active `CLAT46` / `NAT64` configured interfaces.
    #[inline]
    pub fn active_ifaces_count(&self) -> usize {
        self.state.read().active_count()
    }

    /// Cumulative packets translated in `XLAT_DIR_V4_TO_V6` (`1`).
    #[inline]
    pub fn v4_to_v6_pkts_count(&self) -> u64 {
        self.v4_to_v6_pkts.load(Ordering::Relaxed)
    }

    /// Cumulative packets translated in `XLAT_DIR_V6_TO_V4` (`2`).
    #[inline]
    pub fn v6_to_v4_pkts_count(&self) -> u64 {
        self.v6_to_v4_pkts.load(Ordering::Relaxed)
    }

    /// Cumulative translated packets preserving L4S `ECT(1)` (`0b01`) or `CE` (`0b11`).
    #[inline]
    pub fn l4s_ect1_preserved_count(&self) -> u64 {
        self.l4s_ect1_preserved.load(Ordering::Relaxed)
    }

    /// Cumulative malformed / invalid packets dropped during translation.
    #[inline]
    pub fn xlat_drops_count(&self) -> u64 {
        self.xlat_drops.load(Ordering::Relaxed)
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
