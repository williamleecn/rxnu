#![forbid(unsafe_code)]

//! Stage M167 (`v32.2.0`, Phase XXXIV) — Darwin `CLAT46` / `NAT64` Stateless Dual-Stack
//! IPv4/IPv6 Packet & ICMP Translator (`RFC 6052 / 6145 / 6877 / 8781`, `64:ff9b::/96`
//! Well-Known Prefix, `L4S ECT(1)` Preservation, `/dev/clat46`, and
//! `sysctl kern.net_clat46_nat64_summary` `[1, 248]`).

pub use crate::net_clat46_nat64_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/clat46` stateless `CLAT46` / `NAT64` translator subsystem instance.
pub static GLOBAL_NET_CLAT46_NAT64: NetClat46Nat64Subsystem = NetClat46Nat64Subsystem::new();

/// Read-only snapshot of an active per-interface `CLAT46` / `NAT64` prefix configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clat46IfaceConfigSnapshot {
    pub if_index: u32,
    pub owner_pid: u32,
    pub prefix_len: u32,
    pub clat_v4_addr: u32,
    pub nat64_prefix_hi64: u64,
    pub clat_v6_hi64: u64,
    pub clat_v6_lo64: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Clat46IfaceSlot {
    active: bool,
    if_index: u32,
    owner_pid: u32,
    prefix_len: u32,
    clat_v4_addr: u32,
    nat64_prefix_hi64: u64,
    clat_v6_hi64: u64,
    clat_v6_lo64: u64,
}

impl Clat46IfaceSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            if_index: 0,
            owner_pid: 0,
            prefix_len: 0,
            clat_v4_addr: 0,
            nat64_prefix_hi64: 0,
            clat_v6_hi64: 0,
            clat_v6_lo64: 0,
        }
    }

    const fn to_snapshot(self) -> Clat46IfaceConfigSnapshot {
        Clat46IfaceConfigSnapshot {
            if_index: self.if_index,
            owner_pid: self.owner_pid,
            prefix_len: self.prefix_len,
            clat_v4_addr: self.clat_v4_addr,
            nat64_prefix_hi64: self.nat64_prefix_hi64,
            clat_v6_hi64: self.clat_v6_hi64,
            clat_v6_lo64: self.clat_v6_lo64,
        }
    }
}

struct Clat46IfaceTable {
    slots: [Clat46IfaceSlot; CLAT46_MAX_IFACES],
}

impl Clat46IfaceTable {
    const fn new() -> Self {
        Self {
            slots: [Clat46IfaceSlot::empty(); CLAT46_MAX_IFACES],
        }
    }

    #[inline]
    fn find_slot(&self, if_index: u32) -> Option<Clat46IfaceSlot> {
        if if_index == 0 {
            return None;
        }
        self.slots
            .iter()
            .copied()
            .find(|s| s.active && s.if_index == if_index)
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }
}

/// Kernel-wide Stage M167 (`v32.2.0`, Phase XXXIV) Darwin `CLAT46` / `NAT64` Stateless
/// Dual-Stack IPv4/IPv6 Packet & ICMP Translator Subsystem (`/dev/clat46`).
pub struct NetClat46Nat64Subsystem {
    state: IrqRwLock<Clat46IfaceTable>,
    v4_to_v6_pkts: AtomicU64,
    v6_to_v4_pkts: AtomicU64,
    l4s_ect1_preserved: AtomicU64,
    xlat_drops: AtomicU64,
}

impl Default for NetClat46Nat64Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetClat46Nat64Subsystem {
    /// Const-constructible Darwin `CLAT46` / `NAT64` stateless dual-stack packet translator.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(Clat46IfaceTable::new()),
            v4_to_v6_pkts: AtomicU64::new(0),
            v6_to_v4_pkts: AtomicU64::new(0),
            l4s_ect1_preserved: AtomicU64::new(0),
            xlat_drops: AtomicU64::new(0),
        }
    }

    /// Configures or updates `CLAT46` / `NAT64` prefix parameters on `if_index`:
    /// - Requires `caller_euid == 0` (else `Err(Errno::Eperm)`).
    /// - Validates `if_index >= 1`, `prefix_len` in `{32, 40, 48, 56, 64, 96}`,
    ///   `nat64_prefix_hi64 != 0`, and unicast non-zero non-loopback non-multicast
    ///   `clat_v4_addr` (else `Err(Errno::Einval)`).
    /// - Returns `Err(Errno::Enospc)` if all `CLAT46_MAX_IFACES` (`32`) slots are occupied.
    #[allow(clippy::too_many_arguments)]
    pub fn set_prefix_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        if_index: u32,
        prefix_len: u32,
        clat_v4_addr: u32,
        nat64_prefix_hi64: u64,
        clat_v6_hi64: u64,
        clat_v6_lo64: u64,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if if_index == 0
            || !is_valid_nat64_prefix_len(prefix_len)
            || nat64_prefix_hi64 == 0
            || !is_valid_unicast_ipv4(clat_v4_addr)
        {
            return Err(Errno::Einval);
        }

        let entry = Clat46IfaceSlot {
            active: true,
            if_index,
            owner_pid: caller_pid,
            prefix_len,
            clat_v4_addr,
            nat64_prefix_hi64,
            clat_v6_hi64,
            clat_v6_lo64,
        };

        let mut tbl = self.state.write();
        if let Some(existing) = tbl
            .slots
            .iter_mut()
            .find(|s| s.active && s.if_index == if_index)
        {
            *existing = entry;
            return Ok(());
        }
        if let Some(free) = tbl.slots.iter_mut().find(|s| !s.active) {
            *free = entry;
            Ok(())
        } else {
            Err(Errno::Enospc)
        }
    }

    /// Reads the configured `CLAT46` / `NAT64` prefix entry for `if_index` (`Err(Errno::Enoent)` if unconfigured).
    pub fn get_prefix_raw(&self, if_index: u32) -> BsdResult<Clat46IfaceConfigSnapshot> {
        self.state
            .read()
            .find_slot(if_index)
            .map(Clat46IfaceSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Clears the `CLAT46` / `NAT64` prefix entry on `if_index`:
    /// - Requires `caller_euid == 0` (else `Err(Errno::Eperm)`).
    /// - Returns `Err(Errno::Enoent)` if `if_index` is not configured.
    pub fn clear_prefix_raw(&self, caller_euid: u32, if_index: u32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if if_index == 0 {
            return Err(Errno::Enoent);
        }
        let mut tbl = self.state.write();
        let slot = tbl
            .slots
            .iter_mut()
            .find(|s| s.active && s.if_index == if_index)
            .ok_or(Errno::Enoent)?;
        *slot = Clat46IfaceSlot::empty();
        Ok(())
    }

    /// Translates an IPv4<->IPv6 packet & ICMP probe in-place according to RFC 6052 / 6145 / 6877:
    /// - Returns `Err(Errno::Enoent)` if `probe.if_index` is unconfigured.
    /// - Validates `payload_len` (`1..=65535`), address validity, prefix match, and protocol/ICMP
    ///   mappings (incrementing `xlat_drops` and returning `Err(Errno::Einval)` on drop).
    /// - Preserves 6-bit DSCP + 2-bit L4S `ECT(1)` / `CE` ECN codepoints across translation.
    pub fn translate_packet_probe(&self, probe: &mut Clat46XlatProbeWire) -> BsdResult<()> {
        let cfg = self
            .state
            .read()
            .find_slot(probe.if_index)
            .ok_or(Errno::Enoent)?;

        if !(CLAT46_MIN_PAYLOAD_LEN..=CLAT46_MAX_PAYLOAD_LEN).contains(&probe.payload_len) {
            self.xlat_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Einval);
        }

        match probe.direction {
            XLAT_DIR_V4_TO_V6 => {
                if !is_valid_unicast_ipv4(probe.in_v4_dst_or_src) {
                    self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Einval);
                }
                let (out_proto, out_icmp_type) = match probe.in_proto {
                    IPPROTO_ICMP_V4 => {
                        let Some(icmp6) = translate_icmpv4_to_icmpv6(probe.in_icmp_type) else {
                            self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                            return Err(Errno::Einval);
                        };
                        (IPPROTO_ICMPV6_DARWIN, icmp6)
                    }
                    IPPROTO_TCP_DARWIN | IPPROTO_UDP_DARWIN => (probe.in_proto, 0),
                    _ => {
                        self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                        return Err(Errno::Einval);
                    }
                };

                let out_v6_hi64 = if cfg.prefix_len == 96 || cfg.prefix_len == 64 {
                    cfg.nat64_prefix_hi64
                } else {
                    let mask = nat64_prefix_hi64_mask(cfg.prefix_len);
                    let hi_embed = u64::from(probe.in_v4_dst_or_src >> (cfg.prefix_len - 32));
                    (cfg.nat64_prefix_hi64 & mask) | hi_embed
                };

                let l4s = is_l4s_ecn_codepoint(probe.in_tos_tclass);
                probe.out_xlat_v6_hi64 = out_v6_hi64;
                probe.out_xlat_v4_or_lo32 = probe.in_v4_dst_or_src;
                probe.out_proto = out_proto;
                probe.out_tos_tclass = probe.in_tos_tclass;
                probe.out_icmp_type = out_icmp_type;
                probe.out_l4s_preserved = u8::from(l4s);

                self.v4_to_v6_pkts.fetch_add(1, Ordering::Relaxed);
                if l4s {
                    self.l4s_ect1_preserved.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
            XLAT_DIR_V6_TO_V4 => {
                let mask = nat64_prefix_hi64_mask(cfg.prefix_len);
                if mask == 0 || (probe.in_v6_remote_hi64 & mask) != (cfg.nat64_prefix_hi64 & mask) {
                    self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Einval);
                }
                let v4 = (probe.in_v6_remote_lo64 & 0xFFFF_FFFF) as u32;
                if !is_valid_unicast_ipv4(v4) {
                    self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Einval);
                }
                let (out_proto, out_icmp_type) = match probe.in_proto {
                    IPPROTO_ICMPV6_DARWIN => {
                        let Some(icmp4) = translate_icmpv6_to_icmpv4(probe.in_icmp_type) else {
                            self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                            return Err(Errno::Einval);
                        };
                        (IPPROTO_ICMP_V4, icmp4)
                    }
                    IPPROTO_TCP_DARWIN | IPPROTO_UDP_DARWIN => (probe.in_proto, 0),
                    _ => {
                        self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                        return Err(Errno::Einval);
                    }
                };

                let l4s = is_l4s_ecn_codepoint(probe.in_tos_tclass);
                probe.out_xlat_v6_hi64 = cfg.clat_v6_hi64;
                probe.out_xlat_v4_or_lo32 = v4;
                probe.out_proto = out_proto;
                probe.out_tos_tclass = probe.in_tos_tclass;
                probe.out_icmp_type = out_icmp_type;
                probe.out_l4s_preserved = u8::from(l4s);

                self.v6_to_v4_pkts.fetch_add(1, Ordering::Relaxed);
                if l4s {
                    self.l4s_ect1_preserved.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
            _ => {
                self.xlat_drops.fetch_add(1, Ordering::Relaxed);
                Err(Errno::Einval)
            }
        }
    }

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
        if pid == 0 {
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
