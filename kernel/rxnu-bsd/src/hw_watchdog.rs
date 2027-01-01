#![forbid(unsafe_code)]

//! Stage M99 (`v18.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/watchdog0` Intel 6300ESB PCIe
//! Hardware Watchdog Subsystem, Hardware `I6300EsbWatchdogController` BAR0 `0x80 -> 0x86 -> 0x0100`
//! Reload & VT-d `FSTS` Audit Bridge Hook, Root-Gated (`euid == 0`) Timeout/Option Control,
//! Clean Magic-Close Disarm (`WDIOS_MAGICCLOSE` / `WDOG_MAGIC_CLOSE_BYTE`), and Lock-Free `SeqLock`
//! Telemetry (`sysctl [1, 180]`).

use alloc::string::String;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::hw_watchdog_consts::*;
use crate::proc::BsdProcess;

/// Hardware watchdog bridge callback:
/// `cmd: 1 = set_timeout(secs), 2 = ping_keepalive() -> Some(vtd_fsts), 3 = set_armed(0/1)`.
pub type HwWatchdogHookFn = fn(u32, u32) -> Option<u32>;

static GLOBAL_HW_WATCHDOG_HOOK: IrqRwLock<Option<HwWatchdogHookFn>> = IrqRwLock::new(None);
static GLOBAL_HW_WATCHDOG_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);

/// Global static `/dev/watchdog0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_HW_WATCHDOG: HwWatchdogSubsystem = HwWatchdogSubsystem::new();

/// Registers the live PCIe `8086:25ab` `I6300EsbWatchdogController` hardware execution bridge hook.
pub fn register_hw_watchdog_hook(hook: Option<HwWatchdogHookFn>) {
    let mut g = GLOBAL_HW_WATCHDOG_HOOK.write();
    *g = hook;
    GLOBAL_HW_WATCHDOG_HOOK_PRESENT.store(hook.is_some(), Ordering::Release);
}

/// Returns `true` when a live PCIe `I6300EsbWatchdogController` bridge hook is registered.
#[inline]
pub fn has_hw_watchdog_pci() -> bool {
    GLOBAL_HW_WATCHDOG_HOOK_PRESENT.load(Ordering::Acquire)
}

#[inline]
fn load_hw_watchdog_hook() -> Option<HwWatchdogHookFn> {
    if !GLOBAL_HW_WATCHDOG_HOOK_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    *GLOBAL_HW_WATCHDOG_HOOK.read()
}

struct HwWatchdogMeta {
    hw_attached: bool,
    snap: HwWatchdogTelemetrySnapshot,
}

impl HwWatchdogMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            snap: HwWatchdogTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> HwWatchdogTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

struct SyncedHwWatchdogMetaWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, HwWatchdogMeta>,
    armed_flag: &'a AtomicBool,
    hw_attached_flag: &'a AtomicBool,
}

impl Deref for SyncedHwWatchdogMetaWriteGuard<'_> {
    type Target = HwWatchdogMeta;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for SyncedHwWatchdogMetaWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedHwWatchdogMetaWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // Store post-mutation state flags strictly before `IrqRwWriteGuard` releases the lock.
        self.armed_flag
            .store(self.guard.snap.armed, Ordering::Release);
        self.hw_attached_flag
            .store(self.guard.hw_attached, Ordering::Release);
    }
}

struct SyncedHwWatchdogMeta {
    inner: IrqRwLock<HwWatchdogMeta>,
    armed: AtomicBool,
    hw_attached: AtomicBool,
}

impl SyncedHwWatchdogMeta {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(HwWatchdogMeta::new()),
            armed: AtomicBool::new(false),
            hw_attached: AtomicBool::new(false),
        }
    }

    #[inline]
    fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    #[inline]
    fn is_hw_attached(&self) -> bool {
        self.hw_attached.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, HwWatchdogMeta> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> SyncedHwWatchdogMetaWriteGuard<'_> {
        SyncedHwWatchdogMetaWriteGuard {
            guard: self.inner.write(),
            armed_flag: &self.armed,
            hw_attached_flag: &self.hw_attached,
        }
    }
}

/// Kernel-wide `/dev/watchdog0` BSD character device subsystem backed by `Drop`-synced `IrqRwLock`
/// writer serialization and lock-free `SeqLock<HwWatchdogTelemetrySnapshot>` reader telemetry (`+2` per update).
pub struct HwWatchdogSubsystem {
    telemetry_seqlock: SeqLock<HwWatchdogTelemetrySnapshot>,
    meta: SyncedHwWatchdogMeta,
}

impl Default for HwWatchdogSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl HwWatchdogSubsystem {
    /// Const-constructible `/dev/watchdog0` subsystem initialized to `30s` disarmed timeout in VT-d Domain `20`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(HwWatchdogTelemetrySnapshot::initial()),
            meta: SyncedHwWatchdogMeta::new(),
        }
    }

    /// Marks PCIe `I6300EsbWatchdogController` (`8086:25ab`) attachment state and initial VT-d `FSTS`.
    pub fn set_hw_attached(&self, online: bool, initial_fsts: u32) {
        let hw_hook_present = has_hw_watchdog_pci();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.last_vtd_fsts = initial_fsts;
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `I6300EsbWatchdogController` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.is_hw_attached() || has_hw_watchdog_pci()
    }

    /// Returns `true` when `/dev/watchdog0` countdown hardware is currently armed.
    #[inline]
    pub fn is_armed(&self) -> bool {
        self.meta.is_armed()
    }

    /// Returns the currently configured watchdog timeout in seconds (`1..=1024`).
    #[inline]
    pub fn get_timeout_secs(&self) -> u32 {
        self.telemetry_seqlock.read().timeout_secs
    }

    /// Returns cumulative keepalive heartbeat reloads serviced by `/dev/watchdog0`.
    #[inline]
    pub fn keepalive_pings(&self) -> u64 {
        self.telemetry_seqlock.read().keepalive_pings
    }

    /// Returns cumulative clean magic-close disarm operations serviced by `/dev/watchdog0`.
    #[inline]
    pub fn magic_disarms(&self) -> u32 {
        self.telemetry_seqlock.read().magic_disarms
    }

    /// Returns the most recently audited Intel VT-d `FSTS` register value.
    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 {
        self.telemetry_seqlock.read().last_vtd_fsts
    }

    /// Builds the 32-byte `WatchdogInfoWire` descriptor for `WDIOC_GETINFO` (`0x4020_5701`).
    pub fn info_wire(&self) -> WatchdogInfoWire {
        let hw_hook_present = has_hw_watchdog_pci();
        let m = self.meta.read();
        let hw_online = u32::from(m.hw_attached || hw_hook_present);
        WatchdogInfoWire::new(
            hw_online,
            m.snap.vtd_domain,
            u32::from(m.snap.armed),
            m.snap.timeout_secs,
            m.snap.keepalive_pings,
            m.snap.last_vtd_fsts,
            m.snap.magic_disarms,
        )
    }

    /// Encodes the 32-byte `WatchdogInfoWire` payload for `WDIOC_GETINFO`.
    #[inline]
    pub fn encode_info_wire(&self) -> [u8; WATCHDOG_INFO_WIRE_LEN] {
        self.info_wire().encode()
    }

    /// Reads the 32-byte `WatchdogInfoWire` snapshot when `/dev/watchdog0` is read via `SYS_READ`.
    pub fn read_bytes(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let wire = self.encode_info_wire();
        let take = dst.len().min(wire.len());
        dst[..take].copy_from_slice(&wire[..take]);
        Ok(take)
    }

    /// Handles character writes to `/dev/watchdog0`: writing `WDOG_MAGIC_CLOSE_BYTE` (`b'V'`)
    /// performs a clean magic disarm; any other non-empty payload triggers a keepalive reload.
    pub fn write_bytes(&self, src: &[u8]) -> BsdResult<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        if src.contains(&WDOG_MAGIC_CLOSE_BYTE) {
            let hw_hook = load_hw_watchdog_hook();
            if let Some(hook) = hw_hook {
                let _ = hook(WDOG_HW_CMD_SET_ARMED, 0);
            }
            let mut m = self.meta.write();
            m.snap.armed = false;
            m.snap.magic_disarms = m.snap.magic_disarms.saturating_add(1);
            m.snap.set_ops = m.snap.set_ops.saturating_add(1);
            let snap = m.sync_snapshot(hw_hook.is_some());
            self.telemetry_seqlock.write(snap);
        } else {
            let _ = self.ping_keepalive()?;
        }
        Ok(src.len())
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (WATCHDOG_INFO_WIRE_LEN, true)
    }

    /// Updates the watchdog countdown interval (`WDIOC_SETTIMEOUT`, `0xC004_5702`).
    /// Validates `euid == 0` (`EPERM`) and `1..=1024` seconds (`EINVAL`).
    pub fn set_timeout_secs(&self, euid: u32, secs: u32) -> BsdResult<u32> {
        if euid != 0 {
            return Err(Errno::Eperm);
        }
        if !(WDOG_MIN_TIMEOUT_SECS..=WDOG_MAX_TIMEOUT_SECS).contains(&secs) {
            return Err(Errno::Einval);
        }
        let hw_hook = load_hw_watchdog_hook();
        if let Some(hook) = hw_hook {
            let _ = hook(WDOG_HW_CMD_SET_TIMEOUT, secs);
        }
        let mut m = self.meta.write();
        m.snap.timeout_secs = secs;
        m.snap.set_ops = m.snap.set_ops.saturating_add(1);
        let snap = m.sync_snapshot(hw_hook.is_some());
        self.telemetry_seqlock.write(snap);
        Ok(secs)
    }

    /// Triggers a hardware BAR0 `0x80 -> 0x86 -> 0x0100` keepalive reload & Intel VT-d `FSTS` audit
    /// (`WDIOC_KEEPALIVE`, `0x8004_5704`).
    pub fn ping_keepalive(&self) -> BsdResult<u32> {
        let hw_hook = load_hw_watchdog_hook();
        let hw_fsts = hw_hook.and_then(|hook| hook(WDOG_HW_CMD_PING_KEEPALIVE, 0));
        let mut m = self.meta.write();
        m.snap.keepalive_pings = m.snap.keepalive_pings.saturating_add(1);
        if let Some(fsts) = hw_fsts {
            m.snap.last_vtd_fsts = fsts;
        }
        let snap = m.sync_snapshot(hw_hook.is_some());
        self.telemetry_seqlock.write(snap);
        Ok(snap.last_vtd_fsts)
    }

    /// Applies card arm/disarm/magic-close options (`WDIOC_SETOPTIONS`, `0x8004_5705`).
    /// Requires `euid == 0` (`EPERM`); `WDIOS_MAGICCLOSE` disarms cleanly and increments `magic_disarms`.
    pub fn set_options(&self, euid: u32, options: u32) -> BsdResult<()> {
        if euid != 0 {
            return Err(Errno::Eperm);
        }
        if options == 0 || (options & !WDIOS_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (options & WDIOS_ENABLECARD) != 0
            && (options & (WDIOS_DISABLECARD | WDIOS_MAGICCLOSE)) != 0
        {
            return Err(Errno::Einval);
        }

        let new_armed = (options & WDIOS_ENABLECARD) != 0;
        let is_magic_close = (options & WDIOS_MAGICCLOSE) != 0;
        let hw_hook = load_hw_watchdog_hook();
        if let Some(hook) = hw_hook {
            let _ = hook(WDOG_HW_CMD_SET_ARMED, u32::from(new_armed));
        }

        let mut m = self.meta.write();
        m.snap.armed = new_armed;
        m.snap.set_ops = m.snap.set_ops.saturating_add(1);
        if is_magic_close {
            m.snap.magic_disarms = m.snap.magic_disarms.saturating_add(1);
        }
        let snap = m.sync_snapshot(hw_hook.is_some());
        self.telemetry_seqlock.write(snap);
        Ok(())
    }

    /// Handles Darwin character device `ioctl` commands on `/dev/watchdog0`:
    /// - `WDIOC_GETINFO` (`0x4020_5701`)
    /// - `WDIOC_SETTIMEOUT` (`0xC004_5702`)
    /// - `WDIOC_GETTIMEOUT` (`0x4004_5703`)
    /// - `WDIOC_KEEPALIVE` (`0x8004_5704`)
    /// - `WDIOC_SETOPTIONS` (`0x8004_5705`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_uptr: u64) -> BsdResult<i64> {
        match cmd {
            WDIOC_GETINFO => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            WDIOC_SETTIMEOUT => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, WATCHDOG_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let requested = decode_u32_wire(&raw).ok_or(Errno::Einval)?;
                let euid = proc.euid.load(Ordering::Acquire);
                let applied = self.set_timeout_secs(euid, requested)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &encode_u32_wire(applied))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            WDIOC_GETTIMEOUT => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let current = self.get_timeout_secs();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &encode_u32_wire(current))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            WDIOC_KEEPALIVE => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, WATCHDOG_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let _token = decode_u32_wire(&raw).ok_or(Errno::Einval)?;
                let _ = self.ping_keepalive()?;
                Ok(0)
            }
            WDIOC_SETOPTIONS => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, WATCHDOG_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let options = decode_u32_wire(&raw).ok_or(Errno::Einval)?;
                let euid = proc.euid.load(Ordering::Acquire);
                self.set_options(euid, options)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `(cmd, arg_uptr, proc)` argument ordering across character device subsystems.
    #[inline]
    pub fn ioctl_dev_watchdog0(
        &self,
        cmd: u64,
        arg_uptr: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_uptr)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> HwWatchdogTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 180]` (`kern.hw_watchdog_summary`).
    pub fn telemetry_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_watchdog_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }
}
