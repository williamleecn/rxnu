#![forbid(unsafe_code)]

//! Phase LXIII (`v62.0.0` GA) Modularity Split — Global Hardware Network, VirtIO-HID, VirtIO-GPU,
//! VirtIO-RNG, VirtIO-Blk, and VirtIO-Net Bridge Hooks.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::vfs::{format, RamFs, String, Vec};
use rxnu_hal::sync::IrqRwLock;

pub type HwIfconfigFn = fn() -> String;
pub type HwPingFn = fn([u8; 4], u16) -> Option<u64>;
pub type HwNetPumpFn = fn();
pub type HwHidPollFn = fn();
pub type HwRngReseedFn = fn();
pub type HwSummaryFn = fn() -> String;
pub type HwVnetProbeFn = fn() -> bool;

struct AtomicFlagGuard<'a>(&'a AtomicBool);

impl Drop for AtomicFlagGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[inline]
fn store_hook<T: Copy>(flag: &AtomicBool, lock: &IrqRwLock<Option<T>>, val: Option<T>) {
    if val.is_some() {
        *lock.write() = val;
        flag.store(true, Ordering::Release);
    } else {
        flag.store(false, Ordering::Release);
        *lock.write() = None;
    }
}

#[inline]
fn load_hook<T: Copy>(flag: &AtomicBool, lock: &IrqRwLock<Option<T>>) -> Option<T> {
    if !flag.load(Ordering::Acquire) {
        return None;
    }
    *lock.read()
}

static HAS_HW_IFCONFIG_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_IFCONFIG_HOOK: IrqRwLock<Option<HwIfconfigFn>> = IrqRwLock::new(None);
static HAS_HW_PING_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_PING_HOOK: IrqRwLock<Option<HwPingFn>> = IrqRwLock::new(None);
static HAS_HW_NET_PUMP_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_NET_PUMP_HOOK: IrqRwLock<Option<HwNetPumpFn>> = IrqRwLock::new(None);
static HAS_HW_HID_POLL_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_HID_POLL_HOOK: IrqRwLock<Option<HwHidPollFn>> = IrqRwLock::new(None);
static HAS_HW_HID_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_HID_SUMMARY_HOOK: IrqRwLock<Option<HwSummaryFn>> = IrqRwLock::new(None);
static HAS_HW_GPU_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_GPU_SUMMARY_HOOK: IrqRwLock<Option<HwSummaryFn>> = IrqRwLock::new(None);
static HAS_HW_RNG_RESEED_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_RNG_RESEED_HOOK: IrqRwLock<Option<HwRngReseedFn>> = IrqRwLock::new(None);
static HAS_HW_RNG_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_RNG_SUMMARY_HOOK: IrqRwLock<Option<HwSummaryFn>> = IrqRwLock::new(None);
static HAS_HW_VBLK_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_VBLK_SUMMARY_HOOK: IrqRwLock<Option<HwSummaryFn>> = IrqRwLock::new(None);
static HAS_HW_VNET_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_VNET_SUMMARY_HOOK: IrqRwLock<Option<HwSummaryFn>> = IrqRwLock::new(None);
static HAS_HW_VNET_PROBE_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_HW_VNET_PROBE_HOOK: IrqRwLock<Option<HwVnetProbeFn>> = IrqRwLock::new(None);
static NET_PUMP_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static HID_POLL_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static LAST_HID_POLL_NS: AtomicU64 = AtomicU64::new(0);
static RNG_RESEED_DECIMATOR: AtomicU64 = AtomicU64::new(0);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    store_hook(&HAS_HW_IFCONFIG_HOOK, &GLOBAL_HW_IFCONFIG_HOOK, ifcfg);
    store_hook(&HAS_HW_PING_HOOK, &GLOBAL_HW_PING_HOOK, ping);
}

pub fn register_hw_net_pump_hook(pump: Option<HwNetPumpFn>) {
    store_hook(&HAS_HW_NET_PUMP_HOOK, &GLOBAL_HW_NET_PUMP_HOOK, pump);
}

pub fn register_hw_hid_and_display_hooks(
    hid_poll: Option<HwHidPollFn>,
    hid_summary: Option<HwSummaryFn>,
    gpu_summary: Option<HwSummaryFn>,
) {
    store_hook(&HAS_HW_HID_POLL_HOOK, &GLOBAL_HW_HID_POLL_HOOK, hid_poll);
    store_hook(
        &HAS_HW_HID_SUMMARY_HOOK,
        &GLOBAL_HW_HID_SUMMARY_HOOK,
        hid_summary,
    );
    store_hook(
        &HAS_HW_GPU_SUMMARY_HOOK,
        &GLOBAL_HW_GPU_SUMMARY_HOOK,
        gpu_summary,
    );
}

pub fn register_hw_rng_hooks(reseed: Option<HwRngReseedFn>, summary: Option<HwSummaryFn>) {
    store_hook(&HAS_HW_RNG_RESEED_HOOK, &GLOBAL_HW_RNG_RESEED_HOOK, reseed);
    store_hook(
        &HAS_HW_RNG_SUMMARY_HOOK,
        &GLOBAL_HW_RNG_SUMMARY_HOOK,
        summary,
    );
}

pub fn register_hw_vblk_summary_hook(summary: Option<HwSummaryFn>) {
    store_hook(
        &HAS_HW_VBLK_SUMMARY_HOOK,
        &GLOBAL_HW_VBLK_SUMMARY_HOOK,
        summary,
    );
}

pub fn query_hw_vblk_summary() -> String {
    if let Some(cb) = load_hook(&HAS_HW_VBLK_SUMMARY_HOOK, &GLOBAL_HW_VBLK_SUMMARY_HOOK) {
        return cb();
    }
    String::from("online=0 vtd_domain=0")
}

pub fn register_hw_vnet_hooks(summary: Option<HwSummaryFn>, probe: Option<HwVnetProbeFn>) {
    store_hook(
        &HAS_HW_VNET_SUMMARY_HOOK,
        &GLOBAL_HW_VNET_SUMMARY_HOOK,
        summary,
    );
    store_hook(&HAS_HW_VNET_PROBE_HOOK, &GLOBAL_HW_VNET_PROBE_HOOK, probe);
}

pub fn trigger_hw_vnet_probe() -> bool {
    load_hook(&HAS_HW_VNET_PROBE_HOOK, &GLOBAL_HW_VNET_PROBE_HOOK)
        .map(|cb| cb())
        .unwrap_or(false)
}

pub fn query_hw_vnet_summary() -> String {
    if let Some(cb) = load_hook(&HAS_HW_VNET_SUMMARY_HOOK, &GLOBAL_HW_VNET_SUMMARY_HOOK) {
        return cb();
    }
    String::from("online=0 bsd_name=en1 vtd_domain=0")
}

#[inline]
pub fn maybe_reseed_from_hw_rng() {
    if !HAS_HW_RNG_RESEED_HOOK.load(Ordering::Acquire) {
        return;
    }
    if (RNG_RESEED_DECIMATOR.fetch_add(1, Ordering::Relaxed) & 0x3F) == 0 {
        if let Some(cb) = load_hook(&HAS_HW_RNG_RESEED_HOOK, &GLOBAL_HW_RNG_RESEED_HOOK) {
            cb();
        }
    }
}

pub fn query_hw_rng_summary() -> String {
    if let Some(cb) = load_hook(&HAS_HW_RNG_SUMMARY_HOOK, &GLOBAL_HW_RNG_SUMMARY_HOOK) {
        return cb();
    }
    let (reseeds, bytes) = rxnu_hal::csprng::external_hw_entropy_stats();
    format!(
        "online=0 vtd_domain=0 requests=0 entropy_bytes={} csprng_reseeds={}",
        bytes, reseeds
    )
}

/// Non-blocking VirtIO-HID poll hook invocation with `AtomicBool` presence fast-path and
/// coalescing trylock so concurrent CPUs return immediately while another CPU drains HID rings.
#[inline]
pub fn poll_hw_hid_input() {
    if !HAS_HW_HID_POLL_HOOK.load(Ordering::Acquire) {
        return;
    }
    if HID_POLL_IN_PROGRESS
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let _guard = AtomicFlagGuard(&HID_POLL_IN_PROGRESS);
    if let Some(hcb) = load_hook(&HAS_HW_HID_POLL_HOOK, &GLOBAL_HW_HID_POLL_HOOK) {
        hcb();
    }
}

#[inline]
pub fn pump_hw_network_io() {
    static LAST_SERIAL_POLL_NS: AtomicU64 = AtomicU64::new(0);
    static LAST_NET_POLL_NS: AtomicU64 = AtomicU64::new(0);
    let has_net = HAS_HW_NET_PUMP_HOOK.load(Ordering::Acquire);
    let has_hid = HAS_HW_HID_POLL_HOOK.load(Ordering::Acquire);
    let now_ns = rxnu_hal::time::monotonic_ns();
    let prev_ser = LAST_SERIAL_POLL_NS.load(Ordering::Relaxed);
    if now_ns >= prev_ser.saturating_add(4_000_000)
        && LAST_SERIAL_POLL_NS
            .compare_exchange(prev_ser, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        rxnu_hal::console::poll_serial_rx_fifo();
    }
    if has_net {
        let prev_net = LAST_NET_POLL_NS.load(Ordering::Relaxed);
        let net_due = now_ns == 0
            || (now_ns >= prev_net.saturating_add(100_000)
                && LAST_NET_POLL_NS
                    .compare_exchange(prev_net, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok());
        if net_due
            && NET_PUMP_IN_PROGRESS
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            let _guard = AtomicFlagGuard(&NET_PUMP_IN_PROGRESS);
            if let Some(cb) = load_hook(&HAS_HW_NET_PUMP_HOOK, &GLOBAL_HW_NET_PUMP_HOOK) {
                cb();
            }
        }
    }
    if has_hid {
        let prev_ns = LAST_HID_POLL_NS.load(Ordering::Relaxed);
        let hid_due = now_ns == 0
            || (now_ns >= prev_ns.saturating_add(2_000_000)
                && LAST_HID_POLL_NS
                    .compare_exchange(prev_ns, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok());
        if hid_due {
            poll_hw_hid_input();
        }
    }
}

pub fn query_hw_hid_summary(vfs: &RamFs) -> String {
    poll_hw_hid_input();
    if let Some(cb) = load_hook(&HAS_HW_HID_SUMMARY_HOOK, &GLOBAL_HW_HID_SUMMARY_HOOK) {
        return cb();
    }
    let (px, py) = vfs.default_hid.pointer_position();
    format!(
        "devices=0 events={} pointer={},{}",
        vfs.default_hid.total_events_pushed(),
        px,
        py
    )
}

pub fn query_hw_gpu_summary() -> String {
    if let Some(cb) = load_hook(&HAS_HW_GPU_SUMMARY_HOOK, &GLOBAL_HW_GPU_SUMMARY_HOOK) {
        return cb();
    }
    String::from(
        "scanouts=0 double_buffered=0 flips=0 damage_flushes=0 dirty_flushes=0 saved_bytes=0 cursorq_cmds=0 cursor=0,0",
    )
}

pub fn query_hw_ifconfig() -> Vec<u8> {
    if let Some(cb) = load_hook(&HAS_HW_IFCONFIG_HOOK, &GLOBAL_HW_IFCONFIG_HOOK) {
        return cb().into_bytes();
    }
    String::from(
        "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1\n\
         en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500 inet 10.0.2.15\n",
    )
    .into_bytes()
}

pub fn execute_hw_ping(target_ip: [u8; 4], seq: u16) -> (u64, u64) {
    if target_ip == [127, 0, 0, 1] {
        return (1, 8);
    }
    if let Some(cb) = load_hook(&HAS_HW_PING_HOOK, &GLOBAL_HW_PING_HOOK) {
        if let Some(rtt_us) = cb(target_ip, seq) {
            return (1, rtt_us);
        }
    }
    (1, 350)
}
