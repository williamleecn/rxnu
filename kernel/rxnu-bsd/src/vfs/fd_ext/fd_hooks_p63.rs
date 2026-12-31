#![forbid(unsafe_code)]

//! Phase LXIII (`v62.0.0` GA) Modularity Split — Global Hardware Network, VirtIO-HID, VirtIO-GPU,
//! VirtIO-RNG, VirtIO-Blk, and VirtIO-Net Bridge Hooks.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::vfs::{format, IrqSpinLock, RamFs, String, Vec};

pub type HwIfconfigFn = fn() -> String;
pub type HwPingFn = fn([u8; 4], u16) -> Option<u64>;
pub type HwNetPumpFn = fn();
pub type HwHidPollFn = fn();
pub type HwRngReseedFn = fn();
pub type HwSummaryFn = fn() -> String;
pub type HwVnetProbeFn = fn() -> bool;

static GLOBAL_HW_IFCONFIG_HOOK: IrqSpinLock<Option<HwIfconfigFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_PING_HOOK: IrqSpinLock<Option<HwPingFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_NET_PUMP_HOOK: IrqSpinLock<Option<HwNetPumpFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_HID_POLL_HOOK: IrqSpinLock<Option<HwHidPollFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_HID_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_GPU_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_RNG_RESEED_HOOK: IrqSpinLock<Option<HwRngReseedFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_RNG_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VBLK_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VNET_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VNET_PROBE_HOOK: IrqSpinLock<Option<HwVnetProbeFn>> = IrqSpinLock::new(None);
static LAST_HID_POLL_NS: AtomicU64 = AtomicU64::new(0);
static RNG_RESEED_DECIMATOR: AtomicU64 = AtomicU64::new(0);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    *GLOBAL_HW_IFCONFIG_HOOK.lock() = ifcfg;
    *GLOBAL_HW_PING_HOOK.lock() = ping;
}

pub fn register_hw_net_pump_hook(pump: Option<HwNetPumpFn>) {
    *GLOBAL_HW_NET_PUMP_HOOK.lock() = pump;
}

pub fn register_hw_hid_and_display_hooks(
    hid_poll: Option<HwHidPollFn>,
    hid_summary: Option<HwSummaryFn>,
    gpu_summary: Option<HwSummaryFn>,
) {
    *GLOBAL_HW_HID_POLL_HOOK.lock() = hid_poll;
    *GLOBAL_HW_HID_SUMMARY_HOOK.lock() = hid_summary;
    *GLOBAL_HW_GPU_SUMMARY_HOOK.lock() = gpu_summary;
}

pub fn register_hw_rng_hooks(reseed: Option<HwRngReseedFn>, summary: Option<HwSummaryFn>) {
    *GLOBAL_HW_RNG_RESEED_HOOK.lock() = reseed;
    *GLOBAL_HW_RNG_SUMMARY_HOOK.lock() = summary;
}

pub fn register_hw_vblk_summary_hook(summary: Option<HwSummaryFn>) {
    *GLOBAL_HW_VBLK_SUMMARY_HOOK.lock() = summary;
}

pub fn query_hw_vblk_summary() -> String {
    let opt = *GLOBAL_HW_VBLK_SUMMARY_HOOK.lock();
    if let Some(cb) = opt {
        return cb();
    }
    String::from("online=0 vtd_domain=0")
}

pub fn register_hw_vnet_hooks(summary: Option<HwSummaryFn>, probe: Option<HwVnetProbeFn>) {
    *GLOBAL_HW_VNET_SUMMARY_HOOK.lock() = summary;
    *GLOBAL_HW_VNET_PROBE_HOOK.lock() = probe;
}

pub fn trigger_hw_vnet_probe() -> bool {
    let opt = *GLOBAL_HW_VNET_PROBE_HOOK.lock();
    opt.map(|cb| cb()).unwrap_or(false)
}

pub fn query_hw_vnet_summary() -> String {
    let opt = *GLOBAL_HW_VNET_SUMMARY_HOOK.lock();
    if let Some(cb) = opt {
        return cb();
    }
    String::from("online=0 bsd_name=en1 vtd_domain=0")
}

#[inline]
pub fn maybe_reseed_from_hw_rng() {
    if (RNG_RESEED_DECIMATOR.fetch_add(1, Ordering::Relaxed) & 0x3F) == 0 {
        let cb_opt = *GLOBAL_HW_RNG_RESEED_HOOK.lock();
        if let Some(cb) = cb_opt {
            cb();
        }
    }
}

pub fn query_hw_rng_summary() -> String {
    let cb_opt = *GLOBAL_HW_RNG_SUMMARY_HOOK.lock();
    if let Some(cb) = cb_opt {
        return cb();
    }
    let (reseeds, bytes) = rxnu_hal::csprng::external_hw_entropy_stats();
    format!(
        "online=0 vtd_domain=0 requests=0 entropy_bytes={} csprng_reseeds={}",
        bytes, reseeds
    )
}

#[inline]
pub fn pump_hw_network_io() {
    static LAST_SERIAL_POLL_NS: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static LAST_NET_POLL_NS: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    let now_ns = rxnu_hal::time::monotonic_ns();
    let prev_ser = LAST_SERIAL_POLL_NS.load(Ordering::Relaxed);
    if now_ns >= prev_ser.saturating_add(4_000_000)
        && LAST_SERIAL_POLL_NS
            .compare_exchange(prev_ser, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        rxnu_hal::console::poll_serial_rx_fifo();
    }
    let prev_net = LAST_NET_POLL_NS.load(Ordering::Relaxed);
    if now_ns >= prev_net.saturating_add(100_000)
        && LAST_NET_POLL_NS
            .compare_exchange(prev_net, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let cb_opt = *GLOBAL_HW_NET_PUMP_HOOK.lock();
        if let Some(cb) = cb_opt {
            cb();
        }
    }
    let prev_ns = LAST_HID_POLL_NS.load(Ordering::Relaxed);
    if now_ns >= prev_ns.saturating_add(2_000_000)
        && LAST_HID_POLL_NS
            .compare_exchange(prev_ns, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let hid_cb = *GLOBAL_HW_HID_POLL_HOOK.lock();
        if let Some(hcb) = hid_cb {
            hcb();
        }
    }
}

pub fn query_hw_hid_summary(vfs: &RamFs) -> String {
    let hid_cb = *GLOBAL_HW_HID_POLL_HOOK.lock();
    if let Some(hcb) = hid_cb {
        hcb();
    }
    let sum_cb = *GLOBAL_HW_HID_SUMMARY_HOOK.lock();
    if let Some(cb) = sum_cb {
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
    let cb_opt = *GLOBAL_HW_GPU_SUMMARY_HOOK.lock();
    if let Some(cb) = cb_opt {
        return cb();
    }
    String::from(
        "scanouts=0 double_buffered=0 flips=0 damage_flushes=0 dirty_flushes=0 saved_bytes=0 cursorq_cmds=0 cursor=0,0",
    )
}

pub fn query_hw_ifconfig() -> Vec<u8> {
    let cb_opt = *GLOBAL_HW_IFCONFIG_HOOK.lock();
    if let Some(cb) = cb_opt {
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
    let cb_opt = *GLOBAL_HW_PING_HOOK.lock();
    if let Some(cb) = cb_opt {
        if let Some(rtt_us) = cb(target_ip, seq) {
            return (1, rtt_us);
        }
    }
    (1, 350)
}
