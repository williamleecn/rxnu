//! `/dev/display0` VESA EDID 1.4 Read & Dynamic Multi-Resolution Display Mode Switching Subsystem
//! (`Stage M54` — `v9.4.0`).

use super::display_ctl_consts::*;
use super::*;
use crate::proc::BsdProcess;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub type HwDisplayEdidFn = fn() -> Vec<u8>;
pub type HwDisplayModesFn = fn() -> Vec<(u32, u32)>;
pub type HwDisplaySwitchFn = fn(u32, u32) -> Result<(u32, u32, u64, u64), Errno>;
pub type HwDisplaySummaryFn = fn() -> String;

static GLOBAL_HW_DISPLAY_EDID_HOOK: IrqRwLock<Option<HwDisplayEdidFn>> = IrqRwLock::new(None);
static GLOBAL_HW_DISPLAY_MODES_HOOK: IrqRwLock<Option<HwDisplayModesFn>> = IrqRwLock::new(None);
static GLOBAL_HW_DISPLAY_SWITCH_HOOK: IrqRwLock<Option<HwDisplaySwitchFn>> = IrqRwLock::new(None);
static GLOBAL_HW_DISPLAY_SUMMARY_HOOK: IrqRwLock<Option<HwDisplaySummaryFn>> = IrqRwLock::new(None);
static HAS_HW_DISPLAY_EDID_HOOK: AtomicBool = AtomicBool::new(false);
static HAS_HW_DISPLAY_MODES_HOOK: AtomicBool = AtomicBool::new(false);
static HAS_HW_DISPLAY_SWITCH_HOOK: AtomicBool = AtomicBool::new(false);
static HAS_HW_DISPLAY_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);

pub fn register_hw_display_edid_hooks(
    edid_fn: Option<HwDisplayEdidFn>,
    modes_fn: Option<HwDisplayModesFn>,
    switch_fn: Option<HwDisplaySwitchFn>,
    summary_fn: Option<HwDisplaySummaryFn>,
) {
    let mut g_e = GLOBAL_HW_DISPLAY_EDID_HOOK.write();
    *g_e = edid_fn;
    HAS_HW_DISPLAY_EDID_HOOK.store(edid_fn.is_some(), Ordering::Release);
    drop(g_e);

    let mut g_m = GLOBAL_HW_DISPLAY_MODES_HOOK.write();
    *g_m = modes_fn;
    HAS_HW_DISPLAY_MODES_HOOK.store(modes_fn.is_some(), Ordering::Release);
    drop(g_m);

    let mut g_sw = GLOBAL_HW_DISPLAY_SWITCH_HOOK.write();
    *g_sw = switch_fn;
    HAS_HW_DISPLAY_SWITCH_HOOK.store(switch_fn.is_some(), Ordering::Release);
    drop(g_sw);

    let mut g_sum = GLOBAL_HW_DISPLAY_SUMMARY_HOOK.write();
    *g_sum = summary_fn;
    HAS_HW_DISPLAY_SUMMARY_HOOK.store(summary_fn.is_some(), Ordering::Release);
    drop(g_sum);
}

fn build_synthetic_edid_128(pref_w: u32, pref_h: u32) -> [u8; 128] {
    let mut b = [0u8; 128];
    b[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    let mfg_be: u16 = (18u16 << 10) | (24u16 << 5) | 14u16; // "RXN"
    b[8..10].copy_from_slice(&mfg_be.to_be_bytes());
    b[18] = 1;
    b[19] = 4;
    b[35] = (1 << 5) | (1 << 0);
    b[36] = 1 << 3;
    b[38..54].fill(0x01);
    b[38] = 129; // 1280x800
    b[40] = 149; // 1440x900
    b[54..56].copy_from_slice(&7100u16.to_le_bytes());
    b[56] = (pref_w & 0xFF) as u8;
    b[57] = 160;
    b[58] = (((pref_w >> 8) & 0x0F) as u8) << 4;
    b[59] = (pref_h & 0xFF) as u8;
    b[60] = 32;
    b[61] = (((pref_h >> 8) & 0x0F) as u8) << 4;
    b[75] = 0xFC;
    let name = b"RXNU Display\n";
    b[77..77 + name.len()].copy_from_slice(name);
    let s = b[0..127].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    b[127] = 0u8.wrapping_sub(s);
    b
}

pub struct DisplayControlSubsystem {
    active_width: AtomicU32,
    active_height: AtomicU32,
    preferred_width: AtomicU32,
    preferred_height: AtomicU32,
    mode_switches: AtomicU64,
    page_flips: AtomicU64,
}

impl Default for DisplayControlSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl DisplayControlSubsystem {
    pub const fn new() -> Self {
        Self {
            active_width: AtomicU32::new(1280),
            active_height: AtomicU32::new(800),
            preferred_width: AtomicU32::new(1280),
            preferred_height: AtomicU32::new(800),
            mode_switches: AtomicU64::new(0),
            page_flips: AtomicU64::new(1),
        }
    }

    pub fn active_mode(&self) -> (u32, u32) {
        (
            self.active_width.load(Ordering::Acquire),
            self.active_height.load(Ordering::Acquire),
        )
    }

    pub fn mode_switches(&self) -> u64 {
        self.mode_switches.load(Ordering::Acquire)
    }

    pub fn snapshot_edid_bytes(&self) -> Vec<u8> {
        if HAS_HW_DISPLAY_EDID_HOOK.load(Ordering::Acquire) {
            let edid_cb = *GLOBAL_HW_DISPLAY_EDID_HOOK.read();
            if let Some(cb) = edid_cb {
                let hw = cb();
                if hw.len() >= 128 {
                    return hw;
                }
            }
        }
        build_synthetic_edid_128(
            self.preferred_width.load(Ordering::Acquire),
            self.preferred_height.load(Ordering::Acquire),
        )
        .to_vec()
    }

    pub fn read_edid_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        let blob = self.snapshot_edid_bytes();
        if offset >= blob.len() || dst.is_empty() {
            return Ok(0);
        }
        let take = (blob.len() - offset).min(dst.len());
        dst[..take].copy_from_slice(&blob[offset..offset + take]);
        Ok(take)
    }

    fn supported_modes(&self) -> Vec<(u32, u32)> {
        if HAS_HW_DISPLAY_MODES_HOOK.load(Ordering::Acquire) {
            let modes_cb = *GLOBAL_HW_DISPLAY_MODES_HOOK.read();
            if let Some(cb) = modes_cb {
                let m = cb();
                if !m.is_empty() {
                    return m;
                }
            }
        }
        vec![
            (640, 480),
            (800, 600),
            (1024, 768),
            (1280, 720),
            (1280, 800),
            (1440, 900),
            (1920, 1080),
        ]
    }

    pub fn format_summary(&self) -> String {
        if HAS_HW_DISPLAY_SUMMARY_HOOK.load(Ordering::Acquire) {
            let sum_cb = *GLOBAL_HW_DISPLAY_SUMMARY_HOOK.read();
            if let Some(cb) = sum_cb {
                return cb();
            }
        }
        let (aw, ah) = self.active_mode();
        let modes = self.supported_modes();
        format!(
            "edid_ok=1 version=1.4 mfg=RXN monitor=RXNU_Display bytes=128 preferred={}x{} active={}x{} modes={} mode_switches={}",
            self.preferred_width.load(Ordering::Acquire),
            self.preferred_height.load(Ordering::Acquire),
            aw,
            ah,
            modes.len(),
            self.mode_switches()
        )
    }

    pub fn handle_ioctl(
        &self,
        proc: &BsdProcess,
        default_hid: &HidEventQueue,
        cmd: u64,
        arg_uptr: u64,
    ) -> BsdResult<i64> {
        if arg_uptr == 0 {
            return Err(Errno::Efault);
        }
        match cmd {
            DISPLAY_IOC_GET_INFO => {
                let edid = self.snapshot_edid_bytes();
                let modes = self.supported_modes();
                let mfg_be = u16::from_be_bytes([edid[8], edid[9]]);
                let mfg = [
                    (((mfg_be >> 10) & 0x1F) as u8).saturating_add(b'@'),
                    (((mfg_be >> 5) & 0x1F) as u8).saturating_add(b'@'),
                    ((mfg_be & 0x1F) as u8).saturating_add(b'@'),
                    0,
                ];
                let ver_rev = ((edid[18] as u16) << 8) | (edid[19] as u16);
                let (aw, ah) = self.active_mode();
                let pw = self.preferred_width.load(Ordering::Acquire);
                let ph = self.preferred_height.load(Ordering::Acquire);
                let sw = self.mode_switches() as u32;

                let mut out = [0u8; DISPLAY_INFO_WIRE_LEN];
                out[0..4].copy_from_slice(&aw.to_le_bytes());
                out[4..8].copy_from_slice(&ah.to_le_bytes());
                out[8..12].copy_from_slice(&pw.to_le_bytes());
                out[12..16].copy_from_slice(&ph.to_le_bytes());
                out[16..20].copy_from_slice(&(edid.len() as u32).to_le_bytes());
                out[20..24].copy_from_slice(&(modes.len() as u32).to_le_bytes());
                out[24..28].copy_from_slice(&sw.to_le_bytes());
                out[28..30].copy_from_slice(&ver_rev.to_le_bytes());
                out[30] = mfg[0];
                out[31] = mfg[1];
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            DISPLAY_IOC_GET_MODES => {
                let modes = self.supported_modes();
                let mut out = [0u8; DISPLAY_MODES_WIRE_LEN];
                for (idx, &(w, h)) in modes.iter().take(8).enumerate() {
                    let off = idx * 8;
                    out[off..off + 4].copy_from_slice(&w.to_le_bytes());
                    out[off + 4..off + 8].copy_from_slice(&h.to_le_bytes());
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            DISPLAY_IOC_SET_MODE => {
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, DISPLAY_SET_MODE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let req_w = u32::from_le_bytes(raw[0..4].try_into().unwrap());
                let req_h = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                let modes = self.supported_modes();
                if !modes.iter().any(|&(w, h)| w == req_w && h == req_h) {
                    return Err(Errno::Einval);
                }

                let sw_cb = if HAS_HW_DISPLAY_SWITCH_HOOK.load(Ordering::Acquire) {
                    *GLOBAL_HW_DISPLAY_SWITCH_HOOK.read()
                } else {
                    None
                };
                let (act_w, act_h, sw, flips) = if let Some(cb) = sw_cb {
                    let res = cb(req_w, req_h)?;
                    self.active_width.store(res.0, Ordering::Release);
                    self.active_height.store(res.1, Ordering::Release);
                    self.mode_switches.store(res.2, Ordering::Release);
                    self.page_flips.store(res.3, Ordering::Release);
                    res
                } else {
                    self.active_width.store(req_w, Ordering::Release);
                    self.active_height.store(req_h, Ordering::Release);
                    let sw = self.mode_switches.fetch_add(1, Ordering::AcqRel) + 1;
                    let fl = self.page_flips.fetch_add(1, Ordering::AcqRel) + 1;
                    (req_w, req_h, sw, fl)
                };
                default_hid.configure_screen_bounds(act_w, act_h);

                let mut out = [0u8; DISPLAY_SET_MODE_WIRE_LEN];
                out[0..4].copy_from_slice(&act_w.to_le_bytes());
                out[4..8].copy_from_slice(&act_h.to_le_bytes());
                out[8..12].copy_from_slice(&(sw as u32).to_le_bytes());
                out[12..16].copy_from_slice(&(flips as u32).to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }
}
