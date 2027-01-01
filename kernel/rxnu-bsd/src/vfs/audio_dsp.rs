//! `/dev/dsp` & `/dev/audio` PCM Playback Character Device Subsystem & Hardware Intel HDA Bridge
//! (`Stage M53` — `v9.3.0`).

use super::audio_dsp_consts::*;
use super::*;
use crate::proc::BsdProcess;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub type HwAudioWriteFn = fn(&[u8]) -> usize;
pub type HwAudioConfigFn = fn(u32, u8, u8) -> bool;
pub type HwAudioPositionFn = fn() -> (u64, u32);
pub type HwAudioSummaryFn = fn() -> String;

static GLOBAL_HW_AUDIO_WRITE_HOOK: IrqRwLock<Option<HwAudioWriteFn>> = IrqRwLock::new(None);
static GLOBAL_HW_AUDIO_CONFIG_HOOK: IrqRwLock<Option<HwAudioConfigFn>> = IrqRwLock::new(None);
static GLOBAL_HW_AUDIO_POS_HOOK: IrqRwLock<Option<HwAudioPositionFn>> = IrqRwLock::new(None);
static GLOBAL_HW_AUDIO_SUMMARY_HOOK: IrqRwLock<Option<HwAudioSummaryFn>> = IrqRwLock::new(None);
static HAS_HW_AUDIO_WRITE_HOOK: AtomicBool = AtomicBool::new(false);
static HAS_HW_AUDIO_CONFIG_HOOK: AtomicBool = AtomicBool::new(false);
static HAS_HW_AUDIO_POS_HOOK: AtomicBool = AtomicBool::new(false);
static HAS_HW_AUDIO_SUMMARY_HOOK: AtomicBool = AtomicBool::new(false);

pub fn register_hw_audio_hooks(
    write_fn: Option<HwAudioWriteFn>,
    config_fn: Option<HwAudioConfigFn>,
    pos_fn: Option<HwAudioPositionFn>,
    summary_fn: Option<HwAudioSummaryFn>,
) {
    let mut g_w = GLOBAL_HW_AUDIO_WRITE_HOOK.write();
    *g_w = write_fn;
    HAS_HW_AUDIO_WRITE_HOOK.store(write_fn.is_some(), Ordering::Release);
    drop(g_w);

    let mut g_c = GLOBAL_HW_AUDIO_CONFIG_HOOK.write();
    *g_c = config_fn;
    HAS_HW_AUDIO_CONFIG_HOOK.store(config_fn.is_some(), Ordering::Release);
    drop(g_c);

    let mut g_p = GLOBAL_HW_AUDIO_POS_HOOK.write();
    *g_p = pos_fn;
    HAS_HW_AUDIO_POS_HOOK.store(pos_fn.is_some(), Ordering::Release);
    drop(g_p);

    let mut g_s = GLOBAL_HW_AUDIO_SUMMARY_HOOK.write();
    *g_s = summary_fn;
    HAS_HW_AUDIO_SUMMARY_HOOK.store(summary_fn.is_some(), Ordering::Release);
    drop(g_s);
}

fn snap_to_hda_sample_rate(requested_hz: u32) -> u32 {
    let mut best = 48_000u32;
    let mut best_diff = u32::MAX;
    for &cand in &SUPPORTED_HDA_RATES {
        let diff = cand.abs_diff(requested_hz);
        if diff < best_diff {
            best_diff = diff;
            best = cand;
        }
    }
    best
}

const fn afmt_to_bits(fmt: u32) -> u8 {
    match fmt {
        AFMT_U8 => 8,
        AFMT_S24_LE => 24,
        AFMT_S32_LE => 32,
        _ => 16,
    }
}

pub struct AudioDspSubsystem {
    sample_rate_hz: AtomicU32,
    channels: AtomicU32,
    oss_format: AtomicU32,
    bytes_written: AtomicU64,
    write_calls: AtomicU64,
    ioctl_calls: AtomicU64,
}

impl Default for AudioDspSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioDspSubsystem {
    pub const fn new() -> Self {
        Self {
            sample_rate_hz: AtomicU32::new(48_000),
            channels: AtomicU32::new(2),
            oss_format: AtomicU32::new(AFMT_S16_LE),
            bytes_written: AtomicU64::new(0),
            write_calls: AtomicU64::new(0),
            ioctl_calls: AtomicU64::new(0),
        }
    }

    pub fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz.load(Ordering::Acquire)
    }

    pub fn channels(&self) -> u32 {
        self.channels.load(Ordering::Acquire)
    }

    pub fn oss_format(&self) -> u32 {
        self.oss_format.load(Ordering::Acquire)
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Acquire)
    }

    pub fn write_calls(&self) -> u64 {
        self.write_calls.load(Ordering::Acquire)
    }

    pub fn ioctl_calls(&self) -> u64 {
        self.ioctl_calls.load(Ordering::Acquire)
    }

    fn sync_hw_format(&self) {
        if !HAS_HW_AUDIO_CONFIG_HOOK.load(Ordering::Acquire) {
            return;
        }
        let rate = self.sample_rate_hz();
        let ch = (self.channels().clamp(1, 8)) as u8;
        let bits = afmt_to_bits(self.oss_format());
        if let Some(cb) = *GLOBAL_HW_AUDIO_CONFIG_HOOK.read() {
            let _ = cb(rate, bits, ch);
        }
    }

    pub fn write_pcm(&self, src: &[u8]) -> BsdResult<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        if HAS_HW_AUDIO_WRITE_HOOK.load(Ordering::Acquire) {
            let cb_opt = *GLOBAL_HW_AUDIO_WRITE_HOOK.read();
            if let Some(cb) = cb_opt {
                let _ = cb(src);
            }
        }
        self.bytes_written
            .fetch_add(src.len() as u64, Ordering::AcqRel);
        self.write_calls.fetch_add(1, Ordering::AcqRel);
        Ok(src.len())
    }

    pub fn read_duplex_silence(&self, dst: &mut [u8]) -> BsdResult<usize> {
        dst.fill(0);
        Ok(dst.len())
    }

    pub fn format_summary(&self) -> String {
        if HAS_HW_AUDIO_SUMMARY_HOOK.load(Ordering::Acquire) {
            if let Some(cb) = *GLOBAL_HW_AUDIO_SUMMARY_HOOK.read() {
                let hw = cb();
                return format!(
                    "{} dsp_writes={} dsp_bytes={} dsp_ioctls={}",
                    hw,
                    self.write_calls(),
                    self.bytes_written(),
                    self.ioctl_calls()
                );
            }
        }
        format!(
            "online=0 vtd_domain=0 rate_hz={} bits={} channels={} dsp_writes={} dsp_bytes={} dsp_ioctls={}",
            self.sample_rate_hz(),
            afmt_to_bits(self.oss_format()),
            self.channels(),
            self.write_calls(),
            self.bytes_written(),
            self.ioctl_calls()
        )
    }

    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_uptr: u64) -> BsdResult<i64> {
        self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
        let read_i32 = || -> BsdResult<i32> {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            Ok(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        };
        let write_i32 = |val: i32| -> BsdResult<()> {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &val.to_le_bytes())
                .map_err(Errno::from_kern_return)
        };

        match cmd {
            SNDCTL_DSP_RESET_BSD | SNDCTL_DSP_RESET_OSS => {
                self.sample_rate_hz.store(48_000, Ordering::Release);
                self.channels.store(2, Ordering::Release);
                self.oss_format.store(AFMT_S16_LE, Ordering::Release);
                self.sync_hw_format();
                Ok(0)
            }
            SNDCTL_DSP_SYNC_BSD
            | SNDCTL_DSP_SYNC_OSS
            | SNDCTL_DSP_POST_BSD
            | SNDCTL_DSP_POST_OSS => Ok(0),
            SNDCTL_DSP_GETFMTS_BSD | SNDCTL_DSP_GETFMTS_OSS => {
                write_i32(AFMT_SUPPORTED_MASK as i32)?;
                Ok(0)
            }
            SNDCTL_DSP_GETBLKSIZE_RW | SNDCTL_DSP_GETBLKSIZE_RO => {
                write_i32(DSP_FRAGMENT_BYTES)?;
                Ok(0)
            }
            SNDCTL_DSP_SETFMT => {
                let req = read_i32()? as u32;
                let next = match req {
                    AFMT_QUERY => self.oss_format(),
                    AFMT_U8 | AFMT_S16_LE | AFMT_S24_LE | AFMT_S32_LE => {
                        self.oss_format.store(req, Ordering::Release);
                        self.sync_hw_format();
                        req
                    }
                    _ => {
                        self.oss_format.store(AFMT_S16_LE, Ordering::Release);
                        self.sync_hw_format();
                        AFMT_S16_LE
                    }
                };
                write_i32(next as i32)?;
                Ok(0)
            }
            SNDCTL_DSP_CHANNELS => {
                let req = read_i32()?;
                let next = if req <= 0 {
                    self.channels()
                } else {
                    let clamped = (req as u32).clamp(1, 8);
                    self.channels.store(clamped, Ordering::Release);
                    self.sync_hw_format();
                    clamped
                };
                write_i32(next as i32)?;
                Ok(0)
            }
            SNDCTL_DSP_STEREO => {
                let req = read_i32()?;
                let ch = if req != 0 { 2u32 } else { 1u32 };
                self.channels.store(ch, Ordering::Release);
                self.sync_hw_format();
                write_i32(if ch == 2 { 1 } else { 0 })?;
                Ok(0)
            }
            SNDCTL_DSP_SPEED => {
                let req = read_i32()?;
                let next = if req <= 0 {
                    self.sample_rate_hz()
                } else {
                    let snapped = snap_to_hda_sample_rate(req as u32);
                    self.sample_rate_hz.store(snapped, Ordering::Release);
                    self.sync_hw_format();
                    snapped
                };
                write_i32(next as i32)?;
                Ok(0)
            }
            SNDCTL_DSP_GETOSPACE_BSD | SNDCTL_DSP_GETOSPACE_OSS => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let mut info = [0u8; 16];
                info[0..4].copy_from_slice(&DSP_FRAGMENT_COUNT.to_le_bytes());
                info[4..8].copy_from_slice(&DSP_FRAGMENT_COUNT.to_le_bytes());
                info[8..12].copy_from_slice(&DSP_FRAGMENT_BYTES.to_le_bytes());
                info[12..16].copy_from_slice(&DSP_RING_TOTAL_BYTES.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &info)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SNDCTL_DSP_GETOPTR_BSD | SNDCTL_DSP_GETOPTR_OSS => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let dsp_b = self.bytes_written();
                let (hw_b, hw_lpib) = if HAS_HW_AUDIO_POS_HOOK.load(Ordering::Acquire) {
                    GLOBAL_HW_AUDIO_POS_HOOK
                        .read()
                        .map(|cb| cb())
                        .unwrap_or((dsp_b, (dsp_b % (DSP_RING_TOTAL_BYTES as u64)) as u32))
                } else {
                    (dsp_b, (dsp_b % (DSP_RING_TOTAL_BYTES as u64)) as u32)
                };
                let total_b = dsp_b.max(hw_b);
                let blocks = total_b / (DSP_FRAGMENT_BYTES as u64);
                let ptr = if hw_lpib != 0 {
                    hw_lpib
                } else {
                    (total_b % (DSP_RING_TOTAL_BYTES as u64)) as u32
                };
                let mut cinfo = [0u8; 12];
                cinfo[0..4].copy_from_slice(&(total_b as i32).to_le_bytes());
                cinfo[4..8].copy_from_slice(&(blocks as i32).to_le_bytes());
                cinfo[8..12].copy_from_slice(&(ptr as i32).to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &cinfo)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }
}
