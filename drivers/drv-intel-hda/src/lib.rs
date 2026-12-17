#![no_std]
#![forbid(unsafe_code)]

//! `drv-intel-hda` — 100% `#![forbid(unsafe_code)]` PCIe Intel ICH9 High Definition Audio
//! (`ich9-intel-hda` `8086:293e` + `hda-duplex`) Controller, CORB/RIRB DMA Verb Engine,
//! Output Stream BDL Cyclic PCM Playback Engine under Intel VT-d IOMMU (`Domain 13`, `IOVA 0x3600_0000`),
//! and Darwin `IOAudioFamily` (`AppleHDAController` & `IOAudioEngine`) Service Providers (`Stage M53` — `v9.3.0`).

extern crate alloc;

pub mod consts;
mod pci_driver;

pub use consts::*;
pub use pci_driver::IntelHdaDriver;

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciMatchRule};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use rio_kit::ServiceInstance;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static INTEL_HDA_PCI_MATCH_RULES: [PciMatchRule; 4] = [
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, ICH9_HDA_DEV_ID),
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, ICH6_HDA_DEV_ID),
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, ICH10_HDA_DEV_ID),
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, PCH_CPT_HDA_DEV_ID),
];

/// Encodes a standard 12-bit HDA verb (`verb12` + 8-bit `param8`) for `(cad, nid)`.
#[inline]
pub const fn encode_hda_verb12(cad: u8, nid: u8, verb12: u16, param8: u8) -> u32 {
    (((cad & 0x0F) as u32) << 28)
        | (((nid & 0x7F) as u32) << 20)
        | (((verb12 & 0x0FFF) as u32) << 8)
        | (param8 as u32)
}

/// Encodes a 4-bit HDA verb (`verb4`, e.g., `0x2` `SET_STREAM_FORMAT` or `0x3` `SET_AMP_GAIN_MUTE`)
/// carrying a full 16-bit `payload16` for `(cad, nid)`.
#[inline]
pub const fn encode_hda_verb4_payload16(cad: u8, nid: u8, verb4: u8, payload16: u16) -> u32 {
    (((cad & 0x0F) as u32) << 28)
        | (((nid & 0x7F) as u32) << 20)
        | (((verb4 & 0x0F) as u32) << 16)
        | (payload16 as u32)
}

/// Encodes `(sample_rate_hz, bits_per_sample, channels)` into the 16-bit Intel HDA Stream Format word.
/// Supports `48000`, `44100`, `96000`, `192000`, `24000`, `22050`, `16000`, `11025`, `8000` Hz,
/// `8`/`16`/`20`/`24`/`32`-bit samples, and `1..=8` channels.
pub fn encode_hda_pcm_format(sample_rate_hz: u32, bits_per_sample: u8, channels: u8) -> Option<u16> {
    if !(1..=8).contains(&channels) {
        return None;
    }
    let (base_44k, mult, div): (u16, u16, u16) = match sample_rate_hz {
        48_000 => (0, 0, 0),
        96_000 => (0, 1, 0),
        144_000 => (0, 2, 0),
        192_000 => (0, 3, 0),
        24_000 => (0, 0, 1),
        16_000 => (0, 0, 2),
        12_000 => (0, 0, 3),
        8_000 => (0, 0, 5),
        44_100 => (HDA_FMT_BASE_44K, 0, 0),
        88_200 => (HDA_FMT_BASE_44K, 1, 0),
        176_400 => (HDA_FMT_BASE_44K, 3, 0),
        22_050 => (HDA_FMT_BASE_44K, 0, 1),
        11_025 => (HDA_FMT_BASE_44K, 0, 3),
        _ => return None,
    };
    let bits_field = match bits_per_sample {
        8 => HDA_FMT_BITS_8,
        16 => HDA_FMT_BITS_16,
        20 => HDA_FMT_BITS_20,
        24 => HDA_FMT_BITS_24,
        32 => HDA_FMT_BITS_32,
        _ => return None,
    };
    Some(base_44k | (mult << 11) | (div << 8) | bits_field | ((channels - 1) as u16))
}

/// Decodes a 16-bit Intel HDA Stream Format word back into `(sample_rate_hz, bits_per_sample, channels)`.
pub const fn decode_hda_pcm_format(fmt: u16) -> (u32, u8, u8) {
    let base = if (fmt & HDA_FMT_BASE_44K) != 0 {
        44_100u32
    } else {
        48_000u32
    };
    let mult = (((fmt >> 11) & 0x07) as u32) + 1;
    let div = (((fmt >> 8) & 0x07) as u32) + 1;
    let rate = (base * mult) / div;
    let bits = match (fmt >> 4) & 0x07 {
        0 => 8,
        1 => 16,
        2 => 20,
        3 => 24,
        _ => 32,
    };
    let ch = ((fmt & 0x0F) as u8) + 1;
    (rate, bits, ch)
}

/// Packs one 16-byte Intel HDA Buffer Descriptor List (`BDL`) entry (`address: u64, length: u32, ioc: u32`).
#[inline]
pub fn pack_bdl_entry_bytes(dma_addr: u64, length_bytes: u32, interrupt_on_completion: bool) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&dma_addr.to_le_bytes());
    out[8..12].copy_from_slice(&length_bytes.to_le_bytes());
    let flags = u32::from(interrupt_on_completion);
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Synthesizes a clean deterministic integer triangle-wave stereo `S16_LE` PCM test tone
/// (`4` bytes per stereo frame: `[L_lo, L_hi, R_lo, R_hi]`) into `dst`.
pub fn synthesize_stereo_s16le_test_tone(dst: &mut [u8], period_frames: usize, amplitude: i16) {
    let p = period_frames.max(4);
    let half = p / 2;
    let amp = (amplitude.unsigned_abs().min(30_000)) as i32;
    let frames = dst.len() / 4;
    for idx in 0..frames {
        let phase = idx % p;
        let tri = if phase < half {
            -amp + ((2 * amp * (phase as i32)) / (half as i32))
        } else {
            amp - ((2 * amp * ((phase - half) as i32)) / (half as i32))
        };
        let l = (tri as i16).to_le_bytes();
        let r = ((-tri) as i16).to_le_bytes();
        let base = idx * 4;
        dst[base] = l[0];
        dst[base + 1] = l[1];
        dst[base + 2] = r[0];
        dst[base + 3] = r[1];
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelHdaTelemetry {
    pub vtd_domain_id: u16,
    pub vtd_iova_active: bool,
    pub vtd_iova_base: u64,
    pub gcap: u16,
    pub vmaj: u8,
    pub vmin: u8,
    pub codec_addr: u8,
    pub codec_vendor_id: u32,
    pub afg_nid: u8,
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub sample_rate_hz: u32,
    pub bits_per_sample: u8,
    pub channels: u8,
    pub stream_format_reg: u16,
    pub verbs_completed: u64,
    pub pcm_writes: u64,
    pub dma_bytes_submitted: u64,
    pub last_hw_lpib: u32,
}

pub(crate) struct IntelHdaHw {
    pub(crate) bar0: Revocable<IoMem>,
    pub(crate) _ctrl_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) ctrl_io: IoMem,
    pub(crate) _pcm_dmas: Vec<DmaCoherent<[u8; 4096]>>,
    pub(crate) pcm_ios: Vec<IoMem>,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) out_sd_base: usize,
    pub(crate) corb_entries: u16,
    pub(crate) rirb_entries: u16,
    pub(crate) corb_wp: u16,
    pub(crate) rirb_rp: u16,
    pub(crate) ring_write_cursor: usize,
    pub(crate) codec_addr: u8,
    pub(crate) dac_nid: u8,
    pub(crate) pin_nid: u8,
}

impl IntelHdaHw {
    fn send_raw_verb(&mut self, verb_word: u32) -> Result<u32, KernReturn> {
        let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
        let next_wp = (self.corb_wp + 1) % self.corb_entries;
        let corb_byte_off = HDA_CORB_PAGE_OFFSET + (next_wp as usize) * 4;
        self.ctrl_io
            .write_u32(corb_byte_off, verb_word)
            .map_err(|_| KernReturn::Failure)?;
        self.corb_wp = next_wp;
        mmio.write_u16(REG_HDA_CORBWP, next_wp)
            .map_err(|_| KernReturn::Failure)?;

        let expected_rp = (self.rirb_rp + 1) % self.rirb_entries;
        let mut got_resp = false;
        for _ in 0..HDA_RIRB_POLL_SPINS {
            let hw_wp = mmio.read_u16(REG_HDA_RIRBWP).map_err(|_| KernReturn::Failure)? & 0x00FF;
            if hw_wp != self.rirb_rp {
                got_resp = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !got_resp {
            return Err(KernReturn::Failure);
        }

        let rirb_byte_off = HDA_RIRB_PAGE_OFFSET + (expected_rp as usize) * 8;
        let resp = self
            .ctrl_io
            .read_u32(rirb_byte_off)
            .map_err(|_| KernReturn::Failure)?;
        self.rirb_rp = expected_rp;
        let _ = mmio.write_u8(REG_HDA_RIRBSTS, RIRBSTS_W1C_ALL);
        Ok(resp)
    }

    pub(crate) fn send_verb12(&mut self, nid: u8, verb12: u16, param8: u8) -> Result<u32, KernReturn> {
        self.send_raw_verb(encode_hda_verb12(self.codec_addr, nid, verb12, param8))
    }

    pub(crate) fn send_verb4_16(&mut self, nid: u8, verb4: u8, payload16: u16) -> Result<u32, KernReturn> {
        self.send_raw_verb(encode_hda_verb4_payload16(
            self.codec_addr,
            nid,
            verb4,
            payload16,
        ))
    }
}

pub struct IntelHdaController {
    pub(crate) bdf: PciBdf,
    pub(crate) vtd_domain_id: u16,
    pub(crate) vtd_iova_base: u64,
    pub(crate) vtd_iova_active: bool,
    pub(crate) gcap: u16,
    pub(crate) vmaj: u8,
    pub(crate) vmin: u8,
    pub(crate) codec_addr: u8,
    pub(crate) codec_vendor_id: u32,
    pub(crate) afg_nid: u8,
    pub(crate) dac_nid: u8,
    pub(crate) pin_nid: u8,
    pub(crate) stream_format_reg: AtomicU16,
    pub(crate) verbs_completed: AtomicU64,
    pub(crate) pcm_writes: AtomicU64,
    pub(crate) dma_bytes_submitted: AtomicU64,
    pub(crate) last_hw_lpib: AtomicU32,
    pub(crate) hw: IrqSpinLock<IntelHdaHw>,
}

impl IntelHdaController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn telemetry(&self) -> IntelHdaTelemetry {
        let fmt = self.stream_format_reg.load(Ordering::Acquire);
        let (rate_hz, bits, ch) = decode_hda_pcm_format(fmt);
        IntelHdaTelemetry {
            vtd_domain_id: self.vtd_domain_id,
            vtd_iova_active: self.vtd_iova_active,
            vtd_iova_base: self.vtd_iova_base,
            gcap: self.gcap,
            vmaj: self.vmaj,
            vmin: self.vmin,
            codec_addr: self.codec_addr,
            codec_vendor_id: self.codec_vendor_id,
            afg_nid: self.afg_nid,
            dac_nid: self.dac_nid,
            pin_nid: self.pin_nid,
            sample_rate_hz: rate_hz,
            bits_per_sample: bits,
            channels: ch,
            stream_format_reg: fmt,
            verbs_completed: self.verbs_completed.load(Ordering::Acquire),
            pcm_writes: self.pcm_writes.load(Ordering::Acquire),
            dma_bytes_submitted: self.dma_bytes_submitted.load(Ordering::Acquire),
            last_hw_lpib: self.last_hw_lpib.load(Ordering::Acquire),
        }
    }

    /// Reconfigures Output Stream `#0` (`SDnFMT`) and the Codec Audio Output Converter (`dac_nid`)
    /// to `(sample_rate_hz, bits_per_sample, channels)` when changed via `/dev/dsp` `SNDCTL_DSP_*`.
    pub fn configure_pcm_format(
        &self,
        sample_rate_hz: u32,
        bits_per_sample: u8,
        channels: u8,
    ) -> Result<u16, KernReturn> {
        let fmt = encode_hda_pcm_format(sample_rate_hz, bits_per_sample, channels)
            .ok_or(KernReturn::InvalidArgument)?;
        if self.stream_format_reg.load(Ordering::Acquire) == fmt {
            return Ok(fmt);
        }
        let mut hw = self.hw.lock();
        {
            let mmio = hw.bar0.try_access().ok_or(KernReturn::Failure)?;
            let ctl_cur = mmio
                .read_u32(hw.out_sd_base + SD_OFF_CTL_STS)
                .map_err(|_| KernReturn::Failure)?;
            if (ctl_cur & SD_CTL_RUN) != 0 {
                mmio.write_u32(
                    hw.out_sd_base + SD_OFF_CTL_STS,
                    (ctl_cur & !SD_CTL_RUN) | SD_STS_W1C_MASK,
                )
                .map_err(|_| KernReturn::Failure)?;
            }
            mmio.write_u16(hw.out_sd_base + SD_OFF_FMT, fmt)
                .map_err(|_| KernReturn::Failure)?;
        }
        let dac = hw.dac_nid;
        hw.send_verb4_16(dac, AC_VERB4_SET_STREAM_FORMAT, fmt)?;
        self.verbs_completed.fetch_add(1, Ordering::Relaxed);
        self.stream_format_reg.store(fmt, Ordering::Release);
        Ok(fmt)
    }

    /// Streams `pcm` bytes through the `16 KiB` Intel VT-d BDL DMA cyclic ring buffer on Output Stream `#0`,
    /// triggers live hardware DMA fetch (`SDnCTL.RUN = 1`), records `SDnLPIB` advancement, and stops
    /// `RUN` cleanly once hardware DMA has fetched from the cyclic ring so idle emulation stays zero-overhead.
    pub fn write_pcm_samples(&self, pcm: &[u8]) -> Result<usize, KernReturn> {
        if pcm.is_empty() {
            return Ok(0);
        }
        let mut hw = self.hw.lock();
        let mut offset = 0usize;
        while offset < pcm.len() {
            let chunk = (pcm.len() - offset).min(HDA_PCM_RING_BYTES);
            for i in 0..chunk {
                let ring_pos = (hw.ring_write_cursor + i) % HDA_PCM_RING_BYTES;
                let page_idx = ring_pos / HDA_PCM_PAGE_BYTES;
                let page_off = ring_pos % HDA_PCM_PAGE_BYTES;
                hw.pcm_ios[page_idx]
                    .write_u8(page_off, pcm[offset + i])
                    .map_err(|_| KernReturn::Failure)?;
            }
            hw.ring_write_cursor = (hw.ring_write_cursor + chunk) % HDA_PCM_RING_BYTES;

            let mmio = hw.bar0.try_access().ok_or(KernReturn::Failure)?;
            let pre_lpib = mmio
                .read_u32(hw.out_sd_base + SD_OFF_LPIB)
                .map_err(|_| KernReturn::Failure)?;
            let run_ctl = ((HDA_DEFAULT_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT)
                | SD_CTL_RUN
                | SD_CTL_IOCE
                | SD_STS_W1C_MASK;
            mmio.write_u32(hw.out_sd_base + SD_OFF_CTL_STS, run_ctl)
                .map_err(|_| KernReturn::Failure)?;

            let start_ns = monotonic_ns();
            let cur_lpib = loop {
                let sample_lpib = mmio
                    .read_u32(hw.out_sd_base + SD_OFF_LPIB)
                    .map_err(|_| KernReturn::Failure)?;
                if sample_lpib != pre_lpib {
                    break sample_lpib;
                }
                let now = monotonic_ns();
                if now == 0 || now.saturating_sub(start_ns) >= HDA_DMA_LPIB_WAIT_NS {
                    break sample_lpib;
                }
                core::hint::spin_loop();
            };

            let idle_ctl =
                ((HDA_DEFAULT_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT) | SD_STS_W1C_MASK;
            let _ = mmio.write_u32(hw.out_sd_base + SD_OFF_CTL_STS, idle_ctl);
            if cur_lpib != 0 || pre_lpib == 0 {
                self.last_hw_lpib.store(cur_lpib, Ordering::Release);
            }
            offset += chunk;
        }

        self.pcm_writes.fetch_add(1, Ordering::Relaxed);
        self.dma_bytes_submitted
            .fetch_add(pcm.len() as u64, Ordering::Relaxed);
        Ok(pcm.len())
    }
}

impl ServiceInstance for IntelHdaController {
    fn class_name(&self) -> &'static str {
        "AppleHDAController"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry();
        out.insert("IOName", OsValue::string("intel-hda"));
        out.insert("Transport", OsValue::string("PCIe-HDA-Link"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(t.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.vtd_iova_base));
        out.insert("ControllerGCAP", OsValue::u64(t.gcap as u64));
        out.insert("CodecAddress", OsValue::u64(t.codec_addr as u64));
        out.insert("CodecVendorId", OsValue::u64(t.codec_vendor_id as u64));
        out.insert("AfgNid", OsValue::u64(t.afg_nid as u64));
        out.insert("DacNid", OsValue::u64(t.dac_nid as u64));
        out.insert("PinNid", OsValue::u64(t.pin_nid as u64));
        out.insert("VerbsCompleted", OsValue::u64(t.verbs_completed));
        out.insert("PcmWrites", OsValue::u64(t.pcm_writes));
        out.insert("DmaBytesSubmitted", OsValue::u64(t.dma_bytes_submitted));
        out.insert("HardwareLpib", OsValue::u64(t.last_hw_lpib as u64));
    }
}

/// Darwin `IOAudioFamily` `IOAudioEngine` child service attached under `AppleHDAController`.
pub struct HdaIoAudioEngineService {
    ctrl: Option<Arc<IntelHdaController>>,
    fallback_rate_hz: u32,
    fallback_channels: u8,
    fallback_bits: u8,
}

impl HdaIoAudioEngineService {
    pub fn new(ctrl: Arc<IntelHdaController>) -> Arc<Self> {
        Arc::new(Self {
            ctrl: Some(ctrl),
            fallback_rate_hz: 48_000,
            fallback_channels: 2,
            fallback_bits: 16,
        })
    }

    /// Creates a host-testable `IOAudioEngine` instance without live PCIe MMIO hardware.
    pub fn new_synthetic(sample_rate_hz: u32, channels: u8, bits_per_sample: u8) -> Arc<Self> {
        Arc::new(Self {
            ctrl: None,
            fallback_rate_hz: sample_rate_hz,
            fallback_channels: channels,
            fallback_bits: bits_per_sample,
        })
    }
}

impl ServiceInstance for HdaIoAudioEngineService {
    fn class_name(&self) -> &'static str {
        "IOAudioEngine"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOAudioEngineDescription", OsValue::string("Intel ICH9 HDA Duplex PCM"));
        out.insert("IOAudioEngineState", OsValue::u64(1));
        out.insert(
            "IOAudioEngineNumSampleFramesPerBuffer",
            OsValue::u64((HDA_PCM_RING_BYTES / 4) as u64),
        );
        if let Some(ref c) = self.ctrl {
            let t = c.telemetry();
            out.insert("IOAudioSampleRate", OsValue::u64(t.sample_rate_hz as u64));
            out.insert("IOAudioStreamChannels", OsValue::u64(t.channels as u64));
            out.insert("IOAudioStreamBitDepth", OsValue::u64(t.bits_per_sample as u64));
            out.insert("CodecVendorId", OsValue::u64(t.codec_vendor_id as u64));
            out.insert("DmaBytesPlayed", OsValue::u64(t.dma_bytes_submitted));
            out.insert("HardwareLpib", OsValue::u64(t.last_hw_lpib as u64));
            out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        } else {
            out.insert("IOAudioSampleRate", OsValue::u64(self.fallback_rate_hz as u64));
            out.insert("IOAudioStreamChannels", OsValue::u64(self.fallback_channels as u64));
            out.insert("IOAudioStreamBitDepth", OsValue::u64(self.fallback_bits as u64));
        }
    }
}
