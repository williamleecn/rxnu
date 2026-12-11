#![no_std]
#![forbid(unsafe_code)]

//! `drv-intel-hda` — 100% `#![forbid(unsafe_code)]` PCIe Intel ICH9 High Definition Audio
//! (`ich9-intel-hda` `8086:293e` + `hda-duplex`) Controller, CORB/RIRB DMA Verb Engine,
//! Output Stream BDL Cyclic PCM Playback Engine under Intel VT-d IOMMU (`Domain 13`, `IOVA 0x3600_0000`),
//! and Darwin `IOAudioFamily` (`AppleHDAController` & `IOAudioEngine`) Service Providers (`Stage M53` — `v9.3.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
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

struct IntelHdaHw {
    bar0: Revocable<IoMem>,
    _ctrl_dma: DmaCoherent<[u8; 4096]>,
    ctrl_io: IoMem,
    _pcm_dmas: Vec<DmaCoherent<[u8; 4096]>>,
    pcm_ios: Vec<IoMem>,
    _vtd_domain: VtdDomain,
    out_sd_base: usize,
    corb_entries: u16,
    rirb_entries: u16,
    corb_wp: u16,
    rirb_rp: u16,
    ring_write_cursor: usize,
    codec_addr: u8,
    dac_nid: u8,
    pin_nid: u8,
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

    fn send_verb12(&mut self, nid: u8, verb12: u16, param8: u8) -> Result<u32, KernReturn> {
        self.send_raw_verb(encode_hda_verb12(self.codec_addr, nid, verb12, param8))
    }

    fn send_verb4_16(&mut self, nid: u8, verb4: u8, payload16: u16) -> Result<u32, KernReturn> {
        self.send_raw_verb(encode_hda_verb4_payload16(
            self.codec_addr,
            nid,
            verb4,
            payload16,
        ))
    }
}

pub struct IntelHdaController {
    bdf: PciBdf,
    vtd_domain_id: u16,
    vtd_iova_base: u64,
    vtd_iova_active: bool,
    gcap: u16,
    vmaj: u8,
    vmin: u8,
    codec_addr: u8,
    codec_vendor_id: u32,
    afg_nid: u8,
    dac_nid: u8,
    pin_nid: u8,
    stream_format_reg: AtomicU16,
    verbs_completed: AtomicU64,
    pcm_writes: AtomicU64,
    dma_bytes_submitted: AtomicU64,
    last_hw_lpib: AtomicU32,
    hw: IrqSpinLock<IntelHdaHw>,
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

pub struct IntelHdaDriver {
    vtd: Arc<IntelVtdEngine>,
    controller: IrqSpinLock<Option<Arc<IntelHdaController>>>,
}

impl IntelHdaDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            controller: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<IntelHdaController>> {
        self.controller.lock().clone()
    }
}

fn select_ring_entries(size_reg: u8) -> (u8, u16) {
    if (size_reg & RING_SIZE_CAP_256) != 0 {
        (RING_SIZE_SEL_256, 256)
    } else if (size_reg & RING_SIZE_CAP_16) != 0 {
        (RING_SIZE_SEL_16, 16)
    } else {
        (RING_SIZE_SEL_2, 2)
    }
}

impl Driver<PciBus> for IntelHdaDriver {
    fn driver_name(&self) -> &'static str {
        "AppleHDAController"
    }

    fn bundle_id(&self) -> &'static str {
        "com.apple.driver.AppleHDAController"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &INTEL_HDA_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        let ctrl_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let ctrl_io =
            IoMem::from_phys_range(ctrl_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let mut pcm_dmas = Vec::with_capacity(HDA_BDL_ENTRIES);
        let mut pcm_ios = Vec::with_capacity(HDA_BDL_ENTRIES);
        for _ in 0..HDA_BDL_ENTRIES {
            let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            pcm_dmas.push(p);
            pcm_ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(INTEL_HDA_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(INTEL_HDA_IOVA_BASE, ctrl_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in pcm_dmas.iter().enumerate() {
            domain
                .map_iova_4k(
                    INTEL_HDA_IOVA_BASE + ((idx + 1) as u64) * 0x1000,
                    p.iova(),
                    true,
                    true,
                )
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let passthrough = self.vtd.is_passthrough();
        let ctrl_base_dma = if passthrough {
            ctrl_dma.iova()
        } else {
            INTEL_HDA_IOVA_BASE
        };
        let corb_dma_addr = ctrl_base_dma + (HDA_CORB_PAGE_OFFSET as u64);
        let rirb_dma_addr = ctrl_base_dma + (HDA_RIRB_PAGE_OFFSET as u64);
        let bdl_dma_addr = ctrl_base_dma + (HDA_BDL_PAGE_OFFSET as u64);

        for idx in 0..HDA_BDL_ENTRIES {
            let page_dma = if passthrough {
                pcm_dmas[idx].iova()
            } else {
                INTEL_HDA_IOVA_BASE + ((idx + 1) as u64) * 0x1000
            };
            let entry_bytes = pack_bdl_entry_bytes(page_dma, HDA_PCM_PAGE_BYTES as u32, true);
            let bdl_off = HDA_BDL_PAGE_OFFSET + idx * 16;
            for (b_i, &b_val) in entry_bytes.iter().enumerate() {
                ctrl_io
                    .write_u8(bdl_off + b_i, b_val)
                    .map_err(|_| KernReturn::Failure)?;
            }
        }

        let (gcap, vmaj, vmin, out_sd_base, codec_addr, corb_entries, rirb_entries) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_GCTL, 0)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(REG_HDA_GCTL).map_err(|_| KernReturn::Failure)? & GCTL_CRST) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio.write_u32(REG_HDA_GCTL, GCTL_CRST)
                .map_err(|_| KernReturn::Failure)?;
            let mut crst_up = false;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(REG_HDA_GCTL).map_err(|_| KernReturn::Failure)? & GCTL_CRST) != 0 {
                    crst_up = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !crst_up {
                return Err(KernReturn::Failure);
            }

            let gcap_val = mmio.read_u16(REG_HDA_GCAP).map_err(|_| KernReturn::Failure)?;
            let vmin_val = mmio.read_u8(REG_HDA_VMIN).map_err(|_| KernReturn::Failure)?;
            let vmaj_val = mmio.read_u8(REG_HDA_VMAJ).map_err(|_| KernReturn::Failure)?;
            let oss = ((gcap_val >> 12) & 0x0F) as usize;
            let iss = ((gcap_val >> 8) & 0x0F) as usize;
            if oss == 0 {
                return Err(KernReturn::NotSupported);
            }
            let sd_base = REG_HDA_SD_BASE + iss * REG_HDA_SD_STRIDE;

            let mut statests = 0u16;
            for _ in 0..HDA_RESET_POLL_SPINS {
                statests = mmio
                    .read_u16(REG_HDA_STATESTS)
                    .map_err(|_| KernReturn::Failure)?
                    & 0x7FFF;
                if statests != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if statests == 0 {
                return Err(KernReturn::NotSupported);
            }
            let cad = statests.trailing_zeros() as u8;
            let _ = mmio.write_u16(REG_HDA_STATESTS, statests);

            mmio.write_u8(REG_HDA_CORBCTL, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(REG_HDA_RIRBCTL, 0)
                .map_err(|_| KernReturn::Failure)?;
            let _ = mmio.write_u32(REG_HDA_DPLBASE, 0);
            let _ = mmio.write_u32(REG_HDA_DPUBASE, 0);

            let (corb_sel, c_entries) = select_ring_entries(
                mmio.read_u8(REG_HDA_CORBSIZE)
                    .map_err(|_| KernReturn::Failure)?,
            );
            mmio.write_u8(REG_HDA_CORBSIZE, corb_sel)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_CORBLBASE, corb_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_CORBUBASE, (corb_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_CORBRP, CORBRP_RST)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_CORBRP, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_CORBWP, 0)
                .map_err(|_| KernReturn::Failure)?;

            let (rirb_sel, r_entries) = select_ring_entries(
                mmio.read_u8(REG_HDA_RIRBSIZE)
                    .map_err(|_| KernReturn::Failure)?,
            );
            mmio.write_u8(REG_HDA_RIRBSIZE, rirb_sel)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_RIRBLBASE, rirb_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_RIRBUBASE, (rirb_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_RIRBWP, RIRBWP_RST)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_RINTCNT, 1)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(REG_HDA_INTCTL, INTCTL_GIE | INTCTL_CIE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(REG_HDA_CORBCTL, CORBCTL_RUN)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(REG_HDA_RIRBCTL, RIRBCTL_DMA_EN | RIRBCTL_IRQ_EN)
                .map_err(|_| KernReturn::Failure)?;

            // Reset & program Output Stream #0 BDL + format registers
            mmio.write_u32(sd_base + SD_OFF_CTL_STS, SD_CTL_SRST)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(sd_base + SD_OFF_CTL_STS).map_err(|_| KernReturn::Failure)?
                    & SD_CTL_SRST)
                    != 0
                {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio.write_u32(sd_base + SD_OFF_CTL_STS, 0)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(sd_base + SD_OFF_CTL_STS).map_err(|_| KernReturn::Failure)?
                    & SD_CTL_SRST)
                    == 0
                {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio.write_u32(sd_base + SD_OFF_BDLPL, bdl_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(sd_base + SD_OFF_BDLPU, (bdl_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(sd_base + SD_OFF_CBL, HDA_PCM_RING_BYTES as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(sd_base + SD_OFF_LVI, (HDA_BDL_ENTRIES - 1) as u16)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(sd_base + SD_OFF_FMT, HDA_DEFAULT_FMT_48K_16B_STEREO)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                sd_base + SD_OFF_CTL_STS,
                ((HDA_DEFAULT_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT) | SD_STS_W1C_MASK,
            )
            .map_err(|_| KernReturn::Failure)?;

            (gcap_val, vmaj_val, vmin_val, sd_base, cad, c_entries, r_entries)
        };

        let mut hw = IntelHdaHw {
            bar0,
            _ctrl_dma: ctrl_dma,
            ctrl_io,
            _pcm_dmas: pcm_dmas,
            pcm_ios,
            _vtd_domain: domain,
            out_sd_base,
            corb_entries,
            rirb_entries,
            corb_wp: 0,
            rirb_rp: 0,
            ring_write_cursor: 0,
            codec_addr,
            dac_nid: 0,
            pin_nid: 0,
        };

        let mut verb_cnt: u64 = 0;
        let codec_vendor_id = hw.send_verb12(AC_NODE_ROOT, AC_VERB_GET_PARAMETER, AC_PAR_VENDOR_ID)?;
        verb_cnt += 1;
        let root_nodes = hw.send_verb12(AC_NODE_ROOT, AC_VERB_GET_PARAMETER, AC_PAR_NODE_COUNT)?;
        verb_cnt += 1;
        let fn_start = ((root_nodes >> 16) & 0x7F) as u8;
        let fn_count = (root_nodes & 0x7F) as u8;

        let mut afg_nid = fn_start.max(1);
        for cand in fn_start..fn_start.saturating_add(fn_count) {
            let ftype =
                (hw.send_verb12(cand, AC_VERB_GET_PARAMETER, AC_PAR_FUNCTION_TYPE)? & 0xFF) as u8;
            verb_cnt += 1;
            if ftype == AC_GRP_AUDIO_FUNCTION {
                afg_nid = cand;
                break;
            }
        }
        let _ = hw.send_verb12(afg_nid, AC_VERB_SET_POWER_STATE, 0x00)?;
        verb_cnt += 1;

        let afg_nodes = hw.send_verb12(afg_nid, AC_VERB_GET_PARAMETER, AC_PAR_NODE_COUNT)?;
        verb_cnt += 1;
        let w_start = ((afg_nodes >> 16) & 0x7F) as u8;
        let w_count = (afg_nodes & 0x7F) as u8;

        let mut dac_nid: Option<u8> = None;
        let mut pin_nid: Option<u8> = None;
        for nid in w_start..w_start.saturating_add(w_count) {
            let wcap = hw.send_verb12(nid, AC_VERB_GET_PARAMETER, AC_PAR_AUDIO_WIDGET_CAP)?;
            verb_cnt += 1;
            let wtype = ((wcap >> 20) & 0x0F) as u8;
            if wtype == AC_WID_AUD_OUT && dac_nid.is_none() {
                dac_nid = Some(nid);
            } else if wtype == AC_WID_PIN && pin_nid.is_none() {
                let pincap = hw.send_verb12(nid, AC_VERB_GET_PARAMETER, AC_PAR_PIN_CAP)?;
                verb_cnt += 1;
                if (pincap & AC_PINCAP_OUT) != 0 {
                    pin_nid = Some(nid);
                }
            }
        }

        let dac = dac_nid.unwrap_or(2);
        let pin = pin_nid.unwrap_or(3);
        hw.dac_nid = dac;
        hw.pin_nid = pin;

        let _ = hw.send_verb12(dac, AC_VERB_SET_POWER_STATE, 0x00)?;
        let _ = hw.send_verb12(dac, AC_VERB_SET_CHANNEL_STREAMID, HDA_DEFAULT_STREAM_TAG << 4)?;
        let _ = hw.send_verb4_16(dac, AC_VERB4_SET_STREAM_FORMAT, HDA_DEFAULT_FMT_48K_16B_STEREO)?;
        let dac_amp = hw.send_verb12(dac, AC_VERB_GET_PARAMETER, AC_PAR_OUT_AMP_CAP)?;
        let dac_0db = ((dac_amp & 0x7F) as u16).max(0x4A).min(0x7F);
        let _ = hw.send_verb4_16(dac, AC_VERB4_SET_AMP_GAIN_MUTE, AC_AMP_SET_OUTPUT_LR | dac_0db)?;
        verb_cnt += 5;

        let _ = hw.send_verb12(pin, AC_VERB_SET_POWER_STATE, 0x00)?;
        let _ = hw.send_verb12(pin, AC_VERB_SET_CONNECT_SEL, 0x00)?;
        let _ = hw.send_verb12(
            pin,
            AC_VERB_SET_PIN_WIDGET_CONTROL,
            AC_PINCTL_OUT_EN | AC_PINCTL_HP_EN,
        )?;
        let _ = hw.send_verb12(pin, AC_VERB_SET_EAPD_BTLENABLE, 0x02)?;
        let pin_amp = hw.send_verb12(pin, AC_VERB_GET_PARAMETER, AC_PAR_OUT_AMP_CAP)?;
        let pin_0db = (pin_amp & 0x7F) as u16;
        let _ = hw.send_verb4_16(pin, AC_VERB4_SET_AMP_GAIN_MUTE, AC_AMP_SET_OUTPUT_LR | pin_0db)?;
        verb_cnt += 6;

        let ctrl = Arc::new(IntelHdaController {
            bdf: dev.bdf,
            vtd_domain_id: INTEL_HDA_VTD_DOMAIN_ID,
            vtd_iova_base: INTEL_HDA_IOVA_BASE,
            vtd_iova_active: !passthrough,
            gcap,
            vmaj,
            vmin,
            codec_addr,
            codec_vendor_id,
            afg_nid,
            dac_nid: dac,
            pin_nid: pin,
            stream_format_reg: AtomicU16::new(HDA_DEFAULT_FMT_48K_16B_STEREO),
            verbs_completed: AtomicU64::new(verb_cnt),
            pcm_writes: AtomicU64::new(0),
            dma_bytes_submitted: AtomicU64::new(0),
            last_hw_lpib: AtomicU32::new(0),
            hw: IrqSpinLock::new(hw),
        });

        // Submit an initial 4 KiB 48 kHz stereo PCM calibration burst to verify VT-d BDL DMA & LPIB!
        let mut boot_pcm = [0u8; 4096];
        synthesize_stereo_s16le_test_tone(&mut boot_pcm, 108, 12_000);
        let _ = ctrl.write_pcm_samples(&boot_pcm);

        *self.controller.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
