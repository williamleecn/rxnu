//! Stage M53 (`v9.3.0`) — Production PCIe Intel ICH9 HD Audio (`ich9-intel-hda` `8086:293e`
//! + `hda-duplex`) Bootstrap under Intel VT-d IOMMU (`Domain 13`, `IOVA 0x3600_0000`),
//! `IOAudioFamily` (`AppleHDAController` -> `AppleHDAAudioEngine` / `IOAudioEngine`) IORegistry
//! attachment, and `/dev/dsp` Hardware PCM Bridge Hooks.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_intel_hda::{HdaIoAudioEngineService, IntelHdaController, IntelHdaDriver};
use rio_kit::{BusManager, IoRegistry, RegistryEntry};
use rxnu_bsd::vfs::audio_dsp::register_hw_audio_hooks;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_osserialize::{OsValue, PropMap};

static HAS_PROD_HDA_STATE: AtomicBool = AtomicBool::new(false);
static PROD_HDA_STATE: IrqRwLock<Option<Arc<IntelHdaController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_hda_state() -> Option<Arc<IntelHdaController>> {
    if !HAS_PROD_HDA_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_HDA_STATE.read().clone()
}

fn prod_hw_audio_write_hook(pcm: &[u8]) -> usize {
    let Some(ctrl) = get_prod_hda_state() else {
        return pcm.len();
    };
    ctrl.write_pcm_samples(pcm).unwrap_or(0)
}

fn prod_hw_audio_config_hook(rate_hz: u32, bits: u8, channels: u8) -> bool {
    let Some(ctrl) = get_prod_hda_state() else {
        return false;
    };
    ctrl.configure_pcm_format(rate_hz, bits, channels).is_ok()
}

fn prod_hw_audio_position_hook() -> (u64, u32) {
    let Some(ctrl) = get_prod_hda_state() else {
        return (0, 0);
    };
    let t = ctrl.telemetry();
    (t.dma_bytes_submitted, t.last_hw_lpib)
}

fn prod_hw_audio_summary_hook() -> String {
    let Some(ctrl) = get_prod_hda_state() else {
        return String::from("online=0 vtd_domain=0");
    };
    let t = ctrl.telemetry();
    format!(
        "online=1 vtd_domain={} iova_active={} codec_vid=0x{:08x} afg_nid={} dac_nid={} pin_nid={} rate_hz={} bits={} channels={} verbs={} pcm_writes={} dma_bytes={} lpib={}",
        t.vtd_domain_id,
        u8::from(t.vtd_iova_active),
        t.codec_vendor_id,
        t.afg_nid,
        t.dac_nid,
        t.pin_nid,
        t.sample_rate_hz,
        t.bits_per_sample,
        t.channels,
        t.verbs_completed,
        t.pcm_writes,
        t.dma_bytes_submitted,
        t.last_hw_lpib
    )
}

pub(crate) fn init_intel_hda_audio_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
) {
    let hda_drv = IntelHdaDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(hda_drv.clone()) > 0 {
        if let Some(ctrl) = hda_drv.controller() {
            let mut mm = PropMap::new();
            mm.insert("IOProviderClass", OsValue::sym("AppleHDAController"));
            if let Some(hda_entry) = registry.find_matching_services(&mm.into_os_value()).next() {
                let engine_svc = HdaIoAudioEngineService::new(Arc::clone(&ctrl));
                let engine_node = RegistryEntry::with_service(
                    "AppleHDAAudioEngine",
                    "com.apple.driver.AppleHDA",
                    engine_svc,
                );
                RegistryEntry::attach_child(&hda_entry, engine_node);
            }

            let t = ctrl.telemetry();
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] Intel HDA 8086:293e online: DID={} IOVA=0x{:x} codec=0x{:08x} AFG={} DAC={} PIN={} {}Hz/{}b/{}ch verbs={} dma_bytes={} lpib={} VT-d FSTS=0x{:x}",
                t.vtd_domain_id,
                t.vtd_iova_base,
                t.codec_vendor_id,
                t.afg_nid,
                t.dac_nid,
                t.pin_nid,
                t.sample_rate_hz,
                t.bits_per_sample,
                t.channels,
                t.verbs_completed,
                t.dma_bytes_submitted,
                t.last_hw_lpib,
                fsts
            );
            {
                let mut g = PROD_HDA_STATE.write();
                *g = Some(ctrl);
                HAS_PROD_HDA_STATE.store(true, Ordering::Release);
            }
        }
    }
    register_hw_audio_hooks(
        Some(prod_hw_audio_write_hook),
        Some(prod_hw_audio_config_hook),
        Some(prod_hw_audio_position_hook),
        Some(prod_hw_audio_summary_hook),
    );
}
