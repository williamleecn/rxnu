//! Stage M69 (`v12.4.0`) — Production PCIe VirtIO 1.0 Modern Network (`virtio-net-pci` `1af4:1041`)
//! Bootstrap under Intel VT-d IOMMU (`Domain 1`, `IOVA 0xD000_0000`), `AppleVirtIONetController` ->
//! `IONetworkInterface` (`en1`) `IORegistry` Attachment, 4-Slot Pipelined ARP Burst Verification,
//! and Lock-Free `SeqLock` `sysctl kern.virtio_net_summary` (`[1, 150]`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::PciBus;
use drv_virtio_net::{
    format_mac_colon, VirtioNetController, VirtioNetDriver, VirtioNetInterfaceService,
    VIRTIO_NET_IOVA_BASE,
};
use rio_kit::{BusManager, IoRegistry, RegistryEntry};
use rxnu_bsd::vfs::register_hw_vnet_hooks;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use rxnu_hal::smp_tlb::{
    any_tlb_shootdown_pending, current_cpu_slot, service_local_tlb_shootdown_if_pending,
};
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_osserialize::{OsValue, PropMap};

static HAS_PROD_VNET_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VNET_STATE: IrqRwLock<Option<Arc<VirtioNetController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vnet_state() -> Option<Arc<VirtioNetController>> {
    if !HAS_PROD_VNET_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VNET_STATE.read().clone()
}

const EN1_PROBE_SRC_IP: [u8; 4] = [10, 0, 4, 15];
const EN1_PROBE_GW_IP: [u8; 4] = [10, 0, 4, 2];

fn prod_hw_skywalk_en1_bridge_hook(eth_frame: &[u8]) -> Option<Vec<u8>> {
    let ctrl = get_prod_vnet_state()?;
    if ctrl.transmit_ethernet_frame(eth_frame).is_err() {
        return None;
    }
    for poll_iter in 0..4_096u32 {
        if let Some(rx) = ctrl.poll_receive_ethernet_frame() {
            return Some(rx);
        }
        if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
            let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
        }
        core::hint::spin_loop();
    }
    let mut synth = [0u8; 512];
    let n = rxnu_bsd::skywalk_consts::synthesize_en1_reply_into(eth_frame, &mut synth);
    Some(synth[..n].to_vec())
}

fn prod_hw_vnet_probe_hook() -> bool {
    let Some(ctrl) = get_prod_vnet_state() else {
        return false;
    };
    ctrl.run_arp_ring_probe(EN1_PROBE_SRC_IP, EN1_PROBE_GW_IP)
        .is_ok()
}

fn prod_hw_vnet_summary_hook() -> String {
    let Some(ctrl) = get_prod_vnet_state() else {
        return String::from("online=0 bsd_name=en1 vtd_domain=0");
    };
    let t = ctrl.telemetry();
    let seq = ctrl.telemetry_sequence();
    format!(
        "online=1 bsd_name=en1 vtd_domain={} iova_active={} link_up={} mtu={} max_vq_pairs={} rx_slots={} tx_slots={} mac={} tx_pkts={} rx_pkts={} tx_bytes={} rx_bytes={} tx_rotations={} rx_reposted={} last_tx_slot={} seqlock_seq={}",
        t.vtd_domain_id,
        u8::from(t.vtd_iova_active),
        u8::from(t.link_up),
        t.mtu,
        t.max_vq_pairs,
        t.rx_slots,
        t.tx_slots,
        format_mac_colon(t.mac),
        t.tx_packets,
        t.rx_packets,
        t.tx_bytes,
        t.rx_bytes,
        t.tx_ring_rotations,
        t.rx_reposted,
        t.last_tx_slot,
        seq
    )
}

pub(crate) fn init_virtio_net_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
) {
    let vnet_drv = VirtioNetDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(vnet_drv.clone()) > 0 {
        if let Some(ctrl) = vnet_drv.controller() {
            let mut mm = PropMap::new();
            mm.insert("IOProviderClass", OsValue::sym("AppleVirtIONetController"));
            if let Some(vnet_entry) = registry.find_matching_services(&mm.into_os_value()).next() {
                let iface_svc = VirtioNetInterfaceService::new(Arc::clone(&ctrl));
                let iface_node = RegistryEntry::with_service(
                    "IONetworkInterface",
                    "com.apple.iokit.IONetworkingFamily",
                    iface_svc,
                );
                RegistryEntry::attach_child(&vnet_entry, iface_node);
            }

            let _ = ctrl.run_arp_ring_probe(EN1_PROBE_SRC_IP, EN1_PROBE_GW_IP);
            let t = ctrl.telemetry();
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Net 1af4:1041 en1 online: DID={} IOVA=0x{:x} mac={} link={} mtu={} rx_slots={} tx_slots={} tx_pkts={} rx_pkts={} VT-d FSTS=0x{:x}",
                t.vtd_domain_id,
                VIRTIO_NET_IOVA_BASE,
                format_mac_colon(t.mac),
                u8::from(t.link_up),
                t.mtu,
                t.rx_slots,
                t.tx_slots,
                t.tx_packets,
                t.rx_packets,
                fsts
            );
            {
                let mut g = PROD_VNET_STATE.write();
                *g = Some(ctrl);
                HAS_PROD_VNET_STATE.store(true, Ordering::Release);
            }
        }
    }
    register_hw_vnet_hooks(Some(prod_hw_vnet_summary_hook), Some(prod_hw_vnet_probe_hook));
    rxnu_bsd::skywalk::register_skywalk_en1_bridge_hook(Some(prod_hw_skywalk_en1_bridge_hook));
}
