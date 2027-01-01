#![forbid(unsafe_code)]

use super::*;

impl VirtioVsockController {
    fn poll_event_queue_locked(&self, st: &mut VirtioVsockHwState) -> Option<u32> {
        fence(Ordering::SeqCst);
        let used_idx = st.event_ring_io.read_u16(VRING_USED_IDX_OFF).ok()?;
        if used_idx == st.event_last_used_idx {
            return None;
        }
        let used_slot = (st.event_last_used_idx % QUEUE_SIZE) as usize;
        let desc_id = st
            .event_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8)
            .ok()? as usize;
        let total_written = st
            .event_ring_io
            .read_u32(VRING_USED_RING_OFF + used_slot * 8 + 4)
            .ok()? as usize;
        st.event_last_used_idx = st.event_last_used_idx.wrapping_add(1);

        let ev_slot = desc_id % EVENT_SLOTS;
        let ev_off = ev_slot * EVENT_SLOT_STRIDE;
        let mut parsed_event = None;
        if total_written >= VIRTIO_VSOCK_EVENT_LEN {
            let event_id = st.event_page.io.read_u32(ev_off).unwrap_or(u32::MAX);
            if event_id == VIRTIO_VSOCK_EVENT_TRANSPORT_RESET {
                st.snap.transport_resets += 1;
                let refreshed_cid = st
                    .dev_bar_mmio
                    .try_access()
                    .map(|dmmio| read_device_guest_cid(&dmmio, st.dev_cfg_off, st.dev_cfg_len));
                if let Some(cid) = refreshed_cid {
                    st.snap.guest_cid = cid;
                }
            }
            parsed_event = Some(event_id);
        }

        let repost_slot = (st.event_avail_idx % QUEUE_SIZE) as usize;
        let _ = st
            .event_ring_io
            .write_u16(VRING_AVAIL_RING_OFF + repost_slot * 2, ev_slot as u16);
        fence(Ordering::SeqCst);
        st.event_avail_idx = st.event_avail_idx.wrapping_add(1);
        let new_avail = st.event_avail_idx;
        let _ = st.event_ring_io.write_u16(VRING_AVAIL_IDX_OFF, new_avail);
        self.telemetry_seqlock.write(st.snap);

        let notify_off = st.notify_base_off + (st.event_notify_off as usize) * st.notify_mult;
        if let Some(mmio) = st.notify_bar_mmio.try_access() {
            let _ = mmio.write_u16(notify_off, VSOCK_VQ_EVENT);
        }
        parsed_event
    }

    pub fn try_poll_event_queue(&self) -> Option<u32> {
        let mut st = self.state.try_write()?;
        self.poll_event_queue_locked(&mut st)
    }

    pub fn poll_event_queue(&self) -> Option<u32> {
        let mut st = self.state.write();
        self.poll_event_queue_locked(&mut st)
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry();
        format!(
            "online=1 vtd_domain={} iova_active={} guest_cid={} rx_slots={} tx_slots={} tx_pkts={} rx_pkts={} tx_bytes={} rx_bytes={} resets={} seqlock_seq={}",
            t.vtd_domain_id,
            u8::from(t.vtd_iova_active),
            t.guest_cid,
            t.rx_slots,
            t.tx_slots,
            t.tx_packets,
            t.rx_packets,
            t.tx_payload_bytes,
            t.rx_payload_bytes,
            t.transport_resets,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for VirtioVsockController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOVsock"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry();
        out.insert(
            "CFBundleIdentifier",
            OsValue::string("org.rxnu.driver.VirtioVsock"),
        );
        out.insert("GuestCID", OsValue::u64(t.guest_cid));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(t.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_VSOCK_IOVA_BASE));
        out.insert("SeqpacketOffered", OsValue::Bool(t.seqpacket_offered));
        out.insert("RxRingSlots", OsValue::u64(t.rx_slots as u64));
        out.insert("TxRingSlots", OsValue::u64(t.tx_slots as u64));
        out.insert("EventRingSlots", OsValue::u64(t.event_slots as u64));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("RxPackets", OsValue::u64(t.rx_packets));
        out.insert("TxPayloadBytes", OsValue::u64(t.tx_payload_bytes));
        out.insert("RxPayloadBytes", OsValue::u64(t.rx_payload_bytes));
        out.insert("TransportResets", OsValue::u64(t.transport_resets));
    }
}
