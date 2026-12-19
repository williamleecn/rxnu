#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `bpf_filter.rs`.

use super::*;

impl BpfFilterSubsystem {
    /// Evaluates installed filter (default `65535`) and appends `20B` `BPF_WORDALIGN` header +
    /// captured slice padded to 4B boundary into the slot's Store/Hold double-buffer ring.
    pub fn inject_or_tap_packet_raw(&self, slot_id: usize, packet: &[u8]) -> BsdResult<usize> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        if packet.len() > BPF_MAX_PACKET_LEN {
            return Err(Errno::Emsgsize);
        }
        let mut slots = self.slots.write();
        let slot = &mut slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }

        self.packets_seen.fetch_add(1, Ordering::Relaxed);
        slot.bs_recv = slot.bs_recv.saturating_add(1);
        let snaplen = if slot.has_filter {
            Self::eval_bpf_program_raw(&slot.filter, packet)
        } else {
            BPF_DEFAULT_ACCEPT_ALL_SNAPLEN
        };
        let _ = (slot.immediate, slot.fildrop, slot.promisc);

        if snaplen == 0 {
            slot.bs_drop = slot.bs_drop.saturating_add(1);
            self.packets_filtered_out.fetch_add(1, Ordering::Relaxed);
            return Ok(packet.len());
        }

        let cap_len = packet.len().min(snaplen as usize);
        let unaligned_len = BPF_HDR_WIRE_LEN + cap_len;
        let aligned_len = bpf_wordalign(unaligned_len);
        let buflen = slot.buflen as usize;

        if slot.store_buf.len().saturating_add(aligned_len) > buflen {
            if slot.hold_buf.is_empty() && !slot.store_buf.is_empty() && aligned_len <= buflen {
                core::mem::swap(&mut slot.store_buf, &mut slot.hold_buf);
            }
            if slot.store_buf.len().saturating_add(aligned_len) > buflen {
                slot.bs_drop = slot.bs_drop.saturating_add(1);
                self.packets_buf_dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(packet.len());
            }
        }

        slot.record_seq = slot.record_seq.wrapping_add(1);
        let hdr = BpfHdrWire::new(1, slot.record_seq, cap_len as u32, packet.len() as u32);
        slot.store_buf.extend_from_slice(&hdr.encode());
        slot.store_buf.extend_from_slice(&packet[..cap_len]);
        let pad_bytes = aligned_len - unaligned_len;
        if pad_bytes > 0 {
            slot.store_buf.extend_from_slice(&[0u8; 4][..pad_bytes]);
        }

        self.packets_matched.fetch_add(1, Ordering::Relaxed);
        self.captured_bytes.fetch_add(cap_len as u64, Ordering::Relaxed);
        Ok(packet.len())
    }

    /// Rotates Store -> Hold buffer and drains captured BPF records into `dst` (`Eagain` if empty).
    pub fn read_captured_bytes(&self, slot_id: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let mut slots = self.slots.write();
        let slot = &mut slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        if dst.is_empty() {
            return Ok(0);
        }
        if slot.hold_buf.is_empty() {
            if slot.store_buf.is_empty() {
                return Err(Errno::Eagain);
            }
            core::mem::swap(&mut slot.store_buf, &mut slot.hold_buf);
        }
        let take = dst.len().min(slot.hold_buf.len());
        dst[..take].copy_from_slice(&slot.hold_buf[..take]);
        if take == slot.hold_buf.len() {
            slot.hold_buf.clear();
        } else {
            slot.hold_buf.drain(..take);
        }
        Ok(take)
    }

    pub fn slot_stats_raw(&self, slot_id: usize) -> BsdResult<BpfStatWire> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let slots = self.slots.read();
        let slot = &slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        Ok(BpfStatWire::new(slot.bs_recv, slot.bs_drop))
    }

    pub fn poll_readiness(&self, slot_id: usize) -> (usize, bool) {
        if slot_id >= MAX_BPF_SLOTS {
            return (0, false);
        }
        let slots = self.slots.read();
        let slot = &slots[slot_id];
        if !slot.is_open {
            return (0, false);
        }
        (slot.hold_buf.len().saturating_add(slot.store_buf.len()), true)
    }
}
