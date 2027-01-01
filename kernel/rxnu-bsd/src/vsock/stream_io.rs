#![forbid(unsafe_code)]

//! `AF_VSOCK` `connect`, `accept`, credit-window `send_stream` / `recv_stream`, `getsockname` /
//! `getpeername`, `shutdown` / `close_socket`, readiness poll, `/dev/vsock` `ioctl`, and `SeqLock` telemetry.

use alloc::string::String;
use alloc::vec::Vec;

use crate::proc::BsdProcess;

use super::*;

impl VsockSubsystem {
    fn prepare_client_bind(
        g: &mut VsockInner,
        vsock_id: u32,
        pref_cid: u32,
    ) -> BsdResult<(u16, u32, u32, SockAddrVm)> {
        let (vtype, ba, fc, bound) = {
            let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
            match ep.state {
                VsockState::Connected => return Err(Errno::Eisconn),
                VsockState::Connecting => return Err(Errno::Ealready),
                VsockState::Listening | VsockState::Closing => return Err(Errno::Einval),
                VsockState::Unbound | VsockState::Bound => {}
            }
            (ep.virtio_type, ep.buf_alloc, ep.fwd_cnt, ep.bound_addr)
        };
        let src = match bound {
            Some(b) => SockAddrVm::new(
                if b.svm_cid == VMADDR_CID_ANY { pref_cid } else { b.svm_cid },
                b.svm_port,
            ),
            None => SockAddrVm::new(pref_cid, g.alloc_ephemeral_port(pref_cid)?),
        };
        Ok((vtype, ba, fc, src))
    }

    pub fn connect(&self, vsock_id: u32, addr_bytes: &[u8]) -> BsdResult<()> {
        self.pump_hw_rx();
        let target = SockAddrVm::decode(addr_bytes)?;
        if target.svm_port == 0 || target.svm_port == VMADDR_PORT_ANY {
            return Err(Errno::Einval);
        }
        let local_cid = self.guest_cid();
        let is_local =
            matches!(target.svm_cid, VMADDR_CID_LOCAL | VMADDR_CID_ANY) || target.svm_cid == local_cid;

        if !is_local {
            let tx_fn = load_hw_tx_hook().ok_or(Errno::Ehostunreach)?;
            let req_pkt = self.with_tx_batch(false, |g, lcid, _| {
                let (vtype, ba, fc, src_addr) = Self::prepare_client_bind(g, vsock_id, lcid)?;
                let ep = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
                ep.bound_addr = Some(src_addr);
                ep.peer_addr = Some(target);
                ep.is_hw_transport = true;
                ep.conn_refused = false;
                ep.state = VsockState::Connecting;
                let hdr = VirtioVsockHdr::new_packet(
                    src_addr, target, vtype, VIRTIO_VSOCK_OP_REQUEST, 0, 0, ba, fc,
                );
                g.snap.hdr44_packets_tx += 1;
                Ok(serialize_hdr44_packet(&hdr, &[]))
            })?;
            if !tx_fn(&req_pkt) {
                return Err(Errno::Eio);
            }
            for _ in 0..80_000 {
                self.pump_hw_rx();
                let (st, refused) = {
                    let g = self.inner.read();
                    let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
                    (ep.state, ep.conn_refused)
                };
                if st == VsockState::Connected {
                    return Ok(());
                }
                if refused || st == VsockState::Closing {
                    return Err(Errno::Econnrefused);
                }
                core::hint::spin_loop();
            }
            return Err(Errno::Etimedout);
        }

        let child_id = self.alloc_id();
        self.with_tx_batch(false, |g, lcid, _| {
            let dst_cid = if target.svm_cid == VMADDR_CID_ANY { lcid } else { target.svm_cid };
            let dst_sa = SockAddrVm::new(dst_cid, target.svm_port);
            let (vtype, cli_ba, cli_fc, src_addr) = Self::prepare_client_bind(g, vsock_id, dst_cid)?;
            let req_hdr = VirtioVsockHdr::new_packet(
                src_addr, dst_sa, vtype, VIRTIO_VSOCK_OP_REQUEST, 0, 0, cli_ba, cli_fc,
            );
            let req_pkt = serialize_hdr44_packet(&req_hdr, &[]);
            g.snap.hdr44_packets_tx += 1;
            let decoded_req = VirtioVsockHdr::decode_44b(&req_pkt).ok_or(Errno::Einval)?;
            g.snap.hdr44_packets_rx += 1;

            let Some(lid) =
                g.find_listener(dst_cid, decoded_req.dst_port, decoded_req.type_, Some(vsock_id))
            else {
                let rst_pkt = serialize_hdr44_packet(&VirtioVsockHdr::rst(dst_sa, src_addr, vtype), &[]);
                g.snap.hdr44_packets_tx += 1;
                let _ = VirtioVsockHdr::decode_44b(&rst_pkt);
                g.snap.hdr44_packets_rx += 1;
                return Err(Errno::Econnrefused);
            };
            if g.sockets[&lid].accept_queue.len() >= g.sockets[&lid].backlog {
                return Err(Errno::Econnrefused);
            }
            let resp = g.spawn_accepted_child(
                child_id, lid, dst_sa, src_addr, &decoded_req, false, Some(vsock_id),
            );
            if let Some(cli) = g.sockets.get_mut(&vsock_id) {
                cli.bound_addr = Some(src_addr);
                cli.peer_addr = Some(dst_sa);
                cli.peer_local_id = Some(child_id);
                cli.state = VsockState::Connecting;
            }
            g.route_ctrl(false, Some(vsock_id), &resp, &mut Vec::new());
            Ok(())
        })
    }

    pub fn accept(&self, vsock_id: u32) -> BsdResult<(u32, [u8; SOCKADDR_VM_SIZE])> {
        self.pump_hw_rx();
        self.with_tx_batch(false, |g, local_cid, _| {
            let listener = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
            if listener.state != VsockState::Listening {
                return Err(Errno::Einval);
            }
            let child_id = listener.accept_queue.pop_front().ok_or(Errno::Eagain)?;
            let peer_sa = g
                .sockets
                .get(&child_id)
                .and_then(|c| c.peer_addr)
                .unwrap_or_else(|| SockAddrVm::new(local_cid, 0));
            g.snap.total_accepts += 1;
            Ok((child_id, peer_sa.encode_darwin()))
        })
    }

    pub fn send_stream(&self, vsock_id: u32, data: &[u8]) -> BsdResult<usize> {
        self.pump_hw_rx();
        self.with_tx_batch(true, |g, local_cid, hw_packets| {
            let (is_hw, peer_id, vtype, peer_ba, avail_credit, creq_opt) = {
                let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
                if !matches!(ep.state, VsockState::Connected | VsockState::Closing) {
                    return Err(Errno::Enotconn);
                }
                if ep.peer_closed
                    || (ep.local_shutdown & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0
                    || (ep.peer_shutdown & VIRTIO_VSOCK_SHUTDOWN_RCV) != 0
                {
                    return Err(Errno::Epipe);
                }
                if data.is_empty() && ep.virtio_type == VIRTIO_VSOCK_TYPE_STREAM {
                    return Ok(0);
                }
                let avail = peer_free_credit(ep.peer_buf_alloc, ep.peer_fwd_cnt, ep.tx_cnt) as usize;
                let creq = ep.build_hdr(local_cid, VIRTIO_VSOCK_OP_CREDIT_REQUEST, 0, 0);
                (ep.is_hw_transport, ep.peer_local_id, ep.virtio_type, ep.peer_buf_alloc as usize, avail, creq)
            };
            if avail_credit == 0 && !data.is_empty() {
                if let Some(creq) = creq_opt {
                    g.route_ctrl(is_hw, peer_id, &creq, hw_packets);
                }
                return Err(Errno::Eagain);
            }
            let max_chunk = if is_hw { VSOCK_HW_MAX_SLOT_PAYLOAD } else { VSOCK_MAX_PACKET_PAYLOAD };
            let (take_len, flags) = if vtype == VIRTIO_VSOCK_TYPE_SEQPACKET {
                if data.len() > peer_ba || data.len() > max_chunk {
                    return Err(Errno::E2big);
                }
                if data.len() > avail_credit {
                    return Err(Errno::Eagain);
                }
                (data.len(), VIRTIO_VSOCK_SEQ_EOM | VIRTIO_VSOCK_SEQ_EOR)
            } else {
                (data.len().min(avail_credit).min(max_chunk), 0u32)
            };
            let rw_hdr = {
                let ep = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
                ep.tx_cnt = ep.tx_cnt.wrapping_add(take_len as u32);
                ep.build_hdr(local_cid, VIRTIO_VSOCK_OP_RW, take_len as u32, flags).ok_or(Errno::Enotconn)?
            };
            let pkt = serialize_hdr44_packet(&rw_hdr, &data[..take_len]);
            g.snap.hdr44_packets_tx += 1;
            g.snap.payload_bytes_tx += take_len as u64;
            if is_hw { hw_packets.push(pkt) } else { g.deliver_packet(peer_id.ok_or(Errno::Epipe)?, &pkt)? }
            Ok(take_len)
        })
    }

    pub fn recv_stream(&self, vsock_id: u32, dst: &mut [u8]) -> BsdResult<usize> {
        self.pump_hw_rx();
        if dst.is_empty() {
            return Ok(0);
        }
        self.with_tx_batch(false, |g, local_cid, hw_pkts| {
            let (read_n, is_hw, peer_id, cu_opt) = {
                let ep = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
                if !matches!(ep.state, VsockState::Connected | VsockState::Closing) {
                    return Err(Errno::Enotconn);
                }
                if (ep.local_shutdown & VIRTIO_VSOCK_SHUTDOWN_RCV) != 0 {
                    return Ok(0);
                }
                let eof = ep.peer_closed || (ep.peer_shutdown & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0;
                let (rn, freed) = if ep.virtio_type == VIRTIO_VSOCK_TYPE_SEQPACKET {
                    let Some(pkt) = ep.rx_seq_packets.pop_front() else {
                        return if eof { Ok(0) } else { Err(Errno::Eagain) };
                    };
                    let n = dst.len().min(pkt.len());
                    dst[..n].copy_from_slice(&pkt[..n]);
                    (n, pkt.len())
                } else if !ep.rx_stream_buf.is_empty() {
                    let n = dst.len().min(ep.rx_stream_buf.len());
                    for slot in dst.iter_mut().take(n) {
                        *slot = ep.rx_stream_buf.pop_front().unwrap_or(0);
                    }
                    (n, n)
                } else {
                    return if eof { Ok(0) } else { Err(Errno::Eagain) };
                };
                ep.fwd_cnt = ep.fwd_cnt.wrapping_add(freed as u32);
                let cu = (freed > 0 && !ep.peer_closed)
                    .then(|| ep.build_hdr(local_cid, VIRTIO_VSOCK_OP_CREDIT_UPDATE, 0, 0))
                    .flatten();
                (rn, ep.is_hw_transport, ep.peer_local_id, cu)
            };
            if let Some(cu_hdr) = cu_opt {
                g.route_ctrl(is_hw, peer_id, &cu_hdr, hw_pkts);
            }
            Ok(read_n)
        })
    }

    pub fn getsockname(&self, vsock_id: u32) -> BsdResult<[u8; SOCKADDR_VM_SIZE]> {
        if self.active_sockets() == 0 {
            return Err(Errno::Enotsock);
        }
        let g = self.inner.read();
        let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
        Ok(ep.bound_addr.unwrap_or_else(|| SockAddrVm::new(VMADDR_CID_ANY, 0)).encode_darwin())
    }

    pub fn getpeername(&self, vsock_id: u32) -> BsdResult<[u8; SOCKADDR_VM_SIZE]> {
        if self.active_sockets() == 0 {
            return Err(Errno::Enotsock);
        }
        let g = self.inner.read();
        let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
        if !matches!(ep.state, VsockState::Connected | VsockState::Closing) {
            return Err(Errno::Enotconn);
        }
        Ok(ep.peer_addr.ok_or(Errno::Enotconn)?.encode_darwin())
    }

    pub fn shutdown(&self, vsock_id: u32, how: i32) -> BsdResult<()> {
        let flags = decode_shutdown_how(how)?;
        self.with_tx_batch(false, |g, local_cid, hw_pkts| {
            let (is_hw, peer_id, sh_opt) = {
                let ep = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
                if !matches!(ep.state, VsockState::Connected | VsockState::Closing) {
                    return Err(Errno::Enotconn);
                }
                ep.local_shutdown |= flags;
                if (ep.local_shutdown & VIRTIO_VSOCK_SHUTDOWN_MASK) == VIRTIO_VSOCK_SHUTDOWN_MASK {
                    ep.state = VsockState::Closing;
                }
                let hdr = (!ep.peer_closed)
                    .then(|| ep.build_hdr(local_cid, VIRTIO_VSOCK_OP_SHUTDOWN, 0, ep.local_shutdown))
                    .flatten();
                (ep.is_hw_transport, ep.peer_local_id, hdr)
            };
            if let Some(sh_hdr) = sh_opt {
                g.route_ctrl(is_hw, peer_id, &sh_hdr, hw_pkts);
            }
            Ok(())
        })
    }

    pub fn close_socket(&self, vsock_id: u32) -> BsdResult<()> {
        if self.active_sockets() == 0 {
            return Err(Errno::Ebadf);
        }
        self.with_tx_batch(false, |g, local_cid, hw_pkts| {
            let removed = g.sockets.remove(&vsock_id).ok_or(Errno::Ebadf)?;
            for &queued_child in &removed.accept_queue {
                if let Some(ch) = g.sockets.remove(&queued_child) {
                    if let Some(rst) = ch.build_hdr(local_cid, VIRTIO_VSOCK_OP_RST, 0, 0) {
                        g.route_ctrl(ch.is_hw_transport, ch.peer_local_id, &rst, hw_pkts);
                    }
                }
            }
            if matches!(
                removed.state,
                VsockState::Connected | VsockState::Closing | VsockState::Connecting
            ) && !removed.peer_closed
            {
                if let Some(rst) = removed.build_hdr(local_cid, VIRTIO_VSOCK_OP_RST, 0, 0) {
                    g.route_ctrl(removed.is_hw_transport, removed.peer_local_id, &rst, hw_pkts);
                }
            }
            Ok(())
        })
    }

    pub fn poll_readiness(&self, vsock_id: u32) -> (usize, bool) {
        self.pump_hw_rx();
        if self.active_sockets() == 0 {
            return (0, false);
        }
        let g = self.inner.read();
        let Some(ep) = g.sockets.get(&vsock_id) else { return (0, false) };
        match ep.state {
            VsockState::Listening => (ep.accept_queue.len(), false),
            VsockState::Connected | VsockState::Closing => {
                let rd = ep.readable_bytes();
                let eof = ep.peer_closed || (ep.peer_shutdown & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0;
                let can_wr = !ep.peer_closed
                    && (ep.local_shutdown & VIRTIO_VSOCK_SHUTDOWN_SEND) == 0
                    && (ep.peer_shutdown & VIRTIO_VSOCK_SHUTDOWN_RCV) == 0
                    && peer_free_credit(ep.peer_buf_alloc, ep.peer_fwd_cnt, ep.tx_cnt) > 0;
                (if rd > 0 { rd } else { usize::from(eof) }, can_wr)
            }
            _ => (0, false),
        }
    }

    /// `/dev/vsock` character device `ioctl` handler (`IOCTL_VM_SOCKETS_GET_LOCAL_CID = 0x7B9`).
    pub fn ioctl_dev_vsock(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            IOCTL_VM_SOCKETS_GET_LOCAL_CID | IOCTL_VM_SOCKETS_GET_LOCAL_CID_DARWIN => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let cid = self.guest_cid();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &cid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                self.with_tx_batch(false, |g, _, _| {
                    g.snap.dev_vsock_ioctls += 1;
                    Ok(0)
                })
            }
            _ => Err(Errno::Enotty),
        }
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> VsockTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl kern.virtio_vsock_summary` (`[1, 155]`).
    pub fn telemetry_summary(&self) -> String {
        self.pump_hw_rx();
        let snap = self.telemetry_seqlock.read();
        snap.format_sysctl_summary(
            snap.hw_pci || has_hw_vsock_pci(),
            self.guest_cid(),
            self.telemetry_seqlock.sequence(),
        )
    }
}
