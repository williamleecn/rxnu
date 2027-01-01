#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — VsockSubsystem implementation.

use super::*;

pub struct VsockSubsystem {
    configured_guest_cid: AtomicU32,
    next_vsock_id: AtomicU32,
    active_sockets: AtomicUsize,
    pending_tx_packets: AtomicUsize,
    pub(crate) telemetry_seqlock: SeqLock<VsockTelemetrySnapshot>,
    pub(crate) inner: IrqRwLock<VsockInner>,
}

pub(crate) struct VsockWriteGuard<'a> {
    subsys: &'a VsockSubsystem,
    guard: IrqRwWriteGuard<'a, VsockInner>,
}

impl core::ops::Deref for VsockWriteGuard<'_> {
    type Target = VsockInner;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for VsockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for VsockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.subsys
            .active_sockets
            .store(self.guard.sockets.len(), Ordering::Release);
    }
}

struct PendingTxGuard<'a> {
    counter: &'a AtomicUsize,
    count: usize,
}

impl Drop for PendingTxGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.count > 0 {
            self.counter.fetch_sub(self.count, Ordering::Release);
        }
    }
}

impl Default for VsockSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VsockSubsystem {
    pub fn new() -> Self {
        Self {
            configured_guest_cid: AtomicU32::new(VIRTIO_VSOCK_DEFAULT_GUEST_CID),
            next_vsock_id: AtomicU32::new(1),
            active_sockets: AtomicUsize::new(0),
            pending_tx_packets: AtomicUsize::new(0),
            telemetry_seqlock: SeqLock::new(VsockTelemetrySnapshot::initial()),
            inner: IrqRwLock::new(VsockInner {
                sockets: BTreeMap::new(),
                next_ephemeral_port: VSOCK_EPHEMERAL_PORT_BASE,
                snap: VsockTelemetrySnapshot::initial(),
            }),
        }
    }

    #[inline]
    pub(crate) fn inner_write(&self) -> VsockWriteGuard<'_> {
        VsockWriteGuard {
            subsys: self,
            guard: self.inner.write(),
        }
    }

    #[inline]
    pub fn active_sockets(&self) -> usize {
        self.active_sockets.load(Ordering::Acquire)
    }

    #[inline]
    pub fn pending_tx_packets(&self) -> usize {
        self.pending_tx_packets.load(Ordering::Acquire)
    }

    /// Returns active guest CID (preferring PCIe `VirtioVsockController` config when bound, default `3`).
    pub fn guest_cid(&self) -> u32 {
        if let Some(cid_fn) = load_hw_cid_hook() {
            let hw_cid = cid_fn() as u32;
            if hw_cid > VMADDR_CID_HOST && hw_cid != VMADDR_CID_ANY {
                return hw_cid;
            }
        }
        self.configured_guest_cid.load(Ordering::Acquire)
    }

    pub fn set_guest_cid(&self, cid: u32) {
        if cid > VMADDR_CID_HOST && cid != VMADDR_CID_ANY {
            self.configured_guest_cid.store(cid, Ordering::Release);
            let snap = self.inner_write().refresh_snapshot_meta(cid, has_hw_vsock_pci());
            self.telemetry_seqlock.write(snap);
        }
    }

    #[inline]
    pub(crate) fn alloc_id(&self) -> u32 {
        self.next_vsock_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn with_tx_batch<T>(
        &self,
        strict_hw: bool,
        f: impl FnOnce(&mut VsockInner, u32, &mut Vec<Vec<u8>>) -> BsdResult<T>,
    ) -> BsdResult<T> {
        let local_cid = self.guest_cid();
        let hw_tx_opt = load_hw_tx_hook();
        let mut hw_pkts = Vec::new();
        let res = {
            let mut g = self.inner_write();
            let r = f(&mut g, local_cid, &mut hw_pkts);
            let snap = g.refresh_snapshot_meta(local_cid, hw_tx_opt.is_some());
            self.telemetry_seqlock.write(snap);
            r
        };
        let tx_count = hw_pkts.len();
        if tx_count > 0 {
            self.pending_tx_packets.fetch_add(tx_count, Ordering::Release);
        }
        let _pending_guard = PendingTxGuard {
            counter: &self.pending_tx_packets,
            count: tx_count,
        };
        let tx_res = flush_hw_tx(hw_tx_opt, &hw_pkts, strict_hw);
        let out = res?;
        tx_res?;
        Ok(out)
    }

    pub fn alloc_socket(&self, sock_type: i32) -> BsdResult<u32> {
        let base_type = sock_type & 0xFF;
        let virtio_type = match base_type {
            SOCK_STREAM_VSOCK => VIRTIO_VSOCK_TYPE_STREAM,
            SOCK_SEQPACKET_VSOCK => VIRTIO_VSOCK_TYPE_SEQPACKET,
            _ => return Err(Errno::Enotsup),
        };
        let id = self.alloc_id();
        self.inner_write()
            .sockets
            .insert(id, VsockEndpoint::new(base_type, virtio_type));
        Ok(id)
    }

    pub fn socket_type(&self, vsock_id: u32) -> BsdResult<i32> {
        if self.active_sockets.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enotsock);
        }
        self.inner
            .read()
            .sockets
            .get(&vsock_id)
            .map(|ep| ep.sock_type)
            .ok_or(Errno::Enotsock)
    }

    pub fn set_owner_pid(&self, vsock_id: u32, pid: u32) {
        if self.active_sockets.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(ep) = self.inner_write().sockets.get_mut(&vsock_id) {
            ep.owner_pid = pid;
        }
    }

    pub fn socket_owner_pid(&self, vsock_id: u32) -> Option<u32> {
        if self.active_sockets.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.inner
            .read()
            .sockets
            .get(&vsock_id)
            .map(|ep| ep.owner_pid)
    }

    pub fn connected_peer_pid(&self, vsock_id: u32) -> BsdResult<u32> {
        if self.active_sockets.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enotsock);
        }
        let g = self.inner.read();
        let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
        if ep.state != VsockState::Connected {
            return Err(Errno::Enotconn);
        }
        let (Some(la), Some(pa)) = (ep.bound_addr, ep.peer_addr) else {
            return Ok(0);
        };
        let peer_pid = g
            .sockets
            .iter()
            .find(|(&oid, other)| {
                oid != vsock_id && other.bound_addr == Some(pa) && other.peer_addr == Some(la)
            })
            .map(|(_, other)| other.owner_pid)
            .unwrap_or(0);
        Ok(peer_pid)
    }

    pub fn bind(&self, vsock_id: u32, addr_bytes: &[u8]) -> BsdResult<()> {
        let mut sa = SockAddrVm::decode(addr_bytes)?;
        let local_cid = self.guest_cid();
        if !matches!(sa.svm_cid, VMADDR_CID_ANY | VMADDR_CID_LOCAL) && sa.svm_cid != local_cid {
            return Err(Errno::Einval);
        }
        let mut g = self.inner_write();
        let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
        if ep.bound_addr.is_some() || ep.state != VsockState::Unbound {
            return Err(Errno::Einval);
        }
        sa.svm_port = if sa.svm_port == 0 || sa.svm_port == VMADDR_PORT_ANY {
            g.alloc_ephemeral_port(sa.svm_cid)?
        } else if g.is_port_bound_conflict(sa.svm_cid, sa.svm_port, Some(vsock_id)) {
            return Err(Errno::Eaddrinuse);
        } else {
            sa.svm_port
        };
        let ep = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
        ep.bound_addr = Some(sa);
        ep.state = VsockState::Bound;
        Ok(())
    }

    pub fn listen(&self, vsock_id: u32, backlog: i32) -> BsdResult<()> {
        let mut g = self.inner_write();
        let ep = g.sockets.get_mut(&vsock_id).ok_or(Errno::Enotsock)?;
        if !matches!(ep.state, VsockState::Bound | VsockState::Listening) || ep.bound_addr.is_none()
        {
            return Err(Errno::Einval);
        }
        ep.backlog = (backlog.max(1) as usize).min(VSOCK_MAX_BACKLOG);
        ep.state = VsockState::Listening;
        Ok(())
    }

    /// Drains any inbound 44-byte `VirtioVsockHdr` frames from PCIe `VirtioVsockController`.
    pub fn pump_hw_rx(&self) -> usize {
        let Some(rx_fn) = load_hw_rx_hook() else { return 0 };
        let mut drained = 0usize;
        while let Some(raw_pkt) = rx_fn() {
            if self.inject_hw_rx_packet(&raw_pkt).is_ok() {
                drained += 1;
            }
        }
        drained
    }

    /// Processes a raw `[44B VirtioVsockHdr | payload]` packet from external PCIe VirtIO-Vsock hardware.
    pub fn inject_hw_rx_packet(&self, raw_packet: &[u8]) -> BsdResult<()> {
        let hdr = VirtioVsockHdr::decode_44b(raw_packet).ok_or(Errno::Einval)?;
        let next_child = if hdr.op == VIRTIO_VSOCK_OP_REQUEST { self.alloc_id() } else { 0 };
        self.with_tx_batch(false, |g, local_cid, hw_out| {
            let src_sa = SockAddrVm::new(hdr.src_cid as u32, hdr.src_port);
            let local_sa = SockAddrVm::new(local_cid, hdr.dst_port);
            if hdr.op == VIRTIO_VSOCK_OP_REQUEST {
                g.snap.hdr44_packets_rx += 1;
                if let Some(lid) = g
                    .find_listener(hdr.dst_cid as u32, hdr.dst_port, hdr.type_, None)
                    .or_else(|| g.find_listener(local_cid, hdr.dst_port, hdr.type_, None))
                {
                    if g.sockets[&lid].accept_queue.len() < g.sockets[&lid].backlog {
                        let resp =
                            g.spawn_accepted_child(next_child, lid, local_sa, src_sa, &hdr, true, None);
                        g.route_ctrl(true, None, &resp, hw_out);
                    }
                }
                if hw_out.is_empty() {
                    g.route_ctrl(true, None, &VirtioVsockHdr::rst(local_sa, src_sa, hdr.type_), hw_out);
                }
            } else if let Some(tid) = g.sockets.iter().find_map(|(&id, ep)| {
                (ep.is_hw_transport
                    && ep.bound_addr.is_some_and(|b| b.svm_port == hdr.dst_port)
                    && ep.peer_addr == Some(src_sa))
                .then_some(id)
            }) {
                g.deliver_packet(tid, raw_packet)?;
                if hdr.op == VIRTIO_VSOCK_OP_CREDIT_REQUEST {
                    if let Some(cu) = g
                        .sockets
                        .get(&tid)
                        .and_then(|ep| ep.build_hdr(local_cid, VIRTIO_VSOCK_OP_CREDIT_UPDATE, 0, 0))
                    {
                        g.route_ctrl(true, None, &cu, hw_out);
                    }
                }
            }
            Ok(())
        })
    }
}
