#![forbid(unsafe_code)]

//! Stage M74 (`v13.4.0`) — 100% `#![forbid(unsafe_code)]` Darwin `AF_VSOCK` (`domain = 40`)
//! Stream (`SOCK_STREAM = 1`) & Seqpacket (`SOCK_SEQPACKET = 5`) Credit-Window Socket Transport,
//! `/dev/vsock` Character Device (`IOCTL_VM_SOCKETS_GET_LOCAL_CID = 0x7B9`), Dual PCIe
//! `VirtioVsockController` Hardware Hook (`VMADDR_CID_HOST = 2`) + In-Kernel 44-Byte `VirtioVsockHdr`
//! Loopback (`VMADDR_CID_LOCAL = 1` & `guest_cid = 3`), and `SeqLock` Telemetry (`sysctl [1, 155]`).

mod stream_io;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::vsock_consts::*;

pub type HwVsockTxPacketFn = fn(&[u8]) -> bool;
pub type HwVsockRxPacketFn = fn() -> Option<Vec<u8>>;
pub type HwVsockGuestCidFn = fn() -> u64;

static GLOBAL_HW_VSOCK_TX_HOOK: IrqSpinLock<Option<HwVsockTxPacketFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VSOCK_RX_HOOK: IrqSpinLock<Option<HwVsockRxPacketFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VSOCK_CID_HOOK: IrqSpinLock<Option<HwVsockGuestCidFn>> = IrqSpinLock::new(None);

/// Registers live PCIe `1af4:1053` / `1af4:1012` `VirtioVsockController` TX, RX, and `guest_cid` hooks.
pub fn register_hw_vsock_hooks(
    tx_fn: Option<HwVsockTxPacketFn>,
    rx_fn: Option<HwVsockRxPacketFn>,
    cid_fn: Option<HwVsockGuestCidFn>,
) {
    *GLOBAL_HW_VSOCK_TX_HOOK.lock() = tx_fn;
    *GLOBAL_HW_VSOCK_RX_HOOK.lock() = rx_fn;
    *GLOBAL_HW_VSOCK_CID_HOOK.lock() = cid_fn;
}

#[inline]
pub fn has_hw_vsock_pci() -> bool {
    GLOBAL_HW_VSOCK_TX_HOOK.lock().is_some()
}

fn flush_hw_tx(tx_opt: Option<HwVsockTxPacketFn>, pkts: &[Vec<u8>], strict: bool) -> BsdResult<()> {
    if pkts.is_empty() {
        return Ok(());
    }
    let Some(tx_fn) = tx_opt else {
        return if strict { Err(Errno::Eio) } else { Ok(()) };
    };
    for p in pkts {
        if !tx_fn(p) && strict {
            return Err(Errno::Eio);
        }
    }
    Ok(())
}

#[derive(Default)]
struct VsockEndpoint {
    sock_type: i32,
    virtio_type: u16,
    owner_pid: u32,
    state: VsockState,
    bound_addr: Option<SockAddrVm>,
    peer_addr: Option<SockAddrVm>,
    peer_local_id: Option<u32>,
    is_hw_transport: bool,
    backlog: usize,
    accept_queue: VecDeque<u32>,
    rx_stream_buf: VecDeque<u8>,
    rx_seq_packets: VecDeque<Vec<u8>>,
    seq_reassembly: Vec<u8>,
    buf_alloc: u32,
    fwd_cnt: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    local_shutdown: u32,
    peer_shutdown: u32,
    peer_closed: bool,
    conn_refused: bool,
}

impl VsockEndpoint {
    fn new(sock_type: i32, virtio_type: u16) -> Self {
        Self {
            sock_type,
            virtio_type,
            buf_alloc: VSOCK_DEFAULT_BUF_ALLOC,
            peer_buf_alloc: VSOCK_DEFAULT_BUF_ALLOC,
            ..Self::default()
        }
    }

    fn readable_bytes(&self) -> usize {
        if self.virtio_type == VIRTIO_VSOCK_TYPE_SEQPACKET {
            self.rx_seq_packets.front().map_or(0, Vec::len)
        } else {
            self.rx_stream_buf.len()
        }
    }

    fn build_hdr(&self, local_cid: u32, op: u16, len: u32, flags: u32) -> Option<VirtioVsockHdr> {
        let src = self.bound_addr.unwrap_or(SockAddrVm::new(local_cid, 0));
        Some(VirtioVsockHdr::new_packet(
            src, self.peer_addr?, self.virtio_type, op, len, flags, self.buf_alloc, self.fwd_cnt,
        ))
    }
}

struct VsockInner {
    sockets: BTreeMap<u32, VsockEndpoint>,
    next_ephemeral_port: u32,
    snap: VsockTelemetrySnapshot,
}

impl VsockInner {
    fn alloc_ephemeral_port(&mut self, cid: u32) -> BsdResult<u32> {
        for _ in 0..=(VSOCK_EPHEMERAL_PORT_MAX - VSOCK_EPHEMERAL_PORT_BASE) {
            let cand = self.next_ephemeral_port;
            self.next_ephemeral_port =
                if cand >= VSOCK_EPHEMERAL_PORT_MAX { VSOCK_EPHEMERAL_PORT_BASE } else { cand + 1 };
            if !self.is_port_bound_conflict(cid, cand, None) {
                return Ok(cand);
            }
        }
        Err(Errno::Eaddrinuse)
    }

    fn is_port_bound_conflict(&self, cid: u32, port: u32, ignore_id: Option<u32>) -> bool {
        self.sockets.iter().any(|(&id, ep)| {
            Some(id) != ignore_id
                && (ep.peer_addr.is_none() || ep.state == VsockState::Listening)
                && ep.bound_addr.is_some_and(|b| {
                    b.svm_port == port
                        && (b.svm_cid == VMADDR_CID_ANY || cid == VMADDR_CID_ANY || b.svm_cid == cid)
                })
        })
    }

    fn find_listener(&self, dst_cid: u32, dst_port: u32, vtype: u16, skip: Option<u32>) -> Option<u32> {
        self.sockets.iter().find_map(|(&id, ep)| {
            (Some(id) != skip
                && ep.state == VsockState::Listening
                && ep.virtio_type == vtype
                && ep.bound_addr.is_some_and(|b| {
                    b.svm_port == dst_port && (b.svm_cid == VMADDR_CID_ANY || b.svm_cid == dst_cid)
                }))
            .then_some(id)
        })
    }

    fn deliver_packet(&mut self, target_id: u32, raw_packet: &[u8]) -> BsdResult<()> {
        let hdr = VirtioVsockHdr::decode_44b(raw_packet).ok_or(Errno::Einval)?;
        let payload = &raw_packet[VIRTIO_VSOCK_HDR_LEN..];
        let payload_len = (hdr.len as usize).min(payload.len());
        self.snap.hdr44_packets_rx += 1;

        let ep = self.sockets.get_mut(&target_id).ok_or(Errno::Econnreset)?;
        ep.peer_buf_alloc = hdr.buf_alloc;
        ep.peer_fwd_cnt = hdr.fwd_cnt;

        match hdr.op {
            VIRTIO_VSOCK_OP_RESPONSE if ep.state == VsockState::Connecting => {
                ep.state = VsockState::Connected;
            }
            VIRTIO_VSOCK_OP_RW => {
                self.snap.payload_bytes_rx += payload_len as u64;
                if ep.virtio_type == VIRTIO_VSOCK_TYPE_SEQPACKET {
                    ep.seq_reassembly.extend_from_slice(&payload[..payload_len]);
                    if (hdr.flags & (VIRTIO_VSOCK_SEQ_EOM | VIRTIO_VSOCK_SEQ_EOR)) != 0 {
                        let msg = core::mem::take(&mut ep.seq_reassembly);
                        ep.rx_seq_packets.push_back(msg);
                    }
                } else {
                    ep.rx_stream_buf.extend(&payload[..payload_len]);
                }
            }
            VIRTIO_VSOCK_OP_CREDIT_UPDATE => self.snap.credit_updates += 1,
            VIRTIO_VSOCK_OP_SHUTDOWN => {
                ep.peer_shutdown |= hdr.flags & VIRTIO_VSOCK_SHUTDOWN_MASK;
                if (ep.peer_shutdown & VIRTIO_VSOCK_SHUTDOWN_MASK) == VIRTIO_VSOCK_SHUTDOWN_MASK {
                    ep.state = VsockState::Closing;
                }
            }
            VIRTIO_VSOCK_OP_RST => {
                if ep.state == VsockState::Connecting {
                    ep.conn_refused = true;
                }
                ep.peer_closed = true;
                ep.peer_local_id = None;
                ep.state = VsockState::Closing;
            }
            _ => {}
        }
        Ok(())
    }

    fn route_ctrl(
        &mut self,
        is_hw: bool,
        peer_local_id: Option<u32>,
        hdr: &VirtioVsockHdr,
        hw_out: &mut Vec<Vec<u8>>,
    ) {
        let pkt = serialize_hdr44_packet(hdr, &[]);
        self.snap.hdr44_packets_tx += 1;
        if is_hw {
            if hdr.op == VIRTIO_VSOCK_OP_CREDIT_UPDATE {
                self.snap.credit_updates += 1;
            }
            hw_out.push(pkt);
        } else if let Some(pid) = peer_local_id {
            let _ = self.deliver_packet(pid, &pkt);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_accepted_child(
        &mut self,
        child_id: u32,
        lid: u32,
        local_sa: SockAddrVm,
        peer_sa: SockAddrVm,
        req: &VirtioVsockHdr,
        is_hw: bool,
        peer_local_id: Option<u32>,
    ) -> VirtioVsockHdr {
        let mut child = VsockEndpoint::new(self.sockets[&lid].sock_type, req.type_);
        child.state = VsockState::Connected;
        child.is_hw_transport = is_hw;
        child.bound_addr = Some(local_sa);
        child.peer_addr = Some(peer_sa);
        child.peer_local_id = peer_local_id;
        child.peer_buf_alloc = req.buf_alloc;
        child.peer_fwd_cnt = req.fwd_cnt;
        let resp = child.build_hdr(local_sa.svm_cid, VIRTIO_VSOCK_OP_RESPONSE, 0, 0).unwrap();
        self.sockets.insert(child_id, child);
        self.sockets.get_mut(&lid).unwrap().accept_queue.push_back(child_id);
        resp
    }

    fn refresh_snapshot_meta(&mut self, guest_cid: u32, hw_pci: bool) -> VsockTelemetrySnapshot {
        let (mut hw_conns, mut local_ep) = (0u64, 0u64);
        for ep in self.sockets.values() {
            if matches!(ep.state, VsockState::Connected | VsockState::Closing) && !ep.peer_closed {
                if ep.is_hw_transport { hw_conns += 1 } else { local_ep += 1 }
            }
        }
        self.snap.hw_pci = hw_pci;
        self.snap.guest_cid = guest_cid;
        self.snap.active_conns = hw_conns + (local_ep + 1) / 2;
        self.snap
    }
}

pub struct VsockSubsystem {
    configured_guest_cid: AtomicU32,
    next_vsock_id: AtomicU32,
    telemetry_seqlock: SeqLock<VsockTelemetrySnapshot>,
    inner: IrqSpinLock<VsockInner>,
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
            telemetry_seqlock: SeqLock::new(VsockTelemetrySnapshot::initial()),
            inner: IrqSpinLock::new(VsockInner {
                sockets: BTreeMap::new(),
                next_ephemeral_port: VSOCK_EPHEMERAL_PORT_BASE,
                snap: VsockTelemetrySnapshot::initial(),
            }),
        }
    }

    /// Returns active guest CID (preferring PCIe `VirtioVsockController` config when bound, default `3`).
    pub fn guest_cid(&self) -> u32 {
        if let Some(cid_fn) = *GLOBAL_HW_VSOCK_CID_HOOK.lock() {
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
            let snap = self.inner.lock().refresh_snapshot_meta(cid, has_hw_vsock_pci());
            self.telemetry_seqlock.write(snap);
        }
    }

    #[inline]
    fn alloc_id(&self) -> u32 {
        self.next_vsock_id.fetch_add(1, Ordering::Relaxed)
    }

    fn with_tx_batch<T>(
        &self,
        strict_hw: bool,
        f: impl FnOnce(&mut VsockInner, u32, &mut Vec<Vec<u8>>) -> BsdResult<T>,
    ) -> BsdResult<T> {
        let local_cid = self.guest_cid();
        let hw_tx_opt = *GLOBAL_HW_VSOCK_TX_HOOK.lock();
        let mut hw_pkts = Vec::new();
        let res = {
            let mut g = self.inner.lock();
            let r = f(&mut g, local_cid, &mut hw_pkts);
            let snap = g.refresh_snapshot_meta(local_cid, hw_tx_opt.is_some());
            self.telemetry_seqlock.write(snap);
            r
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
        self.inner.lock().sockets.insert(id, VsockEndpoint::new(base_type, virtio_type));
        Ok(id)
    }

    pub fn socket_type(&self, vsock_id: u32) -> BsdResult<i32> {
        self.inner.lock().sockets.get(&vsock_id).map(|ep| ep.sock_type).ok_or(Errno::Enotsock)
    }

    pub fn set_owner_pid(&self, vsock_id: u32, pid: u32) {
        if let Some(ep) = self.inner.lock().sockets.get_mut(&vsock_id) {
            ep.owner_pid = pid;
        }
    }

    pub fn socket_owner_pid(&self, vsock_id: u32) -> Option<u32> {
        self.inner.lock().sockets.get(&vsock_id).map(|ep| ep.owner_pid)
    }

    pub fn bind(&self, vsock_id: u32, addr_bytes: &[u8]) -> BsdResult<()> {
        let mut sa = SockAddrVm::decode(addr_bytes)?;
        let local_cid = self.guest_cid();
        if !matches!(sa.svm_cid, VMADDR_CID_ANY | VMADDR_CID_LOCAL) && sa.svm_cid != local_cid {
            return Err(Errno::Einval);
        }
        let mut g = self.inner.lock();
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
        let mut g = self.inner.lock();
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
        let Some(rx_fn) = *GLOBAL_HW_VSOCK_RX_HOOK.lock() else { return 0 };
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
