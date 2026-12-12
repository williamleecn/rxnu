#![forbid(unsafe_code)]

//! Stage M74 (`v13.4.0`) — 100% `#![forbid(unsafe_code)]` Darwin `AF_VSOCK` (`domain = 40`)
//! Stream (`SOCK_STREAM = 1`) & Seqpacket (`SOCK_SEQPACKET = 5`) Credit-Window Socket Transport,
//! `/dev/vsock` Character Device (`IOCTL_VM_SOCKETS_GET_LOCAL_CID = 0x7B9`), Dual PCIe
//! `VirtioVsockController` Hardware Hook (`VMADDR_CID_HOST = 2`) + In-Kernel 44-Byte `VirtioVsockHdr`
//! Loopback (`VMADDR_CID_LOCAL = 1` & `guest_cid = 3`), and `SeqLock` Telemetry (`sysctl [1, 155]`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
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
            let tx_fn = (*GLOBAL_HW_VSOCK_TX_HOOK.lock()).ok_or(Errno::Ehostunreach)?;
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
                    let g = self.inner.lock();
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
        let g = self.inner.lock();
        let ep = g.sockets.get(&vsock_id).ok_or(Errno::Enotsock)?;
        Ok(ep.bound_addr.unwrap_or_else(|| SockAddrVm::new(VMADDR_CID_ANY, 0)).encode_darwin())
    }

    pub fn getpeername(&self, vsock_id: u32) -> BsdResult<[u8; SOCKADDR_VM_SIZE]> {
        let g = self.inner.lock();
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
        let g = self.inner.lock();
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
