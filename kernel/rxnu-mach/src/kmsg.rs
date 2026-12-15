//! Stage M34 (`v5.4.0`) — Cross-Task `ipc_kmsg` Port Right & OOL Memory Translation
//! (`xnu/osfmk/ipc/ipc_kmsg.c`: `ipc_kmsg_copyin_header`, `ipc_kmsg_copyin_body`, `ipc_kmsg_copyout`).
//!
//! Translates `msgh_local_port` (reply port), `MACH_MSG_PORT_DESCRIPTOR` (`MOVE_RECEIVE=16`,
//! `MOVE_SEND=17`, `MOVE_SEND_ONCE=18`, `COPY_SEND=19`, `MAKE_SEND=20`, `MAKE_SEND_ONCE=21`),
//! `MACH_MSG_OOL_DESCRIPTOR` (cross-`CR3` `TaskVmSpace` copy/map), and `MACH_MSG_OOL_PORTS_DESCRIPTOR`
//! across isolated process `IpcSpace` & `TaskVmSpace` instances, with RAII `Drop` cleanup (`ipc_kmsg_clean`)
//! for any unread queued messages!

use crate::vm::{MachTaskContext, VmProt, MAX_OOL_INPUT_BYTES};
use crate::wire::{
    finalize_mach_msg_size, MachMsgHeaderWire, MachOolDescriptor64Wire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_GUARDED_PORT_DESCRIPTOR, MACH_MSG_OOL_DESCRIPTOR,
    MACH_MSG_OOL_PORTS_DESCRIPTOR, MACH_MSG_OOL_VOLATILE_DESCRIPTOR, MACH_MSG_PORT_DESCRIPTOR,
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MACH_MSG_TYPE_MOVE_RECEIVE, MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND_ONCE,
};
use crate::{AuditToken, IpcPort, IpcSpace, MachMessage, PortName};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub const MACH_SEND_INVALID_DATA: u32 = 0x1000_0002;
pub const MACH_SEND_INVALID_DEST: u32 = 0x1000_0003;
pub const MACH_SEND_INVALID_REPLY: u32 = 0x1000_0009;
pub const MACH_SEND_INVALID_RIGHT: u32 = 0x1000_000A;
pub const MACH_SEND_INVALID_MEMORY: u32 = 0x1000_000C;
pub const MACH_SEND_INVALID_HEADER: u32 = 0x1000_0010;
pub const MACH_SEND_INVALID_TYPE: u32 = 0x1000_000F;

pub const MACH_RCV_INVALID_NAME: u32 = 0x1000_4002;
pub const MACH_RCV_TIMED_OUT: u32 = 0x1000_4003;
pub const MACH_RCV_TOO_LARGE: u32 = 0x1000_4004;
pub const MACH_RCV_PORT_DIED: u32 = 0x1000_4009;

/// Post-copyin right kind carried inside an in-flight kernel `ipc_kmsg` (`MACH_MSG_TYPE_PORT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InFlightRightKind {
    Receive,  // delivered as `MACH_MSG_TYPE_PORT_RECEIVE` (`16`)
    Send,     // delivered as `MACH_MSG_TYPE_PORT_SEND` (`17`)
    SendOnce, // delivered as `MACH_MSG_TYPE_PORT_SEND_ONCE` (`18`)
}

impl InFlightRightKind {
    #[inline]
    pub const fn wire_disposition(self) -> u8 {
        match self {
            Self::Receive => MACH_MSG_TYPE_MOVE_RECEIVE,
            Self::Send => MACH_MSG_TYPE_MOVE_SEND,
            Self::SendOnce => MACH_MSG_TYPE_MOVE_SEND_ONCE,
        }
    }
}

/// RAII wrapper holding a single in-flight Mach port right while queued in an `IpcPort` `mqueue`.
/// If dropped without being consumed by `copyout` (`taken == false`), automatically releases the
/// underlying `IpcPort` reference (`ipc_kmsg_clean`) so `NO_SENDERS` / `DEAD_NAME` / `SEND_ONCE` fire!
pub struct InFlightPortRight {
    port: Arc<IpcPort>,
    kind: InFlightRightKind,
    consumed: bool,
}

impl InFlightPortRight {
    pub fn new(port: Arc<IpcPort>, kind: InFlightRightKind) -> Self {
        Self {
            port,
            kind,
            consumed: false,
        }
    }

    pub fn consume(mut self) -> (Arc<IpcPort>, InFlightRightKind) {
        self.consumed = true;
        (Arc::clone(&self.port), self.kind)
    }

    /// Releases an in-flight right when a `mach_msg` copyin fails before handoff to the
    /// destination port, suppressing `MACH_NOTIFY_SEND_ONCE` on unsent reply rights.
    pub fn abort_without_notify(mut self) {
        self.consumed = true;
        match self.kind {
            InFlightRightKind::Receive => self.port.mark_receive_dead_and_notify(),
            InFlightRightKind::Send => self.port.dec_senders(),
            InFlightRightKind::SendOnce => self.port.dec_send_once(false),
        }
    }
}

impl Drop for InFlightPortRight {
    fn drop(&mut self) {
        if !self.consumed {
            match self.kind {
                InFlightRightKind::Receive => self.port.mark_receive_dead_and_notify(),
                InFlightRightKind::Send => self.port.dec_senders(),
                InFlightRightKind::SendOnce => self.port.dec_send_once(true),
            }
        }
    }
}

pub enum KmsgDescriptor {
    Port(Option<InFlightPortRight>, u8),
    GuardedPort {
        right: Option<InFlightPortRight>,
        out_disp: u8,
        flags: u16,
        context: u64,
    },
    OolBytes {
        data: Arc<Vec<u8>>,
        deallocate: bool,
        copy_options: u8,
        dtype: u8,
    },
    OolPorts {
        rights: Vec<Option<InFlightPortRight>>,
        wire_disp: u8,
        deallocate: bool,
        copy_options: u8,
    },
}

pub struct TranslatedKmsgExt {
    pub dest_hold: Option<InFlightPortRight>,
    pub reply_right: Option<InFlightPortRight>,
    pub sender_audit: AuditToken,
    pub complex_descriptors: Option<(Vec<KmsgDescriptor>, Vec<u8>)>,
}

pub const MACH_RCV_LARGE: u64 = 0x0000_0004;
pub const MACH_RCV_LARGE_IDENTITY: u64 = 0x0000_0008;

/// Computes `REQUESTED_TRAILER_SIZE(options)` per `xnu/osfmk/mach/message.h` (`MACH_RCV_TRAILER_ELEMENTS`).
#[inline]
pub const fn rcv_trailer_len_for_options(options: u64) -> usize {
    match (options >> 24) & 0xF {
        0 => 8,  // MACH_RCV_TRAILER_NULL
        1 => 12, // MACH_RCV_TRAILER_SEQNO
        2 => 20, // MACH_RCV_TRAILER_SENDER
        3 => 52, // MACH_RCV_TRAILER_AUDIT (0x34)
        4 => 60, // MACH_RCV_TRAILER_CTX   (0x3c)
        _ => 68, // MACH_RCV_TRAILER_AV / MACH_RCV_TRAILER_LABELS (0x44)
    }
}

pub struct QueuedKmsg {
    pub msg: MachMessage,
    pub ext: Option<TranslatedKmsgExt>,
}

impl QueuedKmsg {
    /// Untranslated wire size (`msgh_size`) of `self` (header + descriptors + inline trailing body).
    pub fn wire_msg_len(&self) -> usize {
        let body_wire_len = match self.ext.as_ref().and_then(|e| e.complex_descriptors.as_ref()) {
            Some((descs, trailing)) => {
                let d_bytes: usize = descs
                    .iter()
                    .map(|d| match d {
                        KmsgDescriptor::Port(_, _) => 12,
                        KmsgDescriptor::GuardedPort { .. }
                        | KmsgDescriptor::OolBytes { .. }
                        | KmsgDescriptor::OolPorts { .. } => 16,
                    })
                    .sum();
                4 + d_bytes + trailing.len()
            }
            None => self.msg.payload.len(),
        };
        MachMsgHeaderWire::SIZE + body_wire_len
    }

    #[inline]
    pub fn rounded_wire_msg_len(&self) -> usize {
        (self.wire_msg_len() + 3) & !3
    }
}

/// Converts a sender Mach port disposition into the receiver wire disposition (`ipc_object_copyin_type`),
/// even when the port name is `MACH_PORT_NULL` (`0`) or `MACH_PORT_DEAD` (`!0`).
pub const fn copyin_wire_disposition(disp: u8, is_null_or_dead: bool) -> Result<u8, u32> {
    match disp {
        0 if is_null_or_dead => Ok(0),
        MACH_MSG_TYPE_MOVE_RECEIVE => Ok(MACH_MSG_TYPE_MOVE_RECEIVE),
        MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND => {
            Ok(MACH_MSG_TYPE_MOVE_SEND)
        }
        MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
            Ok(MACH_MSG_TYPE_MOVE_SEND_ONCE)
        }
        _ => Err(MACH_SEND_INVALID_TYPE),
    }
}

/// Extracts an `InFlightPortRight` from `ipc` according to XNU `ipc_right_copyin` disposition rules.
pub fn copyin_port_right(
    ipc: &mut IpcSpace,
    name: PortName,
    disp: u8,
) -> Result<Option<InFlightPortRight>, u32> {
    if name.raw() == 0 || name == PortName::DEAD {
        return Ok(None);
    }
    match disp {
        MACH_MSG_TYPE_COPY_SEND => {
            let port = ipc
                .lookup_send_allow_dead(name)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            port.inc_senders();
            Ok(Some(InFlightPortRight::new(port, InFlightRightKind::Send)))
        }
        MACH_MSG_TYPE_MAKE_SEND => {
            let port = ipc
                .lookup_receive_only(name)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            port.inc_senders();
            Ok(Some(InFlightPortRight::new(port, InFlightRightKind::Send)))
        }
        MACH_MSG_TYPE_MAKE_SEND_ONCE => {
            let port = ipc
                .lookup_receive_only(name)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            port.inc_send_once();
            Ok(Some(InFlightPortRight::new(
                port,
                InFlightRightKind::SendOnce,
            )))
        }
        MACH_MSG_TYPE_MOVE_SEND => {
            let port = ipc
                .extract_one_send_for_move(name)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            Ok(Some(InFlightPortRight::new(port, InFlightRightKind::Send)))
        }
        MACH_MSG_TYPE_MOVE_SEND_ONCE => {
            let port = ipc
                .extract_one_send_once_for_move(name)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            Ok(Some(InFlightPortRight::new(
                port,
                InFlightRightKind::SendOnce,
            )))
        }
        MACH_MSG_TYPE_MOVE_RECEIVE => {
            let port = ipc
                .extract_receive_for_move(name)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            Ok(Some(InFlightPortRight::new(
                port,
                InFlightRightKind::Receive,
            )))
        }
        _ => Err(MACH_SEND_INVALID_TYPE),
    }
}

/// Installs a consumed `InFlightPortRight` into `receiver_ipc`, returning the new local `PortName`.
pub fn copyout_port_right(
    receiver_ipc: &mut IpcSpace,
    right_opt: Option<InFlightPortRight>,
) -> PortName {
    let Some(right) = right_opt else {
        return PortName::NULL;
    };
    let (port, kind) = right.consume();
    if !port.is_active() {
        match kind {
            InFlightRightKind::Send => port.dec_senders(),
            InFlightRightKind::SendOnce => port.dec_send_once(false),
            InFlightRightKind::Receive => {}
        }
        return PortName::DEAD;
    }
    match kind {
        InFlightRightKind::Send => receiver_ipc.adopt_inflight_send(port),
        InFlightRightKind::SendOnce => receiver_ipc.adopt_inflight_send_once(port),
        InFlightRightKind::Receive => receiver_ipc.adopt_inflight_receive(port),
    }
}

/// Performs full XNU `ipc_kmsg_copyin` from `sender` task on `raw_packet`.
/// Consumes 1 send-once right on `msgh_remote_port` when `remote_disp == MACH_MSG_TYPE_MOVE_SEND_ONCE`.
pub fn copyin_mach_message_from_task(
    sender: &MachTaskContext,
    raw_packet: &[u8],
) -> Result<(Arc<IpcPort>, QueuedKmsg), u32> {
    let hdr = MachMsgHeaderWire::decode(raw_packet).map_err(|_| MACH_SEND_INVALID_HEADER)?;
    let msg_len = if hdr.msgh_size == 0 {
        raw_packet.len()
    } else {
        (hdr.msgh_size as usize).min(raw_packet.len())
    };
    if msg_len < MachMsgHeaderWire::SIZE {
        return Err(MACH_SEND_INVALID_HEADER);
    }
    let packet = &raw_packet[..msg_len];

    let remote_disp = (hdr.msgh_bits & 0x1F) as u8;
    let local_disp = ((hdr.msgh_bits >> 8) & 0x1F) as u8;

    let (dest_port, dest_hold, reply_right) = {
        let mut ipc = sender.ipc.lock();
        let (dest, d_hold) = ipc
            .consume_dest_right_for_send(hdr.msgh_remote_port, remote_disp)
            .map_err(|_| MACH_SEND_INVALID_DEST)?;
        let rep = if hdr.msgh_local_port.raw() != 0 && local_disp != 0 {
            copyin_port_right(&mut ipc, hdr.msgh_local_port, local_disp)
                .map_err(|_| MACH_SEND_INVALID_REPLY)?
        } else {
            None
        };
        (dest, d_hold, rep)
    };

    let complex_res: Result<Option<(Vec<KmsgDescriptor>, Vec<u8>)>, u32> = (|| {
        if !hdr.is_complex() {
            return Ok(None);
        }
        if packet.len() < MachMsgHeaderWire::SIZE + 4 {
            return Err(MACH_SEND_INVALID_HEADER);
        }
        let desc_count =
            u32::from_le_bytes([packet[24], packet[25], packet[26], packet[27]]) as usize;
        if desc_count > 1024 {
            return Err(MACH_SEND_INVALID_HEADER);
        }
        let mut cursor = MachMsgHeaderWire::SIZE + 4;
        let mut descs = Vec::with_capacity(desc_count);

        for _ in 0..desc_count {
            if cursor + 12 > packet.len() {
                return Err(MACH_SEND_INVALID_HEADER);
            }
            let dtype = packet[cursor + 11];
            match dtype {
                MACH_MSG_PORT_DESCRIPTOR => {
                    let pd = MachPortDescriptorWire::decode(&packet[cursor..cursor + 12])
                        .map_err(|_| MACH_SEND_INVALID_TYPE)?;
                    let is_null = pd.name.raw() == 0 || pd.name == PortName::DEAD;
                    let norm_disp = copyin_wire_disposition(pd.disposition, is_null)?;
                    let right =
                        copyin_port_right(&mut sender.ipc.lock(), pd.name, pd.disposition)?;
                    let out_disp = right
                        .as_ref()
                        .map(|r| r.kind.wire_disposition())
                        .unwrap_or(norm_disp);
                    descs.push(KmsgDescriptor::Port(right, out_disp));
                    cursor += 12;
                }
                MACH_MSG_GUARDED_PORT_DESCRIPTOR => {
                    if cursor + 16 > packet.len() {
                        return Err(MACH_SEND_INVALID_HEADER);
                    }
                    let context =
                        u64::from_le_bytes(packet[cursor..cursor + 8].try_into().unwrap());
                    let flags = u16::from_le_bytes([packet[cursor + 8], packet[cursor + 9]]);
                    let disp = packet[cursor + 10];
                    let pname = PortName(u32::from_le_bytes([
                        packet[cursor + 12],
                        packet[cursor + 13],
                        packet[cursor + 14],
                        packet[cursor + 15],
                    ]));
                    let is_null = pname.raw() == 0 || pname == PortName::DEAD;
                    let norm_disp = copyin_wire_disposition(disp, is_null)?;
                    let right = copyin_port_right(&mut sender.ipc.lock(), pname, disp)?;
                    let out_disp = right
                        .as_ref()
                        .map(|r| r.kind.wire_disposition())
                        .unwrap_or(norm_disp);
                    descs.push(KmsgDescriptor::GuardedPort {
                        right,
                        out_disp,
                        flags,
                        context,
                    });
                    cursor += 16;
                }
                MACH_MSG_OOL_DESCRIPTOR | MACH_MSG_OOL_VOLATILE_DESCRIPTOR => {
                    if cursor + 16 > packet.len() {
                        return Err(MACH_SEND_INVALID_HEADER);
                    }
                    let od = MachOolDescriptor64Wire::decode(&packet[cursor..cursor + 16])
                        .map_err(|_| MACH_SEND_INVALID_TYPE)?;
                    let sz = od.size as usize;
                    if sz > MAX_OOL_INPUT_BYTES {
                        return Err(MACH_SEND_INVALID_MEMORY);
                    }
                    let data = if sz == 0 || od.address == 0 {
                        Arc::new(Vec::new())
                    } else {
                        let mut vm = sender.vm.lock();
                        let bytes = vm
                            .read_user_bytes(od.address, sz)
                            .map_err(|_| MACH_SEND_INVALID_MEMORY)?;
                        if od.deallocate {
                            let start = od.address & !0xFFFu64;
                            let end =
                                (od.address.saturating_add(sz as u64).saturating_add(0xFFF))
                                    & !0xFFFu64;
                            let _ = vm.unmap_range(start, (end - start) as usize);
                        }
                        Arc::new(bytes)
                    };
                    descs.push(KmsgDescriptor::OolBytes {
                        data,
                        deallocate: od.deallocate,
                        copy_options: od.copy_options,
                        dtype,
                    });
                    cursor += 16;
                }
                MACH_MSG_OOL_PORTS_DESCRIPTOR => {
                    if cursor + 16 > packet.len() {
                        return Err(MACH_SEND_INVALID_HEADER);
                    }
                    let addr =
                        u64::from_le_bytes(packet[cursor..cursor + 8].try_into().unwrap());
                    let deallocate = packet[cursor + 8] != 0;
                    let copy_options = packet[cursor + 9];
                    let disp = packet[cursor + 10];
                    let count = u32::from_le_bytes(
                        packet[cursor + 12..cursor + 16].try_into().unwrap(),
                    ) as usize;
                    if count > 4096 {
                        return Err(MACH_SEND_INVALID_MEMORY);
                    }
                    let raw_names = if count == 0 || addr == 0 {
                        Vec::new()
                    } else {
                        let byte_sz = count * 4;
                        let mut vm = sender.vm.lock();
                        let b = vm
                            .read_user_bytes(addr, byte_sz)
                            .map_err(|_| MACH_SEND_INVALID_MEMORY)?;
                        if deallocate {
                            let start = addr & !0xFFFu64;
                            let end = (addr
                                .saturating_add(byte_sz as u64)
                                .saturating_add(0xFFF))
                                & !0xFFFu64;
                            let _ = vm.unmap_range(start, (end - start) as usize);
                        }
                        b
                    };
                    let mut rights = Vec::with_capacity(count);
                    let mut out_disp = copyin_wire_disposition(disp, true)?;
                    {
                        let mut ipc = sender.ipc.lock();
                        for ch in raw_names.chunks_exact(4) {
                            let pn = PortName(u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                            let r = copyin_port_right(&mut ipc, pn, disp)?;
                            if let Some(ref rf) = r {
                                out_disp = rf.kind.wire_disposition();
                            }
                            rights.push(r);
                        }
                    }
                    descs.push(KmsgDescriptor::OolPorts {
                        rights,
                        wire_disp: out_disp,
                        deallocate,
                        copy_options,
                    });
                    cursor += 16;
                }
                _ => return Err(MACH_SEND_INVALID_TYPE),
            }
        }
        let trailing = packet[cursor..].to_vec();
        Ok(Some((descs, trailing)))
    })();
    let complex_descriptors = match complex_res {
        Ok(cd) => cd,
        Err(send_err) => {
            if let Some(rr) = reply_right {
                rr.abort_without_notify();
            }
            if let Some(dh) = dest_hold {
                dh.abort_without_notify();
            }
            return Err(send_err);
        }
    };

    let out_local_disp: u32 = match remote_disp {
        MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
            MACH_MSG_TYPE_MOVE_SEND_ONCE as u32
        }
        _ => MACH_MSG_TYPE_MOVE_SEND as u32,
    };
    let out_remote_disp = reply_right
        .as_ref()
        .map(|r| r.kind.wire_disposition() as u32)
        .unwrap_or(0);
    let copyout_bits =
        (hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX) | (out_local_disp << 8) | out_remote_disp;

    let payload = if hdr.is_complex() {
        Vec::new()
    } else {
        packet[MachMsgHeaderWire::SIZE..].to_vec()
    };
    let msg = MachMessage {
        msgh_bits: copyout_bits,
        msgh_id: hdr.msgh_id,
        remote_port: hdr.msgh_remote_port,
        local_port: hdr.msgh_local_port,
        payload,
    };
    let ext = TranslatedKmsgExt {
        dest_hold,
        reply_right,
        sender_audit: sender.current_audit_token(),
        complex_descriptors,
    };
    Ok((dest_port, QueuedKmsg { msg, ext: Some(ext) }))
}

/// Performs full XNU `ipc_kmsg_copyout` into `receiver` task (`IpcSpace` + `TaskVmSpace`),
/// returning the complete wire bytes (header + translated descriptors + body + audit/context trailer).
pub fn copyout_mach_message_to_task(
    receiver: &MachTaskContext,
    queued: QueuedKmsg,
    local_member_port: PortName,
    port_context: u64,
    rcv_limit: usize,
    append_audit_trailer: bool,
) -> Result<Vec<u8>, (u32, usize)> {
    let max_tr = if append_audit_trailer { 68 } else { 0 };
    copyout_mach_message_with_trailer(
        receiver,
        queued,
        local_member_port,
        port_context,
        rcv_limit,
        0,
        max_tr,
    )
    .map_err(|(_unconsumed, needed)| (MACH_RCV_TOO_LARGE, needed))
}

/// Non-destructive `ipc_kmsg_copyout` supporting `MACH_RCV_LARGE` (`0x4`) + exact `REQUESTED_TRAILER_SIZE(options)`:
/// when `rounded_msg_len + requested_trailer_len > rcv_limit`, returns `Err((queued, rounded_msg_len))`
/// **without** consuming any `InFlightPortRight`s so the caller can requeue `queued` at the head of the port!
pub fn copyout_mach_message_with_trailer(
    receiver: &MachTaskContext,
    queued: QueuedKmsg,
    local_member_port: PortName,
    port_context: u64,
    rcv_limit: usize,
    requested_trailer_len: usize,
    max_trailer_len: usize,
) -> Result<Vec<u8>, (QueuedKmsg, usize)> {
    let total_msg_len = queued.wire_msg_len();
    let rounded_msg_len = (total_msg_len + 3) & !3;
    let min_needed = if requested_trailer_len > 0 {
        rounded_msg_len + requested_trailer_len
    } else {
        total_msg_len
    };
    if min_needed > rcv_limit {
        let reported_msgh_size = if requested_trailer_len > 0 {
            rounded_msg_len
        } else {
            total_msg_len
        };
        return Err((queued, reported_msgh_size));
    }

    let QueuedKmsg { msg, ext } = queued;
    let mut wire = Vec::with_capacity(rounded_msg_len + max_trailer_len.min(68));

    let sender_audit = if let Some(ext_inner) = ext {
        let rep_name = copyout_port_right(&mut receiver.ipc.lock(), ext_inner.reply_right);
        MachMsgHeaderWire {
            msgh_bits: msg.msgh_bits,
            msgh_size: 0,
            msgh_remote_port: rep_name,
            msgh_local_port: local_member_port,
            msgh_voucher_port: 0,
            msgh_id: msg.msgh_id,
        }
        .encode(&mut wire);

        if let Some((descs, trailing)) = ext_inner.complex_descriptors {
            wire.extend_from_slice(&(descs.len() as u32).to_le_bytes());
            for desc in descs {
                match desc {
                    KmsgDescriptor::Port(r_opt, out_disp) => {
                        let new_name = copyout_port_right(&mut receiver.ipc.lock(), r_opt);
                        MachPortDescriptorWire {
                            name: new_name,
                            disposition: out_disp,
                        }
                        .encode(&mut wire);
                    }
                    KmsgDescriptor::GuardedPort {
                        right,
                        out_disp,
                        flags,
                        context,
                    } => {
                        let new_name = {
                            let mut ipc = receiver.ipc.lock();
                            let nm = copyout_port_right(&mut ipc, right);
                            if nm.raw() != 0 && nm != PortName::DEAD && context != 0 {
                                if let Ok(pobj) = ipc.lookup_receive_or_send(nm) {
                                    pobj.set_context(context);
                                }
                            }
                            nm
                        };
                        wire.extend_from_slice(&context.to_le_bytes());
                        wire.extend_from_slice(&flags.to_le_bytes());
                        wire.push(out_disp);
                        wire.push(MACH_MSG_GUARDED_PORT_DESCRIPTOR);
                        wire.extend_from_slice(&new_name.raw().to_le_bytes());
                    }
                    KmsgDescriptor::OolBytes {
                        data,
                        deallocate,
                        copy_options,
                        dtype,
                    } => {
                        let sz = data.len() as u32;
                        let mapped_va = if data.is_empty() {
                            0
                        } else {
                            let mut vm = receiver.vm.lock();
                            let va = vm
                                .map_mach_vm_anonymous_lazy(
                                    0,
                                    true,
                                    false,
                                    data.len().max(4096),
                                    0xFFF,
                                    VmProt::RW,
                                )
                                .unwrap_or(0);
                            if va != 0 {
                                let _ = vm.write_user_bytes(va, &data);
                            }
                            va
                        };
                        wire.extend_from_slice(&mapped_va.to_le_bytes());
                        wire.push(u8::from(deallocate));
                        wire.push(copy_options);
                        wire.push(0);
                        wire.push(dtype);
                        wire.extend_from_slice(&sz.to_le_bytes());
                    }
                    KmsgDescriptor::OolPorts {
                        rights,
                        wire_disp,
                        deallocate,
                        copy_options,
                    } => {
                        let cnt = rights.len() as u32;
                        let mut raw_ports = Vec::with_capacity(rights.len() * 4);
                        {
                            let mut ipc = receiver.ipc.lock();
                            for r_opt in rights {
                                let pn = copyout_port_right(&mut ipc, r_opt);
                                raw_ports.extend_from_slice(&pn.raw().to_le_bytes());
                            }
                        }
                        let mapped_va = if raw_ports.is_empty() {
                            0
                        } else {
                            let mut vm = receiver.vm.lock();
                            let va = vm
                                .map_mach_vm_anonymous_lazy(
                                    0,
                                    true,
                                    false,
                                    raw_ports.len().max(4096),
                                    0xFFF,
                                    VmProt::RW,
                                )
                                .unwrap_or(0);
                            if va != 0 {
                                let _ = vm.write_user_bytes(va, &raw_ports);
                            }
                            va
                        };
                        wire.extend_from_slice(&mapped_va.to_le_bytes());
                        wire.push(u8::from(deallocate));
                        wire.push(copy_options);
                        wire.push(wire_disp);
                        wire.push(MACH_MSG_OOL_PORTS_DESCRIPTOR);
                        wire.extend_from_slice(&cnt.to_le_bytes());
                    }
                }
            }
            wire.extend_from_slice(&trailing);
        } else {
            wire.extend_from_slice(&msg.payload);
        }
        ext_inner.sender_audit
    } else {
        // Kernel-originated async notifications (`ext: None`, e.g. `0x0013` `COPY_SEND`):
        // normalize reversed send-side send rights to `MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)` (`0x1100`),
        // while keeping `0x0012` (`MOVE_SEND_ONCE`) MIG replies and `0x1200` notifications intact.
        let remote_disp = msg.msgh_bits & 0x1F;
        let local_disp = (msg.msgh_bits >> 8) & 0x1F;
        let norm_bits = if local_disp == 0
            && (remote_disp == (MACH_MSG_TYPE_COPY_SEND as u32)
                || remote_disp == (MACH_MSG_TYPE_MOVE_SEND as u32)
                || remote_disp == (MACH_MSG_TYPE_MAKE_SEND as u32))
        {
            (msg.msgh_bits & MACH_MSGH_BITS_COMPLEX) | ((MACH_MSG_TYPE_MOVE_SEND as u32) << 8)
        } else {
            msg.msgh_bits
        };
        MachMsgHeaderWire {
            msgh_bits: norm_bits,
            msgh_size: 0,
            msgh_remote_port: msg.local_port,
            msgh_local_port: local_member_port,
            msgh_voucher_port: 0,
            msgh_id: msg.msgh_id,
        }
        .encode(&mut wire);
        wire.extend_from_slice(&msg.payload);
        AuditToken::KERNEL
    };

    finalize_mach_msg_size(&mut wire);
    while (wire.len() & 3) != 0 && wire.len() < rcv_limit {
        wire.push(0);
    }

    if max_trailer_len > 0 && rcv_limit > wire.len() {
        let trailer_cap = (rcv_limit - wire.len()).min(max_trailer_len);
        if trailer_cap <= 68 {
            let mut trailer = [0u8; 68];
            if trailer_cap >= 8 {
                trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
            }
            if trailer_cap >= 52 {
                trailer[20..52].copy_from_slice(&sender_audit.to_le_bytes());
            }
            if trailer_cap >= 60 {
                trailer[52..60].copy_from_slice(&port_context.to_le_bytes());
            }
            wire.extend_from_slice(&trailer[..trailer_cap]);
        } else {
            let mut trailer = vec![0u8; trailer_cap];
            trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
            trailer[20..52].copy_from_slice(&sender_audit.to_le_bytes());
            trailer[52..60].copy_from_slice(&port_context.to_le_bytes());
            wire.extend_from_slice(&trailer);
        }
    }

    Ok(wire)
}

/// Enqueues a genuine Mach `exception_raise` (`2401`) or `mach_exception_raise` (`2405`) complex
/// kernel upcall message onto `exc_port`, carrying `reply` (`SEND_ONCE`) + `thread` and `task` (`MOVE_SEND`) rights!
#[allow(clippy::too_many_arguments)]
pub fn enqueue_mach_exception_upcall(
    exc_port: &Arc<IpcPort>,
    sender_audit: AuditToken,
    target_pid: u32,
    target_tid: u64,
    target_uid: u32,
    msgh_id: i32,
    exc_type: i32,
    use_64bit_codes: bool,
    code0: i64,
    code1: i64,
) -> Result<(), crate::KernReturn> {
    if !exc_port.is_active() {
        return Err(crate::KernReturn::InvalidRight);
    }
    let reply_port = IpcPort::new_message_queue();
    reply_port.inc_send_once();
    let reply_right = InFlightPortRight::new(reply_port, InFlightRightKind::SendOnce);

    let thread_port = IpcPort::new_kobject(crate::KernelObject::Thread {
        tid: target_tid,
        pid: target_pid,
    });
    thread_port.inc_senders();
    let thread_right = InFlightPortRight::new(thread_port, InFlightRightKind::Send);

    let task_port = IpcPort::new_kobject(crate::KernelObject::Task {
        pid: target_pid,
        uid: target_uid,
    });
    task_port.inc_senders();
    let task_right = InFlightPortRight::new(task_port, InFlightRightKind::Send);

    let descs = vec![
        KmsgDescriptor::Port(Some(thread_right), MACH_MSG_TYPE_MOVE_SEND),
        KmsgDescriptor::Port(Some(task_right), MACH_MSG_TYPE_MOVE_SEND),
    ];

    let mut trailing = Vec::with_capacity(32);
    trailing.extend_from_slice(&crate::wire::NDR_RECORD_X86_64);
    trailing.extend_from_slice(&exc_type.to_le_bytes());
    trailing.extend_from_slice(&2u32.to_le_bytes());
    if use_64bit_codes {
        trailing.extend_from_slice(&code0.to_le_bytes());
        trailing.extend_from_slice(&code1.to_le_bytes());
    } else {
        trailing.extend_from_slice(&(code0 as i32).to_le_bytes());
        trailing.extend_from_slice(&(code1 as i32).to_le_bytes());
    }

    let msgh_bits = MACH_MSGH_BITS_COMPLEX
        | crate::wire::mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND);
    let qmsg = QueuedKmsg {
        msg: MachMessage {
            msgh_bits,
            msgh_id,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: Vec::new(),
        },
        ext: Some(TranslatedKmsgExt {
            dest_hold: None,
            reply_right: Some(reply_right),
            sender_audit,
            complex_descriptors: Some((descs, trailing)),
        }),
    };
    exc_port.enqueue_kmsg(qmsg)
}
