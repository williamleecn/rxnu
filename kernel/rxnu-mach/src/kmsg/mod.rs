#![forbid(unsafe_code)]

//! Stage M34 (`v5.4.0`) — Cross-Task `ipc_kmsg` Port Right & OOL Memory Translation
//! (`xnu/osfmk/ipc/ipc_kmsg.c`: `ipc_kmsg_copyin_header`, `ipc_kmsg_copyin_body`, `ipc_kmsg_copyout`).
//!
//! Translates `msgh_local_port` (reply port), `MACH_MSG_PORT_DESCRIPTOR` (`MOVE_RECEIVE=16`,
//! `MOVE_SEND=17`, `MOVE_SEND_ONCE=18`, `COPY_SEND=19`, `MAKE_SEND=20`, `MAKE_SEND_ONCE=21`),
//! `MACH_MSG_OOL_DESCRIPTOR` (cross-`CR3` `TaskVmSpace` copy/map), and `MACH_MSG_OOL_PORTS_DESCRIPTOR`
//! across isolated process `IpcSpace` & `TaskVmSpace` instances, with RAII `Drop` cleanup (`ipc_kmsg_clean`)
//! for any unread queued messages!


mod copyout_exc;
pub use self::copyout_exc::*;
mod copyin_p63;
pub use self::copyin_p63::*;

use crate::vm::{MachTaskContext, MAX_OOL_INPUT_BYTES};
use crate::wire::{
    MachMsgHeaderWire, MachOolDescriptor64Wire, MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX,
    MACH_MSG_GUARDED_PORT_DESCRIPTOR, MACH_MSG_OOL_DESCRIPTOR, MACH_MSG_OOL_PORTS_DESCRIPTOR,
    MACH_MSG_OOL_VOLATILE_DESCRIPTOR, MACH_MSG_PORT_DESCRIPTOR, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_RECEIVE,
    MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND_ONCE,
};
use crate::{AuditToken, IpcPort, IpcSpace, MachMessage, PortName};
use alloc::sync::Arc;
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
    pub(super) kind: InFlightRightKind,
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

    /// Creates a new in-flight `Send` right while incrementing the underlying port's sender count
    /// (`iokit_port_make_send_for_object` / `MACH_MSG_TYPE_MAKE_SEND`).
    pub fn new_make_send(port: Arc<IpcPort>) -> Self {
        port.inc_senders();
        Self {
            port,
            kind: InFlightRightKind::Send,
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
