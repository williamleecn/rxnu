//! Darwin XNU `kqueue` (`#362`), `kevent` (`#363`), `kevent64` (`#369`), and `kevent_qos` (`#374`)
//! filter identifiers (`EVFILT_*`), event flags (`EV_*`), filter flags (`NOTE_*`, `KEVENT_FLAG_*`),
//! and binary wire codecs (`KeventWire`, `Kevent64Wire`, `KeventQosWire`).

use crate::errno::{BsdResult, Errno};
pub use crate::vfs::fsevents_consts::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_FUNLOCK, NOTE_LINK, NOTE_NONE, NOTE_RENAME,
    NOTE_REVOKE, NOTE_VNODE_ALL_MASK, NOTE_WRITE,
};
use alloc::vec::Vec;

pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;
pub const EVFILT_AIO: i16 = -3;
pub const EVFILT_VNODE: i16 = -4;
pub const EVFILT_PROC: i16 = -5;
pub const EVFILT_SIGNAL: i16 = -6;
pub const EVFILT_TIMER: i16 = -7;
pub const EVFILT_MACHPORT: i16 = -8;
pub const EVFILT_FS: i16 = -9;
pub const EVFILT_USER: i16 = -10;
pub const EVFILT_VM: i16 = -12;
pub const EVFILT_SOCK: i16 = -13;
pub const EVFILT_MEMORYSTATUS: i16 = -14;
pub const EVFILT_EXCEPT: i16 = -15;
pub const EVFILT_NW_CHANNEL: i16 = -16;
pub const EVFILT_WORKLOOP: i16 = -17;
pub const EVFILT_EXCLAVES_NOTIFICATION: i16 = -18;

pub const NOTE_WL_THREAD_REQUEST: u32 = 0x0000_0001;
pub const NOTE_WL_SYNC_WAIT: u32 = 0x0000_0004;
pub const NOTE_WL_SYNC_WAKE: u32 = 0x0000_0008;
pub const NOTE_WL_UPDATE_QOS: u32 = 0x0000_0010;
pub const NOTE_WL_END_OWNERSHIP: u32 = 0x0000_0020;
pub const NOTE_WL_DISCOVER_OWNER: u32 = 0x0000_0080;
pub const NOTE_WL_IGNORE_ESTALE: u32 = 0x0000_0100;
pub const NOTE_WL_SYNC_IPC: u32 = 0x8000_0000;
pub const EV_EXTIDX_WL_ADDR: usize = 1;
pub const EV_EXTIDX_WL_MASK: usize = 2;
pub const EV_EXTIDX_WL_VALUE: usize = 3;
pub const KEVENT_FLAG_NONE: u32 = 0x0000_0000;
pub const KEVENT_FLAG_IMMEDIATE: u32 = 0x0000_0001;
pub const KEVENT_FLAG_ERROR_EVENTS: u32 = 0x0000_0002;
pub const KEVENT_FLAG_STACK_EVENTS: u32 = 0x0000_0004;
pub const KEVENT_FLAG_STACK_DATA: u32 = 0x0000_0008;
pub const KEVENT_FLAG_WORKQ: u32 = 0x0000_0020;
pub const KEVENT_FLAG_WORKQ_MANAGER: u32 = 0x0000_0200;
pub const KEVENT_FLAG_WORKLOOP: u32 = 0x0000_0400;
pub const KEVENT_FLAG_WORKLOOP_SERVICER_ATTACH: u32 = 0x0000_8000;
pub const KEVENT_FLAG_WORKLOOP_SERVICER_DETACH: u32 = 0x0001_0000;
pub const KEVENT_FLAG_PARKING: u32 = 0x0000_0800;
pub const KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST: u32 = 0x0002_0000;
pub const KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST: u32 = 0x0004_0000;
pub const WQ_FLAG_THREAD_COOPERATIVE: u32 = 0x0100_0000;
pub const ESTALE_ERRNO: i64 = 70;
pub const MACH_RCV_MSG_FFLAG: u32 = 0x0000_0002;

pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_ENABLE: u16 = 0x0004;
pub const EV_DISABLE: u16 = 0x0008;
pub const EV_ONESHOT: u16 = 0x0010;
pub const EV_CLEAR: u16 = 0x0020;
pub const EV_RECEIPT: u16 = 0x0040;
pub const EV_DISPATCH: u16 = 0x0080;
pub const EV_UDATA_SPECIFIC: u16 = 0x0100;
pub const EV_VANISHED: u16 = 0x0200;
pub const EV_ERROR: u16 = 0x4000;
pub const EV_EOF: u16 = 0x8000;

pub const NOTE_TRIGGER: u32 = 0x0100_0000;

// `EVFILT_PROC` fflags (`xnu/bsd/sys/event.h`)
pub const NOTE_EXIT: u32 = 0x8000_0000;
pub const NOTE_FORK: u32 = 0x4000_0000;
pub const NOTE_EXEC: u32 = 0x2000_0000;
pub const NOTE_REAP: u32 = 0x1000_0000;
pub const NOTE_SIGNAL: u32 = 0x0800_0000;
pub const NOTE_EXITSTATUS: u32 = 0x0400_0000;
pub const NOTE_EXIT_DETAIL: u32 = 0x0200_0000;
pub const NOTE_EXIT_MEMORY: u32 = 0x0002_0000;
pub const NOTE_EXIT_CSERROR: u32 = 0x0004_0000;
pub const NOTE_EXIT_REPARENTED: u32 = 0x0008_0000;
pub const NOTE_TRACK: u32 = 0x0000_0001;
pub const NOTE_TRACKERR: u32 = 0x0000_0002;
pub const NOTE_CHILD: u32 = 0x0000_0004;

// `EVFILT_TIMER` unit & mode fflags (`xnu/bsd/sys/event.h:310-326`)
pub const NOTE_SECONDS: u32 = 0x0000_0001;
pub const NOTE_USECONDS: u32 = 0x0000_0002;
pub const NOTE_NSECONDS: u32 = 0x0000_0004;
pub const NOTE_ABSOLUTE: u32 = 0x0000_0008;
pub const NOTE_LEEWAY: u32 = 0x0000_0010;
pub const NOTE_CRITICAL: u32 = 0x0000_0020;
pub const NOTE_BACKGROUND: u32 = 0x0000_0040;
pub const NOTE_MACH_CONTINUOUS_TIME: u32 = 0x0000_0080;
pub const NOTE_MACHTIME: u32 = 0x0000_0100;

// `EVFILT_SOCK` (`-13`) fflags (`xnu/bsd/sys/event_private.h:346-371`)
pub const NOTE_CONNRESET: u32 = 0x0000_0001;
pub const NOTE_READCLOSED: u32 = 0x0000_0002;
pub const NOTE_WRITECLOSED: u32 = 0x0000_0004;
pub const NOTE_TIMEOUT: u32 = 0x0000_0008;
pub const NOTE_NOSRCADDR: u32 = 0x0000_0010;
pub const NOTE_IFDENIED: u32 = 0x0000_0020;
pub const NOTE_SUSPEND: u32 = 0x0000_0040;
pub const NOTE_RESUME: u32 = 0x0000_0080;
pub const NOTE_KEEPALIVE: u32 = 0x0000_0100;
pub const NOTE_ADAPTIVE_WTIMO: u32 = 0x0000_0200;
pub const NOTE_ADAPTIVE_RTIMO: u32 = 0x0000_0400;
pub const NOTE_CONNECTED: u32 = 0x0000_0800;
pub const NOTE_DISCONNECTED: u32 = 0x0000_1000;
pub const NOTE_CONNINFO_UPDATED: u32 = 0x0000_2000;
pub const NOTE_NOTIFY_ACK: u32 = 0x0000_4000;
pub const NOTE_WAKE_PKT: u32 = 0x0000_8000;
pub const EVFILT_SOCK_LEVEL_TRIGGER_MASK: u32 = NOTE_READCLOSED
    | NOTE_WRITECLOSED
    | NOTE_SUSPEND
    | NOTE_RESUME
    | NOTE_CONNECTED
    | NOTE_DISCONNECTED;
pub const EVFILT_SOCK_ALL_MASK: u32 = 0x0000_FFFF;
pub const SOCKEV_CONNECTED: u32 = 0x0000_0001;
pub const SOCKEV_DISCONNECTED: u32 = 0x0000_0002;

/// 32-byte Darwin x86_64 `struct kevent` (`#363 kevent`, `#pragma pack(4)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeventWire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
}

impl KeventWire {
    pub const SIZE: usize = 32;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            ident: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            fflags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            data: i64::from_le_bytes(b[16..24].try_into().unwrap()),
            udata: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ident.to_le_bytes());
        out.extend_from_slice(&self.filter.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.fflags.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
        out.extend_from_slice(&self.udata.to_le_bytes());
    }
}

/// 48-byte `struct kevent64_s` (`bsd/sys/event.h`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Kevent64Wire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
    pub ext: [u64; 2],
}

impl Kevent64Wire {
    pub const SIZE: usize = 48;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            ident: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            fflags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            data: i64::from_le_bytes(b[16..24].try_into().unwrap()),
            udata: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            ext: [
                u64::from_le_bytes(b[32..40].try_into().unwrap()),
                u64::from_le_bytes(b[40..48].try_into().unwrap()),
            ],
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ident.to_le_bytes());
        out.extend_from_slice(&self.filter.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.fflags.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
        out.extend_from_slice(&self.udata.to_le_bytes());
        out.extend_from_slice(&self.ext[0].to_le_bytes());
        out.extend_from_slice(&self.ext[1].to_le_bytes());
    }
}

/// 72-byte `struct kevent_qos_s` (`bsd/sys/event_private.h`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeventQosWire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub qos: i32,
    pub udata: u64,
    pub fflags: u32,
    pub xflags: u32,
    pub data: i64,
    pub ext: [u64; 4],
}

impl KeventQosWire {
    pub const SIZE: usize = 72;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            ident: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            qos: i32::from_le_bytes(b[12..16].try_into().unwrap()),
            udata: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            fflags: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            xflags: u32::from_le_bytes(b[28..32].try_into().unwrap()),
            data: i64::from_le_bytes(b[32..40].try_into().unwrap()),
            ext: [
                u64::from_le_bytes(b[40..48].try_into().unwrap()),
                u64::from_le_bytes(b[48..56].try_into().unwrap()),
                u64::from_le_bytes(b[56..64].try_into().unwrap()),
                u64::from_le_bytes(b[64..72].try_into().unwrap()),
            ],
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ident.to_le_bytes());
        out.extend_from_slice(&self.filter.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.qos.to_le_bytes());
        out.extend_from_slice(&self.udata.to_le_bytes());
        out.extend_from_slice(&self.fflags.to_le_bytes());
        out.extend_from_slice(&self.xflags.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
        for &e in &self.ext {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }
}
