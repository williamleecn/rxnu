#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/sys/ucred.h` (`xucred` wire codec, CoW `PosixCred` + `P_SUGID` transitions)
//! - `bsd/sys/priv.h` (`PRIV_*` fine-grained privilege evaluator)
//! - `bsd/sys/protosw.h`, `bsd/sys/unpcb.h`, `bsd/sys/un.h` (`LOCAL_PEER*` peer cred table)
//! - `bsd/sys/ux_exception.h` (Mach exception -> UNIX signal / `si_code` translator)
//! - `bsd/sys/vfs_context.h`, `bsd/sys/syslimits.h`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

// 1. `ucred.h` (`xucred` wire codec + immutable CoW `PosixCred`)
pub const XUCRED_VERSION: u32 = 0;
pub const NGROUPS: usize = 16;
pub const CRF_NOMEMBERD: u32 = 0x0000_0001;
pub const CRF_MAC_ENFORCE: u32 = 0x0000_0002;
pub const P_SUGID: u32 = 0x0000_0100;
pub const XUCRED_WIRE_LEN: usize = 4 + 4 + 2 + 2 + (NGROUPS * 4); // 76 bytes

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredError {
    PermissionDenied,
    TooManyGroups,
    InvalidVersion,
    BufferTooShort,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xucred {
    pub cr_version: u32,
    pub cr_uid: u32,
    pub cr_ngroups: u16,
    pub cr_groups: [u32; NGROUPS],
}

impl Xucred {
    pub fn encode(&self) -> [u8; XUCRED_WIRE_LEN] {
        let mut buf = [0u8; XUCRED_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.cr_version.to_le_bytes());
        buf[4..8].copy_from_slice(&self.cr_uid.to_le_bytes());
        buf[8..10].copy_from_slice(&self.cr_ngroups.to_le_bytes());
        for (i, g) in self.cr_groups.iter().enumerate() {
            let off = 12 + i * 4;
            buf[off..off + 4].copy_from_slice(&g.to_le_bytes());
        }
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CredError> {
        if buf.len() < XUCRED_WIRE_LEN {
            return Err(CredError::BufferTooShort);
        }
        let cr_version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if cr_version != XUCRED_VERSION {
            return Err(CredError::InvalidVersion);
        }
        let cr_uid = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let cr_ngroups = u16::from_le_bytes([buf[8], buf[9]]);
        if (cr_ngroups as usize) > NGROUPS {
            return Err(CredError::TooManyGroups);
        }
        let mut cr_groups = [0u32; NGROUPS];
        for (i, g) in cr_groups.iter_mut().enumerate() {
            let off = 12 + i * 4;
            *g = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        }
        Ok(Self { cr_version, cr_uid, cr_ngroups, cr_groups })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixCred {
    pub cr_uid: u32,
    pub cr_ruid: u32,
    pub cr_svuid: u32,
    pub cr_rgid: u32,
    pub cr_svgid: u32,
    pub cr_groups: Vec<u32>,
    pub cr_flags: u32,
    pub p_sugid: bool,
}

impl PosixCred {
    pub fn new(uid: u32, gid: u32, groups: &[u32]) -> Result<Self, CredError> {
        if groups.len() > NGROUPS {
            return Err(CredError::TooManyGroups);
        }
        let mut cr_groups = Vec::with_capacity(groups.len().max(1));
        if groups.is_empty() {
            cr_groups.push(gid);
        } else {
            cr_groups.extend_from_slice(groups);
        }
        Ok(Self {
            cr_uid: uid,
            cr_ruid: uid,
            cr_svuid: uid,
            cr_rgid: gid,
            cr_svgid: gid,
            cr_groups,
            cr_flags: 0,
            p_sugid: false,
        })
    }

    pub fn egid(&self) -> u32 { self.cr_groups.first().copied().unwrap_or(self.cr_rgid) }

    /// Immutable CoW `setuid(uid)` per POSIX / XNU semantics.
    pub fn setuid(&self, uid: u32) -> Result<Self, CredError> {
        let mut next = self.clone();
        if self.cr_uid == 0 {
            next.cr_uid = uid;
            next.cr_ruid = uid;
            next.cr_svuid = uid;
            next.p_sugid = true;
            Ok(next)
        } else if uid == self.cr_ruid || uid == self.cr_svuid {
            if next.cr_uid != uid {
                next.cr_uid = uid;
                next.p_sugid = true;
            }
            Ok(next)
        } else {
            Err(CredError::PermissionDenied)
        }
    }

    /// Immutable CoW `seteuid(euid)` per POSIX / XNU semantics.
    pub fn seteuid(&self, euid: u32) -> Result<Self, CredError> {
        if self.cr_uid != 0 && euid != self.cr_ruid && euid != self.cr_svuid {
            return Err(CredError::PermissionDenied);
        }
        let mut next = self.clone();
        if next.cr_uid != euid {
            next.cr_uid = euid;
            next.p_sugid = true;
        }
        Ok(next)
    }

    /// Immutable CoW `setreuid(ruid, euid)` (`u32::MAX` means unchanged).
    pub fn setreuid(&self, ruid: u32, euid: u32) -> Result<Self, CredError> {
        let eff_ruid = if ruid == u32::MAX { self.cr_ruid } else { ruid };
        let eff_euid = if euid == u32::MAX { self.cr_uid } else { euid };
        if self.cr_uid != 0 {
            if ruid != u32::MAX && ruid != self.cr_ruid && ruid != self.cr_uid {
                return Err(CredError::PermissionDenied);
            }
            if euid != u32::MAX && euid != self.cr_ruid && euid != self.cr_uid && euid != self.cr_svuid {
                return Err(CredError::PermissionDenied);
            }
        }
        let mut next = self.clone();
        if eff_ruid != self.cr_ruid || eff_euid != self.cr_uid {
            next.p_sugid = true;
        }
        next.cr_ruid = eff_ruid;
        next.cr_uid = eff_euid;
        if ruid != u32::MAX || (euid != u32::MAX && euid != self.cr_ruid) {
            next.cr_svuid = next.cr_uid;
        }
        Ok(next)
    }

    pub fn to_xucred(&self) -> Xucred {
        let mut cr_groups = [0u32; NGROUPS];
        let count = self.cr_groups.len().min(NGROUPS);
        cr_groups[..count].copy_from_slice(&self.cr_groups[..count]);
        Xucred { cr_version: XUCRED_VERSION, cr_uid: self.cr_uid, cr_ngroups: count as u16, cr_groups }
    }
}

// 2. `priv.h` (Darwin numbered privileges + evaluator)
pub const PRIV_ADJTIME: u32 = 1000;
pub const PRIV_GLOBAL_PROC_INFO: u32 = 1002;
pub const PRIV_SYSTEM_OVERRIDE: u32 = 1003;
pub const PRIV_HW_DEBUG_DATA: u32 = 1004;
pub const PRIV_SELECTIVE_FORCED_IDLE: u32 = 1005;
pub const PRIV_VM_PRESSURE: u32 = 6000;
pub const PRIV_NET_PRIVILEGED_TRAFFIC_CLASS: u32 = 10000;
pub const PRIV_NET_PRIVILEGED_SOCKET_DELEGATE: u32 = 10001;
pub const PRIV_NET_PRIVILEGED_NETWORK_STATISTICS: u32 = 10003;
pub const PRIV_NET_PRIVILEGED_NECP_POLICIES: u32 = 10004;
pub const PRIV_NET_PRIVILEGED_NECP_MATCH: u32 = 10006;
pub const PRIV_NET_PRIVILEGED_CLIENT_ACCESS: u32 = 10012;
pub const PRIV_NET_PRIVILEGED_SERVER_ACCESS: u32 = 10013;
pub const PRIV_NET_PRIVILEGED_NECP_DROP_ALL_BYPASS: u32 = 10016;
pub const PRIV_NET_PRIVILEGED_IPSEC_WAKE_PACKET: u32 = 10017;
pub const PRIV_VFS_OPEN_BY_ID: u32 = 14000;
pub const PRIV_VFS_MOVE_DATA_EXTENTS: u32 = 14001;
pub const PRIV_VFS_SNAPSHOT: u32 = 14002;
pub const PRIV_VFS_DATALESS_RESOLVER: u32 = 14004;
pub const PRIV_VFS_SETSIZE: u32 = 14006;

/// Evaluates whether `cred` (with optional entitled privilege list) holds `priv_id`.
pub fn priv_check_cred(cred: &PosixCred, priv_id: u32, entitled_privs: &[u32]) -> Result<(), CredError> {
    if cred.cr_uid == 0 || entitled_privs.contains(&priv_id) {
        return Ok(());
    }
    match priv_id {
        PRIV_VM_PRESSURE if cred.cr_uid == 0 => Ok(()),
        _ => Err(CredError::PermissionDenied),
    }
}

// 3. `protosw.h`, `unpcb.h`, `un.h`
pub const PR_ATOMIC: u32 = 0x01;
pub const PR_ADDR: u32 = 0x02;
pub const PR_CONNREQUIRED: u32 = 0x04;
pub const PR_WANTRCVD: u32 = 0x08;
pub const PR_RIGHTS: u32 = 0x10;

pub const UNP_HAVEPC: u32 = 0x0000_0001;
pub const UNP_HAVEPCCACHED: u32 = 0x0000_0002;
pub const UNP_DONTDISCONNECT: u32 = 0x0000_0004;
pub const UNP_NOPEERACCEPT: u32 = 0x0000_0010;
pub const UNP_TRACE_MDNS: u32 = 0x0000_1000;

pub const LOCAL_PEERCRED: u32 = 0x001;
pub const LOCAL_PEERPID: u32 = 0x002;
pub const LOCAL_PEEREPID: u32 = 0x003;
pub const LOCAL_PEERUUID: u32 = 0x004;
pub const LOCAL_PEEREUUID: u32 = 0x005;
pub const LOCAL_PEERTOKEN: u32 = 0x006;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpPeerInfo {
    pub peercred: Xucred,
    pub peer_pid: u32,
    pub peer_epid: u32,
    pub peer_uuid: [u8; 16],
    pub peer_euuid: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpcbEntry {
    pub socket_id: u64,
    pub flags: u32,
    pub proto_flags: u32,
    pub connected_to: Option<u64>,
    pub local_info: UnpPeerInfo,
    pub peer_info: Option<UnpPeerInfo>,
}

#[derive(Debug, Default)]
pub struct UnpcbTable {
    entries: BTreeMap<u64, UnpcbEntry>,
}

impl UnpcbTable {
    pub fn new() -> Self { Self::default() }

    pub fn register_socket(&mut self, socket_id: u64, proto_flags: u32, info: UnpPeerInfo) -> bool {
        if self.entries.contains_key(&socket_id) {
            return false;
        }
        self.entries.insert(
            socket_id,
            UnpcbEntry {
                socket_id,
                flags: UNP_HAVEPCCACHED,
                proto_flags,
                connected_to: None,
                local_info: info,
                peer_info: None,
            },
        );
        true
    }

    /// Connects two Unix-domain sockets (e.g. `socketpair` / `connect`), snapshotting peer credentials.
    pub fn connect_pair(&mut self, a_id: u64, b_id: u64) -> bool {
        let (a_info, b_info) = match (self.entries.get(&a_id), self.entries.get(&b_id)) {
            (Some(a), Some(b)) => (a.local_info.clone(), b.local_info.clone()),
            _ => return false,
        };
        if let Some(a) = self.entries.get_mut(&a_id) {
            a.connected_to = Some(b_id);
            a.peer_info = Some(b_info);
            a.flags |= UNP_HAVEPC;
        }
        if let Some(b) = self.entries.get_mut(&b_id) {
            b.connected_to = Some(a_id);
            b.peer_info = Some(a_info);
            b.flags |= UNP_HAVEPC;
        }
        true
    }

    pub fn peer_info(&self, socket_id: u64) -> Option<&UnpPeerInfo> {
        let entry = self.entries.get(&socket_id)?;
        if (entry.flags & UNP_HAVEPC) != 0 {
            entry.peer_info.as_ref()
        } else {
            None
        }
    }
}

// 4. `ux_exception.h` (Mach exception -> UNIX signal / `si_code`)
pub const EXC_BAD_ACCESS: u32 = 1;
pub const EXC_BAD_INSTRUCTION: u32 = 2;
pub const EXC_ARITHMETIC: u32 = 3;
pub const EXC_SOFTWARE: u32 = 5;
pub const EXC_BREAKPOINT: u32 = 6;

pub const EXC_UNIX_BAD_SYSCALL: u64 = 0x10000;
pub const EXC_UNIX_BAD_PIPE: u64 = 0x10001;
pub const EXC_UNIX_ABORT: u64 = 0x10002;

pub const KERN_INVALID_ADDRESS: u64 = 1;
pub const KERN_PROTECTION_FAILURE: u64 = 2;
pub const KERN_MEMORY_ERROR: u64 = 10;

pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGABRT: i32 = 6;
pub const SIGFPE: i32 = 8;
pub const SIGBUS: i32 = 10;
pub const SIGSEGV: i32 = 11;
pub const SIGSYS: i32 = 12;
pub const SIGPIPE: i32 = 13;

pub const ILL_ILLOPC: i32 = 1;
pub const FPE_INTDIV: i32 = 7;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;
pub const BUS_ADRERR: i32 = 2;
pub const TRAP_BRKPT: i32 = 1;

/// Translates a Mach exception tuple `(exception, code, subcode)` into `(unix_signal, si_code)`.
pub const fn ux_exception(exception: u32, code: u64, _subcode: u64) -> Option<(i32, i32)> {
    match exception {
        EXC_BAD_ACCESS => match code {
            KERN_INVALID_ADDRESS => Some((SIGSEGV, SEGV_MAPERR)),
            KERN_PROTECTION_FAILURE => Some((SIGSEGV, SEGV_ACCERR)),
            KERN_MEMORY_ERROR => Some((SIGBUS, BUS_ADRERR)),
            _ => Some((SIGBUS, BUS_ADRERR)),
        },
        EXC_BAD_INSTRUCTION => Some((SIGILL, ILL_ILLOPC)),
        EXC_ARITHMETIC => Some((SIGFPE, FPE_INTDIV)),
        EXC_SOFTWARE => match code {
            EXC_UNIX_BAD_SYSCALL => Some((SIGSYS, 0)),
            EXC_UNIX_BAD_PIPE => Some((SIGPIPE, 0)),
            EXC_UNIX_ABORT => Some((SIGABRT, 0)),
            _ => None,
        },
        EXC_BREAKPOINT => Some((SIGTRAP, TRAP_BRKPT)),
        _ => None,
    }
}

// 5. `syslimits.h` & `vfs_context.h`
pub const ARG_MAX: usize = 1024 * 1024;
pub const CHILD_MAX: usize = 266;
pub const LINK_MAX: usize = 32767;
pub const MAX_CANON: usize = 1024;
pub const MAX_INPUT: usize = 1024;
pub const NAME_MAX: usize = 255;
pub const NGROUPS_MAX: usize = 16;
pub const OPEN_MAX: usize = 10240;
pub const PATH_MAX: usize = 1024;
pub const PIPE_BUF: usize = 512;
pub const MAXLONGPATHLEN: usize = 8192;

pub const VFS_CTX_IS_KERNEL: u32 = 1 << 0;
pub const VFS_CTX_NO_FOLLOW: u32 = 1 << 1;
pub const VFS_CTX_CHROOTED: u32 = 1 << 2;
pub const VFS_CTX_SKIP_PERM_CHECK: u32 = 1 << 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsContextSpec {
    pub thread_id: u64,
    pub cred: PosixCred,
    pub cwd_vnode_id: u64,
    pub root_vnode_id: u64,
    pub flags: u32,
}

impl VfsContextSpec {
    pub fn is_kernel(&self) -> bool { (self.flags & VFS_CTX_IS_KERNEL) != 0 }
    pub fn is_chrooted(&self) -> bool { (self.flags & VFS_CTX_CHROOTED) != 0 || self.root_vnode_id != 2 }
    pub fn is_root_cred(&self) -> bool { self.cred.cr_uid == 0 }
}
