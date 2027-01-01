//! Stage M81 (`v15.1.0`) — Darwin `#545 proc_info_extended_id` (`PIF_COMPARE_IDVERSION`,
//! `PIF_COMPARE_UNIQUEID`) & `#336 proc_info` Deep Descriptor / Fileport / Channel / Guarded-FD
//! Introspection (`PROC_PIDLISTFILEPORTS`, `PROC_PIDFDCHANNELINFO`, `PROC_PIDFDGUARDINFO`,
//! `PROX_FDTYPE_NETPOLICY`, `PROX_FDTYPE_CHANNEL`, `PROX_FDTYPE_NEXUS`) Protocol & Wire Constants.

/// Darwin BSD `#336 proc_info` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_PROC_INFO_NUM: u32 = 336;

/// Darwin BSD `#545 proc_info_extended_id` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_PROC_INFO_EXTENDED_ID_NUM: u32 = 545;

/// `CTL_KERN` leaf OID for `sysctl kern.proc_fdinfo_summary` (`[1, 162]`).
pub const KERN_PROC_FDINFO_SUMMARY_OID: i32 = 162;

/// `proc_info` / `proc_info_extended_id` call numbers (`xnu/bsd/sys/proc_info.h`).
pub const PROC_INFO_CALL_LISTPIDS: i32 = 1;
pub const PROC_INFO_CALL_PIDINFO: i32 = 2;
pub const PROC_INFO_CALL_PIDFDINFO: i32 = 3;
pub const PROC_INFO_CALL_PIDFILEPORTINFO: i32 = 6;

/// `#545 proc_info_extended_id` comparison flags (`xnu/bsd/sys/proc_info_private.h`).
pub const PIF_COMPARE_IDVERSION: u32 = 0x01;
pub const PIF_COMPARE_UNIQUEID: u32 = 0x02;
pub const PIF_VALID_FLAGS_MASK: u32 = PIF_COMPARE_IDVERSION | PIF_COMPARE_UNIQUEID;

pub use crate::syscall::proc_info_consts::{
    PROC_FI_GUARD_CLOSE, PROC_FI_GUARD_DUP, PROC_FI_GUARD_FILEPORT, PROC_FI_GUARD_SOCKET_IPC,
    PROC_FP_CLEXEC, PROC_FP_CLFORK, PROC_FP_GUARDED, PROC_FP_SHARED, PROC_KQUEUE_32,
    PROC_KQUEUE_64, PROC_KQUEUE_QOS, PROC_KQUEUE_SELECT, PROC_KQUEUE_SLEEP, PROC_KQUEUE_WORKLOOP,
    PROC_KQUEUE_WORKQ, PROC_REGION_SUBMAP,
};

/// Darwin `PROX_FDTYPE_*` descriptor classifications (`xnu/bsd/sys/proc_info.h`).
pub const PROX_FDTYPE_VNODE: u32 = 1;
pub const PROX_FDTYPE_SOCKET: u32 = 2;
pub const PROX_FDTYPE_PSHM: u32 = 3;
pub const PROX_FDTYPE_PSEM: u32 = 4;
pub const PROX_FDTYPE_KQUEUE: u32 = 5;
pub const PROX_FDTYPE_PIPE: u32 = 6;
pub const PROX_FDTYPE_FSEVENTS: u32 = 7;
pub const PROX_FDTYPE_NETPOLICY: u32 = 9;
pub const PROX_FDTYPE_CHANNEL: u32 = 10;
pub const PROX_FDTYPE_NEXUS: u32 = 11;

/// `PROC_INFO_CALL_PIDINFO` flavors (`xnu/bsd/sys/proc_info.h`).
pub const PROC_PIDLISTFDS: u32 = 1;
pub const PROC_PIDTASKALLINFO_FLAVOR: u32 = 2;
pub const PROC_PIDTBSDINFO_FLAVOR: u32 = 3;
pub const PROC_PIDTASKINFO_FLAVOR: u32 = 4;
pub const PROC_PIDTHREADINFO_FLAVOR: u32 = 5;
pub const PROC_PIDLISTTHREADS_FLAVOR: u32 = 6;
pub const PROC_PIDREGIONINFO_FLAVOR: u32 = 7;
pub const PROC_PIDREGIONPATHINFO_FLAVOR: u32 = 8;
pub const PROC_PIDVNODEPATHINFO_FLAVOR: u32 = 9;
pub const PROC_PIDPATHINFO_FLAVOR: u32 = 11;
pub const PROC_PIDWORKQUEUEINFO_FLAVOR: u32 = 12;
pub const PROC_PIDT_SHORTBSDINFO_FLAVOR: u32 = 13;
pub const PROC_PIDLISTFILEPORTS: u32 = 14;
pub const PROC_PIDARCHINFO_FLAVOR: u32 = 19;
pub const PROC_PIDREGIONPATHINFO2_FLAVOR: u32 = 22;
pub const PROC_PIDREGIONPATHINFO3_FLAVOR: u32 = 23;

/// `PROC_INFO_CALL_PIDFDINFO` / `PROC_INFO_CALL_PIDFILEPORTINFO` flavors (`xnu/bsd/sys/proc_info.h`).
pub const PROC_PIDFDVNODEINFO_FLAVOR: u32 = 1;
pub const PROC_PIDFDVNODEPATHINFO_FLAVOR: u32 = 2;
pub const PROC_PIDFDSOCKETINFO_FLAVOR: u32 = 3;
pub const PROC_PIDFDPSEMINFO_FLAVOR: u32 = 4;
pub const PROC_PIDFDPSHMINFO_FLAVOR: u32 = 5;
pub const PROC_PIDFDPIPEINFO_FLAVOR: u32 = 6;
pub const PROC_PIDFDKQUEUEINFO_FLAVOR: u32 = 7;
pub const PROC_PIDFDCHANNELINFO: u32 = 10;
pub const PROC_PIDFDGUARDINFO: u32 = 12;
pub const PROC_PIDFDATALKINFO: u32 = 8;

/// `PROC_INFO_CALL_PIDFILEPORTINFO` flavors (`xnu/bsd/sys/proc_info.h`).
pub const PROC_PIDFILEPORTVNODEPATHINFO: u32 = 2;
pub const PROC_PIDFILEPORTSOCKETINFO: u32 = 3;
pub const PROC_PIDFILEPORTPSHMINFO: u32 = 5;
pub const PROC_PIDFILEPORTPIPEINFO: u32 = 6;

/// Exact LP64 wire sizes (`bytes`) for M81 descriptor & fileport introspection records.
pub const SIZEOF_PROC_FDINFO: usize = 8;
pub const SIZEOF_PROC_FILEPORTINFO: usize = 8;
pub const SIZEOF_PROC_FDCHANNELINFO: usize = 24;
pub const SIZEOF_PROC_FDGUARDINFO: usize = 24;
pub const SIZEOF_PROC_FILEPORT_VNODEPATHINFO: usize = 1200;
pub const SIZEOF_PROC_FILEPORT_SOCKETINFO: usize = 792;
pub const SIZEOF_PROC_FILEPORT_PSHMINFO: usize = 1192;
pub const SIZEOF_PROC_FILEPORT_PIPEINFO: usize = 184;

/// Byte offsets within 24-byte `PROC_PIDFDCHANNELINFO` wire payload.
pub const FDCHANNEL_OFF_OPEN_FLAGS: usize = 0;
pub const FDCHANNEL_OFF_FD_FLAGS: usize = 4;
pub const FDCHANNEL_OFF_CHANNEL_HANDLE: usize = 8;
pub const FDCHANNEL_OFF_RING_SLOTS: usize = 16;
pub const FDCHANNEL_OFF_IS_NEXUS: usize = 20;

/// Byte offsets within 24-byte `PROC_PIDFDGUARDINFO` wire payload.
pub const FDGUARD_OFF_OPEN_FLAGS: usize = 0;
pub const FDGUARD_OFF_FD_FLAGS: usize = 4;
pub const FDGUARD_OFF_GUARD_FLAGS: usize = 8;
pub const FDGUARD_OFF_IS_GUARDED: usize = 12;
pub const FDGUARD_OFF_GUARD_TAG_HASH: usize = 16;

/// Descriptor table scan ceiling and `proc_info` buffer cap.
pub const PROC_FDINFO_MAX_FD_SCAN: i32 = 1024;
pub const PROC_FDINFO_MAX_BUFFER_BYTES: usize = 131_072;

/// Darwin `x86_64` 8-argument BSD `syscall` stack argument layout for `#545 proc_info_extended_id`:
/// `[user_rsp + 8] = buffer_va`, `[user_rsp + 16] = buffersize`.
pub const PROC_INFO_EXT_MIN_USER_STACK_VA: u64 = 0x1000;
pub const PROC_INFO_EXT_STACK_ARGS_RSP_OFFSET: u64 = 8;
pub const PROC_INFO_EXT_STACK_ARGS_WIRE_BYTES: usize = 16;

/// Deterministic process identity prefixes (`p_uniqueid` and `p_idversion`).
pub const PID_UNIQUEID_PREFIX: u64 = 0x5258_4E55_0000_0000;
pub const PID_IDVERSION_SHIFT: u32 = 16;
pub const PID_IDVERSION_GEN: u64 = 1;

/// 64-bit FNV-1a parameters used to derive non-leaking `guard_tag_hash` values from secret `guard_id`.
pub const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV1A64_PRIME: u64 = 0x0100_0000_01b3;
pub const FNV1A64_NONZERO_FALLBACK: u64 = 1;

/// Computes the deterministic 64-bit Darwin `p_uniqueid` (`0x5258_4E55_0000_0000 | pid`).
#[inline]
pub const fn pid_uniqueid(pid: u32) -> u64 {
    PID_UNIQUEID_PREFIX | (pid as u64)
}

/// Computes the deterministic 64-bit Darwin `p_idversion` (`((pid as u64) << 16) | 1`).
#[inline]
pub const fn pid_idversion(pid: u32) -> u64 {
    ((pid as u64) << PID_IDVERSION_SHIFT) | PID_IDVERSION_GEN
}

/// Converts BSD `O_*` status flags to Darwin kernel `FREAD(1)/FWRITE(2)` open flags (`(flags & 3) + 1`).
#[inline]
pub const fn bsd_to_darwin_open_flags(raw_flags: i32) -> u32 {
    ((raw_flags & !0x3) as u32) | (((raw_flags & 0x3) + 1) as u32)
}

/// Computes a deterministic non-zero 64-bit FNV-1a digest of a non-zero `guard_id`
/// without exposing the raw secret `guard_id` (`0` when `guard_id == 0`).
#[inline]
pub const fn hash_guard_id_fnv1a(guard_id: u64) -> u64 {
    if guard_id == 0 {
        return 0;
    }
    let bytes = guard_id.to_le_bytes();
    let mut h = FNV1A64_OFFSET_BASIS;
    let mut i = 0;
    while i < 8 {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(FNV1A64_PRIME);
        i += 1;
    }
    if h == 0 || h == guard_id {
        h ^= FNV1A64_PRIME;
        if h == 0 || h == guard_id {
            h = FNV1A64_NONZERO_FALLBACK;
        }
    }
    h
}

/// 8-byte `struct proc_fdinfo` (`{ proc_fd: i32, proc_fdtype: u32 }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcFdInfoWire {
    pub proc_fd: i32,
    pub proc_fdtype: u32,
}

impl ProcFdInfoWire {
    #[inline]
    pub const fn encode(&self) -> [u8; SIZEOF_PROC_FDINFO] {
        let fd_b = self.proc_fd.to_le_bytes();
        let ty_b = self.proc_fdtype.to_le_bytes();
        [
            fd_b[0], fd_b[1], fd_b[2], fd_b[3], ty_b[0], ty_b[1], ty_b[2], ty_b[3],
        ]
    }

    #[inline]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SIZEOF_PROC_FDINFO {
            return None;
        }
        Some(Self {
            proc_fd: i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            proc_fdtype: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
    }
}

/// 8-byte `struct proc_fileportinfo` (`{ proc_fileport: u32, proc_fdtype: u32 }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcFileportInfoWire {
    pub proc_fileport: u32,
    pub proc_fdtype: u32,
}

impl ProcFileportInfoWire {
    #[inline]
    pub const fn encode(&self) -> [u8; SIZEOF_PROC_FILEPORTINFO] {
        let fp_b = self.proc_fileport.to_le_bytes();
        let ty_b = self.proc_fdtype.to_le_bytes();
        [
            fp_b[0], fp_b[1], fp_b[2], fp_b[3], ty_b[0], ty_b[1], ty_b[2], ty_b[3],
        ]
    }

    #[inline]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SIZEOF_PROC_FILEPORTINFO {
            return None;
        }
        Some(Self {
            proc_fileport: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            proc_fdtype: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
    }
}

/// 24-byte `PROC_PIDFDCHANNELINFO` (`10`) Skywalk channel / nexus controller descriptor record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcFdChannelInfoWire {
    pub open_flags: u32,
    pub fd_flags: u32,
    pub channel_handle: u64,
    pub ring_slots: u32,
    pub is_nexus: u32,
}

impl ProcFdChannelInfoWire {
    #[inline]
    pub fn encode(&self) -> [u8; SIZEOF_PROC_FDCHANNELINFO] {
        let mut out = [0u8; SIZEOF_PROC_FDCHANNELINFO];
        out[FDCHANNEL_OFF_OPEN_FLAGS..FDCHANNEL_OFF_OPEN_FLAGS + 4]
            .copy_from_slice(&self.open_flags.to_le_bytes());
        out[FDCHANNEL_OFF_FD_FLAGS..FDCHANNEL_OFF_FD_FLAGS + 4]
            .copy_from_slice(&self.fd_flags.to_le_bytes());
        out[FDCHANNEL_OFF_CHANNEL_HANDLE..FDCHANNEL_OFF_CHANNEL_HANDLE + 8]
            .copy_from_slice(&self.channel_handle.to_le_bytes());
        out[FDCHANNEL_OFF_RING_SLOTS..FDCHANNEL_OFF_RING_SLOTS + 4]
            .copy_from_slice(&self.ring_slots.to_le_bytes());
        out[FDCHANNEL_OFF_IS_NEXUS..FDCHANNEL_OFF_IS_NEXUS + 4]
            .copy_from_slice(&self.is_nexus.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SIZEOF_PROC_FDCHANNELINFO {
            return None;
        }
        Some(Self {
            open_flags: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            fd_flags: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            channel_handle: u64::from_le_bytes([
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
            ]),
            ring_slots: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            is_nexus: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        })
    }
}

/// 24-byte `PROC_PIDFDGUARDINFO` (`12`) Guarded-FD protection state record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcFdGuardInfoWire {
    pub open_flags: u32,
    pub fd_flags: u32,
    pub guard_flags: u32,
    pub is_guarded: u32,
    pub guard_tag_hash: u64,
}

impl ProcFdGuardInfoWire {
    #[inline]
    pub fn encode(&self) -> [u8; SIZEOF_PROC_FDGUARDINFO] {
        let mut out = [0u8; SIZEOF_PROC_FDGUARDINFO];
        out[FDGUARD_OFF_OPEN_FLAGS..FDGUARD_OFF_OPEN_FLAGS + 4]
            .copy_from_slice(&self.open_flags.to_le_bytes());
        out[FDGUARD_OFF_FD_FLAGS..FDGUARD_OFF_FD_FLAGS + 4]
            .copy_from_slice(&self.fd_flags.to_le_bytes());
        out[FDGUARD_OFF_GUARD_FLAGS..FDGUARD_OFF_GUARD_FLAGS + 4]
            .copy_from_slice(&self.guard_flags.to_le_bytes());
        out[FDGUARD_OFF_IS_GUARDED..FDGUARD_OFF_IS_GUARDED + 4]
            .copy_from_slice(&self.is_guarded.to_le_bytes());
        out[FDGUARD_OFF_GUARD_TAG_HASH..FDGUARD_OFF_GUARD_TAG_HASH + 8]
            .copy_from_slice(&self.guard_tag_hash.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SIZEOF_PROC_FDGUARDINFO {
            return None;
        }
        Some(Self {
            open_flags: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            fd_flags: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            guard_flags: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            is_guarded: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            guard_tag_hash: u64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
        })
    }
}
