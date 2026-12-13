#![forbid(unsafe_code)]

//! Stage M115 (`v22.0.0` Major Milestone GA) — Generic VFS Dynamic Mount Lifecycle
//! (`#167 mount`, `#526 fmount`, `#159 unmount`, `#164 funmount`), Darwin `#152 setprivexec`,
//! `#535 objc_bp_assist_cfg_np`, Classic System V `#252 msgsys` / `#253 shmsys` Multiplexers,
//! & `sysctl kern.mount_privexec_summary` (`[1, 196]`) Constants and LP64 Wire Codecs.

use alloc::string::String;

/// Darwin BSD syscall `#152 setprivexec(int flag)`.
pub const SYS_SETPRIVEXEC: u32 = 152;

/// Darwin BSD syscall `#159 unmount(const char *path, int flags)`.
pub const SYS_UNMOUNT: u32 = 159;

/// Darwin BSD syscall `#164 funmount(int fd, int flags)`.
pub const SYS_FUNMOUNT: u32 = 164;

/// Darwin BSD syscall `#167 mount(const char *type, const char *dir, int flags, void *data)`.
pub const SYS_MOUNT: u32 = 167;

/// Darwin BSD syscall `#252 msgsys(int which, ...)` classic System V message queue multiplexer.
pub const SYS_MSGSYS: u32 = 252;

/// Darwin BSD syscall `#253 shmsys(int which, ...)` classic System V shared memory multiplexer.
pub const SYS_SHMSYS: u32 = 253;

/// Darwin BSD syscall `#526 fmount(const char *type, int fd, int flags, void *data)`.
pub const SYS_FMOUNT: u32 = 526;

/// Darwin BSD syscall `#535 objc_bp_assist_cfg_np(const struct objc_bp_assist_cfg *cfg)`.
pub const SYS_OBJC_BP_ASSIST_CFG_NP: u32 = 535;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mount_privexec_summary` (`[1, 196]`).
pub const KERN_MOUNT_PRIVEXEC_SUMMARY_OID: i32 = 196;

/// Stage M115 (`Phase XXIII`) Major Milestone GA release tag (`"v22.0.0"`).
pub const RXNU_V22_RELEASE_TAG: &str = "v22.0.0";

/// Cumulative completed RXNU milestone count at `v22.0.0` GA (`115`).
pub const RXNU_V22_MILESTONE_COUNT: u32 = 115;

/// Cumulative hardware VT-d / IOMMU isolation domain count at `v22.0.0` GA (`23`).
pub const RXNU_V22_VTD_DOMAINS: u32 = 23;

/// Darwin `bsd/sys/mount.h` read-only mount flag (`MNT_RDONLY`).
pub const MNT_RDONLY: i32 = 0x0000_0001;

/// Darwin `bsd/sys/mount.h` synchronous I/O mount flag (`MNT_SYNCHRONOUS`).
pub const MNT_SYNCHRONOUS: i32 = 0x0000_0002;

/// Darwin `bsd/sys/mount.h` disallow execution mount flag (`MNT_NOEXEC`).
pub const MNT_NOEXEC: i32 = 0x0000_0004;

/// Darwin `bsd/sys/mount.h` ignore `setuid`/`setgid` bits mount flag (`MNT_NOSUID`).
pub const MNT_NOSUID: i32 = 0x0000_0008;

/// Darwin `bsd/sys/mount.h` disallow special device nodes mount flag (`MNT_NODEV`).
pub const MNT_NODEV: i32 = 0x0000_0010;

/// Darwin `bsd/sys/mount.h` union namespace mount flag (`MNT_UNION`).
pub const MNT_UNION: i32 = 0x0000_0020;

/// Darwin `bsd/sys/mount.h` asynchronous metadata write mount flag (`MNT_ASYNC`).
pub const MNT_ASYNC: i32 = 0x0000_0040;

/// Darwin `bsd/sys/mount.h` update active mount flags command modifier (`MNT_UPDATE`).
pub const MNT_UPDATE: i32 = 0x0001_0000;

/// Darwin `bsd/sys/mount.h` non-blocking mount/unmount modifier (`MNT_NOBLOCK`).
pub const MNT_NOBLOCK: i32 = 0x0002_0000;

/// Darwin `bsd/sys/mount.h` reload filesystem metadata modifier (`MNT_RELOAD`).
pub const MNT_RELOAD: i32 = 0x0004_0000;

/// Darwin `bsd/sys/mount.h` force unmount modifier (`MNT_FORCE`).
pub const MNT_FORCE: i32 = 0x0008_0000;

/// Darwin `bsd/sys/mount.h` suppress desktop volume browsing flag (`MNT_DONTBROWSE`).
pub const MNT_DONTBROWSE: i32 = 0x0010_0000;

/// Transient `mount(2)` command modifier mask stripped from stored mount state flags.
pub const MNT_CMDFLAGS_MASK: i32 = MNT_UPDATE | MNT_NOBLOCK | MNT_RELOAD | MNT_FORCE;

/// Maximum concurrent generic VFS dynamic mounts tracked by `MountPrivexecSubsystem` (`16`).
pub const MAX_DYNAMIC_VFS_MOUNTS: usize = 16;

/// Maximum ASCII filesystem type length accepted by `mount_raw` (`16` bytes, e.g. `"tmpfs"`).
pub const MAX_MOUNT_FSTYPE_LEN: usize = 16;

/// Maximum user C-string path length copied for `#167 mount` / `#159 unmount` (`1024` bytes).
pub const MAX_MOUNT_PATH_LEN: usize = 1024;

/// Deterministic base `f_fsid.val[0]` (`fsid0`) assigned to generic dynamic VFS mounts.
pub const DYNAMIC_MOUNT_FSID0_BASE: i32 = 0x2200_0100;

/// Superuser effective UID required for `mount`, `fmount`, `unmount`, and `funmount` (`0`).
pub const MOUNT_SUPERUSER_EUID: u32 = 0;

/// POSIX `st_mode` file-type bitmask (`S_IFMT = 0o170000`) and directory mode (`S_IFDIR = 0o040000`).
pub const MOUNT_S_IFMT_MASK: u16 = 0o170000;
pub const MOUNT_S_IFDIR_MODE: u16 = 0o040000;

/// Classic XNU `bsd/kern/sysv_msg.c` `#252 msgsys` selector `0 -> #258 msgctl`.
pub const MSGSYS_WHICH_MSGCTL: u32 = 0;

/// Classic XNU `bsd/kern/sysv_msg.c` `#252 msgsys` selector `2 -> #259 msgget`.
pub const MSGSYS_WHICH_MSGGET: u32 = 2;

/// Classic XNU `bsd/kern/sysv_msg.c` `#252 msgsys` selector `3 -> #260 msgsnd`.
pub const MSGSYS_WHICH_MSGSND: u32 = 3;

/// Classic XNU `bsd/kern/sysv_msg.c` `#252 msgsys` selector `4 -> #261 msgrcv`.
pub const MSGSYS_WHICH_MSGRCV: u32 = 4;

/// Classic XNU `bsd/kern/sysv_shm.c` `#253 shmsys` selector `0 -> #262 shmat`.
pub const SHMSYS_WHICH_SHMAT: u32 = 0;

/// Classic XNU `bsd/kern/sysv_shm.c` `#253 shmsys` selector `2 -> #264 shmdt`.
pub const SHMSYS_WHICH_SHMDT: u32 = 2;

/// Classic XNU `bsd/kern/sysv_shm.c` `#253 shmsys` selector `3 -> #265 shmget`.
pub const SHMSYS_WHICH_SHMGET: u32 = 3;

/// Classic XNU `bsd/kern/sysv_shm.c` `#253 shmsys` selector `4 -> #263 shmctl`.
pub const SHMSYS_WHICH_SHMCTL: u32 = 4;

/// Supported `#535 objc_bp_assist_cfg_np` ABI configuration version (`1`).
pub const OBJC_BP_ASSIST_CFG_VERSION_V1: u32 = 1;

/// Wire size in bytes of LP64 `ObjcBpAssistCfgWire` (`24` bytes).
pub const OBJC_BP_ASSIST_CFG_WIRE_LEN: usize = 24;

/// Exclusive upper bound for canonical x86_64 user-space virtual addresses (`0x0000_8000_0000_0000`).
pub const OBJC_BP_USER_CANONICAL_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Optional `#535 objc_bp_assist_cfg_np` branch-prediction assist enable flag (`0x1`).
pub const OBJC_BP_FLAG_ASSIST_ENABLE: u32 = 0x0000_0001;

/// Active generic VFS dynamic mount table entry managed by `MountPrivexecSubsystem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicMountRecord {
    pub fstype: String,
    pub mount_point: String,
    pub flags: i32,
    pub fsid0: i32,
}

/// 24-byte LP64 wire descriptor for Darwin `#535 objc_bp_assist_cfg_np`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjcBpAssistCfgWire {
    pub version: u32,
    pub flags: u32,
    pub isa_mask: u64,
    pub bp_table_va: u64,
}

const _: () = assert!(core::mem::size_of::<ObjcBpAssistCfgWire>() == OBJC_BP_ASSIST_CFG_WIRE_LEN);

impl ObjcBpAssistCfgWire {
    /// Total serialized wire length (`24` bytes).
    pub const SIZE: usize = OBJC_BP_ASSIST_CFG_WIRE_LEN;

    /// Serializes `self` into a 24-byte little-endian wire array.
    #[inline]
    pub fn encode(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.isa_mask.to_le_bytes());
        out[16..24].copy_from_slice(&self.bp_table_va.to_le_bytes());
        out
    }

    /// Deserializes a 24-byte little-endian `ObjcBpAssistCfgWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            version: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            isa_mask: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            bp_table_va: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}
