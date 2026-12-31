#![forbid(unsafe_code)]

//! Stage M117 (`v22.2.0`) — Darwin Per-Thread Kauth Identity Override (`#285 settid`,
//! `#286 gettid`, `#311 settid_with_pid`, `#287..#290 setsgroups/getsgroups/setwgroups/getwgroups`),
//! `#327 issetugid` Taint State Machine, & `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`)
//! ABI Constants & Types (`xnu/bsd/sys/kauth.h`, `xnu/bsd/kern/kern_prot.c`).

/// Darwin BSD syscall `#285 settid(uid_t uid, gid_t gid)`.
pub const SYS_SETTID: u32 = 285;

/// Darwin BSD syscall `#286 gettid(uid_t *uidp, gid_t *gidp)`.
pub const SYS_GETTID: u32 = 286;

/// Darwin BSD syscall `#287 setsgroups(int setlen, user_addr_t guidset)`.
pub const SYS_SETSGROUPS: u32 = 287;

/// Darwin BSD syscall `#288 getsgroups(user_addr_t setlen, user_addr_t guidset)`.
pub const SYS_GETSGROUPS: u32 = 288;

/// Darwin BSD syscall `#289 setwgroups(int setlen, user_addr_t guidset)`.
pub const SYS_SETWGROUPS: u32 = 289;

/// Darwin BSD syscall `#290 getwgroups(user_addr_t setlen, user_addr_t guidset)`.
pub const SYS_GETWGROUPS: u32 = 290;

/// Darwin BSD syscall `#311 settid_with_pid(pid_t pid, int assume)`.
pub const SYS_SETTID_WITH_PID: u32 = 311;

/// Darwin BSD syscall `#327 issetugid(void)`.
pub const SYS_ISSETUGID: u32 = 327;

/// `CTL_KERN` leaf OID for `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`).
pub const KERN_THREAD_CRED_UGID_SUMMARY_OID: i32 = 198;
pub const CTL_KERN_THREAD_CRED_UGID_SUMMARY: i32 = KERN_THREAD_CRED_UGID_SUMMARY_OID;

/// XNU `bsd/sys/kauth.h` `KAUTH_UID_NONE` (`~(uid_t)0 - 100` = `0xFFFF_FF9B` revert sentinel).
pub const KAUTH_UID_NONE: u32 = (!0u32) - 100;

/// XNU `bsd/sys/kauth.h` `KAUTH_GID_NONE` (`~(gid_t)0 - 100` = `0xFFFF_FF9B` revert sentinel).
pub const KAUTH_GID_NONE: u32 = (!0u32) - 100;

/// Wire byte length of a single 128-bit Darwin `guid_t` entry (`16` bytes).
pub const GUID_WIRE_BYTES: usize = 16;

/// Maximum supplementary / workgroup GUID entries attached per thread (`16` entries).
pub const MAX_GUID_GROUP_ENTRIES: usize = 16;

/// Maximum wire buffer byte length for `#287..#290` thread GUID groups (`16 * 16 = 256` bytes).
pub const MAX_GUID_GROUPS_BUF_BYTES: usize = MAX_GUID_GROUP_ENTRIES * GUID_WIRE_BYTES;

/// Alias for maximum per-thread GUID group buffer byte size (`256` bytes).
pub const MAX_THREAD_GUID_GROUPS_BYTES: usize = MAX_GUID_GROUPS_BUF_BYTES;

/// Per-thread Darwin Kauth identity override (`UT_SETUID` equivalent) installed via
/// `#285 settid` or `#311 settid_with_pid`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ThreadIdentityOverride {
    pub uid: u32,
    pub gid: u32,
    pub assumed_pid: Option<u32>,
}
