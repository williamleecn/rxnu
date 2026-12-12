//! Stage M76 (`v14.1.0`) — Darwin `#452 proc_uuid_policy` (`xnu/bsd/sys/proc_uuid_policy.h`),
//! 64-bit Mach-O `LC_UUID` (`0x1B`), & `AMFI` UUID Entitlements Cache Protocol/ABI Constants.

/// Darwin BSD syscall number for `proc_uuid_policy(uint32_t operation, uuid_t uuid, size_t uuidlen, uint32_t flags)`.
pub const SYS_PROC_UUID_POLICY_NUM: u32 = 452;

/// Clear flags (or entire entries when `flags == 0`) globally (`uuid == NULL, uuidlen == 0`) or for one UUID.
pub const PROC_UUID_POLICY_OPERATION_CLEAR: u32 = 0x0000_0000;
/// Add/OR policy `flags` onto a 16-byte Mach-O `LC_UUID` entry in the kernel policy table.
pub const PROC_UUID_POLICY_OPERATION_ADD: u32 = 0x0000_0001;
/// Remove specific `flags` (or delete the entry when `flags == 0` or remaining flags reach `0`) for a UUID.
pub const PROC_UUID_POLICY_OPERATION_REMOVE: u32 = 0x0000_0002;

/// Empty policy flag mask (`0`).
pub const PROC_UUID_POLICY_FLAGS_NONE: u32 = 0x0000_0000;
/// Disallow cellular interface (`pdp_ip*`) access for processes matching this Mach-O `LC_UUID`.
pub const PROC_UUID_NO_CELLULAR: u32 = 0x0000_0001;
/// Evaluate `NECP` per-application UUID network policy rules for processes matching this `LC_UUID`.
pub const PROC_UUID_NECP_APP_POLICY: u32 = 0x0000_0002;
/// Legacy Darwin alias (`PROC_UUID_FLOW_DIVERT == PROC_UUID_NECP_APP_POLICY`) in `proc_uuid_policy.h`.
pub const PROC_UUID_FLOW_DIVERT: u32 = 0x0000_0002;
/// Enable alternate `dyld` shared-cache / library validation policy for this `LC_UUID`.
pub const PROC_UUID_ALT_DYLD_POLICY: u32 = 0x0000_0004;
/// Enable alternate translation / `Rosetta` runtime policy for this `LC_UUID`.
pub const PROC_UUID_ALT_ROSETTA_POLICY: u32 = 0x0000_0008;
/// Bitmask of valid `proc_uuid_policy` flag bits accepted by XNU (`0x0000_FFFF`).
pub const PROC_UUID_POLICY_VALID_FLAGS_MASK: u32 = 0x0000_FFFF;

/// Canonical byte length of a Darwin `uuid_t` (`16` bytes).
pub const UUID_BYTE_LEN: usize = 16;
/// All-zero null `uuid_t` sentinel (`[0u8; 16]`).
pub const ZERO_UUID: [u8; UUID_BYTE_LEN] = [0u8; UUID_BYTE_LEN];

/// 64-bit Mach-O header magic (`MH_MAGIC_64` in `<mach-o/loader.h>`).
pub const MACHO_MAGIC_64: u32 = 0xFEED_FACF;
/// Size in bytes of `struct mach_header_64` (`32` bytes).
pub const MACHO_HEADER_64_SIZE: usize = 32;
/// Size in bytes of `struct load_command` `(cmd, cmdsize)` prefix (`8` bytes).
pub const MACHO_LOAD_CMD_HDR_SIZE: usize = 8;
/// Upper bound on load commands inspected during `LC_UUID` extraction.
pub const MACHO_MAX_LOAD_CMDS: usize = 512;
/// Mach-O `LC_UUID` load command identifier (`0x1B` in `<mach-o/loader.h>`).
pub const LC_UUID_CMD: u32 = 0x0000_001B;
/// Exact `cmdsize` in bytes of `struct uuid_command` (`8B` header + `16B` UUID = `24` bytes).
pub const LC_UUID_CMD_SIZE: u32 = 24;

/// Maximum concurrent Mach-O `LC_UUID` entries stored in the kernel `proc_uuid_policy` table.
pub const MAX_UUID_POLICY_ENTRIES: usize = 512;

/// `CTL_KERN` leaf OID for `sysctl kern.proc_uuid_policy_summary` (`[1, 157]`).
pub const KERN_PROC_UUID_POLICY_SUMMARY_OID: i32 = 157;

/// Empty `AMFI` cached entitlement bitmask (`0`).
pub const ENTITLEMENT_NONE: u64 = 0;
/// Cached `AMFI` entitlement bit for `task_for_pid-allow` / `com.apple.security.cs.debugger`.
pub const ENTITLEMENT_TASK_FOR_PID_ALLOW: u64 = 1 << 0;
/// Cached `AMFI` entitlement bit for `com.apple.security.network.client`.
pub const ENTITLEMENT_NETWORK_CLIENT: u64 = 1 << 1;
/// Cached `AMFI` entitlement bit for `com.apple.private.security.no-sandbox`.
pub const ENTITLEMENT_SANDBOX_EXEMPT: u64 = 1 << 2;
/// Cached `AMFI` entitlement bit for `com.apple.private.kernel.kas-info`.
pub const ENTITLEMENT_KAS_INFO_ALLOW: u64 = 1 << 3;
