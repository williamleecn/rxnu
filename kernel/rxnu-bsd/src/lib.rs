#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-bsd` (`v18.0.0` GA) — 100% `#![forbid(unsafe_code)]` BSD/POSIX subsystem, 64-bit `Commpage` (`v14`),
//! modular `RamFs` + `UnifiedBufferCache` + `rxnu-apfs` VFS, `kqueue`/`kevent64`/`kevent_qos`,
//! 64-bit `Mach-O` + `/usr/lib/dyld`, `dyld` Shared Region Slide v2/v3 (`#294`/`#536`) + `SharedDylibAccelerator`,
//! System V Shared Memory (`#262..#265`), `kdebug` (`#177..#180`), `AMFI`, `Seatbelt Sandbox`,
//! `AppleSystemPolicy` (`HOST_SYSPOLICYD_PORT = 29`), `codesign_alloc`, & `posix_spawn`/`fork`/`wait4`.

extern crate alloc;

pub mod amfi;
pub mod amfi_consts;
pub mod bsm_audit;
pub mod bsm_audit_consts;
pub mod coalition_persona;
pub mod coalition_persona_consts;
pub mod codesign;
pub mod codesign_alloc;
pub mod codesign_consts;
pub mod commpage;
pub mod connectx;
pub mod connectx_consts;
pub mod csr_maplink;
pub mod csr_maplink_consts;
pub mod dylib_cache;
pub mod dylib_cache_consts;
pub mod endpoint_sec;
pub mod endpoint_sec_consts;
pub mod errno;
pub mod eventlink;
pub mod eventlink_consts;
pub mod fdinfo_ext;
pub mod fdinfo_ext_consts;
pub mod graft_pgo;
pub mod graft_pgo_consts;
pub mod guarded_fd;
pub mod guarded_fd_consts;
pub mod ipc_tty;
pub mod kauth_cred;
pub mod kdebug;
pub mod kdebug_consts;
pub mod kqueue;
pub mod mac_label;
pub mod mac_label_consts;
pub mod mach_bridge_time;
pub mod mach_bridge_time_consts;
pub mod mach_exc;
pub mod mach_exc_consts;
pub mod mach_fat;
pub mod macho;
pub mod necp;
pub mod necp_consts;
pub mod net_tracker_qos;
pub mod net_tracker_qos_consts;
pub mod nvram;
pub mod nvram_consts;
pub mod os_reason;
pub mod os_reason_consts;
pub mod posix_sem;
pub mod posix_sem_consts;
pub mod posix_spawn_abi;
pub mod proc;
pub mod psynch;
pub mod psynch_consts;
pub mod psynch_global;
pub mod rlimit_ledger;
pub mod rlimit_ledger_consts;
pub mod sandbox;
pub mod sandbox_consts;
pub mod sandbox_mac;
pub mod sched;
pub mod sfi_policy;
pub mod sfi_policy_consts;
pub mod shared_region;
pub mod shared_region_consts;
pub mod signal;
pub mod skywalk;
pub mod skywalk_consts;
pub mod sock_batch;
pub mod sock_batch_consts;
pub mod stackshot;
pub mod stackshot_consts;
pub mod sys_override;
pub mod sys_override_consts;
pub mod syscall;
pub mod syscall_reject;
pub mod syscall_reject_consts;
pub mod sysv_shm;
pub mod sysv_shm_consts;
pub mod tty_consts;
pub mod ubc;
pub mod user_images;
pub mod uuid_policy;
pub mod uuid_policy_consts;
pub mod vballoon;
pub mod vballoon_consts;
pub mod vconsole;
pub mod vconsole_consts;
pub mod vcrypto;
pub mod vcrypto_consts;
pub mod vfs;
pub mod vscsi;
pub mod vscsi_consts;
pub mod vsock;
pub mod vsock_consts;
pub mod work_interval;
pub mod work_interval_consts;
