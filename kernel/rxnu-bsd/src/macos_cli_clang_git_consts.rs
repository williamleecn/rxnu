#![forbid(unsafe_code)]

//! Wave 1 Track A5 — Native macOS `x86_64-apple-darwin` `clang` / `ld64.lld` & `git`
//! Multiprocess `posix_spawn` (`#244`), `execve` (`#59`), `wait4` (`#7`), VFS & Self-Contained
//! `/usr/local/sdk` C SDK / `libSystem.tbd` Constants (Rule 3).

#[path = "macos_cli_clang_git_consts_p64.rs"]
mod macos_cli_clang_git_consts_p64;
pub use self::macos_cli_clang_git_consts_p64::*;

/// Minimum valid user-space canonical virtual address on `x86_64-apple-darwin` (above page 0).
pub const DARWIN_USER_MIN_VA: u64 = 0x0000_0000_0000_1000;

/// Maximum valid user-space canonical virtual address on 48-bit `x86_64`.
pub const DARWIN_USER_MAX_VA: u64 = 0x0000_7FFF_FFFF_F000;

// ============================================================================
// 1. Darwin 24 `x86_64` `struct _posix_spawn_args_desc` (`xnu/bsd/sys/spawn_internal.h`)
// ============================================================================

/// Exact LP64 `x86_64` byte size of `struct _posix_spawn_args_desc` (`6 * 8 = 48` bytes).
pub const POSIX_SPAWN_ARGS_DESC_BYTES: usize = 48;

/// `+0x00` (`__darwin_size_t`): serialized byte size of `*attrp`.
pub const PSAD_OFF_ATTR_SIZE: usize = 0;

/// `+0x08` (`_posix_spawnattr_t`): user virtual address of `struct _posix_spawnattr`.
pub const PSAD_OFF_ATTRP: usize = 8;

/// `+0x10` (`__darwin_size_t`): serialized byte size of `*file_actions`.
pub const PSAD_OFF_FILE_ACTIONS_SIZE: usize = 16;

/// `+0x18` (`_posix_spawn_file_actions_t`): user virtual address of `struct _posix_spawn_file_actions`.
pub const PSAD_OFF_FILE_ACTIONS: usize = 24;

/// `+0x20` (`__darwin_size_t`): serialized byte size of `*port_actions`.
pub const PSAD_OFF_PORT_ACTIONS_SIZE: usize = 32;

/// `+0x28` (`_posix_spawn_port_actions_t`): user virtual address of `struct _posix_spawn_port_actions`.
pub const PSAD_OFF_PORT_ACTIONS: usize = 40;

// ============================================================================
// 2. Darwin 24 `x86_64` `struct _posix_spawnattr` & `POSIX_SPAWN_*` Flags
// ============================================================================

/// Minimum prefix of `struct _posix_spawnattr` covering `psa_flags`, `psa_sigdefault`, `psa_sigmask`, `psa_pgroup`.
pub const PSA_MIN_BYTES: usize = 16;

/// Maximum `attr_size` accepted from user space (`1 MiB`, accommodating large Darwin 24 spawn attributes).
pub const PSA_MAX_BYTES: usize = 1_048_576;

/// Prefix bytes copied in from `_posix_spawnattr` covering all parsed Darwin 24 header fields.
pub const PSA_READ_PREFIX_BYTES: usize = 4096;

/// `+0x00` (`short` / `u16` + 2B alignment padding): `psa_flags`.
pub const PSA_OFF_FLAGS: usize = 0;

/// `+0x04` (`sigset_t` / `u32`): `psa_sigdefault` (`POSIX_SPAWN_SETSIGDEF`).
pub const PSA_OFF_SIGDEFAULT: usize = 4;

/// `+0x08` (`sigset_t` / `u32`): `psa_sigmask` (`POSIX_SPAWN_SETSIGMASK`).
pub const PSA_OFF_SIGMASK: usize = 8;

/// `+0x0C` (`pid_t` / `i32`): `psa_pgroup` (`POSIX_SPAWN_SETPGROUP`).
pub const PSA_OFF_PGROUP: usize = 12;

/// `+0x10` (`cpu_type_t[4]` / `[i32; 4]`, 16 bytes): `psa_binprefs`.
pub const PSA_OFF_BINPREFS: usize = 16;

/// `+0x20` (`int` / `i32`): `psa_pcontrol`.
pub const PSA_OFF_PCONTROL: usize = 32;

/// `+0x24` (`int` / `i32`): `psa_apptype`.
pub const PSA_OFF_APPTYPE: usize = 36;

/// `+0x44` (`int` / `i32`): `psa_priority` (relative importance / sched param priority).
pub const PSA_OFF_PRIORITY: usize = 68;

/// `+0x94` (`uint32_t` / `u32`): `psa_crash_behavior` (`POSIX_SPAWN_PANIC_ON_*`).
pub const PSA_OFF_CRASH_BEHAVIOR: usize = 148;

/// Darwin `bsd/sys/spawn.h`: reset effective UID/GID to real UID/GID (`0x0001`).
pub const POSIX_SPAWN_RESETIDS: u16 = 0x0001;

/// Darwin `bsd/sys/spawn.h`: assign child process group from `psa_pgroup` (`0x0002`).
pub const POSIX_SPAWN_SETPGROUP: u16 = 0x0002;

/// Darwin `bsd/sys/spawn.h`: force signals in `psa_sigdefault` to `SIG_DFL` (`0x0004`).
pub const POSIX_SPAWN_SETSIGDEF: u16 = 0x0004;

/// Darwin `bsd/sys/spawn.h`: replace child signal mask with `psa_sigmask` (`0x0008`).
pub const POSIX_SPAWN_SETSIGMASK: u16 = 0x0008;

/// Darwin `bsd/sys/spawn.h`: set child scheduling parameters (`0x0010`).
pub const POSIX_SPAWN_SETSCHEDPARAM: u16 = 0x0010;

/// Darwin `bsd/sys/spawn.h`: set child scheduler policy & parameters (`0x0020`).
pub const POSIX_SPAWN_SETSCHEDULER: u16 = 0x0020;

/// Darwin `bsd/sys/spawn.h`: `posix_spawn` acts as in-place `execve` on the caller (`0x0040`).
pub const POSIX_SPAWN_SETEXEC: u16 = 0x0040;

/// Darwin `bsd/sys/spawn.h`: start child suspended awaiting `SIGCONT` / debugger (`0x0080`).
pub const POSIX_SPAWN_START_SUSPENDED: u16 = 0x0080;

/// Darwin `bsd/sys/spawn.h`: `_POSIX_SPAWN_DISABLE_ASLR` (`0x0100`).
pub const POSIX_SPAWN_DISABLE_ASLR: u16 = 0x0100;

/// Darwin `bsd/sys/spawn.h`: `_POSIX_SPAWN_NANO_ALLOCATOR` (`0x0200`).
pub const POSIX_SPAWN_NANO_ALLOCATOR: u16 = 0x0200;

/// Darwin `bsd/sys/spawn.h`: create a new session in the child (`setsid`, `0x0400`).
pub const POSIX_SPAWN_SETSID: u16 = 0x0400;

/// Darwin `bsd/sys/spawn.h`: `_POSIX_SPAWN_RESLIDE` (`0x0800`).
pub const POSIX_SPAWN_RESLIDE: u16 = 0x0800;

/// Darwin `bsd/sys/spawn.h`: `_POSIX_SPAWN_FORCE_4K_PAGES` (`0x1000`).
pub const POSIX_SPAWN_FORCE_4K_PAGES: u16 = 0x1000;

/// Darwin `bsd/sys/spawn.h`: `_POSIX_SPAWN_ALLOW_DATA_EXEC` (`0x2000`).
pub const POSIX_SPAWN_ALLOW_DATA_EXEC: u16 = 0x2000;

/// Darwin `bsd/sys/spawn.h`: close all FDs not explicitly opened/duped/inherited (`0x4000`).
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: u16 = 0x4000;

/// Darwin `bsd/sys/spawn.h`: `_POSIX_SPAWN_HIGH_BITS_ASLR` (`0x8000`).
pub const POSIX_SPAWN_HIGH_BITS_ASLR: u16 = 0x8000;

/// Darwin `bsd/sys/spawn.h`: process control actions on resource starvation (`psa_pcontrol`).
pub const POSIX_SPAWN_PCONTROL_NONE: i32 = 0x0000;
pub const POSIX_SPAWN_PCONTROL_THROTTLE: i32 = 0x0001;
pub const POSIX_SPAWN_PCONTROL_SUSPEND: i32 = 0x0002;
pub const POSIX_SPAWN_PCONTROL_KILL: i32 = 0x0003;

/// Darwin 25 `bsd/sys/spawn.h`: panic-on-crash/exit/spawn-fail flags (`psa_crash_behavior`).
pub const POSIX_SPAWN_PANIC_ON_CRASH: u32 = 0x1;
pub const POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT: u32 = 0x2;
pub const POSIX_SPAWN_PANIC_ON_EXIT: u32 = 0x4;
pub const POSIX_SPAWN_PANIC_ON_SPAWN_FAIL: u32 = 0x8;

// ============================================================================
// 3. Darwin 24 `x86_64` `_posix_spawn_file_actions` & `_psfa_action_t` Layout
// ============================================================================

/// Darwin `PATH_MAX` (`sys/syslimits.h`).
pub const DARWIN_PATH_MAX: usize = 1024;

/// 8-byte header (`int psfa_act_alloc` at `+0`, `int psfa_act_count` at `+4`) preceding `psfa_act_acts[]`.
pub const PSFA_HEADER_BYTES: usize = 8;

/// `+0x00` (`i32`): `psfa_act_alloc` (allocated action capacity in user space).
pub const PSFA_OFF_ACT_ALLOC: usize = 0;

/// `+0x04` (`i32`): `psfa_act_count` (number of active `_psfa_action_t` entries).
pub const PSFA_OFF_ACT_COUNT: usize = 4;

/// Exact Darwin 24 `x86_64` `sizeof(_psfa_action_t)`:
/// `4B psfaa_type + 4B psfaa_filedes + 1032B union(openargs: 4B oflag + 2B mode + 1024B path + 2B pad) = 1040` bytes.
pub const PSFA_ACTION_STRIDE_X86_64: usize = 1040;

/// Maximum `file_actions` entries accepted per `posix_spawn` call (`256` -> `266,248` bytes max).
pub const PSFA_MAX_ACTIONS: usize = 256;

/// Maximum `file_actions_size` accepted from user space.
pub const PSFA_MAX_TOTAL_BYTES: usize =
    PSFA_HEADER_BYTES + PSFA_MAX_ACTIONS * PSFA_ACTION_STRIDE_X86_64;

/// `+0x00` inside `_psfa_action_t` (`psfa_t` / `u32`): action discriminant.
pub const PSFA_ACT_OFF_TYPE: usize = 0;

/// `+0x04` inside `_psfa_action_t` (`i32` `psfaa_filedes` or `u32` `psfaa_fileport`).
pub const PSFA_ACT_OFF_FILEDES: usize = 4;

/// `+0x08` inside `_psfa_action_t` for `PSFA_OPEN` (`i32` `psfao_oflag`).
pub const PSFA_OPEN_OFF_OFLAG: usize = 8;

/// `+0x0C` inside `_psfa_action_t` for `PSFA_OPEN` (`mode_t` / `u16` `psfao_mode`).
pub const PSFA_OPEN_OFF_MODE: usize = 12;

/// `+0x0E` inside `_psfa_action_t` for `PSFA_OPEN` (`char psfao_path[PATH_MAX]` = `1024` bytes, `+14..+1038`).
pub const PSFA_OPEN_OFF_PATH: usize = 14;

/// `+0x08` inside `_psfa_action_t` for `PSFA_DUP2` & `PSFA_FILEPORT_DUP2` (`i32` `psfad_newfiledes`).
pub const PSFA_DUP2_OFF_NEWFILEDES: usize = 8;

/// `+0x08` inside `_psfa_action_t` for `PSFA_CHDIR` (`char psfac_path[PATH_MAX]` = `1024` bytes, `+8..+1032`).
pub const PSFA_CHDIR_OFF_PATH: usize = 8;

/// `psfa_t` discriminant `0`: `posix_spawn_file_actions_addopen`.
pub const PSFA_OPEN: u32 = 0;

/// `psfa_t` discriminant `1`: `posix_spawn_file_actions_addclose`.
pub const PSFA_CLOSE: u32 = 1;

/// `psfa_t` discriminant `2`: `posix_spawn_file_actions_adddup2`.
pub const PSFA_DUP2: u32 = 2;

/// `psfa_t` discriminant `3`: `posix_spawn_file_actions_addinherit_np`.
pub const PSFA_INHERIT: u32 = 3;

/// `psfa_t` discriminant `4`: `posix_spawn_file_actions_add_fileport_dup2_np`.
pub const PSFA_FILEPORT_DUP2: u32 = 4;

/// `psfa_t` discriminant `5`: `posix_spawn_file_actions_addchdir_np`.
pub const PSFA_CHDIR: u32 = 5;

/// `psfa_t` discriminant `6`: `posix_spawn_file_actions_addfchdir_np`.
pub const PSFA_FCHDIR: u32 = 6;

// ============================================================================
// 4. Darwin 24 `x86_64` `_posix_spawn_port_actions` & `_ps_port_action_t` Layout
// ============================================================================

/// 8-byte header (`int pspa_alloc` at `+0`, `int pspa_count` at `+4`).
pub const PSPA_HEADER_BYTES: usize = 8;

/// Exact 24-byte stride of `_ps_port_action_t` (`port_type`, `mask`, `new_port`, `behavior`, `flavor`, `which`).
pub const PSPA_ACTION_STRIDE_X86_64: usize = 24;

/// Maximum Mach port actions accepted per `posix_spawn`.
pub const PSPA_MAX_ACTIONS: usize = 64;

/// Maximum `port_actions_size` accepted from user space.
pub const PSPA_MAX_TOTAL_BYTES: usize =
    PSPA_HEADER_BYTES + PSPA_MAX_ACTIONS * PSPA_ACTION_STRIDE_X86_64;

/// `pspa_t` `0`: `PSPA_SPECIAL` (`posix_spawnattr_setspecialport_np`).
pub const PSPA_SPECIAL: u32 = 0;

/// `pspa_t` `1`: `PSPA_EXCEPTION` (`posix_spawnattr_setexceptionports_np`).
pub const PSPA_EXCEPTION: u32 = 1;

/// `pspa_t` `2`: `PSPA_AU_SESSION`.
pub const PSPA_AU_SESSION: u32 = 2;

/// `pspa_t` `3`: `PSPA_IMP_WATCHPORTS`.
pub const PSPA_IMP_WATCHPORTS: u32 = 3;

// ============================================================================
// 5. Toolchain `argv` / `envp`, `wait4` `rusage`, VFS & VM Flag Constants
// ============================================================================

/// Maximum `argv` elements supported for `clang -> clang -cc1 -> ld64.lld` (`1024`, replacing `128`).
pub const CLANG_MAX_EXEC_ARGV: usize = 1024;

/// Maximum `envp` elements supported on `execve` / `posix_spawn` (`512`, replacing `128`).
pub const CLANG_MAX_EXEC_ENVP: usize = 512;

/// Maximum byte length of a single `argv[i]` or `envp[i]` C string (`16 KiB`).
pub const CLANG_MAX_SINGLE_ARG_BYTES: usize = 16_384;

/// Darwin `ARG_MAX` (`sys/syslimits.h`: `256 KiB` combined `argv + envp` payload budget).
pub const DARWIN_ARG_MAX_BYTES: usize = 262_144;

/// Exact LP64 `x86_64-apple-darwin` `sizeof(struct rusage)` (`16` bytes `ru_utime` + `16` bytes `ru_stime` + `14 * 8` counters = `144` bytes).
pub const DARWIN_RUSAGE_X86_64_BYTES: usize = 144;

/// Darwin `sys/fcntl.h` open & descriptor flags used by `clang`, `ld64.lld`, and `git`.
pub const DARWIN_O_RDONLY: i32 = 0x0000;
pub const DARWIN_O_WRONLY: i32 = 0x0001;
pub const DARWIN_O_RDWR: i32 = 0x0002;
pub const DARWIN_O_ACCMODE: i32 = 0x0003;
pub const DARWIN_O_NONBLOCK: i32 = 0x0004;
pub const DARWIN_O_APPEND: i32 = 0x0008;
pub const DARWIN_O_NOFOLLOW: i32 = 0x0100;
pub const DARWIN_O_CREAT: i32 = 0x0200;
pub const DARWIN_O_TRUNC: i32 = 0x0400;
pub const DARWIN_O_EXCL: i32 = 0x0800;
pub const DARWIN_O_DIRECTORY: i32 = 0x0010_0000;
pub const DARWIN_O_SYMLINK: i32 = 0x0020_0000;
pub const DARWIN_O_CLOEXEC: i32 = 0x0100_0000;
pub const DARWIN_FD_CLOEXEC: u32 = 0x0000_0001;

/// Darwin `S_IFMT` / `S_IFREG` / `S_IFDIR` / default `umask` constants.
pub const DARWIN_S_IFMT: u16 = 0o170000;
pub const DARWIN_S_IFREG: u16 = 0o100000;
pub const DARWIN_S_IFDIR: u16 = 0o040000;
pub const DARWIN_S_IFLNK: u16 = 0o120000;
pub const DARWIN_PERM_BITS_MASK: u16 = 0o7777;
pub const DARWIN_DEFAULT_UMASK: u16 = 0o0022;

/// Darwin `sys/mman.h` `mmap` flags including `MAP_JIT` (`0x0800`).
pub const DARWIN_MAP_SHARED: i32 = 0x0001;
pub const DARWIN_MAP_PRIVATE: i32 = 0x0002;
pub const DARWIN_MAP_FIXED: i32 = 0x0010;
pub const DARWIN_MAP_JIT: i32 = 0x0800;
pub const DARWIN_MAP_ANON: i32 = 0x1000;

/// Darwin `sys/wait.h` `wait4` / `waitpid` option flags.
pub const DARWIN_WNOHANG: i32 = 0x0001;
pub const DARWIN_WUNTRACED: i32 = 0x0002;

