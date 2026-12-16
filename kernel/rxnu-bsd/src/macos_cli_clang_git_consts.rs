#![forbid(unsafe_code)]

//! Wave 1 Track A5 — Native macOS `x86_64-apple-darwin` `clang` / `ld64.lld` & `git`
//! Multiprocess `posix_spawn` (`#244`), `execve` (`#59`), `wait4` (`#7`), VFS & Self-Contained
//! `/usr/local/sdk` C SDK / `libSystem.tbd` Constants (Rule 3).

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

/// Darwin `bsd/sys/spawn.h`: reset effective UID/GID to real UID/GID (`0x0001`).
pub const POSIX_SPAWN_RESETIDS: u16 = 0x0001;

/// Darwin `bsd/sys/spawn.h`: assign child process group from `psa_pgroup` (`0x0002`).
pub const POSIX_SPAWN_SETPGROUP: u16 = 0x0002;

/// Darwin `bsd/sys/spawn.h`: force signals in `psa_sigdefault` to `SIG_DFL` (`0x0004`).
pub const POSIX_SPAWN_SETSIGDEF: u16 = 0x0004;

/// Darwin `bsd/sys/spawn.h`: replace child signal mask with `psa_sigmask` (`0x0008`).
pub const POSIX_SPAWN_SETSIGMASK: u16 = 0x0008;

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

/// Darwin `bsd/sys/spawn.h`: close all FDs not explicitly opened/duped/inherited (`0x4000`).
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: u16 = 0x4000;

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

// ============================================================================
// 6. Self-Contained `/usr/local/sdk` Darwin `x86_64` C SDK Paths & Stubs
// ============================================================================

/// Default in-VFS Darwin C SDK sysroot path (`clang -isysroot /usr/local/sdk` or `SDKROOT=/usr/local/sdk`).
pub const RXNU_DARWIN_SDK_ROOT: &str = "/usr/local/sdk";
pub const RXNU_DARWIN_SDK_USR_DIR: &str = "/usr/local/sdk/usr";
pub const RXNU_DARWIN_SDK_INCLUDE_DIR: &str = "/usr/local/sdk/usr/include";
pub const RXNU_DARWIN_SDK_SYS_INCLUDE_DIR: &str = "/usr/local/sdk/usr/include/sys";
pub const RXNU_DARWIN_SDK_LIB_DIR: &str = "/usr/local/sdk/usr/lib";

/// Minimal Apple `SDKSettings.json` recognized by native `x86_64-apple-darwin` `clang` driver.
pub const SDK_SETTINGS_JSON: &str = r#"{"CanonicalName":"macosx15.0","DisplayName":"macOS 15.0","MinimalDisplayName":"15.0","MaximumDeploymentTarget":"15.0.99","Version":"15.0","SupportedTargets":{"macosx":{"Archs":["x86_64"],"BuildVersionPlatformID":"1","LLVMTargetTripleEnvironment":"","LLVMTargetTripleOS":"macosx","LLVMTargetTripleVendor":"apple","SystemPrefix":""}}}"#;

/// Exported `libSystem.B.dylib` symbols (sorted lexicographically for TBD v4 & Mach-O `LC_DYLD_EXPORTS_TRIE`).
pub const SDK_LIBSYSTEM_EXPORTS: &[&str] = &[
    "__Exit",
    "___darwin_check_fd_set_overflow",
    "___error",
    "___snprintf_chk",
    "___sprintf_chk",
    "___stack_chk_fail",
    "___stack_chk_guard",
    "___stderrp",
    "___stdinp",
    "___stdoutp",
    "__exit",
    "_abort",
    "_abs",
    "_access",
    "_atexit",
    "_atoi",
    "_atol",
    "_atoll",
    "_bsearch",
    "_calloc",
    "_chdir",
    "_chmod",
    "_close",
    "_dup",
    "_dup2",
    "_execv",
    "_execve",
    "_execvp",
    "_exit",
    "_fchdir",
    "_fchmod",
    "_fclose",
    "_fcntl",
    "_fdopen",
    "_feof",
    "_ferror",
    "_fflush",
    "_fgetc",
    "_fgets",
    "_fopen",
    "_fork",
    "_fprintf",
    "_fputc",
    "_fputs",
    "_fread",
    "_free",
    "_freopen",
    "_fseek",
    "_fstat$INODE64",
    "_fsync",
    "_ftell",
    "_ftruncate",
    "_fwrite",
    "_getc",
    "_getchar",
    "_getcwd",
    "_getenv",
    "_getegid",
    "_geteuid",
    "_getgid",
    "_getpid",
    "_getppid",
    "_getuid",
    "_isatty",
    "_labs",
    "_lseek",
    "_lstat$INODE64",
    "_malloc",
    "_memchr",
    "_memcmp",
    "_memcpy",
    "_memmove",
    "_memset",
    "_mkdir",
    "_mmap",
    "_mprotect",
    "_munmap",
    "_open",
    "_openat",
    "_perror",
    "_pipe",
    "_pread",
    "_printf",
    "_putc",
    "_putchar",
    "_puts",
    "_pwrite",
    "_qsort",
    "_read",
    "_readlink",
    "_realloc",
    "_remove",
    "_rename",
    "_rewind",
    "_rmdir",
    "_setenv",
    "_sleep",
    "_snprintf",
    "_sprintf",
    "_stat$INODE64",
    "_strcat",
    "_strchr",
    "_strcmp",
    "_strcpy",
    "_strdup",
    "_strerror",
    "_strlen",
    "_strncat",
    "_strncmp",
    "_strncpy",
    "_strnlen",
    "_strrchr",
    "_strstr",
    "_strtol",
    "_strtoll",
    "_strtoul",
    "_strtoull",
    "_symlink",
    "_system",
    "_umask",
    "_unlink",
    "_unsetenv",
    "_usleep",
    "_vfprintf",
    "_vfork",
    "_vprintf",
    "_vsnprintf",
    "_wait",
    "_wait4",
    "_waitpid",
    "_write",
    "dyld_stub_binder",
];

/// Self-contained C SDK header `(relative_path_under_usr_include, header_contents)` table.
pub const SDK_C_HEADERS: &[(&str, &str)] = &[
    (
        "sys/cdefs.h",
        "#ifndef _SYS_CDEFS_H_\n#define _SYS_CDEFS_H_\n#ifdef __cplusplus\n#define __BEGIN_DECLS extern \"C\" {\n#define __END_DECLS }\n#else\n#define __BEGIN_DECLS\n#define __END_DECLS\n#endif\n#define __DARWIN_INODE64(sym) __asm(\"_\" #sym \"$INODE64\")\n#endif\n",
    ),
    (
        "sys/types.h",
        "#ifndef _SYS_TYPES_H_\n#define _SYS_TYPES_H_\n#include <sys/cdefs.h>\n#include <stddef.h>\n#include <stdint.h>\ntypedef long ssize_t;\ntypedef long long off_t;\ntypedef int pid_t;\ntypedef unsigned int uid_t;\ntypedef unsigned int gid_t;\ntypedef unsigned short mode_t;\ntypedef int dev_t;\ntypedef unsigned long long ino_t;\ntypedef unsigned short nlink_t;\ntypedef long long blkcnt_t;\ntypedef int blksize_t;\ntypedef long time_t;\ntypedef unsigned int useconds_t;\n#endif\n",
    ),
    (
        "stdint.h",
        "#ifndef _STDINT_H_\n#define _STDINT_H_\ntypedef signed char int8_t;\ntypedef short int16_t;\ntypedef int int32_t;\ntypedef long long int64_t;\ntypedef unsigned char uint8_t;\ntypedef unsigned short uint16_t;\ntypedef unsigned int uint32_t;\ntypedef unsigned long long uint64_t;\ntypedef long intptr_t;\ntypedef unsigned long uintptr_t;\ntypedef long intmax_t;\ntypedef unsigned long uintmax_t;\n#define INT8_MIN (-128)\n#define INT16_MIN (-32768)\n#define INT32_MIN (-2147483647 - 1)\n#define INT64_MIN (-9223372036854775807LL - 1)\n#define INT8_MAX 127\n#define INT16_MAX 32767\n#define INT32_MAX 2147483647\n#define INT64_MAX 9223372036854775807LL\n#define UINT8_MAX 255U\n#define UINT16_MAX 65535U\n#define UINT32_MAX 4294967295U\n#define UINT64_MAX 18446744073709551615ULL\n#define SIZE_MAX 18446744073709551615UL\n#endif\n",
    ),
    (
        "stddef.h",
        "#ifndef _STDDEF_H_\n#define _STDDEF_H_\ntypedef __SIZE_TYPE__ size_t;\ntypedef __PTRDIFF_TYPE__ ptrdiff_t;\n#ifndef NULL\n#ifdef __cplusplus\n#define NULL 0\n#else\n#define NULL ((void *)0)\n#endif\n#endif\n#define offsetof(t, d) __builtin_offsetof(t, d)\n#endif\n",
    ),
    (
        "stdarg.h",
        "#ifndef _STDARG_H_\n#define _STDARG_H_\ntypedef __builtin_va_list va_list;\n#define va_start(ap, param) __builtin_va_start(ap, param)\n#define va_end(ap) __builtin_va_end(ap)\n#define va_arg(ap, type) __builtin_va_arg(ap, type)\n#define va_copy(dest, src) __builtin_va_copy(dest, src)\n#endif\n",
    ),
    (
        "stdbool.h",
        "#ifndef _STDBOOL_H_\n#define _STDBOOL_H_\n#ifndef __cplusplus\n#define bool _Bool\n#define true 1\n#define false 0\n#endif\n#define __bool_true_false_are_defined 1\n#endif\n",
    ),
    (
        "errno.h",
        "#ifndef _ERRNO_H_\n#define _ERRNO_H_\n#include <sys/cdefs.h>\n__BEGIN_DECLS\nextern int *__error(void);\n#define errno (*__error())\n#define EPERM 1\n#define ENOENT 2\n#define ESRCH 3\n#define EINTR 4\n#define EIO 5\n#define ENXIO 6\n#define E2BIG 7\n#define ENOEXEC 8\n#define EBADF 9\n#define ECHILD 10\n#define ENOMEM 12\n#define EACCES 13\n#define EFAULT 14\n#define EBUSY 16\n#define EEXIST 17\n#define ENOTDIR 20\n#define EISDIR 21\n#define EINVAL 22\n#define EMFILE 24\n#define ENOSPC 28\n#define ESPIPE 29\n#define EROFS 30\n#define EPIPE 32\n#define ERANGE 34\n#define EAGAIN 35\n#define EWOULDBLOCK EAGAIN\n#define ENOSYS 78\n__END_DECLS\n#endif\n",
    ),
    (
        "fcntl.h",
        "#ifndef _FCNTL_H_\n#define _FCNTL_H_\n#include <sys/types.h>\n__BEGIN_DECLS\n#define O_RDONLY 0x0000\n#define O_WRONLY 0x0001\n#define O_RDWR 0x0002\n#define O_ACCMODE 0x0003\n#define O_NONBLOCK 0x0004\n#define O_APPEND 0x0008\n#define O_NOFOLLOW 0x0100\n#define O_CREAT 0x0200\n#define O_TRUNC 0x0400\n#define O_EXCL 0x0800\n#define O_DIRECTORY 0x00100000\n#define O_SYMLINK 0x00200000\n#define O_CLOEXEC 0x01000000\n#define FD_CLOEXEC 1\n#define F_DUPFD 0\n#define F_GETFD 1\n#define F_SETFD 2\n#define F_GETFL 3\n#define F_SETFL 4\n#define F_GETPATH 50\n#define AT_FDCWD (-2)\nint open(const char *path, int oflag, ...);\nint openat(int fd, const char *path, int oflag, ...);\nint fcntl(int fd, int cmd, ...);\n__END_DECLS\n#endif\n",
    ),
    (
        "sys/stat.h",
        "#ifndef _SYS_STAT_H_\n#define _SYS_STAT_H_\n#include <sys/types.h>\n__BEGIN_DECLS\nstruct timespec { time_t tv_sec; long tv_nsec; };\nstruct stat {\n    dev_t st_dev; mode_t st_mode; nlink_t st_nlink; ino_t st_ino;\n    uid_t st_uid; gid_t st_gid; dev_t st_rdev;\n    struct timespec st_atimespec; struct timespec st_mtimespec;\n    struct timespec st_ctimespec; struct timespec st_birthtimespec;\n    off_t st_size; blkcnt_t st_blocks; blksize_t st_blksize;\n    uint32_t st_flags; uint32_t st_gen; int32_t st_lspare; int64_t st_qspare[2];\n};\n#define S_IFMT 0170000\n#define S_IFDIR 0040000\n#define S_IFREG 0100000\n#define S_IFLNK 0120000\n#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)\n#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)\n#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)\nint stat(const char *path, struct stat *buf) __DARWIN_INODE64(stat);\nint lstat(const char *path, struct stat *buf) __DARWIN_INODE64(lstat);\nint fstat(int fd, struct stat *buf) __DARWIN_INODE64(fstat);\nint mkdir(const char *path, mode_t mode);\nint chmod(const char *path, mode_t mode);\nint fchmod(int fd, mode_t mode);\nmode_t umask(mode_t cmask);\n__END_DECLS\n#endif\n",
    ),
    (
        "sys/wait.h",
        "#ifndef _SYS_WAIT_H_\n#define _SYS_WAIT_H_\n#include <sys/types.h>\n__BEGIN_DECLS\n#define WNOHANG 0x00000001\n#define WUNTRACED 0x00000002\n#define WIFEXITED(x) (((x) & 0177) == 0)\n#define WEXITSTATUS(x) (((x) >> 8) & 0x000000ff)\n#define WIFSIGNALED(x) ((((x) & 0177) != 0177) && (((x) & 0177) != 0))\n#define WTERMSIG(x) ((x) & 0177)\nstruct rusage;\npid_t wait(int *stat_loc);\npid_t waitpid(pid_t pid, int *stat_loc, int options);\npid_t wait4(pid_t pid, int *stat_loc, int options, struct rusage *rusage);\n__END_DECLS\n#endif\n",
    ),
    (
        "sys/mman.h",
        "#ifndef _SYS_MMAN_H_\n#define _SYS_MMAN_H_\n#include <sys/types.h>\n__BEGIN_DECLS\n#define PROT_NONE 0x00\n#define PROT_READ 0x01\n#define PROT_WRITE 0x02\n#define PROT_EXEC 0x04\n#define MAP_SHARED 0x0001\n#define MAP_PRIVATE 0x0002\n#define MAP_FIXED 0x0010\n#define MAP_JIT 0x0800\n#define MAP_ANON 0x1000\n#define MAP_ANONYMOUS MAP_ANON\n#define MAP_FAILED ((void *)-1)\nvoid *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);\nint munmap(void *addr, size_t len);\nint mprotect(void *addr, size_t len, int prot);\n__END_DECLS\n#endif\n",
    ),
    (
        "stdio.h",
        "#ifndef _STDIO_H_\n#define _STDIO_H_\n#include <sys/cdefs.h>\n#include <stddef.h>\n#include <stdarg.h>\n__BEGIN_DECLS\ntypedef struct __sFILE FILE;\nextern FILE *__stdinp;\nextern FILE *__stdoutp;\nextern FILE *__stderrp;\n#define stdin __stdinp\n#define stdout __stdoutp\n#define stderr __stderrp\n#define EOF (-1)\n#define SEEK_SET 0\n#define SEEK_CUR 1\n#define SEEK_END 2\nint printf(const char *fmt, ...);\nint fprintf(FILE *stream, const char *fmt, ...);\nint sprintf(char *str, const char *fmt, ...);\nint snprintf(char *str, size_t size, const char *fmt, ...);\nint vprintf(const char *fmt, va_list ap);\nint vfprintf(FILE *stream, const char *fmt, va_list ap);\nint vsnprintf(char *str, size_t size, const char *fmt, va_list ap);\nint puts(const char *s);\nint fputs(const char *s, FILE *stream);\nint putchar(int c);\nint fputc(int c, FILE *stream);\nint putc(int c, FILE *stream);\nint getchar(void);\nint fgetc(FILE *stream);\nint getc(FILE *stream);\nchar *fgets(char *s, int n, FILE *stream);\nFILE *fopen(const char *path, const char *mode);\nFILE *fdopen(int fd, const char *mode);\nFILE *freopen(const char *path, const char *mode, FILE *stream);\nsize_t fread(void *ptr, size_t size, size_t nitems, FILE *stream);\nsize_t fwrite(const void *ptr, size_t size, size_t nitems, FILE *stream);\nint fseek(FILE *stream, long offset, int whence);\nlong ftell(FILE *stream);\nvoid rewind(FILE *stream);\nint fflush(FILE *stream);\nint fclose(FILE *stream);\nint feof(FILE *stream);\nint ferror(FILE *stream);\nvoid perror(const char *s);\nint remove(const char *path);\nint rename(const char *oldpath, const char *newpath);\n__END_DECLS\n#endif\n",
    ),
    (
        "stdlib.h",
        "#ifndef _STDLIB_H_\n#define _STDLIB_H_\n#include <sys/cdefs.h>\n#include <stddef.h>\n__BEGIN_DECLS\n#define EXIT_SUCCESS 0\n#define EXIT_FAILURE 1\nvoid *malloc(size_t size);\nvoid *calloc(size_t count, size_t size);\nvoid *realloc(void *ptr, size_t size);\nvoid free(void *ptr);\nvoid exit(int status) __attribute__((noreturn));\nvoid _Exit(int status) __attribute__((noreturn));\nvoid abort(void) __attribute__((noreturn));\nint atexit(void (*func)(void));\nchar *getenv(const char *name);\nint setenv(const char *name, const char *value, int overwrite);\nint unsetenv(const char *name);\nint system(const char *command);\nint atoi(const char *str);\nlong atol(const char *str);\nlong long atoll(const char *str);\nlong strtol(const char *str, char **endptr, int base);\nlong long strtoll(const char *str, char **endptr, int base);\nunsigned long strtoul(const char *str, char **endptr, int base);\nunsigned long long strtoull(const char *str, char **endptr, int base);\nint abs(int x);\nlong labs(long x);\nvoid qsort(void *base, size_t nel, size_t width, int (*compar)(const void *, const void *));\nvoid *bsearch(const void *key, const void *base, size_t nel, size_t width, int (*compar)(const void *, const void *));\n__END_DECLS\n#endif\n",
    ),
    (
        "string.h",
        "#ifndef _STRING_H_\n#define _STRING_H_\n#include <sys/cdefs.h>\n#include <stddef.h>\n__BEGIN_DECLS\nvoid *memcpy(void *dst, const void *src, size_t n);\nvoid *memmove(void *dst, const void *src, size_t n);\nvoid *memset(void *b, int c, size_t len);\nint memcmp(const void *s1, const void *s2, size_t n);\nvoid *memchr(const void *s, int c, size_t n);\nsize_t strlen(const char *s);\nsize_t strnlen(const char *s, size_t maxlen);\nint strcmp(const char *s1, const char *s2);\nint strncmp(const char *s1, const char *s2, size_t n);\nchar *strcpy(char *dst, const char *src);\nchar *strncpy(char *dst, const char *src, size_t n);\nchar *strcat(char *s1, const char *s2);\nchar *strncat(char *s1, const char *s2, size_t n);\nchar *strchr(const char *s, int c);\nchar *strrchr(const char *s, int c);\nchar *strstr(const char *haystack, const char *needle);\nchar *strdup(const char *s1);\nchar *strerror(int errnum);\n__END_DECLS\n#endif\n",
    ),
    (
        "unistd.h",
        "#ifndef _UNISTD_H_\n#define _UNISTD_H_\n#include <sys/types.h>\n__BEGIN_DECLS\n#define STDIN_FILENO 0\n#define STDOUT_FILENO 1\n#define STDERR_FILENO 2\n#define F_OK 0\n#define X_OK 1\n#define W_OK 2\n#define R_OK 4\nssize_t read(int fd, void *buf, size_t nbyte);\nssize_t write(int fd, const void *buf, size_t nbyte);\nssize_t pread(int fd, void *buf, size_t nbyte, off_t offset);\nssize_t pwrite(int fd, const void *buf, size_t nbyte, off_t offset);\nint close(int fd);\noff_t lseek(int fd, off_t offset, int whence);\nint unlink(const char *path);\nint rmdir(const char *path);\nint chdir(const char *path);\nint fchdir(int fd);\nchar *getcwd(char *buf, size_t size);\nint dup(int fd);\nint dup2(int fd, int fd2);\nint pipe(int fildes[2]);\npid_t fork(void);\npid_t vfork(void);\nint execve(const char *path, char *const argv[], char *const envp[]);\nint execv(const char *path, char *const argv[]);\nint execvp(const char *file, char *const argv[]);\nvoid _exit(int status) __attribute__((noreturn));\npid_t getpid(void);\npid_t getppid(void);\nuid_t getuid(void);\nuid_t geteuid(void);\ngid_t getgid(void);\ngid_t getegid(void);\nint access(const char *path, int amode);\nint isatty(int fd);\nunsigned int sleep(unsigned int seconds);\nint usleep(useconds_t usec);\nint fsync(int fd);\nint ftruncate(int fd, off_t length);\nint symlink(const char *path1, const char *path2);\nssize_t readlink(const char *path, char *buf, size_t bufsize);\n__END_DECLS\n#endif\n",
    ),
];
