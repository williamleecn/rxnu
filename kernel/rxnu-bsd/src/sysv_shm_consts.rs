//! Stage M60 (`v11.0.0` GA) — Authoritative Apple XNU System V Shared Memory (`sysv_shm`) ABI Constants
//! (`xnu/bsd/sys/ipc.h`, `xnu/bsd/sys/shm.h`, both under `#pragma pack(4)` on LP64 `x86_64`).

/// System V IPC key & creation flags (`bsd/sys/ipc.h`).
pub const IPC_PRIVATE: i32 = 0;
pub const IPC_CREAT: i32 = 0o01000; // 0x0200
pub const IPC_EXCL: i32 = 0o02000; // 0x0400
pub const IPC_NOWAIT: i32 = 0o04000; // 0x0800

/// System V IPC permission bits (`bsd/sys/ipc.h`).
pub const IPC_R: u16 = 0o00400;
pub const IPC_W: u16 = 0o00200;
pub const IPC_M: u16 = 0o10000;

/// System V IPC control commands (`bsd/sys/ipc.h`).
pub const IPC_RMID: i32 = 0;
pub const IPC_SET: i32 = 1;
pub const IPC_STAT: i32 = 2;

/// `shmat` (`#262`) attachment flags & alignment (`bsd/sys/shm.h`).
pub const SHM_R: u16 = IPC_R; // 0o00400
pub const SHM_W: u16 = IPC_W; // 0o00200
pub const SHM_RDONLY: i32 = 0o10000; // 0x1000
pub const SHM_RND: i32 = 0o20000; // 0x2000
pub const SHMLBA: u64 = 4096;

/// Exact LP64 `#pragma pack(4)` sizes of `struct __ipc_perm_new` (`24` bytes) and `struct __shmid_ds_new` (`76` bytes).
pub const DARWIN_IPC_PERM_SIZE: usize = 24;
pub const DARWIN_SHMID_DS_SIZE: usize = 76;

/// Field byte offsets inside 76-byte `#pragma pack(4)` `struct __shmid_ds_new` (`bsd/sys/shm.h`).
pub const SHMID_DS_OFF_UID: usize = 0;
pub const SHMID_DS_OFF_GID: usize = 4;
pub const SHMID_DS_OFF_CUID: usize = 8;
pub const SHMID_DS_OFF_CGID: usize = 12;
pub const SHMID_DS_OFF_MODE: usize = 16;
pub const SHMID_DS_OFF_SEQ: usize = 18;
pub const SHMID_DS_OFF_KEY: usize = 20;
pub const SHMID_DS_OFF_SEGSZ: usize = 24;
pub const SHMID_DS_OFF_LPID: usize = 32;
pub const SHMID_DS_OFF_CPID: usize = 36;
pub const SHMID_DS_OFF_NATTCH: usize = 40;
pub const SHMID_DS_OFF_ATIME: usize = 44;
pub const SHMID_DS_OFF_DTIME: usize = 52;
pub const SHMID_DS_OFF_CTIME: usize = 60;
pub const SHMID_DS_OFF_INTERNAL: usize = 68;

/// Internal allocation flags stored in `ipc_perm.mode` (`xnu/bsd/kern/sysv_shm.c`).
pub const SHMSEG_ALLOCATED: u16 = 0x0800;
pub const SHMSEG_REMOVED: u16 = 0x0200;

/// System V SHM subsystem capacity bounds (`SHMMNI`, `SHMMAX`, `SHMMIN`, `SHMSEG`).
pub const SHMMNI_MAX_SEGMENTS: usize = 128;
pub const SHMMAX_BYTES: usize = 32 * 1024 * 1024;
pub const SHMMIN_BYTES: usize = 1;
pub const SHMSEG_MAX_PER_PROC: usize = 64;
