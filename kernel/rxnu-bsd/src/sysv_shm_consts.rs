//! Stage M60 (`v11.0.0` GA) + Wave 22 Phase 132 — Authoritative Apple XNU (`xnu-12377.121.6`)
//! System V IPC, Shared Memory, Semaphore & Message Queue ABI Constants
//! (`xnu/bsd/sys/{ipc.h, shm.h, sem.h, sem_internal.h, msg.h}`, `#pragma pack(4)` on LP64 `x86_64`).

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

/// `semctl` control commands (`bsd/sys/sem.h`).
pub const GETNCNT: i32 = 3;
pub const GETPID: i32 = 4;
pub const GETVAL: i32 = 5;
pub const GETALL: i32 = 6;
pub const GETZCNT: i32 = 7;
pub const SETVAL: i32 = 8;
pub const SETALL: i32 = 9;

/// Semaphore operation flag (`bsd/sys/sem.h`).
pub const SEM_UNDO: i16 = 0o10000; // 0x1000

/// Semaphore permission & internal allocation flags (`bsd/sys/sem.h`, `bsd/sys/sem_internal.h`).
pub const SEM_A: u16 = 0o200;
pub const SEM_R: u16 = 0o400;
pub const SEM_ALLOC: u16 = 0o1000;
pub const SEM_DEST: u16 = 0o2000;

/// Message queue `msgrcv` flag & internal lock flag (`bsd/sys/msg.h`).
pub const MSG_NOERROR: i32 = 0o10000; // 0x1000
pub const MSG_LOCKED: u16 = 0o1000;

/// `shmat` (`#262`) attachment flags & alignment (`bsd/sys/shm.h`).
pub const SHM_R: u16 = IPC_R; // 0o00400
pub const SHM_W: u16 = IPC_W; // 0o00200
pub const SHM_RDONLY: i32 = 0o10000; // 0x1000
pub const SHM_RND: i32 = 0o20000; // 0x2000
pub const SHMLBA: u64 = 4096;

/// Exact LP64 `#pragma pack(4)` sizes of Darwin SysV IPC descriptor structures.
/// - `struct __ipc_perm_new` (`bsd/sys/ipc.h`): `24` bytes.
/// - `struct __semid_ds_new` (`bsd/sys/sem.h`): `72` bytes.
/// - `struct __shmid_ds_new` (`bsd/sys/shm.h`): `76` bytes.
/// - `struct __msqid_ds_new` (`bsd/sys/msg.h`): `116` bytes.
pub const DARWIN_IPC_PERM_SIZE: usize = 24;
pub const DARWIN_SEMID_DS_SIZE: usize = 72;
pub const DARWIN_SHMID_DS_SIZE: usize = 76;
pub const DARWIN_MSQID_DS_SIZE: usize = 116;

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
