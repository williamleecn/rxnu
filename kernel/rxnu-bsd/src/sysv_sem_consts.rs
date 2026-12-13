#![forbid(unsafe_code)]

//! Stage M101 (`v19.1.0`) — Darwin System V Semaphore Sets (`#254 semctl`, `#255 semget`,
//! `#256 semop`, `#251 semsys`), Per-Process `SEM_UNDO` Exit Rollback Engine, &
//! `sysctl kern.sysv_sem_summary` (`[1, 182]`) ABI Constants and LP64 Wire Codecs
//! (`xnu/bsd/sys/sem.h`, `xnu/bsd/sys/ipc.h`, `xnu/bsd/kern/syscalls.master`).

/// Darwin BSD `#251 semsys(u_int which, ...)` multiplexer syscall number.
pub const SYS_SEMSYS: u32 = 251;

/// Darwin BSD `#254 semctl(int semid, int semnum, int cmd, union semun arg)` syscall number.
pub const SYS_SEMCTL: u32 = 254;

/// Darwin BSD `#255 semget(key_t key, int nsems, int semflg)` syscall number.
pub const SYS_SEMGET: u32 = 255;

/// Darwin BSD `#256 semop(int semid, struct sembuf *sops, size_t nsops)` syscall number.
pub const SYS_SEMOP: u32 = 256;

/// System V IPC private key sentinel (`xnu/bsd/sys/ipc.h`: `IPC_PRIVATE = 0`).
pub const IPC_PRIVATE: i32 = 0;

/// System V IPC creation, exclusive, and non-blocking flags (`xnu/bsd/sys/ipc.h`).
pub const IPC_CREAT: i32 = 0o001000;
pub const IPC_EXCL: i32 = 0o002000;
pub const IPC_NOWAIT: i32 = 0o004000;

/// Per-operation automatic process-exit rollback flag (`xnu/bsd/sys/sem.h`: `SEM_UNDO = 0x1000`).
pub const SEM_UNDO: i16 = 0x1000;

/// System V `semctl` control commands (`xnu/bsd/sys/ipc.h` & `xnu/bsd/sys/sem.h`).
pub const IPC_RMID: i32 = 0;
pub const IPC_SET: i32 = 1;
pub const IPC_STAT: i32 = 2;
pub const GETNCNT: i32 = 3;
pub const GETPID: i32 = 4;
pub const GETVAL: i32 = 5;
pub const GETALL: i32 = 6;
pub const GETZCNT: i32 = 7;
pub const SETVAL: i32 = 8;
pub const SETALL: i32 = 9;

/// Darwin System V semaphore capacity & value limits (`xnu/bsd/sys/sem.h`).
pub const SEMMNI: usize = 32;
pub const SEMMSL: usize = 32;
pub const SEMOPM: usize = 16;
pub const SEMVMX: u16 = 32767;
pub const SEMAEM: i32 = 16384;

/// LP64 wire size of Darwin `struct user64_semid_ds` (`88` bytes).
pub const USER64_SEMID_DS_SIZE: usize = 88;

/// Wire size of a single Darwin `struct sembuf` (`6` bytes: `sem_num: u16, sem_op: i16, sem_flg: i16`).
pub const SEMBUF_SIZE: usize = 6;

/// `#251 semsys(which, ...)` sub-command selectors (`xnu/bsd/kern/sysv_sem.c`).
pub const SEMSYS_WHICH_SEMCTL: u32 = 0;
pub const SEMSYS_WHICH_SEMGET: u32 = 1;
pub const SEMSYS_WHICH_SEMOP: u32 = 2;

/// `CTL_KERN` leaf OID for `sysctl kern.sysv_sem_summary` (`[1, 182]`).
pub const KERN_SYSV_SEM_SUMMARY_OID: i32 = 182;
pub const CTL_KERN_SYSV_SEM_SUMMARY: i32 = KERN_SYSV_SEM_SUMMARY_OID;

/// Initial monotonic `semid` allocated by `#255 semget` (`>= 100`).
pub const SYSV_SEMID_BASE: i32 = 100;

/// Superuser effective UID (`0`) granted administrative IPC bypass.
pub const SYSV_SEM_SUPERUSER_UID: u32 = 0;

/// Permission mode bitmask (`0o777`) stored in `ipc_perm.mode`.
pub const SYSV_SEM_PERM_MODE_MASK: u16 = 0o777;

/// Owner / group / other permission bit shifts and read/alter class bits (`xnu/bsd/sys/sem.h`).
pub const SYSV_SEM_PERM_OWNER_SHIFT: u32 = 6;
pub const SYSV_SEM_PERM_GROUP_SHIFT: u32 = 3;
pub const SYSV_SEM_PERM_OTHER_SHIFT: u32 = 0;
pub const SYSV_SEM_CLASS_MASK: u16 = 0o7;
pub const SYSV_SEM_READ_BIT: u16 = 0o4;
pub const SYSV_SEM_ALTER_BIT: u16 = 0o2;
pub const SYSV_SEM_ANY_READ_MASK: u16 = 0o444;
pub const SYSV_SEM_ANY_ALTER_MASK: u16 = 0o222;

/// Wire length in bytes of a single `unsigned short` element for `GETALL` / `SETALL`.
pub const SYSV_SEM_VAL_WIRE_SIZE: usize = 2;

/// Base UNIX epoch anchor (`2025-01-01T00:00:00Z`) and nanosecond divisor for timestamps.
pub const SYSV_SEM_UNIX_EPOCH_BASE_SEC: u64 = 1_735_689_600;
pub const SYSV_SEM_NS_PER_SEC: u64 = 1_000_000_000;

/// Byte offsets within the 88-byte LP64 `struct user64_semid_ds` wire representation.
pub const SEMID_DS_OFF_UID: usize = 0;
pub const SEMID_DS_OFF_GID: usize = 4;
pub const SEMID_DS_OFF_CUID: usize = 8;
pub const SEMID_DS_OFF_CGID: usize = 12;
pub const SEMID_DS_OFF_MODE: usize = 16;
pub const SEMID_DS_OFF_SEQ: usize = 18;
pub const SEMID_DS_OFF_KEY: usize = 20;
pub const SEMID_DS_OFF_BASE: usize = 24;
pub const SEMID_DS_OFF_NSEMS: usize = 32;
pub const SEMID_DS_OFF_OTIME: usize = 40;
pub const SEMID_DS_OFF_PAD1: usize = 48;
pub const SEMID_DS_OFF_CTIME: usize = 56;
pub const SEMID_DS_OFF_PAD2: usize = 64;
pub const SEMID_DS_OFF_PAD3: usize = 68;

/// 6-byte Darwin `struct sembuf` operation descriptor (`xnu/bsd/sys/sem.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SemOpDesc {
    pub sem_num: u16,
    pub sem_op: i16,
    pub sem_flg: i16,
}

const _: () = assert!(core::mem::size_of::<SemOpDesc>() == SEMBUF_SIZE);

impl SemOpDesc {
    /// Encodes `self` into the 6-byte little-endian `struct sembuf` wire format.
    #[inline]
    pub fn encode(&self) -> [u8; SEMBUF_SIZE] {
        let mut out = [0u8; SEMBUF_SIZE];
        out[0..2].copy_from_slice(&self.sem_num.to_le_bytes());
        out[2..4].copy_from_slice(&self.sem_op.to_le_bytes());
        out[4..6].copy_from_slice(&self.sem_flg.to_le_bytes());
        out
    }

    /// Decodes a 6-byte little-endian `struct sembuf` wire slice.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SEMBUF_SIZE {
            return None;
        }
        Some(Self {
            sem_num: u16::from_le_bytes([raw[0], raw[1]]),
            sem_op: i16::from_le_bytes([raw[2], raw[3]]),
            sem_flg: i16::from_le_bytes([raw[4], raw[5]]),
        })
    }
}

/// Exact 88-byte Darwin LP64 `struct user64_semid_ds` wire descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct User64SemidDsWire {
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u16,
    pub seq: u16,
    pub key: i32,
    pub sem_base: u64,
    pub sem_nsems: u16,
    pub _pad0: [u8; 6],
    pub sem_otime: i64,
    pub sem_pad1: i32,
    pub _pad1: i32,
    pub sem_ctime: i64,
    pub sem_pad2: i32,
    pub sem_pad3: [i32; 4],
    pub _pad2: i32,
}

const _: () = assert!(core::mem::size_of::<User64SemidDsWire>() == USER64_SEMID_DS_SIZE);

impl User64SemidDsWire {
    pub const SIZE: usize = USER64_SEMID_DS_SIZE;

    /// Encodes `self` into the exact 88-byte little-endian Darwin LP64 `user64_semid_ds` layout.
    #[inline]
    pub fn encode(&self) -> [u8; USER64_SEMID_DS_SIZE] {
        let mut out = [0u8; USER64_SEMID_DS_SIZE];
        out[SEMID_DS_OFF_UID..SEMID_DS_OFF_UID + 4].copy_from_slice(&self.uid.to_le_bytes());
        out[SEMID_DS_OFF_GID..SEMID_DS_OFF_GID + 4].copy_from_slice(&self.gid.to_le_bytes());
        out[SEMID_DS_OFF_CUID..SEMID_DS_OFF_CUID + 4].copy_from_slice(&self.cuid.to_le_bytes());
        out[SEMID_DS_OFF_CGID..SEMID_DS_OFF_CGID + 4].copy_from_slice(&self.cgid.to_le_bytes());
        out[SEMID_DS_OFF_MODE..SEMID_DS_OFF_MODE + 2].copy_from_slice(&self.mode.to_le_bytes());
        out[SEMID_DS_OFF_SEQ..SEMID_DS_OFF_SEQ + 2].copy_from_slice(&self.seq.to_le_bytes());
        out[SEMID_DS_OFF_KEY..SEMID_DS_OFF_KEY + 4].copy_from_slice(&self.key.to_le_bytes());
        out[SEMID_DS_OFF_BASE..SEMID_DS_OFF_BASE + 8].copy_from_slice(&self.sem_base.to_le_bytes());
        out[SEMID_DS_OFF_NSEMS..SEMID_DS_OFF_NSEMS + 2]
            .copy_from_slice(&self.sem_nsems.to_le_bytes());
        out[SEMID_DS_OFF_OTIME..SEMID_DS_OFF_OTIME + 8]
            .copy_from_slice(&self.sem_otime.to_le_bytes());
        out[SEMID_DS_OFF_PAD1..SEMID_DS_OFF_PAD1 + 4].copy_from_slice(&self.sem_pad1.to_le_bytes());
        out[SEMID_DS_OFF_CTIME..SEMID_DS_OFF_CTIME + 8]
            .copy_from_slice(&self.sem_ctime.to_le_bytes());
        out[SEMID_DS_OFF_PAD2..SEMID_DS_OFF_PAD2 + 4].copy_from_slice(&self.sem_pad2.to_le_bytes());
        for (i, &v) in self.sem_pad3.iter().enumerate() {
            let off = SEMID_DS_OFF_PAD3 + i * 4;
            out[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Decodes an 88-byte little-endian Darwin LP64 `user64_semid_ds` slice.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < USER64_SEMID_DS_SIZE {
            return None;
        }
        let rd_u32 = |o: usize| u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
        let rd_i32 = |o: usize| i32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
        let rd_u16 = |o: usize| u16::from_le_bytes([raw[o], raw[o + 1]]);
        let rd_u64 = |o: usize| {
            u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ])
        };
        let rd_i64 = |o: usize| rd_u64(o) as i64;

        Some(Self {
            uid: rd_u32(SEMID_DS_OFF_UID),
            gid: rd_u32(SEMID_DS_OFF_GID),
            cuid: rd_u32(SEMID_DS_OFF_CUID),
            cgid: rd_u32(SEMID_DS_OFF_CGID),
            mode: rd_u16(SEMID_DS_OFF_MODE),
            seq: rd_u16(SEMID_DS_OFF_SEQ),
            key: rd_i32(SEMID_DS_OFF_KEY),
            sem_base: rd_u64(SEMID_DS_OFF_BASE),
            sem_nsems: rd_u16(SEMID_DS_OFF_NSEMS),
            _pad0: [0u8; 6],
            sem_otime: rd_i64(SEMID_DS_OFF_OTIME),
            sem_pad1: rd_i32(SEMID_DS_OFF_PAD1),
            _pad1: 0,
            sem_ctime: rd_i64(SEMID_DS_OFF_CTIME),
            sem_pad2: rd_i32(SEMID_DS_OFF_PAD2),
            sem_pad3: [
                rd_i32(SEMID_DS_OFF_PAD3),
                rd_i32(SEMID_DS_OFF_PAD3 + 4),
                rd_i32(SEMID_DS_OFF_PAD3 + 8),
                rd_i32(SEMID_DS_OFF_PAD3 + 12),
            ],
            _pad2: 0,
        })
    }
}
