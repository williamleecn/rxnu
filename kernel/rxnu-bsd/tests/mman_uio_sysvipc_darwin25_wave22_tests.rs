#![forbid(unsafe_code)]

//! Wave 22 Track 7 (Phase 132) — Darwin 25 (`xnu-12377.121.6`)
//! `bsd/sys/{mman.h, uio.h, uio_internal.h, ipc.h, sem.h, sem_internal.h, msg.h}`
//! Constants Parity & Live `VmMadviseMincoreSubsystem` / `SysvShmSubsystem` Integration Tests.

use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sysv_shm::{
    DarwinShmidDs, SysvShmSubsystem, DARWIN_IPC_PERM_SIZE, DARWIN_MSQID_DS_SIZE,
    DARWIN_SEMID_DS_SIZE, DARWIN_SHMID_DS_SIZE, GETALL, GETNCNT, GETPID, GETVAL, GETZCNT,
    IPC_CREAT, IPC_EXCL, IPC_M, IPC_NOWAIT, IPC_PRIVATE, IPC_R, IPC_RMID, IPC_SET, IPC_STAT,
    IPC_W, MSG_LOCKED, MSG_NOERROR, SEM_A, SEM_ALLOC, SEM_DEST, SEM_R, SEM_UNDO, SETALL, SETVAL,
    SHMLBA, SHM_R, SHM_RDONLY, SHM_RND, SHM_W,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_madvise_mincore::{
    VmMadviseMincoreSubsystem, MADV_CAN_REUSE, MADV_DONTNEED, MADV_FREE, MADV_FREE_REUSABLE,
    MADV_FREE_REUSE, MADV_NORMAL, MADV_PAGEOUT, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED,
    MADV_ZERO, MADV_ZERO_WIRED_PAGES, MAP_32BIT, MAP_ANON, MAP_ANONYMOUS, MAP_COPY,
    MAP_FAILED_U64, MAP_FILE, MAP_FIXED, MAP_HASSEMAPHORE, MAP_JIT, MAP_NOCACHE, MAP_NOEXTEND,
    MAP_NORESERVE, MAP_PRIVATE, MAP_RENAME, MAP_RESERVED0080, MAP_RESILIENT_CODESIGN,
    MAP_RESILIENT_MEDIA, MAP_SHARED, MAP_TPRO, MAP_TRANSLATED_ALLOW_EXECUTE, MAP_UNIX03,
    MCL_CURRENT, MCL_FUTURE, MINCORE_ANONYMOUS, MINCORE_COPIED, MINCORE_INCORE, MINCORE_MODIFIED,
    MINCORE_MODIFIED_OTHER, MINCORE_PAGED_OUT, MINCORE_REFERENCED, MINCORE_REFERENCED_OTHER,
    MS_ASYNC, MS_DEACTIVATE, MS_INVALIDATE, MS_KILLPAGES, MS_SYNC, POSIX_MADV_DONTNEED,
    POSIX_MADV_NORMAL, POSIX_MADV_RANDOM, POSIX_MADV_SEQUENTIAL, POSIX_MADV_WILLNEED, PROT_EXEC,
    PROT_NONE, PROT_READ, PROT_WRITE, UIO_MAXIOV, UIO_PHYS_SYSSPACE, UIO_PHYS_USERSPACE,
    UIO_PHYS_USERSPACE32, UIO_PHYS_USERSPACE64, UIO_READ, UIO_SMALLIOV, UIO_SYSSPACE,
    UIO_SYSSPACE32, UIO_USERISPACE, UIO_USERISPACE32, UIO_USERISPACE64, UIO_USERSPACE,
    UIO_USERSPACE32, UIO_USERSPACE64, UIO_WRITE, VM_ADV_PAGE_SIZE,
};
use rxnu_mach::vm::VmProt;

#[test]
fn test_w22_t7_mman_prot_map_mcl_ms_parity() {
    assert_eq!((PROT_NONE, PROT_READ, PROT_WRITE, PROT_EXEC), (0x00, 0x01, 0x02, 0x04));

    assert_eq!(MAP_FILE, 0x0000);
    assert_eq!(MAP_SHARED, 0x0001);
    assert_eq!(MAP_PRIVATE, 0x0002);
    assert_eq!(MAP_COPY, MAP_PRIVATE);
    assert_eq!(MAP_FIXED, 0x0010);
    assert_eq!(MAP_RENAME, 0x0020);
    assert_eq!(MAP_NORESERVE, 0x0040);
    assert_eq!(MAP_RESERVED0080, 0x0080);
    assert_eq!(MAP_NOEXTEND, 0x0100);
    assert_eq!(MAP_HASSEMAPHORE, 0x0200);
    assert_eq!(MAP_NOCACHE, 0x0400);
    assert_eq!(MAP_JIT, 0x0800);
    assert_eq!(MAP_ANON, 0x1000);
    assert_eq!(MAP_ANONYMOUS, MAP_ANON);
    assert_eq!(MAP_RESILIENT_CODESIGN, 0x2000);
    assert_eq!(MAP_RESILIENT_MEDIA, 0x4000);
    assert_eq!(MAP_32BIT, 0x8000);
    assert_eq!(MAP_TRANSLATED_ALLOW_EXECUTE, 0x2_0000);
    assert_eq!(MAP_UNIX03, 0x4_0000);
    assert_eq!(MAP_TPRO, 0x8_0000);
    assert_eq!(MAP_FAILED_U64, u64::MAX);

    assert_eq!((MCL_CURRENT, MCL_FUTURE), (0x0001, 0x0002));
    assert_eq!(
        (MS_ASYNC, MS_INVALIDATE, MS_KILLPAGES, MS_DEACTIVATE, MS_SYNC),
        (0x0001, 0x0002, 0x0004, 0x0008, 0x0010)
    );
}

#[test]
fn test_w22_t7_madv_posix_madv_and_mincore_bits_parity() {
    assert_eq!(
        (
            POSIX_MADV_NORMAL,
            POSIX_MADV_RANDOM,
            POSIX_MADV_SEQUENTIAL,
            POSIX_MADV_WILLNEED,
            POSIX_MADV_DONTNEED
        ),
        (0, 1, 2, 3, 4)
    );
    assert_eq!(
        (
            MADV_NORMAL,
            MADV_RANDOM,
            MADV_SEQUENTIAL,
            MADV_WILLNEED,
            MADV_DONTNEED,
            MADV_FREE,
            MADV_ZERO_WIRED_PAGES,
            MADV_FREE_REUSABLE,
            MADV_FREE_REUSE,
            MADV_CAN_REUSE,
            MADV_PAGEOUT,
            MADV_ZERO,
        ),
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)
    );

    let mincore_bits = [
        MINCORE_INCORE,
        MINCORE_REFERENCED,
        MINCORE_MODIFIED,
        MINCORE_REFERENCED_OTHER,
        MINCORE_MODIFIED_OTHER,
        MINCORE_PAGED_OUT,
        MINCORE_COPIED,
        MINCORE_ANONYMOUS,
    ];
    let mut union = 0u8;
    for (i, &bit) in mincore_bits.iter().enumerate() {
        assert_eq!(bit, 1u8 << i);
        assert_eq!(union & bit, 0);
        union |= bit;
    }
    assert_eq!(union, 0xFF);
}

#[test]
fn test_w22_t7_uio_constants_and_seg_ordinals_parity() {
    assert_eq!((UIO_MAXIOV, UIO_SMALLIOV), (1024, 8));
    assert_eq!((UIO_READ, UIO_WRITE), (0, 1));
    assert_eq!(
        (
            UIO_USERSPACE,
            UIO_USERISPACE,
            UIO_SYSSPACE,
            UIO_PHYS_USERSPACE,
            UIO_PHYS_SYSSPACE,
            UIO_USERSPACE32,
            UIO_USERISPACE32,
            UIO_PHYS_USERSPACE32,
            UIO_USERSPACE64,
            UIO_USERISPACE64,
            UIO_PHYS_USERSPACE64,
            UIO_SYSSPACE32,
        ),
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)
    );
}

#[test]
fn test_w22_t7_sysv_ipc_sem_msg_shm_constants_and_pack4_sizes() {
    assert_eq!(IPC_PRIVATE, 0);
    assert_eq!((IPC_CREAT, IPC_EXCL, IPC_NOWAIT), (0o01000, 0o02000, 0o04000));
    assert_eq!((IPC_R, IPC_W, IPC_M), (0o00400, 0o00200, 0o10000));
    assert_eq!((IPC_RMID, IPC_SET, IPC_STAT), (0, 1, 2));

    assert_eq!(
        (GETNCNT, GETPID, GETVAL, GETALL, GETZCNT, SETVAL, SETALL),
        (3, 4, 5, 6, 7, 8, 9)
    );
    assert_eq!(SEM_UNDO, 0o10000);
    assert_eq!((SEM_A, SEM_R, SEM_ALLOC, SEM_DEST), (0o200, 0o400, 0o1000, 0o2000));

    assert_eq!((MSG_NOERROR, MSG_LOCKED), (0o10000, 0o1000));
    assert_eq!((SHM_R, SHM_W, SHM_RDONLY, SHM_RND, SHMLBA), (IPC_R, IPC_W, 0o10000, 0o20000, 4096));

    assert_eq!(DARWIN_IPC_PERM_SIZE, 24);
    assert_eq!(DARWIN_SEMID_DS_SIZE, 72);
    assert_eq!(DARWIN_SHMID_DS_SIZE, 76);
    assert_eq!(DARWIN_MSQID_DS_SIZE, 116);
}

#[test]
fn test_w22_t7_live_vm_madvise_mincore_subsystem_flow() {
    let sub = VmMadviseMincoreSubsystem::new();
    let base = 0x0000_0001_2000_0000u64;
    let len = VM_ADV_PAGE_SIZE * 2;

    sub.madvise_raw(42, base, len, MADV_FREE_REUSABLE)
        .expect("MADV_FREE_REUSABLE should succeed");
    assert!(sub.is_page_reusable(42, base));
    assert!(sub.is_page_reusable(42, base + VM_ADV_PAGE_SIZE));

    let vec_before = sub
        .mincore_raw(42, base, len, |_| (true, true))
        .expect("mincore should succeed");
    assert_eq!(vec_before.len(), 2);
    for b in vec_before {
        assert_ne!(b & MINCORE_INCORE, 0);
        assert_ne!(b & MINCORE_REFERENCED, 0);
        assert_ne!(b & MINCORE_ANONYMOUS, 0);
        assert_eq!(b & MINCORE_MODIFIED, 0);
    }

    sub.madvise_raw(42, base, VM_ADV_PAGE_SIZE, MADV_FREE_REUSE)
        .expect("MADV_FREE_REUSE should succeed");
    assert!(!sub.is_page_reusable(42, base));
    assert!(sub.is_page_reusable(42, base + VM_ADV_PAGE_SIZE));

    sub.madvise_raw(42, base, VM_ADV_PAGE_SIZE, MADV_PAGEOUT)
        .expect("MADV_PAGEOUT should succeed");
    let vec_after = sub
        .mincore_raw(42, base, VM_ADV_PAGE_SIZE, |_| (false, true))
        .expect("mincore after pageout should succeed");
    assert_eq!(vec_after, vec![MINCORE_PAGED_OUT]);
}

#[test]
fn test_w22_t7_live_sysv_shm_subsystem_and_ds_roundtrip() {
    let fs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(100, 0, fs, false);
    let shm = SysvShmSubsystem::new();

    let key = 0x5732_2007i32;
    let flags = IPC_CREAT | IPC_EXCL | (IPC_R as i32) | (IPC_W as i32);
    let shmid = shm.shmget(&proc, key, 4096, flags).expect("shmget should succeed");
    assert!(shmid >= 0);

    let va = shm.shmat(&proc, shmid, 0, 0).expect("shmat should succeed");
    assert_eq!(va % SHMLBA, 0);

    let ds_buf = 0x3000_0000u64;
    proc.task
        .vm
        .lock()
        .map_fixed_range(ds_buf, 4096, &[0u8; 4096], VmProt::RW)
        .expect("map buffer for shmctl");
    shm.shmctl(&proc, shmid, IPC_STAT, ds_buf)
        .expect("shmctl IPC_STAT should succeed");
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ds_buf, DARWIN_SHMID_DS_SIZE)
        .expect("read shmid_ds");
    let ds = DarwinShmidDs::decode(&raw).expect("decode shmid_ds");
    assert_eq!(ds.key, key);
    assert_eq!(ds.shm_segsz, 4096);
    assert_eq!(ds.shm_nattch, 1);

    shm.shmdt(&proc, va).expect("shmdt should succeed");
    shm.shmctl(&proc, shmid, IPC_RMID, 0)
        .expect("shmctl IPC_RMID should succeed");
}
