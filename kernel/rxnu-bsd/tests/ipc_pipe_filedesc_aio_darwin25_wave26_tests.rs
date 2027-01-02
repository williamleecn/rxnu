#![forbid(unsafe_code)]

//! Wave 26 Track 7 (Phase 160) — Darwin 25 `posix_sem`, `posix_shm`, `pipe`,
//! `filedesc`, `ipc`/`shm`/`msg`, `aio`, and `signal` (`SIGEV_*`) parity tests.

use rxnu_bsd::posix_aio_consts::{
    is_valid_aio_lio_mode, is_valid_aio_lio_opcode, is_valid_darwin_sigev_notify, AIO_ALLDONE,
    AIO_CANCELED, AIO_NOTCANCELED, LIO_NOP, LIO_NOWAIT, LIO_READ, LIO_WAIT, LIO_WRITE,
    SIGEV_KEVENT, SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD,
};
use rxnu_bsd::posix_sem_consts::{
    darwin_uf_survives_exec, darwin_uf_survives_fork, select_darwin_pipe_buffer_size,
    BIG_PIPE_SIZE, FD_ABOVE_HARD_LIMIT, FD_ABOVE_SOFT_LIMIT, FD_CHROOT, FD_LIMIT_SENTINEL,
    FD_WORKLOOP, FILEDESC_FORK_INHERITED_MASK, KQWL_ABOVE_HARD_LIMIT, KQWL_ABOVE_SOFT_LIMIT,
    KQWL_LIMIT_SENTINEL, NDEXTENT, NDFILE, PIPENPAGES, PIPE_ASYNC, PIPE_DEAD, PIPE_DIRECTOK,
    PIPE_DIRECTW, PIPE_DRAIN, PIPE_EOF, PIPE_KVAMAX, PIPE_KNOTE, PIPE_LOCKFL, PIPE_LWANT,
    PIPE_MINDIRECT, PIPE_SEL, PIPE_SIZE, PIPE_WANT, PIPE_WANTR, PIPE_WANTW, PIPE_WSELECT,
    PSEM_ALLOCATED, PSEM_DEFINED, PSEM_INCREATE, PSEM_INDELETE, PSEM_INUSE, PSEM_MAPPED,
    PSEM_NONE, PSEM_REMOVED, PSHMNAMLEN, PSHM_ALLOCATED, PSHM_ALLOCATING, PSHM_DEFINED,
    PSHM_INCREATE, PSHM_INDELETE, PSHM_INUSE, PSHM_MAPPED, PSHM_NONE, PSHM_REMOVED, PSHM_SUBMAP,
    SMALL_PIPE_SIZE, UF_CLOSING, UF_EXCLOSE, UF_FORKCLOSE, UF_INHERIT, UF_RESERVED, UF_RESVWAIT,
};
use rxnu_bsd::sysv_shm_consts::{
    decode_darwin_ipc_perm_wire, encode_darwin_ipc_perm_wire, DarwinIpcPermWire,
    DARWIN_IPC_PERM_SIZE, DARWIN_MSQID_DS_SIZE, IPC_PERM_OFF_CGID, IPC_PERM_OFF_CUID,
    IPC_PERM_OFF_GID, IPC_PERM_OFF_KEY, IPC_PERM_OFF_MODE, IPC_PERM_OFF_SEQ, IPC_PERM_OFF_UID,
    MSQID_DS_OFF_MSG_CBYTES, MSQID_DS_OFF_MSG_CTIME, MSQID_DS_OFF_MSG_FIRST,
    MSQID_DS_OFF_MSG_LAST, MSQID_DS_OFF_MSG_LRPID, MSQID_DS_OFF_MSG_LSPID, MSQID_DS_OFF_MSG_PAD1,
    MSQID_DS_OFF_MSG_PAD2, MSQID_DS_OFF_MSG_PAD3, MSQID_DS_OFF_MSG_PAD4, MSQID_DS_OFF_MSG_PERM,
    MSQID_DS_OFF_MSG_QBYTES, MSQID_DS_OFF_MSG_QNUM, MSQID_DS_OFF_MSG_RTIME, MSQID_DS_OFF_MSG_STIME,
    SHMLBA_ARM64, SHMLBA_X86_64,
};

#[test]
fn w26_t7_posix_sem_lifecycle_flags_are_disjoint_powers_of_two() {
    let flags = [
        PSEM_NONE,
        PSEM_DEFINED,
        PSEM_ALLOCATED,
        PSEM_MAPPED,
        PSEM_INUSE,
        PSEM_REMOVED,
        PSEM_INCREATE,
        PSEM_INDELETE,
    ];
    let mut combined = 0u32;
    for (i, &f) in flags.iter().enumerate() {
        assert_eq!(f, 1u32 << i);
        assert_eq!(combined & f, 0);
        combined |= f;
    }
    assert_eq!(combined, 0xFF);
}

#[test]
fn w26_t7_posix_shm_flags_and_namelen_match_darwin25() {
    assert_eq!(PSHMNAMLEN, 31);
    assert_eq!(PSHM_NONE, 0x001);
    assert_eq!(PSHM_DEFINED, 0x002);
    assert_eq!(PSHM_ALLOCATED, 0x004);
    assert_eq!(PSHM_MAPPED, 0x008);
    assert_eq!(PSHM_INUSE, 0x010);
    assert_eq!(PSHM_REMOVED, 0x020);
    assert_eq!(PSHM_INCREATE, 0x040);
    assert_eq!(PSHM_INDELETE, 0x080);
    assert_eq!(PSHM_ALLOCATING, 0x100);
    assert_eq!(PSHM_SUBMAP, 0x200);
}

#[test]
fn w26_t7_pipe_flags_and_buffer_scaling() {
    assert_eq!(PIPE_SIZE, 16_384);
    assert_eq!(PIPE_KVAMAX, 16 * 1024 * 1024);
    assert_eq!(BIG_PIPE_SIZE, 64 * 1024);
    assert_eq!(SMALL_PIPE_SIZE, 4096);
    assert_eq!(PIPE_MINDIRECT, 8192);
    assert_eq!(PIPENPAGES, 17);

    let flags = [
        PIPE_ASYNC,
        PIPE_WANTR,
        PIPE_WANTW,
        PIPE_WANT,
        PIPE_SEL,
        PIPE_EOF,
        PIPE_LOCKFL,
        PIPE_LWANT,
        PIPE_DIRECTW,
        PIPE_DIRECTOK,
        PIPE_KNOTE,
        PIPE_DRAIN,
        PIPE_WSELECT,
        PIPE_DEAD,
    ];
    let mut union = 0u32;
    for &f in &flags {
        assert!(f.is_power_of_two());
        assert_eq!(union & f, 0);
        union |= f;
    }
    assert_eq!(union, 0xFFFC);

    assert_eq!(select_darwin_pipe_buffer_size(64, 0), PIPE_SIZE);
    assert_eq!(select_darwin_pipe_buffer_size(PIPE_MINDIRECT, 0), BIG_PIPE_SIZE);
    assert_eq!(
        select_darwin_pipe_buffer_size(PIPE_MINDIRECT, PIPE_KVAMAX - PIPE_SIZE),
        PIPE_SIZE
    );
    assert_eq!(
        select_darwin_pipe_buffer_size(PIPE_MINDIRECT, PIPE_KVAMAX - 4096),
        SMALL_PIPE_SIZE
    );
    assert_eq!(select_darwin_pipe_buffer_size(64, PIPE_KVAMAX), SMALL_PIPE_SIZE);
}

#[test]
fn w26_t7_filedesc_flags_and_fork_exec_survival() {
    assert_eq!(NDFILE, 25);
    assert_eq!(NDEXTENT, 50);
    assert_eq!(FD_CHROOT, 0x01);
    assert_eq!(FD_WORKLOOP, 0x02);
    assert_eq!(FD_ABOVE_SOFT_LIMIT, 0x04);
    assert_eq!(FD_ABOVE_HARD_LIMIT, 0x08);
    assert_eq!(KQWL_ABOVE_SOFT_LIMIT, 0x10);
    assert_eq!(KQWL_ABOVE_HARD_LIMIT, 0x20);
    assert_eq!(FILEDESC_FORK_INHERITED_MASK, FD_CHROOT);
    assert_eq!(FD_LIMIT_SENTINEL, -1);
    assert_eq!(KQWL_LIMIT_SENTINEL, -1);

    assert_eq!(UF_EXCLOSE, 0x01);
    assert_eq!(UF_FORKCLOSE, 0x02);
    assert_eq!(UF_RESERVED, 0x04);
    assert_eq!(UF_CLOSING, 0x08);
    assert_eq!(UF_RESVWAIT, 0x10);
    assert_eq!(UF_INHERIT, 0x20);

    assert!(darwin_uf_survives_fork(0));
    assert!(darwin_uf_survives_fork(UF_EXCLOSE));
    assert!(!darwin_uf_survives_fork(UF_FORKCLOSE));
    assert!(!darwin_uf_survives_fork(UF_CLOSING));
    assert!(!darwin_uf_survives_fork(UF_RESERVED));

    assert!(darwin_uf_survives_exec(0));
    assert!(darwin_uf_survives_exec(UF_FORKCLOSE | UF_INHERIT));
    assert!(!darwin_uf_survives_exec(UF_EXCLOSE));
    assert!(!darwin_uf_survives_exec(UF_CLOSING));
    assert!(!darwin_uf_survives_exec(UF_RESERVED));
}

#[test]
fn w26_t7_sysv_ipc_perm_wire_roundtrip_and_offsets() {
    assert_eq!(SHMLBA_X86_64, 4096);
    assert_eq!(SHMLBA_ARM64, 16_384);
    assert_eq!(DARWIN_IPC_PERM_SIZE, 24);
    assert_eq!(IPC_PERM_OFF_UID, 0);
    assert_eq!(IPC_PERM_OFF_GID, 4);
    assert_eq!(IPC_PERM_OFF_CUID, 8);
    assert_eq!(IPC_PERM_OFF_CGID, 12);
    assert_eq!(IPC_PERM_OFF_MODE, 16);
    assert_eq!(IPC_PERM_OFF_SEQ, 18);
    assert_eq!(IPC_PERM_OFF_KEY, 20);

    let orig = DarwinIpcPermWire {
        uid: 501,
        gid: 20,
        cuid: 502,
        cgid: 80,
        mode: 0o660,
        seq: 7,
        key: 0x1234_5678,
    };
    let bytes = encode_darwin_ipc_perm_wire(&orig);
    assert_eq!(bytes.len(), DARWIN_IPC_PERM_SIZE);
    assert_eq!(decode_darwin_ipc_perm_wire(&bytes), Some(orig));
    assert_eq!(decode_darwin_ipc_perm_wire(&bytes[..23]), None);
}

#[test]
fn w26_t7_sysv_msqid_ds_lp64_pack4_offsets() {
    assert_eq!(DARWIN_MSQID_DS_SIZE, 116);
    assert_eq!(MSQID_DS_OFF_MSG_PERM, 0);
    assert_eq!(MSQID_DS_OFF_MSG_FIRST, 24);
    assert_eq!(MSQID_DS_OFF_MSG_LAST, 28);
    assert_eq!(MSQID_DS_OFF_MSG_CBYTES, 32);
    assert_eq!(MSQID_DS_OFF_MSG_QNUM, 40);
    assert_eq!(MSQID_DS_OFF_MSG_QBYTES, 48);
    assert_eq!(MSQID_DS_OFF_MSG_LSPID, 56);
    assert_eq!(MSQID_DS_OFF_MSG_LRPID, 60);
    assert_eq!(MSQID_DS_OFF_MSG_STIME, 64);
    assert_eq!(MSQID_DS_OFF_MSG_PAD1, 72);
    assert_eq!(MSQID_DS_OFF_MSG_RTIME, 76);
    assert_eq!(MSQID_DS_OFF_MSG_PAD2, 84);
    assert_eq!(MSQID_DS_OFF_MSG_CTIME, 88);
    assert_eq!(MSQID_DS_OFF_MSG_PAD3, 96);
    assert_eq!(MSQID_DS_OFF_MSG_PAD4, 100);
    assert_eq!(MSQID_DS_OFF_MSG_PAD4 + 16, DARWIN_MSQID_DS_SIZE);
}

#[test]
fn w26_t7_aio_and_sigev_validators() {
    assert_eq!(SIGEV_NONE, 0);
    assert_eq!(SIGEV_SIGNAL, 1);
    assert_eq!(SIGEV_THREAD, 3);
    assert_eq!(SIGEV_KEVENT, 4);

    assert_eq!(AIO_ALLDONE, 0x1);
    assert_eq!(AIO_CANCELED, 0x2);
    assert_eq!(AIO_NOTCANCELED, 0x4);
    assert_eq!(LIO_NOP, 0x0);
    assert_eq!(LIO_READ, 0x1);
    assert_eq!(LIO_WRITE, 0x2);

    assert!(is_valid_aio_lio_opcode(LIO_NOP));
    assert!(is_valid_aio_lio_opcode(LIO_WRITE));
    assert!(is_valid_aio_lio_opcode(LIO_READ));
    assert!(!is_valid_aio_lio_opcode(99));

    assert!(is_valid_aio_lio_mode(LIO_NOWAIT));
    assert!(is_valid_aio_lio_mode(LIO_WAIT));
    assert!(!is_valid_aio_lio_mode(0));

    assert!(is_valid_darwin_sigev_notify(SIGEV_NONE));
    assert!(is_valid_darwin_sigev_notify(SIGEV_SIGNAL));
    assert!(is_valid_darwin_sigev_notify(SIGEV_THREAD));
    assert!(is_valid_darwin_sigev_notify(SIGEV_KEVENT));
    assert!(!is_valid_darwin_sigev_notify(2));
    assert!(!is_valid_darwin_sigev_notify(-1));
}
