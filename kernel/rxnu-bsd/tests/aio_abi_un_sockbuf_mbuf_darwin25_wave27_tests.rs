#![forbid(unsafe_code)]

//! Wave 27 Track 6 (Phase 166) — Darwin 25 `bsd/sys/aio.h` ABI fix
//! (`AIO_ALLDONE=0x1`, `AIO_CANCELED=0x2`, `AIO_NOTCANCELED=0x4`, `LIO_READ=0x1`, `LIO_WRITE=0x2`)
//! and `bsd/sys/{un,socketvar,mbuf,domain,protosw}.h` parity tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::posix_aio_consts::{
    AIO_ALLDONE, AIO_CANCELED, AIO_LISTIO_MAX, AIO_NOTCANCELED, LIO_NOP, LIO_NOWAIT, LIO_READ,
    LIO_WAIT, LIO_WRITE, O_SYNC_AIO, SYS_AIO_CANCEL_NUM, SYS_AIO_FSYNC_NUM, SYS_AIO_RETURN_NUM,
    SYS_LIO_LISTIO_NUM,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sock_batch_consts::{
    parse_sockaddr_un_path, AF_UNIX_DARWIN, DOMF_USERFLAGS, DOM_ATTACHED, DOM_INITIALIZED, DOM_OLD,
    DOM_REENTRANT, LOCAL_PEERCRED, LOCAL_PEEREPID, LOCAL_PEEREUUID, LOCAL_PEERPID, LOCAL_PEERTOKEN,
    LOCAL_PEERUUID, LOW_SB_MAX, M16KCLBYTES, MBIGCLBYTES, MBUF_DONTWAIT, MBUF_WAITOK, MCLBYTES,
    MSIZE, MT_CONTROL, MT_DATA, MT_FREE, MT_HEADER, MT_MAX, MT_OOBDATA, MT_PCB, MT_RIGHTS, MT_SOCKET,
    MT_SONAME, MT_SOOPTS, MT_TAG, M_BCAST, M_EOR, M_EXT, M_FIRSTFRAG, M_FRAG, M_HASFCS, M_LASTFRAG,
    M_LOOP, M_MCAST, M_PKTHDR, M_PROMISC, M_PROTO1, M_PROTO2, M_PROTO3, M_PROTO5, M_TAGHDR,
    PR_ADDR, PR_ATOMIC, PR_ATTACHED, PR_CONNREQUIRED, PR_DATA_IDEMPOTENT, PR_DISPOSE,
    PR_EVCONNINFO, PR_IMPLOPCL, PR_INITIALIZED, PR_LASTHDR, PR_MULTICONN, PR_OLD, PR_PCBLOCK,
    PR_PRECONN_WRITE, PR_PROTOLOCK, PR_RIGHTS, PR_WANTRCVD, SBS_CANTRCVMORE, SBS_CANTSENDMORE,
    SBS_RCVATMARK, SB_ASYNC, SB_AUTOSIZE, SB_DROP, SB_KCTL, SB_KNOTE, SB_LIMITED, SB_LOCK, SB_MAX,
    SB_MSIZE_ADJ, SB_NOCOMPRESS, SB_NOINTR, SB_RECV, SB_SEL, SB_SENDHEAD, SB_SNDBYTE_CNT, SB_TRIM,
    SB_UNIX, SB_UPCALL, SB_UPCALL_LOCK, SB_USRSIZE, SOL_LOCAL, SS_ASYNC, SS_CANTRCVMORE,
    SS_CANTSENDMORE, SS_COMP, SS_DEFUNCT, SS_DRAINING, SS_INCOMP, SS_ISCONFIRMING, SS_ISCONNECTED,
    SS_ISCONNECTING, SS_ISDISCONNECTED, SS_ISDISCONNECTING, SS_NBIO, SS_NOFDREF, SS_PRIV,
    SS_RCVATMARK, UNIX_SUN_PATH_LEN, XUCRED_VERSION,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_OPEN};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const AIOCB64_WIRE_LEN: usize = 80;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn encode_aiocb64_wire(fd: i32, offset: i64, buf_va: u64, nbytes: u64, lio_opcode: i32) -> [u8; 80] {
    let mut out = [0u8; AIOCB64_WIRE_LEN];
    out[0..4].copy_from_slice(&fd.to_le_bytes());
    out[8..16].copy_from_slice(&offset.to_le_bytes());
    out[16..24].copy_from_slice(&buf_va.to_le_bytes());
    out[24..32].copy_from_slice(&nbytes.to_le_bytes());
    out[68..72].copy_from_slice(&lio_opcode.to_le_bytes());
    out
}

#[test]
fn w27_t6_darwin25_aio_and_lio_constants_match_xnu_header() {
    assert_eq!(AIO_ALLDONE, 0x1);
    assert_eq!(AIO_CANCELED, 0x2);
    assert_eq!(AIO_NOTCANCELED, 0x4);
    assert_eq!(LIO_NOP, 0x0);
    assert_eq!(LIO_READ, 0x1);
    assert_eq!(LIO_WRITE, 0x2);
    assert_eq!(LIO_NOWAIT, 0x1);
    assert_eq!(LIO_WAIT, 0x2);
    assert_eq!(AIO_LISTIO_MAX, 16);
}

#[test]
fn w27_t6_live_lio_listio_and_aio_cancel_use_darwin25_abi() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(2706, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let path_va = va;
    let wbuf_va = va + 0x40;
    let rbuf_va = va + 0x80;
    let cb_w_va = va + 0x100;
    let cb_r_va = va + 0x180;
    let list_va = va + 0x200;
    let cb_f_va = va + 0x280;

    proc.task
        .vm
        .lock()
        .write_user_bytes(path_va, b"/tmp/w27_t6_aio.bin\0")
        .unwrap();

    let fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, 0x0602, 0o644, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(f) if f >= 3 => f as i32,
        other => panic!("open failed: {:?}", other),
    };

    let payload = b"DARWIN25!";
    let cb_w = encode_aiocb64_wire(fd, 0, wbuf_va, payload.len() as u64, LIO_WRITE);
    let cb_r = encode_aiocb64_wire(fd, 0, rbuf_va, payload.len() as u64, LIO_READ);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(wbuf_va, payload).unwrap();
        vm.write_user_bytes(rbuf_va, &[0u8; 16]).unwrap();
        vm.write_user_bytes(cb_w_va, &cb_w).unwrap();
        vm.write_user_bytes(cb_r_va, &cb_r).unwrap();
        vm.write_user_bytes(
            list_va,
            &[cb_w_va.to_le_bytes(), cb_r_va.to_le_bytes()].concat(),
        )
        .unwrap();
    }

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_LIO_LISTIO_NUM, LIO_WAIT as u64, list_va, 2, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN_NUM, cb_w_va, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(9)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN_NUM, cb_r_va, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(9)
    ));
    let got = proc
        .task
        .vm
        .lock()
        .read_user_bytes(rbuf_va, payload.len())
        .unwrap();
    assert_eq!(got.as_slice(), payload);

    let cb_f = encode_aiocb64_wire(fd, 0, 0, 0, 0);
    proc.task.vm.lock().write_user_bytes(cb_f_va, &cb_f).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_AIO_FSYNC_NUM, O_SYNC_AIO as u64, cb_f_va, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_AIO_CANCEL_NUM, fd as u64, cb_f_va, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(1)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN_NUM, cb_f_va, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd as u64, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}

#[test]
fn w27_t6_local_un_and_ucred_constants_match_darwin25() {
    assert_eq!(SOL_LOCAL, 0);
    assert_eq!(LOCAL_PEERCRED, 0x001);
    assert_eq!(LOCAL_PEERPID, 0x002);
    assert_eq!(LOCAL_PEEREPID, 0x003);
    assert_eq!(LOCAL_PEERUUID, 0x004);
    assert_eq!(LOCAL_PEEREUUID, 0x005);
    assert_eq!(LOCAL_PEERTOKEN, 0x006);
    assert_eq!(UNIX_SUN_PATH_LEN, 104);
    assert_eq!(XUCRED_VERSION, 0);
    assert_eq!(AF_UNIX_DARWIN, 1);
}

#[test]
fn w27_t6_parse_sockaddr_un_path_validates_bounds_and_nul() {
    let mut buf = [0u8; 106];
    let p = b"/var/run/launchd.sock";
    buf[0] = (2 + p.len() + 1) as u8;
    buf[1] = AF_UNIX_DARWIN;
    buf[2..2 + p.len()].copy_from_slice(p);
    assert_eq!(parse_sockaddr_un_path(&buf), Some(p.as_slice()));

    // Truncated slice (< 2 bytes)
    assert_eq!(parse_sockaddr_un_path(&[2]), None);
    // Wrong family (AF_INET = 2)
    let bad_fam = [6, 2, b'/', b'a', 0, 0];
    assert_eq!(parse_sockaddr_un_path(&bad_fam), None);
    // sun_len < 2
    assert_eq!(parse_sockaddr_un_path(&[1, AF_UNIX_DARWIN, 0]), None);
    // sun_len > slice length
    assert_eq!(parse_sockaddr_un_path(&[10, AF_UNIX_DARWIN, b'a']), None);
    // sun_len > 2 + UNIX_SUN_PATH_LEN
    let too_long = [0u8; 110];
    let mut tl = too_long;
    tl[0] = 107;
    tl[1] = AF_UNIX_DARWIN;
    assert_eq!(parse_sockaddr_un_path(&tl), None);
}

#[test]
fn w27_t6_socketvar_state_and_sockbuf_flags_are_disjoint() {
    let ss_flags = [
        SS_NOFDREF,
        SS_ISCONNECTED,
        SS_ISCONNECTING,
        SS_ISDISCONNECTING,
        SS_CANTSENDMORE,
        SS_CANTRCVMORE,
        SS_RCVATMARK,
        SS_PRIV,
        SS_NBIO,
        SS_ASYNC,
        SS_ISCONFIRMING,
        SS_INCOMP,
        SS_COMP,
        SS_ISDISCONNECTED,
        SS_DRAINING,
        SS_DEFUNCT,
    ];
    let mut mask = 0u32;
    for (i, &f) in ss_flags.iter().enumerate() {
        assert_eq!(f, 1u32 << i);
        assert_eq!(mask & f, 0);
        mask |= f;
    }
    assert_eq!(mask, 0xFFFF);
    assert_eq!(SBS_CANTSENDMORE, 0x0010);
    assert_eq!(SBS_CANTRCVMORE, 0x0020);
    assert_eq!(SBS_RCVATMARK, 0x0040);

    assert_eq!(SB_MAX, 8 * 1024 * 1024);
    assert_eq!(SB_MSIZE_ADJ, 256);
    assert_eq!(LOW_SB_MAX, 18 * 1024);
    let sb_flags = [
        SB_LOCK,
        SB_NOINTR,
        SB_RECV,
        SB_SEL,
        SB_ASYNC,
        SB_UPCALL,
        SB_KNOTE,
        SB_DROP,
        SB_UNIX,
        SB_USRSIZE,
        SB_AUTOSIZE,
        SB_TRIM,
        SB_NOCOMPRESS,
        SB_SNDBYTE_CNT,
        SB_UPCALL_LOCK,
        SB_LIMITED,
        SB_KCTL,
        SB_SENDHEAD,
    ];
    let mut sb_mask = 0u32;
    for (i, &f) in sb_flags.iter().enumerate() {
        assert_eq!(f, 1u32 << i);
        assert_eq!(sb_mask & f, 0);
        sb_mask |= f;
    }
    assert_eq!(sb_mask, 0x3_FFFF);
}

#[test]
fn w27_t6_mbuf_sizes_flags_types_and_wait_modes() {
    assert_eq!(MSIZE, 256);
    assert_eq!(MCLBYTES, 2048);
    assert_eq!(MBIGCLBYTES, 4096);
    assert_eq!(M16KCLBYTES, 16384);

    let m_flags = [
        M_EXT, M_PKTHDR, M_EOR, M_PROTO1, M_PROTO2, M_PROTO3, M_LOOP, M_PROTO5, M_BCAST, M_MCAST,
        M_FRAG, M_FIRSTFRAG, M_LASTFRAG, M_PROMISC, M_HASFCS, M_TAGHDR,
    ];
    let mut m_mask = 0u16;
    for (i, &f) in m_flags.iter().enumerate() {
        assert_eq!(f, 1u16 << i);
        assert_eq!(m_mask & f, 0);
        m_mask |= f;
    }
    assert_eq!(m_mask, 0xFFFF);

    assert_eq!(MT_FREE, 0);
    assert_eq!(MT_DATA, 1);
    assert_eq!(MT_HEADER, 2);
    assert_eq!(MT_SOCKET, 3);
    assert_eq!(MT_PCB, 4);
    assert_eq!(MT_SONAME, 8);
    assert_eq!(MT_SOOPTS, 10);
    assert_eq!(MT_RIGHTS, 12);
    assert_eq!(MT_CONTROL, 14);
    assert_eq!(MT_OOBDATA, 15);
    assert_eq!(MT_TAG, 16);
    assert_eq!(MT_MAX, 32);

    assert_eq!(MBUF_WAITOK, 0);
    assert_eq!(MBUF_DONTWAIT, 1);
}

#[test]
fn w27_t6_domain_and_protosw_flags_match_darwin25() {
    assert_eq!(DOM_REENTRANT, 0x1);
    assert_eq!(DOM_INITIALIZED, 0x2);
    assert_eq!(DOM_ATTACHED, 0x4);
    assert_eq!(DOM_OLD, 0x1000_0000);
    assert_eq!(DOMF_USERFLAGS, DOM_REENTRANT);

    let pr_flags = [
        PR_ATOMIC,
        PR_ADDR,
        PR_CONNREQUIRED,
        PR_WANTRCVD,
        PR_RIGHTS,
        PR_IMPLOPCL,
        PR_LASTHDR,
        PR_PROTOLOCK,
        PR_PCBLOCK,
        PR_DISPOSE,
        PR_INITIALIZED,
        PR_ATTACHED,
        PR_MULTICONN,
        PR_EVCONNINFO,
        PR_PRECONN_WRITE,
        PR_DATA_IDEMPOTENT,
    ];
    let mut pr_mask = 0u32;
    for (i, &f) in pr_flags.iter().enumerate() {
        assert_eq!(f, 1u32 << i);
        assert_eq!(pr_mask & f, 0);
        pr_mask |= f;
    }
    assert_eq!(pr_mask, 0xFFFF);
    assert_eq!(PR_OLD, 0x1000_0000);
}
