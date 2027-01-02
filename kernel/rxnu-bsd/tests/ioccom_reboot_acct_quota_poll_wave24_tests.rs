#![forbid(unsafe_code)]

//! Wave 24 Track 7 (Phase 146) — Darwin 25 (`xnu-12377.121.6`) parity tests for
//! `bsd/sys/ioccom.h`, `bsd/sys/reboot.h`, `bsd/sys/acct.h`, `bsd/sys/quota.h`,
//! `bsd/sys/poll.h`, and `bsd/sys/file_internal.h`.

use rxnu_bsd::acct_coproc_consts::{
    decode_comp_t, encode_comp_t, reboot_howto_halts, reboot_howto_is_panic,
    reboot_howto_skips_sync, AcctRecordWire, ACCT_COMM_LEN, ACCT_WIRE_MAGIC, ACOMPAT, ACORE,
    AFORK, AHZ, ASU, AXSIG, RB_ALTBOOT, RB_ASKNAME, RB_AUTOBOOT, RB_DFLTROOT, RB_HALT,
    RB_INITNAME, RB_NOSYNC, RB_PANIC, RB_PANIC_FORCERESET, RB_PANIC_ZPRINT, RB_QUICK,
    RB_SAFEBOOT, RB_SINGLE, RB_UNIPROC, RB_UPSDELAY, SYS_REBOOT,
};
use rxnu_bsd::vfs_quota_consts::{
    darwin_io, darwin_iocbasecmd, darwin_iocgroup, darwin_iocparm_len, darwin_ior, darwin_iow,
    darwin_iowr, qcmd, qcmd_split, DqBlk64Wire, DQ_BLKS, DQ_FAKE, DQ_INODS, DQ_LLOCK, DQ_LWANT,
    DQ_MOD, DTYPE_ATALK, DTYPE_CHANNEL, DTYPE_FSEVENTS, DTYPE_KQUEUE, DTYPE_NETPOLICY,
    DTYPE_NEXUS, DTYPE_PIPE, DTYPE_PSXSEM, DTYPE_PSXSHM, DTYPE_SOCKET, DTYPE_VNODE, GRPQUOTA,
    IOCPARM_MASK, IOCPARM_MAX, IOC_DIRMASK, IOC_IN, IOC_INOUT, IOC_OUT, IOC_VOID, MAXQUOTAS,
    MAX_DQ_TIME, MAX_IQ_TIME, POLLATTRIB, POLLERR, POLLEXTEND, POLLHUP, POLLIN, POLLNLINK,
    POLLNVAL, POLLOUT, POLLPRI, POLLRDBAND, POLLRDNORM, POLLSTANDARD, POLLWRBAND, POLLWRITE,
    POLLWRNORM, QF_STRING_TAG, QF_VERSION, QTF_CLOSING, QTF_OPENING, QTF_WANTED, Q_GETQUOTA,
    Q_QUOTAOFF, Q_QUOTAON, Q_QUOTASTAT, Q_SETQUOTA, Q_SETUSE, Q_SYNC, SUBCMDMASK, SUBCMDSHIFT,
    USRQUOTA,
};

#[test]
fn test_acct_flags_and_comp_t_darwin25_parity() {
    assert_eq!(AHZ, 64);
    assert_eq!(ACCT_COMM_LEN, 10);
    assert_eq!(AFORK, 0x01);
    assert_eq!(ASU, 0x02);
    assert_eq!(ACOMPAT, 0x04);
    assert_eq!(ACORE, 0x08);
    assert_eq!(AXSIG, 0x10);

    assert_eq!(decode_comp_t(encode_comp_t(0)), 0);
    assert_eq!(decode_comp_t(encode_comp_t(64)), 64);
    assert_eq!(decode_comp_t(encode_comp_t(0x1FFF)), 0x1FFF);
    let large = encode_comp_t(0x2000);
    assert_eq!((large >> 13) & 0x7, 1);
    assert_eq!(decode_comp_t(large), 0x2000);
    assert_eq!(encode_comp_t(u64::MAX), 0xFFFF);
}

#[test]
fn test_reboot_howto_flags_and_helpers_darwin25() {
    assert_eq!(SYS_REBOOT, 55);
    assert_eq!(RB_AUTOBOOT, 0);
    assert_eq!(RB_ASKNAME, 0x01);
    assert_eq!(RB_SINGLE, 0x02);
    assert_eq!(RB_NOSYNC, 0x04);
    assert_eq!(RB_HALT, 0x08);
    assert_eq!(RB_INITNAME, 0x10);
    assert_eq!(RB_DFLTROOT, 0x20);
    assert_eq!(RB_ALTBOOT, 0x40);
    assert_eq!(RB_UNIPROC, 0x80);
    assert_eq!(RB_SAFEBOOT, 0x100);
    assert_eq!(RB_UPSDELAY, 0x200);
    assert_eq!(RB_QUICK, 0x400);
    assert_eq!(RB_PANIC, 0x800);
    assert_eq!(RB_PANIC_ZPRINT, 0x1000);
    assert_eq!(RB_PANIC_FORCERESET, 0x2000);

    assert!(!reboot_howto_halts(RB_AUTOBOOT));
    assert!(reboot_howto_halts(RB_HALT | RB_NOSYNC));
    assert!(reboot_howto_skips_sync(RB_HALT | RB_NOSYNC));
    assert!(!reboot_howto_skips_sync(RB_QUICK));
    assert!(reboot_howto_is_panic(RB_PANIC | RB_PANIC_ZPRINT));
    assert!(!reboot_howto_is_panic(RB_PANIC_FORCERESET));
}

#[test]
fn test_quota_constants_and_qcmd_split() {
    assert_eq!(MAXQUOTAS, 2);
    assert_eq!(USRQUOTA, 0);
    assert_eq!(GRPQUOTA, 1);
    assert_eq!(SUBCMDMASK, 0x00ff);
    assert_eq!(SUBCMDSHIFT, 8);
    assert_eq!(MAX_IQ_TIME, 604_800);
    assert_eq!(MAX_DQ_TIME, 604_800);
    assert_eq!(QF_VERSION, 1);
    assert_eq!(QF_STRING_TAG, "QUOTA HASH FILE");
    assert_eq!(QTF_OPENING, 0x01);
    assert_eq!(QTF_CLOSING, 0x02);
    assert_eq!(QTF_WANTED, 0x04);
    assert_eq!(DQ_LLOCK, 0x01);
    assert_eq!(DQ_LWANT, 0x02);
    assert_eq!(DQ_MOD, 0x01);
    assert_eq!(DQ_FAKE, 0x02);
    assert_eq!(DQ_BLKS, 0x04);
    assert_eq!(DQ_INODS, 0x08);

    let cmds = [
        Q_QUOTAON,
        Q_QUOTAOFF,
        Q_GETQUOTA,
        Q_SETQUOTA,
        Q_SETUSE,
        Q_SYNC,
        Q_QUOTASTAT,
    ];
    for (idx, &cmd) in cmds.iter().enumerate() {
        assert_eq!(cmd, ((idx as i32) + 1) << SUBCMDSHIFT);
        let full_usr = qcmd(cmd, USRQUOTA);
        let full_grp = qcmd(cmd, GRPQUOTA);
        assert_eq!(qcmd_split(full_usr), (cmd, USRQUOTA));
        assert_eq!(qcmd_split(full_grp), (cmd, GRPQUOTA));
    }
}

#[test]
fn test_ioccom_known_darwin_ioctls() {
    assert_eq!(IOCPARM_MASK, 0x1fff);
    assert_eq!(IOCPARM_MAX, 8192);
    assert_eq!(IOC_VOID, 0x2000_0000);
    assert_eq!(IOC_OUT, 0x4000_0000);
    assert_eq!(IOC_IN, 0x8000_0000);
    assert_eq!(IOC_INOUT, 0xc000_0000);
    assert_eq!(IOC_DIRMASK, 0xe000_0000);

    // bsd/sys/filio.h: FIONREAD = _IOR('f', 127, int)
    let fionread = darwin_ior(b'f', 127, 4);
    assert_eq!(fionread, 0x4004_667f);
    assert_eq!(darwin_iocparm_len(fionread), 4);
    assert_eq!(darwin_iocgroup(fionread), b'f');
    assert_eq!(darwin_iocbasecmd(fionread), 0x4000_667f);

    // bsd/sys/filio.h: FIONBIO = _IOW('f', 126, int)
    let fionbio = darwin_iow(b'f', 126, 4);
    assert_eq!(fionbio, 0x8004_667e);
    assert_eq!(darwin_iocparm_len(fionbio), 4);
    assert_eq!(darwin_iocgroup(fionbio), b'f');

    // bsd/sys/ttycom.h: TIOCGWINSZ = _IOR('t', 104, struct winsize [8 bytes])
    let tiocgwinsz = darwin_ior(b't', 104, 8);
    assert_eq!(tiocgwinsz, 0x4008_7468);
    assert_eq!(darwin_iocparm_len(tiocgwinsz), 8);
    assert_eq!(darwin_iocgroup(tiocgwinsz), b't');

    // bsd/sys/ttycom.h: TIOCSWINSZ = _IOW('t', 103, struct winsize [8 bytes])
    let tiocswinsz = darwin_iow(b't', 103, 8);
    assert_eq!(tiocswinsz, 0x8008_7467);

    // bsd/sys/disk.h: DKIOCEJECT = _IO('d', 21)
    let dkioceject = darwin_io(b'd', 21);
    assert_eq!(dkioceject, 0x2000_6415);
    assert_eq!(darwin_iocparm_len(dkioceject), 0);
    assert_eq!(darwin_iocgroup(dkioceject), b'd');
    assert_eq!(darwin_iocbasecmd(dkioceject), dkioceject);

    // _IOWR roundtrip
    let custom_rw = darwin_iowr(b'X', 42, 128);
    assert_eq!(custom_rw & IOC_DIRMASK, IOC_INOUT);
    assert_eq!(darwin_iocparm_len(custom_rw), 128);
    assert_eq!(darwin_iocgroup(custom_rw), b'X');
    assert_eq!(darwin_iocbasecmd(custom_rw), 0xc000_582a);
}

#[test]
fn test_ioccom_length_masking_and_max() {
    let max_valid = darwin_ior(b'z', 1, IOCPARM_MASK as usize);
    assert_eq!(darwin_iocparm_len(max_valid), IOCPARM_MASK as usize);
    let wrapped = darwin_ior(b'z', 1, IOCPARM_MAX);
    assert_eq!(darwin_iocparm_len(wrapped), 0);
}

#[test]
fn test_poll_flags_and_pollstandard_darwin25() {
    assert_eq!(POLLIN, 0x0001);
    assert_eq!(POLLPRI, 0x0002);
    assert_eq!(POLLOUT, 0x0004);
    assert_eq!(POLLERR, 0x0008);
    assert_eq!(POLLHUP, 0x0010);
    assert_eq!(POLLNVAL, 0x0020);
    assert_eq!(POLLRDNORM, 0x0040);
    assert_eq!(POLLWRNORM, POLLOUT);
    assert_eq!(POLLRDBAND, 0x0080);
    assert_eq!(POLLWRBAND, 0x0100);
    assert_eq!(POLLEXTEND, 0x0200);
    assert_eq!(POLLATTRIB, 0x0400);
    assert_eq!(POLLNLINK, 0x0800);
    assert_eq!(POLLWRITE, 0x1000);
    assert_eq!(
        POLLSTANDARD,
        POLLIN | POLLPRI | POLLOUT | POLLRDNORM | POLLRDBAND | POLLWRBAND | POLLERR | POLLHUP | POLLNVAL
    );
    assert_eq!(POLLSTANDARD, 0x01ff);
}

#[test]
fn test_file_dtype_enum_values_darwin25() {
    assert_eq!(DTYPE_VNODE, 1);
    assert_eq!(DTYPE_SOCKET, 2);
    assert_eq!(DTYPE_PSXSHM, 3);
    assert_eq!(DTYPE_PSXSEM, 4);
    assert_eq!(DTYPE_KQUEUE, 5);
    assert_eq!(DTYPE_PIPE, 6);
    assert_eq!(DTYPE_FSEVENTS, 7);
    assert_eq!(DTYPE_ATALK, 8);
    assert_eq!(DTYPE_NETPOLICY, 9);
    assert_eq!(DTYPE_CHANNEL, 10);
    assert_eq!(DTYPE_NEXUS, 11);
}

#[test]
fn test_acct_wire_and_dqblk64_roundtrip_with_wave24_flags() {
    let rec = AcctRecordWire {
        ac_comm: *b"launchd\0\0\0",
        ac_utime: encode_comp_t(128),
        ac_stime: encode_comp_t(64),
        ac_etime: encode_comp_t(1024),
        ac_btime: 1_700_000_000,
        ac_uid: 0,
        ac_gid: 0,
        ac_mem: 42,
        ac_io: encode_comp_t(16),
        ac_tty: 0xffff_ffff,
        ac_flag: ASU | AXSIG,
        ac_stat: 9,
        ac_magic: ACCT_WIRE_MAGIC,
        ac_pid: 123,
        reserved: [0u8; 20],
    };
    let wire = rec.encode();
    assert_eq!(AcctRecordWire::decode(&wire), Some(rec));

    let dq = DqBlk64Wire {
        dqb_bhardlimit: 1_048_576,
        dqb_bsoftlimit: 524_288,
        dqb_curbytes: 65_536,
        dqb_ihardlimit: 1000,
        dqb_isoftlimit: 500,
        dqb_curinodes: 42,
        dqb_btime: MAX_DQ_TIME,
        dqb_itime: MAX_IQ_TIME,
        dqb_id: 501,
        dqb_flags: u32::from(DQ_MOD | DQ_BLKS),
        reserved: [0u8; 16],
    };
    let dq_wire = dq.encode();
    assert_eq!(DqBlk64Wire::decode(&dq_wire), Some(dq));
}
