//! Wave 28 Track 6 (Phase 173) tests for `rxnu_bsd::ioctl_select_freeze_darwin25`.

#![forbid(unsafe_code)]

use rxnu_bsd::ioctl_select_freeze_darwin25::*;

#[test]
fn filio_lp64_hex_encodings_match_darwin25() {
    assert_eq!(FIOCLEX, 0x2000_6601);
    assert_eq!(FIONCLEX, 0x2000_6602);
    assert_eq!(FIONREAD, 0x4004_667f);
    assert_eq!(FIONBIO, 0x8004_667e);
    assert_eq!(FIOASYNC, 0x8004_667d);
    assert_eq!(FIOSETOWN, 0x8004_667c);
    assert_eq!(FIOGETOWN, 0x4004_667b);
    assert_eq!(FIODTYPE, 0x4004_667a);
    assert_eq!(ioc_group(FIONREAD), b'f');
    assert_eq!(ioc_parm_len(FIONREAD), 4);
    assert_eq!(ioc_dir(FIOCLEX), IOC_VOID);
}

#[test]
fn sockio_lp64_hex_encodings_match_darwin25() {
    assert_eq!(SIOCSHIWAT, 0x8004_7300);
    assert_eq!(SIOCGHIWAT, 0x4004_7301);
    assert_eq!(SIOCSLOWAT, 0x8004_7302);
    assert_eq!(SIOCGLOWAT, 0x4004_7303);
    assert_eq!(SIOCATMARK, 0x4004_7307);
    assert_eq!(SIOCSPGRP, 0x8004_7308);
    assert_eq!(SIOCGPGRP, 0x4004_7309);

    assert_eq!(SIOCSIFADDR, 0x8020_690c);
    assert_eq!(SIOCGIFFLAGS, 0xc020_6911);
    assert_eq!(SIOCSIFFLAGS, 0x8020_6910);
    assert_eq!(SIOCAIFADDR, 0x8040_691a);
    assert_eq!(SIOCGIFADDR, 0xc020_6921);
    // `struct ifconf` is `#pragma pack(4)` => 12 bytes (0x0c) on Darwin LP64.
    assert_eq!(SIOCGIFCONF, 0xc00c_6924);
    assert_eq!(ioc_parm_len(SIOCGIFCONF), 12);
    assert_eq!(SIOCGIFMTU, 0xc020_6933);
    assert_eq!(SIOCSIFMTU, 0x8020_6934);
    assert_eq!(SIOCGIFMEDIA, 0xc02c_6938);
    assert_eq!(SIOCGIFSTATUS, 0xc331_693d);
    assert_eq!(SIOCGIFALTMTU, 0xc020_6948);
    assert_eq!(SIOCGIFXMEDIA, 0xc02c_6948);
    assert_eq!(SIOCSDRVSPEC, 0x8028_697b);
    assert_eq!(SIOCGDRVSPEC, 0xc028_697b);
    assert_eq!(SIOCSIFVLAN, 0x8020_697e);
    assert_eq!(SIOCGIFVLAN, 0xc020_697f);
    assert_eq!(SIOCIFGCLONERS, 0xc010_6981);
    assert_eq!(SIOCSETROUTERMODE, 0xc020_698d);
    assert_eq!(SIOCGIFEFLAGS, 0xc020_698e);
    assert_eq!(SIOCGIFDIRECTLINK, 0xc020_69de);
}

#[test]
fn ttycom_lp64_hex_encodings_and_disciplines_match_darwin25() {
    assert_eq!(TTYDISC, 0);
    assert_eq!(TABLDISC, 3);
    assert_eq!(SLIPDISC, 4);
    assert_eq!(PPPDISC, 5);

    assert_eq!(TIOCM_CD, TIOCM_CAR);
    assert_eq!(TIOCM_RI, TIOCM_RNG);
    assert_eq!(TIOCPKT_DATA, 0x00);
    assert_eq!(TIOCPKT_IOCTL, 0x40);

    assert_eq!(TIOCMODG, 0x4004_7403);
    assert_eq!(TIOCMODS, 0x8004_7404);
    assert_eq!(TIOCEXCL, 0x2000_740d);
    assert_eq!(TIOCNXCL, 0x2000_740e);
    assert_eq!(TIOCGETA, 0x4048_7413);
    assert_eq!(TIOCSETA, 0x8048_7414);
    assert_eq!(TIOCSETAW, 0x8048_7415);
    assert_eq!(TIOCSETAF, 0x8048_7416);
    assert_eq!(TIOCGPGRP, 0x4004_7477);
    assert_eq!(TIOCSPGRP, 0x8004_7476);
    assert_eq!(TIOCSTI, 0x8001_7472);
    assert_eq!(TIOCGWINSZ, 0x4008_7468);
    assert_eq!(TIOCSWINSZ, 0x8008_7467);
    assert_eq!(TIOCSCTTY, 0x2000_7461);
    assert_eq!(TIOCTIMESTAMP, 0x4010_7459);
    assert_eq!(TIOCDCDTIMESTAMP, 0x4010_7458);
    assert_eq!(TIOCPTYGRANT, 0x2000_7454);
    assert_eq!(TIOCPTYGNAME, 0x4080_7453);
    assert_eq!(TIOCPTYUNLK, 0x2000_7452);
}

#[test]
fn ioc_field_extraction_roundtrips() {
    assert_eq!(ioc_group(TIOCPTYGNAME), b't');
    assert_eq!(ioc_parm_len(TIOCPTYGNAME), 128);
    assert_eq!(ioc_dir(TIOCPTYGNAME), IOC_OUT);
    assert_eq!(ioc_base_cmd(TIOCPTYGNAME), 0x4000_7453);
    assert_eq!(ioc_base_cmd(SIOCGIFALTMTU), ioc_base_cmd(SIOCGIFXMEDIA));
    assert_ne!(SIOCGIFALTMTU, SIOCGIFXMEDIA);
    assert_ne!(SIOCSDRVSPEC, SIOCGDRVSPEC);
}

#[test]
fn fd_set_1024_wire_roundtrip_and_boundaries() {
    assert_eq!(FD_SETSIZE, 1024);
    assert_eq!(NFDBITS, 32);
    assert_eq!(FD_SET_BYTES, 128);
    assert_eq!(core::mem::size_of::<FdSet1024>(), 128);

    let mut set = FdSet1024::zero();
    assert!(!set.fd_set(-1));
    assert!(!set.fd_set(1024));
    assert!(!set.fd_isset(-1));
    assert!(!set.fd_isset(1024));
    assert!(!set.fd_clr(1024));

    for fd in [0, 31, 32, 63, 511, 1023] {
        assert!(set.fd_set(fd));
        assert!(set.fd_isset(fd));
    }
    assert!(!set.fd_isset(1));
    assert_eq!(set.count_set_below(0), 0);
    assert_eq!(set.count_set_below(32), 2);
    assert_eq!(set.count_set_below(64), 4);
    assert_eq!(set.count_set_below(1024), 6);

    let bytes = set.to_le_bytes();
    assert_eq!(bytes[0], 0x01);
    assert_eq!(bytes[3], 0x80);
    assert_eq!(bytes[127], 0x80);

    let decoded = FdSet1024::from_le_bytes(&bytes);
    assert_eq!(decoded, set);

    assert!(set.fd_clr(31));
    assert!(!set.fd_isset(31));
    assert_eq!(set.count_set_below(32), 1);

    set.fd_zero();
    assert_eq!(set.count_set_below(1024), 0);
}

#[test]
fn memorystatus_freeze_budgets_and_control_codes_match_darwin25() {
    assert_eq!(FREEZE_PROCESSES_MAX_DEFAULT, 20);
    assert_eq!(FREEZE_PROCESSES_MAX_SWAP_ENABLED_DEFAULT, 36);
    assert_eq!(FREEZE_SUSPENDED_THRESHOLD_DEFAULT, 4);
    assert_eq!(FREEZE_DAILY_MB_MAX_DEFAULT, 2048);
    assert_eq!(FREEZE_DEGRADATION_BUDGET_THRESHOLD, 25);
    assert_eq!(MAX_FROZEN_SHARED_MB_PERCENT, 10);
    assert_eq!(MAX_FROZEN_SHARED_MB_PER_PROCESS_PERCENT, 25);
    assert_eq!(MAX_FROZEN_PROCESS_DEMOTIONS_DEFAULT, 2);
    assert_eq!(MAX_FROZEN_PROCESS_DEMOTIONS_SWAP_ENABLED_DEFAULT, 4);
    assert_eq!(MIN_THAW_DEMOTION_THRESHOLD_DEFAULT, 5);
    assert_eq!(MIN_THAW_REFREEZE_THRESHOLD_DEFAULT, 3);
    assert_eq!(FREEZE_USE_ELEVATED_INACTIVE_BAND, 1);

    assert_eq!(FREEZER_CONTROL_GET_STATUS, 1);
    assert_eq!(FREEZER_CONTROL_GET_PROCS, 2);
    assert_eq!(FREEZER_CONTROL_GET_PROCS_MAX_COUNT, 40);
    assert_eq!(FREEZER_CONTROL_SET_DASD_TRIAL_IDENTIFIERS, 3);
    assert_eq!(FREEZER_CONTROL_RESET_STATE, 4);
}

#[test]
fn freeze_skip_reason_enum_and_freezer_error_mapping() {
    for raw in 0..FREEZE_SKIP_REASON_MAX {
        let parsed = FreezeSkipReason::from_raw(raw).expect("valid skip reason");
        assert_eq!(parsed as u32, raw);
    }
    assert_eq!(FreezeSkipReason::from_raw(FREEZE_SKIP_REASON_MAX), None);
    assert_eq!(FreezeSkipReason::from_raw(99), None);

    assert_eq!(
        freezer_error_to_skip_reason(FREEZER_ERROR_EXCESS_SHARED_MEMORY),
        FreezeSkipReason::ExcessSharedMemory
    );
    assert_eq!(
        freezer_error_to_skip_reason(FREEZER_ERROR_LOW_PRIVATE_SHARED_RATIO),
        FreezeSkipReason::LowPrivateSharedRatio
    );
    assert_eq!(
        freezer_error_to_skip_reason(FREEZER_ERROR_NO_COMPRESSOR_SPACE),
        FreezeSkipReason::NoCompressorSpace
    );
    assert_eq!(
        freezer_error_to_skip_reason(FREEZER_ERROR_NO_SWAP_SPACE),
        FreezeSkipReason::NoSwapSpace
    );
    assert_eq!(
        freezer_error_to_skip_reason(FREEZER_ERROR_NO_SLOTS),
        FreezeSkipReason::OutOfSlots
    );
    assert_eq!(
        freezer_error_to_skip_reason(FREEZER_ERROR_GENERIC),
        FreezeSkipReason::Other
    );
}
