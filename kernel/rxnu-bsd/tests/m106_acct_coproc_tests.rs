//! Stage M106 (`v20.1.0`) — External Host Integration Tests for BSD `#51 acct(path)` Process
//! Exit Accounting (`AcctRecordWire`, `comp_t` Base-8 Floating-Point `AHZ = 64` Codec, `ASU`/`AXSIG`
//! Exit Flags), Darwin `#67 oslog_coproc_reg` / `#68 oslog_coproc` Co-Processor Unified Firehose
//! 32-Slot Ring Bridge, and `sysctl kern.acct_coproc_summary` (`[1, 187]`) Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::acct_coproc::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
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

#[test]
fn test_m106_01_constants_and_comp_t_lossless_scaling_and_saturation() {
    assert_eq!(SYS_ACCT, 51);
    assert_eq!(SYS_OSLOG_COPROC_REG, 67);
    assert_eq!(SYS_OSLOG_COPROC, 68);
    assert_eq!(KERN_ACCT_COPROC_SUMMARY_OID, 187);
    assert_eq!(AHZ, 64);
    assert_eq!(ACCT_RECORD_WIRE_LEN, 64);
    assert_eq!((AFORK, ASU, ACORE, AXSIG), (0x01, 0x02, 0x08, 0x10));
    assert_eq!((OSLOG_COPROC_OP_WRITE, OSLOG_COPROC_OP_FLUSH), (1, 2));

    // Exact small ticks `0..=8191` (`exp == 0`) are 100% lossless.
    for ticks in 0..=8191u64 {
        let encoded = encode_comp_t(ticks);
        assert_eq!(encoded >> 13, 0);
        assert_eq!(decode_comp_t(encoded), ticks);
    }

    // Large ticks (`65_536`, `1_000_000`) use base-8 exponent scaling (`exp > 0`).
    let comp_64k = encode_comp_t(65_536);
    assert!(comp_64k >> 13 > 0);
    assert_eq!((comp_64k >> 13, comp_64k & 0x1FFF), (2, 1024));
    assert_eq!(decode_comp_t(comp_64k), 65_536);

    let comp_1m = encode_comp_t(1_000_000);
    let exp_1m = (comp_1m >> 13) as u32;
    assert!(exp_1m > 0);
    let step_1m = 1u64 << (exp_1m * 3);
    let decoded_1m = decode_comp_t(comp_1m);
    assert_eq!(decoded_1m, (1_000_000 / step_1m) * step_1m);
    assert!(1_000_000 - decoded_1m < step_1m);

    // Saturation at `u64::MAX -> 0xFFFF`.
    assert_eq!(encode_comp_t(u64::MAX), 0xFFFF);
    assert_eq!(decode_comp_t(0xFFFF), 0x1FFFu64 << 21);
}

#[test]
fn test_m106_02_acct_record_wire_64b_roundtrip_and_corrupted_magic_rejection() {
    let rec = AcctRecordWire {
        ac_comm: *b"launchd\0\0\0",
        ac_utime: encode_comp_t(128),
        ac_stime: encode_comp_t(64),
        ac_etime: encode_comp_t(65_536),
        ac_btime: 1_765_584_000,
        ac_uid: 0,
        ac_gid: 0,
        ac_mem: 512,
        ac_io: encode_comp_t(32),
        ac_tty: 0x0400_0001,
        ac_flag: AFORK | ASU | ACORE | AXSIG,
        ac_stat: 9,
        ac_magic: ACCT_WIRE_MAGIC,
        ac_pid: 10602,
        reserved: [0u8; 20],
    };

    let wire = rec.encode();
    assert_eq!(wire.len(), ACCT_RECORD_WIRE_LEN);
    assert_eq!(AcctRecordWire::decode(&wire), Some(rec));

    // Corrupted magic at `[38..40]` and truncated buffers must be rejected.
    let mut bad_magic = wire;
    bad_magic[38..40].copy_from_slice(&0xDEADu16.to_le_bytes());
    assert_eq!(AcctRecordWire::decode(&bad_magic), None);
    assert_eq!(AcctRecordWire::decode(&wire[..ACCT_RECORD_WIRE_LEN - 1]), None);
}

#[test]
fn test_m106_03_enable_acct_raw_privilege_path_validation_and_toggle() {
    let subsys = AcctCoprocSubsystem::new();
    assert!(!subsys.is_acct_active());
    assert_eq!(subsys.active_acct_path(), None);

    assert_eq!(
        subsys.enable_acct_raw(NON_ROOT_EUID, Some("/var/account/acct")),
        Err(Errno::Eperm)
    );
    assert_eq!(subsys.enable_acct_raw(NON_ROOT_EUID, None), Err(Errno::Eperm));

    for bad_path in ["var/account/acct", "acct.log", "", "/", "/tmp/bad\0acct"] {
        assert_eq!(subsys.enable_acct_raw(0, Some(bad_path)), Err(Errno::Einval));
    }
    assert!(!subsys.is_acct_active());

    assert_eq!(subsys.enable_acct_raw(0, Some("/var/account/acct")), Ok(true));
    assert!(subsys.is_acct_active());
    assert_eq!(subsys.active_acct_path().as_deref(), Some("/var/account/acct"));

    assert_eq!(subsys.enable_acct_raw(0, None), Ok(false));
    assert!(!subsys.is_acct_active());
    assert_eq!(subsys.active_acct_path(), None);
}

#[test]
fn test_m106_04_on_process_exit_appends_records_sets_asu_axsig_and_stops_on_disable() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/acct.log", 0o600, Vec::new()).unwrap();

    let subsys = AcctCoprocSubsystem::new();
    // Exiting before accounting is enabled writes 0 bytes.
    subsys.on_process_exit(&vfs, 7000, 0, 0);
    assert_eq!(vfs.read_file_bytes("/tmp/acct.log").unwrap().len(), 0);
    assert_eq!((subsys.acct_records_count(), subsys.acct_bytes_count()), (0, 0));

    assert_eq!(subsys.enable_acct_raw(0, Some("/tmp/acct.log")), Ok(true));

    // Root normal exit (`uid == 0`, exit code `3` -> `wstatus = 3 << 8`) sets `ASU` without `AXSIG`.
    subsys.on_process_exit(&vfs, 7001, 0, 3 << 8);
    // Non-root signal-terminated exit (`uid == 501`, `SIGKILL = 9`) sets `AXSIG` without `ASU`.
    subsys.on_process_exit(&vfs, 7002, NON_ROOT_EUID, 9);

    let log_bytes = vfs.read_file_bytes("/tmp/acct.log").unwrap();
    assert_eq!(log_bytes.len(), 2 * ACCT_RECORD_WIRE_LEN);
    assert_eq!((subsys.acct_records_count(), subsys.acct_bytes_count()), (2, 128));

    let rec_root = AcctRecordWire::decode(&log_bytes[0..64]).unwrap();
    assert_eq!((rec_root.ac_pid, rec_root.ac_uid, rec_root.ac_stat), (7001, 0, 3));
    assert_ne!(rec_root.ac_flag & ASU, 0);
    assert_eq!(rec_root.ac_flag & AXSIG, 0);

    let rec_sig = AcctRecordWire::decode(&log_bytes[64..128]).unwrap();
    assert_eq!((rec_sig.ac_pid, rec_sig.ac_uid), (7002, NON_ROOT_EUID));
    assert_eq!(rec_sig.ac_flag & ASU, 0);
    assert_ne!(rec_sig.ac_flag & AXSIG, 0);

    // Disabling accounting stops further writes (`0` additional bytes).
    assert_eq!(subsys.enable_acct_raw(0, None), Ok(false));
    subsys.on_process_exit(&vfs, 7003, 0, 9);
    assert_eq!(vfs.read_file_bytes("/tmp/acct.log").unwrap().len(), 128);
    assert_eq!((subsys.acct_records_count(), subsys.acct_bytes_count()), (2, 128));
}

#[test]
fn test_m106_05_register_coproc_raw_privilege_zero_uuid_and_idempotency() {
    let subsys = AcctCoprocSubsystem::new();
    let uuid_sep = [0xA1; COPROC_UUID_LEN];
    let uuid_anc = [0xB2; COPROC_UUID_LEN];

    assert_eq!(subsys.register_coproc_raw(NON_ROOT_EUID, uuid_sep), Err(Errno::Eperm));
    assert_eq!(subsys.register_coproc_raw(0, [0u8; COPROC_UUID_LEN]), Err(Errno::Einval));
    assert_eq!(subsys.coproc_regs_count(), 0);

    let h1 = subsys.register_coproc_raw(0, uuid_sep).unwrap();
    let h1_again = subsys.register_coproc_raw(0, uuid_sep).unwrap();
    assert_eq!(h1, h1_again);
    assert_eq!(subsys.coproc_regs_count(), 1);

    let h2 = subsys.register_coproc_raw(0, uuid_anc).unwrap();
    assert_ne!(h1, h2);
    assert_eq!(subsys.coproc_regs_count(), 2);

    for slot in 2..COPROC_MAX_REGISTRATIONS {
        let mut u = [0u8; COPROC_UUID_LEN];
        u[0] = (slot as u8) + 1;
        assert!(subsys.register_coproc_raw(0, u).is_ok());
    }
    assert_eq!(subsys.coproc_regs_count(), COPROC_MAX_REGISTRATIONS);
    assert_eq!(subsys.register_coproc_raw(0, [0xFE; COPROC_UUID_LEN]), Err(Errno::Enospc));
}

#[test]
fn test_m106_06_emit_coproc_log_raw_validation_and_flush_support() {
    let subsys = AcctCoprocSubsystem::new();
    assert_eq!(
        subsys.emit_coproc_log_raw(0, OSLOG_COPROC_OP_WRITE, 1, b"unregistered"),
        Err(Errno::Ebadf)
    );
    assert_eq!(
        subsys.emit_coproc_log_raw(99, OSLOG_COPROC_OP_WRITE, 1, b"unregistered"),
        Err(Errno::Ebadf)
    );

    let handle = subsys.register_coproc_raw(0, [0x33; COPROC_UUID_LEN]).unwrap();
    assert_eq!(subsys.emit_coproc_log_raw(handle, OSLOG_COPROC_OP_WRITE, 1, b""), Err(Errno::Einval));

    let oversized = [b'X'; COPROC_MAX_PAYLOAD_LEN + 1];
    assert_eq!(
        subsys.emit_coproc_log_raw(handle, OSLOG_COPROC_OP_WRITE, 1, &oversized),
        Err(Errno::Einval)
    );
    assert_eq!(subsys.emit_coproc_log_raw(handle, 99, 1, b"bad-op"), Err(Errno::Einval));

    let max_ok = [b'M'; COPROC_MAX_PAYLOAD_LEN];
    assert_eq!(
        subsys.emit_coproc_log_raw(handle, OSLOG_COPROC_OP_WRITE, 3, &max_ok),
        Ok(COPROC_MAX_PAYLOAD_LEN)
    );
    assert_eq!(subsys.emit_coproc_log_raw(handle, OSLOG_COPROC_OP_FLUSH, 0, &[]), Ok(0));
    assert_eq!(
        (subsys.coproc_logs_count(), subsys.coproc_bytes_count()),
        (1, COPROC_MAX_PAYLOAD_LEN as u64)
    );
}

#[test]
fn test_m106_07_coproc_32_slot_ring_wraparound_and_latest_coproc_log() {
    assert_eq!(COPROC_RING_CAPACITY, 32);
    let subsys = AcctCoprocSubsystem::new();
    assert_eq!(subsys.latest_coproc_log(), None);

    let uuid = [0x7C; COPROC_UUID_LEN];
    let handle = subsys.register_coproc_raw(0, uuid).unwrap();

    // Emit 40 messages (`> 32`) to wrap `COPROC_RING_CAPACITY` cleanly by 8 slots.
    let mut expected_bytes = 0u64;
    for idx in 1..=40u32 {
        let msg = format!("coproc-fw-msg-{:02}", idx);
        expected_bytes += msg.len() as u64;
        assert_eq!(
            subsys.emit_coproc_log_raw(handle, OSLOG_COPROC_OP_WRITE, (idx & 0x7) as u8, msg.as_bytes()),
            Ok(msg.len())
        );
    }

    let latest = subsys.latest_coproc_log().expect("latest coproc log must be present");
    assert_eq!((latest.seq, latest.handle_id, latest.uuid, latest.level), (40, handle, uuid, 0));
    assert_eq!(&latest.msg[..latest.msg_len], b"coproc-fw-msg-40");
    assert_eq!((subsys.coproc_logs_count(), subsys.coproc_bytes_count()), (40, expected_bytes));
}

#[test]
fn test_m106_08_format_summary_exact_telemetry_counters() {
    let subsys = AcctCoprocSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "acct_active=0 acct_records=0 acct_bytes=0 coproc_regs=0 coproc_logs=0 coproc_bytes=0"
    );

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/m106_sum.acct", 0o600, Vec::new()).unwrap();
    subsys.enable_acct_raw(0, Some("/tmp/m106_sum.acct")).unwrap();
    subsys.on_process_exit(&vfs, 8101, 0, 0);
    subsys.on_process_exit(&vfs, 8102, NON_ROOT_EUID, 15);

    let h_a = subsys.register_coproc_raw(0, [0x11; COPROC_UUID_LEN]).unwrap();
    let h_b = subsys.register_coproc_raw(0, [0x22; COPROC_UUID_LEN]).unwrap();
    subsys.emit_coproc_log_raw(h_a, OSLOG_COPROC_OP_WRITE, 2, b"alpha").unwrap();
    subsys.emit_coproc_log_raw(h_b, OSLOG_COPROC_OP_WRITE, 4, b"bravo-7").unwrap();
    subsys.emit_coproc_log_raw(h_a, OSLOG_COPROC_OP_FLUSH, 0, &[]).unwrap();

    let expected_active =
        "acct_active=1 acct_records=2 acct_bytes=128 coproc_regs=2 coproc_logs=2 coproc_bytes=12";
    assert_eq!(subsys.format_summary(), expected_active);
    assert_eq!(subsys.telemetry_summary(), expected_active);

    subsys.enable_acct_raw(0, None).unwrap();
    assert_eq!(
        subsys.format_summary(),
        "acct_active=0 acct_records=2 acct_bytes=128 coproc_regs=2 coproc_logs=2 coproc_bytes=12"
    );
}

#[test]
fn test_m106_09_user_vm_trapframe_handlers_acct_and_oslog_coproc() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/m106_vm.acct", 0o600, Vec::new()).unwrap();

    let subsys = AcctCoprocSubsystem::new();
    let root_proc = BsdProcess::spawn_new(10609, 0, Arc::clone(&vfs), false);
    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4B00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let (path_va, uuid_va, msg_va) = (va, va + 0x40, va + 0x80);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(path_va, b"/tmp/m106_vm.acct\0").unwrap();
        vm.write_user_bytes(uuid_va, &[0x9E; COPROC_UUID_LEN]).unwrap();
        vm.write_user_bytes(msg_va, b"sep-boot-ok").unwrap();
    }

    assert_eq!(subsys.handle_sys_acct(&root_proc, &bsd_frame(SYS_ACCT, path_va, 0, 0, 0, 0)), Ok(0));
    assert!(subsys.is_acct_active());

    let hid = subsys
        .handle_sys_oslog_coproc_reg(&root_proc, &bsd_frame(SYS_OSLOG_COPROC_REG, uuid_va, 0, 0, 0, 0))
        .unwrap() as u64;
    assert_eq!(
        subsys.handle_sys_oslog_coproc(
            &root_proc,
            &bsd_frame(SYS_OSLOG_COPROC, hid, OSLOG_COPROC_OP_WRITE as u64, 1, msg_va, 11),
        ),
        Ok(11)
    );
    assert_eq!(
        subsys.handle_sys_oslog_coproc(
            &root_proc,
            &bsd_frame(SYS_OSLOG_COPROC, hid, OSLOG_COPROC_OP_FLUSH as u64, 0, 0, 0),
        ),
        Ok(0)
    );
    assert_eq!(subsys.handle_sys_acct(&root_proc, &bsd_frame(SYS_ACCT, 0, 0, 0, 0, 0)), Ok(0));
    assert!(!subsys.is_acct_active());
}
