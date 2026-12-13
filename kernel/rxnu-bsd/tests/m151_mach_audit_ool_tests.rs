//! Stage M151 (`v29.1.0`, Phase XXXI) — External Host Integration Tests for Darwin Mach
//! `MACH_RCV_TRAILER_AUDIT` (`3`) 32-Byte Unforgeable Kernel `audit_token_t`,
//! `MACH_MSG_OOL_PORTS_DESCRIPTOR` (`2`) & `MACH_MSG_GUARDED_PORT_DESCRIPTOR` (`4`) Transactional
//! Descriptor Transfer, `Bootstrap` (`BOOTSTRAP_DOMAIN_SYSTEM` / `BOOTSTRAP_DOMAIN_USER`) Service
//! Namespace Bus (`/dev/machboot`), `MachAuditTokenWire` (`32B`) & `MachBootstrapSvcWire` (`40B`)
//! Codecs, Owner-PID Exit Reaping, and `sysctl [1, 232]` (`kern.mach_audit_ool_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_audit_ool::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m151_01_mach_audit_ool_constants_and_domain_validation() {
    assert_eq!(DEV_MACHBOOT_PATH, "/dev/machboot");
    assert_eq!(KERN_MACH_AUDIT_OOL_SUMMARY_OID, 232);
    assert_eq!(CTL_KERN_MACH_AUDIT_OOL_SUMMARY, 232);
    assert_eq!(MACH_RCV_TRAILER_AUDIT, 3);
    assert_eq!((AUDIT_TOKEN_WORDS, AUDIT_TOKEN_BYTES), (8, 32));
    assert_eq!((MACH_MSG_OOL_PORTS_DESCRIPTOR, MACH_MSG_GUARDED_PORT_DESCRIPTOR), (2, 4));
    assert_eq!((BOOTSTRAP_DOMAIN_SYSTEM, BOOTSTRAP_DOMAIN_USER), (1, 2));
    assert_eq!((BOOTSTRAP_MAX_SERVICES, BOOTSTRAP_SVC_NAME_MAX), (64, 24));
    assert_eq!((MBOOT_OP_REGISTER, MBOOT_OP_LOOK_UP, MBOOT_OP_OOL_TRANSFER), (1, 2, 3));
    assert_eq!((MACH_AUDIT_TOKEN_WIRE_LEN, MACH_BOOTSTRAP_SVC_WIRE_LEN), (32, 40));
    assert_eq!((MBOOT_IOC_FORGE_AUDIT_TRAILER, MBOOT_IOC_REGISTER_SVC), (0x4020_4201, 0xC028_4202));

    assert!(is_valid_bootstrap_domain(BOOTSTRAP_DOMAIN_SYSTEM));
    assert!(is_valid_bootstrap_domain(BOOTSTRAP_DOMAIN_USER));
    for invalid in [0, 3, 4, 99, u32::MAX] {
        assert!(!is_valid_bootstrap_domain(invalid));
    }
}

#[test]
fn test_m151_02_mach_audit_token_32b_and_bootstrap_svc_40b_wire_codecs() {
    assert_eq!((MachAuditTokenWire::SIZE, core::mem::size_of::<MachAuditTokenWire>()), (32, 32));
    assert_eq!((MachBootstrapSvcWire::SIZE, core::mem::size_of::<MachBootstrapSvcWire>()), (40, 40));

    let tok = MachAuditTokenWire::new([501, 501, 20, 501, 20, 15102, 15102, 7]);
    let tok_raw = tok.encode();
    assert_eq!(tok_raw.len(), 32);
    assert_eq!(&tok_raw[0..4], &501u32.to_le_bytes());
    assert_eq!(&tok_raw[8..12], &20u32.to_le_bytes());
    assert_eq!(&tok_raw[20..24], &15102u32.to_le_bytes());
    assert_eq!(&tok_raw[28..32], &7u32.to_le_bytes());
    assert_eq!(MachAuditTokenWire::decode(&tok_raw), Some(tok));
    assert_eq!(
        MachAuditTokenWire::decode(&MachAuditTokenWire::zeroed().encode()),
        Some(MachAuditTokenWire::default())
    );
    assert_eq!((MachAuditTokenWire::decode(&tok_raw[..31]), MachAuditTokenWire::decode(&[])), (None, None));

    let svc = MachBootstrapSvcWire::new(
        MBOOT_OP_REGISTER,
        BOOTSTRAP_DOMAIN_SYSTEM,
        0x1103,
        0xCAFE_BABE,
        "com.apple.xpc.smd",
    );
    let svc_raw = svc.encode();
    assert_eq!(svc_raw.len(), 40);
    assert_eq!(&svc_raw[0..4], &MBOOT_OP_REGISTER.to_le_bytes());
    assert_eq!(&svc_raw[4..8], &BOOTSTRAP_DOMAIN_SYSTEM.to_le_bytes());
    assert_eq!(&svc_raw[8..12], &0x1103u32.to_le_bytes());
    assert_eq!(&svc_raw[12..16], &0xCAFE_BABEu32.to_le_bytes());
    assert_eq!(svc.name_str(), Some("com.apple.xpc.smd"));
    assert_eq!(MachBootstrapSvcWire::decode(&svc_raw), Some(svc));
    assert_eq!(
        MachBootstrapSvcWire::decode(&MachBootstrapSvcWire::zeroed().encode()),
        Some(MachBootstrapSvcWire::default())
    );
    assert_eq!(MachBootstrapSvcWire::zeroed().name_str(), Some(""));
    assert_eq!((MachBootstrapSvcWire::decode(&svc_raw[..39]), MachBootstrapSvcWire::decode(&[])), (None, None));

    let truncated = MachBootstrapSvcWire::new(
        MBOOT_OP_LOOK_UP,
        BOOTSTRAP_DOMAIN_USER,
        0,
        0,
        "com.apple.very.long.bootstrap.endpoint.name",
    );
    assert_eq!(truncated.name_str(), Some("com.apple.very.long.boot"));
}

#[test]
fn test_m151_03_stamp_kernel_audit_token_raw_unforgeable_8_word_layout_and_pid_zero_gate() {
    let sub = MachAuditOolSubsystem::new();
    assert_eq!(sub.stamp_kernel_audit_token_raw(0, 501, 20, 1), Err(Errno::Einval));
    assert_eq!(sub.audit_trailers_stamped_count(), 0);

    let user_tok = sub.stamp_kernel_audit_token_raw(15130, 501, 20, 9).unwrap();
    assert_eq!(user_tok.words, [501, 501, 20, 501, 20, 15130, 15130, 9]);
    assert_eq!(sub.audit_trailers_stamped_count(), 1);

    let root_tok = sub.stamp_kernel_audit_token_raw(1, 0, 0, 1).unwrap();
    assert_eq!(root_tok.words, [0, 0, 0, 0, 0, 1, 1, 1]);
    assert_eq!(sub.audit_trailers_stamped_count(), 2);
}

#[test]
fn test_m151_04_register_and_lookup_bootstrap_service_raw_system_vs_user_domain_and_eexist() {
    let sub = MachAuditOolSubsystem::new();

    // Non-root registration in `BOOTSTRAP_DOMAIN_SYSTEM` is rejected with `Eperm`.
    assert_eq!(
        sub.register_bootstrap_service_raw(NON_ROOT_EUID, 15140, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.syslogd", 0x2101),
        Err(Errno::Eperm)
    );
    // Domain, empty-name, and zero-port validation gates return `Einval`.
    assert_eq!(sub.register_bootstrap_service_raw(0, 15140, 0, "com.apple.bad", 0x2101), Err(Errno::Einval));
    assert_eq!(sub.register_bootstrap_service_raw(0, 15140, 3, "com.apple.bad", 0x2101), Err(Errno::Einval));
    assert_eq!(sub.register_bootstrap_service_raw(0, 15140, BOOTSTRAP_DOMAIN_SYSTEM, "", 0x2101), Err(Errno::Einval));
    assert_eq!(sub.register_bootstrap_service_raw(0, 15140, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.zero", 0), Err(Errno::Einval));
    assert_eq!((sub.active_services_count(), sub.services_registered_count()), (0, 0));

    // Root succeeds on `SYSTEM`; non-root succeeds on `USER`; duplicate `(domain, name)` -> `Eexist`.
    assert_eq!(
        sub.register_bootstrap_service_raw(0, 1, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.syslogd", 0x2101),
        Ok(())
    );
    assert_eq!(
        sub.register_bootstrap_service_raw(NON_ROOT_EUID, 15141, BOOTSTRAP_DOMAIN_USER, "com.apple.cfprefsd", 0x2202),
        Ok(())
    );
    assert_eq!(
        sub.register_bootstrap_service_raw(0, 99, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.syslogd", 0x2999),
        Err(Errno::Eexist)
    );
    assert_eq!(
        sub.register_bootstrap_service_raw(NON_ROOT_EUID, 15142, BOOTSTRAP_DOMAIN_USER, "com.apple.cfprefsd", 0x2999),
        Err(Errno::Eexist)
    );
    assert_eq!((sub.active_services_count(), sub.services_registered_count()), (2, 2));

    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.syslogd"), Ok((0x2101, 1)));
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_USER, "com.apple.cfprefsd"), Ok((0x2202, 15141)));
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_USER, "com.apple.syslogd"), Err(Errno::Enoent));
    assert_eq!(sub.lookup_bootstrap_service_raw(0, "com.apple.syslogd"), Err(Errno::Enoent));
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_USER, ""), Err(Errno::Enoent));
    assert_eq!(sub.service_lookups_count(), 2);
}

#[test]
fn test_m151_05_register_bootstrap_service_raw_64_slot_capacity_enomem_and_reclaim() {
    let sub = MachAuditOolSubsystem::new();
    for idx in 0..BOOTSTRAP_MAX_SERVICES {
        let svc_name = format!("com.rxnu.svc.{idx:02}");
        assert_eq!(
            sub.register_bootstrap_service_raw(
                NON_ROOT_EUID,
                15150 + (idx as u32),
                BOOTSTRAP_DOMAIN_USER,
                &svc_name,
                0x3000 + (idx as u32),
            ),
            Ok(())
        );
    }
    assert_eq!(sub.active_services_count(), BOOTSTRAP_MAX_SERVICES);
    assert_eq!(
        sub.register_bootstrap_service_raw(NON_ROOT_EUID, 15299, BOOTSTRAP_DOMAIN_USER, "com.rxnu.svc.extra", 0x3999),
        Err(Errno::Enomem)
    );

    sub.on_process_exit(15150);
    assert_eq!(sub.active_services_count(), BOOTSTRAP_MAX_SERVICES - 1);
    assert_eq!(
        sub.register_bootstrap_service_raw(NON_ROOT_EUID, 15299, BOOTSTRAP_DOMAIN_USER, "com.rxnu.svc.extra", 0x3999),
        Ok(())
    );
    assert_eq!(sub.active_services_count(), BOOTSTRAP_MAX_SERVICES);
}

#[test]
fn test_m151_06_transfer_ool_guarded_ports_raw_guard_match_vs_mismatch_eperm_and_validation() {
    let sub = MachAuditOolSubsystem::new();

    assert_eq!(sub.transfer_ool_guarded_ports_raw(0, 200, &[0x11], 0, 0), Err(Errno::Einval));
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 0, &[0x11], 0, 0), Err(Errno::Einval));
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 200, &[], 0, 0), Err(Errno::Einval));
    // All-or-nothing transactional validation: dead/null port `0` inside OOL array aborts entire batch.
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 200, &[0x101, 0, 0x103], 0, 0), Err(Errno::Einval));
    assert_eq!((sub.ool_port_transfers_count(), sub.guard_violations_count()), (0, 0));

    // Unguarded OOL port batch (`expected_guard == 0`) transfers all 3 rights atomically.
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 200, &[0x101, 0x102, 0x103], 0, 0), Ok(3));
    assert_eq!(sub.ool_port_transfers_count(), 3);

    // Matching 64-bit port guard tag succeeds and advances `ool_port_transfers_count()`.
    let guard = 0xDEAD_BEEF_CAFE_1516u64;
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 200, &[0x201, 0x202], guard, guard), Ok(2));
    assert_eq!((sub.ool_port_transfers_count(), sub.guard_violations_count()), (5, 0));

    // Mismatched guard tag fails with `Eperm`, leaves `ool_port_transfers` untouched, and increments `guard_violations`.
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 200, &[0x203, 0x204], guard, guard ^ 0xFF), Err(Errno::Eperm));
    assert_eq!(sub.transfer_ool_guarded_ports_raw(100, 200, &[0x205], guard, 0), Err(Errno::Eperm));
    assert_eq!((sub.ool_port_transfers_count(), sub.guard_violations_count()), (5, 2));
}

#[test]
fn test_m151_07_on_process_exit_reaps_only_exiting_pid_services() {
    let sub = MachAuditOolSubsystem::new();
    let (pid_crash, pid_keep) = (15170u32, 15171u32);

    sub.register_bootstrap_service_raw(0, pid_crash, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.crashd", 0x41).unwrap();
    sub.register_bootstrap_service_raw(NON_ROOT_EUID, pid_crash, BOOTSTRAP_DOMAIN_USER, "com.user.crash", 0x42).unwrap();
    sub.register_bootstrap_service_raw(NON_ROOT_EUID, pid_keep, BOOTSTRAP_DOMAIN_USER, "com.user.alive", 0x43).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_services_count(), 3);

    sub.on_process_exit(pid_crash);
    assert_eq!(sub.active_services_count(), 1);
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.crashd"), Err(Errno::Enoent));
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_USER, "com.user.crash"), Err(Errno::Enoent));
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_USER, "com.user.alive"), Ok((0x43, pid_keep)));
}

#[test]
fn test_m151_08_ioctl_dev_machboot_forge_audit_trailer_register_lookup_and_ool_transfer() {
    let sub = MachAuditOolSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(15180, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(15181, 0, Arc::clone(&vfs), false);
    user_proc.egid.store(20, Ordering::Relaxed);

    let user_va = map_user_rw(&user_proc, 0x4200_0000, 4096);
    let root_va = map_user_rw(&root_proc, 0x4200_0000, 4096);

    for cmd in [MBOOT_IOC_FORGE_AUDIT_TRAILER, MBOOT_IOC_REGISTER_SVC] {
        assert_eq!(sub.ioctl_dev_machboot(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_machboot(0xDEAD_BEEF, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_FORGE_AUDIT_TRAILER, 0xDEAD_0000, &user_proc), Err(Errno::Efault));

    // Write spoofed root credentials (`uid = 0, pid = 1`) into user buffer; kernel must overwrite all 8 words.
    write_user_slice(&user_proc, user_va, &MachAuditTokenWire::new([0, 0, 0, 0, 0, 1, 1, 999]).encode());
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_FORGE_AUDIT_TRAILER, user_va, &user_proc), Ok(0));
    let stamped = MachAuditTokenWire::decode(&read_user_vec(&user_proc, user_va, 32)).unwrap();
    let expected_pidver = (user_proc.slot as u32).max(1);
    assert_eq!(
        stamped.words,
        [NON_ROOT_EUID, NON_ROOT_EUID, 20, NON_ROOT_EUID, 20, 15180, 15180, expected_pidver]
    );

    // Non-root `SYSTEM` register fails with `Eperm`; root `SYSTEM` register succeeds.
    let sys_reg = MachBootstrapSvcWire::new(MBOOT_OP_REGISTER, BOOTSTRAP_DOMAIN_SYSTEM, 0x5501, 0, "com.apple.logd");
    write_user_slice(&user_proc, user_va + 0x40, &sys_reg.encode());
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_REGISTER_SVC, user_va + 0x40, &user_proc), Err(Errno::Eperm));
    write_user_slice(&root_proc, root_va, &sys_reg.encode());
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_REGISTER_SVC, root_va, &root_proc), Ok(0));

    // Unprivileged `MBOOT_OP_LOOK_UP` resolves `port_right == 0x5501`.
    let lookup_req = MachBootstrapSvcWire::new(MBOOT_OP_LOOK_UP, BOOTSTRAP_DOMAIN_SYSTEM, 0, 0, "com.apple.logd");
    write_user_slice(&user_proc, user_va + 0x80, &lookup_req.encode());
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_REGISTER_SVC, user_va + 0x80, &user_proc), Ok(0));
    let lookup_out = MachBootstrapSvcWire::decode(&read_user_vec(&user_proc, user_va + 0x80, 40)).unwrap();
    assert_eq!(lookup_out.port_right, 0x5501);

    // `MBOOT_OP_OOL_TRANSFER` transfers guarded port right and unknown `op` returns `Einval`.
    let ool_req = MachBootstrapSvcWire::new(MBOOT_OP_OOL_TRANSFER, 15181, 0x6601, 0xABCD, "");
    write_user_slice(&user_proc, user_va + 0xC0, &ool_req.encode());
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_REGISTER_SVC, user_va + 0xC0, &user_proc), Ok(0));
    assert_eq!(sub.ool_port_transfers_count(), 1);

    let bad_op = MachBootstrapSvcWire::new(99, BOOTSTRAP_DOMAIN_USER, 0x1, 0, "bad");
    write_user_slice(&root_proc, root_va + 0x40, &bad_op.encode());
    assert_eq!(sub.ioctl_dev_machboot(MBOOT_IOC_REGISTER_SVC, root_va + 0x40, &root_proc), Err(Errno::Einval));
}

#[test]
fn test_m151_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = MachAuditOolSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_svcs=0 audit_trailers=0 svcs_reg=0 lookups=0 ool_ports=0 guard_violations=0"
    );

    sub.stamp_kernel_audit_token_raw(15190, 501, 20, 3).unwrap();
    sub.register_bootstrap_service_raw(0, 1, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.xpc", 0x10).unwrap();
    sub.register_bootstrap_service_raw(501, 15191, BOOTSTRAP_DOMAIN_USER, "com.user.tmp", 0x11).unwrap();
    sub.on_process_exit(15191);
    assert_eq!(sub.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.xpc"), Ok((0x10, 1)));
    assert_eq!(sub.transfer_ool_guarded_ports_raw(15190, 1, &[0x21, 0x22, 0x23], 0x99, 0x99), Ok(3));
    assert_eq!(sub.transfer_ool_guarded_ports_raw(15190, 1, &[0x24], 0x99, 0x00), Err(Errno::Eperm));

    let expected = "active_svcs=1 audit_trailers=1 svcs_reg=2 lookups=1 ool_ports=3 guard_violations=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let expected_line = format!("{expected}\n");
    assert_eq!(sub.poll_readiness(), (expected_line.len(), true));
    assert_eq!(sub.read_at(0, &mut []), Ok(0));

    let mut buf = [0u8; 160];
    let n = sub.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..n], expected_line.as_bytes());

    let mut slice_buf = [0u8; 14];
    assert_eq!(sub.read_at(14, &mut slice_buf), Ok(14));
    assert_eq!(&slice_buf, &expected_line.as_bytes()[14..28]);
    assert_eq!(sub.read_at(expected_line.len(), &mut buf), Ok(0));
}
