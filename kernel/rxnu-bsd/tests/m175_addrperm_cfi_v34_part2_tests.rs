//! Stage M175 (`v34.0.0` Major Architecture GA) — External Host Integration Tests (Part 2:
//! Anti-Replay & Cross-PID/TID/Stack-Pivot Isolation, 64-Frame Capacity `Enomem`, `on_process_exit`
//! Teardown, `/dev/krngguard` User-VM `ioctl` & `sysctl [1, 256]` `v34.0.0` GA Summary, and
//! `Phase35Hub` Aggregation).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::addrperm_cfi_v34::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::phase35_hub::Phase35Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m175_08_cfi_replay_attack_and_cross_pid_tid_stack_pivot_isolation() {
    let sub = AddrpermCfiV34Subsystem::new();
    let (owner_pid, other_pid) = (17508u32, 17509u32);
    let (tid1, tid2) = (10u32, 11u32);
    let (sp, pc) = (0x0000_7FFF_7000_0800_u64, 0x0000_0001_0080_0100_u64);

    let (sig, _) = sub.sign_frame_raw(owner_pid, tid1, sp, pc).unwrap();

    // Cross-PID, cross-TID, and stack-pivot (`sp - 16`) probes fail with `Eperm` WITHOUT evicting owner's slot.
    assert_eq!(
        sub.auth_frame_raw(other_pid, tid1, sp, pc, sig),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.auth_frame_raw(owner_pid, tid2, sp, pc, sig),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.auth_frame_raw(owner_pid, tid1, sp - 16, pc, sig),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.cfi_violations_count(), 3);
    assert_eq!(sub.active_frames_count(), 1);

    // Legitimate owner `(owner_pid, tid1, sp)` still authenticates and consumes the frame once.
    assert_eq!(sub.auth_frame_raw(owner_pid, tid1, sp, pc, sig), Ok(0));
    assert_eq!(sub.cfi_auths_count(), 1);

    // Replay of consumed frame fails with `Eperm` and increments `cfi_violations`.
    assert_eq!(
        sub.auth_frame_raw(owner_pid, tid1, sp, pc, sig),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.cfi_auths_count(), sub.cfi_violations_count()), (1, 4));
}

#[test]
fn test_m175_09_cfi_parameter_bounds_alignment_and_max_64_active_frames_enomem() {
    let sub = AddrpermCfiV34Subsystem::new();
    let good_sp = 0x0000_7FFF_1000_0000_u64;
    let good_pc = 0x0000_0001_0000_1000_u64;

    // Syntactic validation: caller_pid == 0, tid == 0, sp_anchor == 0, unaligned sp_anchor,
    // non-user sp_anchor >= 0x0000_8000_0000_0000, return_pc == 0, non-user return_pc, bad op.
    assert_eq!(
        sub.sign_frame_raw(0, 1, good_sp, good_pc),
        Err(Errno::Einval)
    );
    for bad_wire in [
        CfiFrameAuthWire::new_sign(0, good_sp, good_pc),
        CfiFrameAuthWire::new_sign(1, 0, good_pc),
        CfiFrameAuthWire::new_sign(1, good_sp | 0x4, good_pc),
        CfiFrameAuthWire::new_sign(1, USER_LOW_HALF_MAX_VA_EXCL, good_pc),
        CfiFrameAuthWire::new_sign(1, KERNEL_HIGH_HALF_MIN_VA, good_pc),
        CfiFrameAuthWire::new_sign(1, good_sp, 0),
        CfiFrameAuthWire::new_sign(1, good_sp, USER_LOW_HALF_MAX_VA_EXCL),
    ] {
        let mut buf = bad_wire.encode();
        assert_eq!(
            sub.ioctl(1759, 501, KGUARD_IOC_CFI_AUTH, &mut buf),
            Err(Errno::Einval)
        );
    }

    let mut bad_op = CfiFrameAuthWire::new_sign(1, good_sp, good_pc);
    bad_op.op = 99;
    let mut bad_op_buf = bad_op.encode();
    assert_eq!(
        sub.ioctl(1759, 501, KGUARD_IOC_CFI_AUTH, &mut bad_op_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(1759, 501, KGUARD_IOC_CFI_AUTH, &mut [0u8; 39]),
        Err(Errno::Einval)
    );

    // Fill all `CFI_MAX_ACTIVE_FRAMES` (`64`) frame slots; 65th distinct frame returns `Enomem`.
    for i in 0..CFI_MAX_ACTIVE_FRAMES {
        let sp = good_sp + (i as u64) * 16;
        let (_, count) = sub.sign_frame_raw(1759, 1, sp, good_pc).unwrap();
        assert_eq!(count, (i + 1) as u32);
    }
    assert_eq!(sub.active_frames_count(), CFI_MAX_ACTIVE_FRAMES);
    assert_eq!(
        sub.sign_frame_raw(
            1759,
            1,
            good_sp + (CFI_MAX_ACTIVE_FRAMES as u64) * 16,
            good_pc
        ),
        Err(Errno::Enomem)
    );
    assert_eq!(sub.cfi_signs_count(), CFI_MAX_ACTIVE_FRAMES as u64);
}

#[test]
fn test_m175_10_on_process_exit_reaps_exiting_pid_frames_only() {
    let sub = AddrpermCfiV34Subsystem::new();
    let (pid_a, pid_b) = (17510u32, 17511u32);
    let pc = 0x0000_0001_0020_0040_u64;

    sub.sign_frame_raw(pid_a, 1, 0x0000_7FFF_2000_0000, pc).unwrap();
    sub.sign_frame_raw(pid_a, 2, 0x0000_7FFF_2000_1000, pc).unwrap();
    let (sig_b, _) = sub
        .sign_frame_raw(pid_b, 1, 0x0000_7FFF_2000_0000, pc)
        .unwrap();

    assert_eq!(sub.active_frames_count(), 3);
    sub.on_process_exit(0);
    assert_eq!(sub.active_frames_count(), 3);

    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_frames_count(), 1);
    assert_eq!(sub.snapshot_frames()[0].pid, pid_b);
    assert_eq!(
        sub.auth_frame_raw(pid_b, 1, 0x0000_7FFF_2000_0000, pc, sig_b),
        Ok(0)
    );
}

#[test]
fn test_m175_11_global_subsystem_dev_krngguard_user_vm_ioctl_read_at_and_v34_summary() {
    GLOBAL_ADDRPERM_CFI_V34.reset_for_test();
    assert_eq!(
        GLOBAL_ADDRPERM_CFI_V34.format_sysctl_summary(),
        "release=v34.0.0 milestones=175 vtd_domains=35 xnu_bsd_syscalls=455/455 active_frames=0 addrperm_ops=0 cfi_signs=0 cfi_auths=0 cfi_violations=0"
    );

    let sub = AddrpermCfiV34Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(17512, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6100_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_krngguard(KGUARD_IOC_ADDRPERM, 0, &proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_krngguard(0xDEAD_BEEF, va, &proc),
        Err(Errno::Enotty)
    );

    // 1. `/dev/krngguard` `KGUARD_IOC_ADDRPERM` through user VM.
    let ap_req =
        KernelAddrpermWire::new_request(ADDRPERM_DOMAIN_VM_OBJECT, 0xFFFF_8000_5555_8888);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, &ap_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_krngguard(KGUARD_IOC_ADDRPERM, va, &proc),
        Ok(0)
    );
    let ap_resp = KernelAddrpermWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va, KERNEL_ADDRPERM_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_ne!(ap_resp.out_obfuscated_id, 0);
    assert_ne!(ap_resp.out_obfuscated_id, 0xFFFF_8000_5555_8888);
    assert_eq!(ap_resp.out_zero_preserved, 0);

    // 2. `/dev/krngguard` `KGUARD_IOC_CFI_AUTH` sign x2, auth x1, violation x0 (keep 1 active frame).
    let sign1 = CfiFrameAuthWire::new_sign(1, 0x0000_7FFF_3000_1000, 0x0000_0001_0010_0020);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x80, &sign1.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_krngguard(KGUARD_IOC_CFI_AUTH, va + 0x80, &proc),
        Ok(0)
    );
    let signed1 = CfiFrameAuthWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va + 0x80, CFI_FRAME_AUTH_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();

    let sign2 = CfiFrameAuthWire::new_sign(1, 0x0000_7FFF_3000_0FC0, 0x0000_0001_0010_0080);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0xC0, &sign2.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_krngguard(KGUARD_IOC_CFI_AUTH, va + 0xC0, &proc),
        Ok(0)
    );
    let signed2 = CfiFrameAuthWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va + 0xC0, CFI_FRAME_AUTH_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(signed2.out_active_frames, 2);

    let auth2 = CfiFrameAuthWire::new_auth(
        1,
        0x0000_7FFF_3000_0FC0,
        0x0000_0001_0010_0080,
        signed2.pac_signature,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x100, &auth2.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_krngguard(KGUARD_IOC_CFI_AUTH, va + 0x100, &proc),
        Ok(0)
    );
    let authed2 = CfiFrameAuthWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va + 0x100, CFI_FRAME_AUTH_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((authed2.out_auth_ok, authed2.out_active_frames), (1, 1));
    assert_ne!(signed1.pac_signature, 0);

    // Trigger 1 violation on an unregistered frame anchor.
    let bad_auth = CfiFrameAuthWire::new_auth(
        1,
        0x0000_7FFF_3000_2000,
        0x0000_0001_0010_0080,
        signed2.pac_signature,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x140, &bad_auth.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_krngguard(KGUARD_IOC_CFI_AUTH, va + 0x140, &proc),
        Err(Errno::Eperm)
    );

    let expected_summary = "release=v34.0.0 milestones=175 vtd_domains=35 xnu_bsd_syscalls=455/455 active_frames=1 addrperm_ops=1 cfi_signs=2 cfi_auths=1 cfi_violations=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(expected_summary));

    let mut read_buf = [0u8; 256];
    let n = sub.read_at(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], sub.format_status().as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut read_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "release=v34.0.0 milestones=175 vtd_domains=35 xnu_bsd_syscalls=455/455 active_frames=0 addrperm_ops=0 cfi_signs=0 cfi_auths=0 cfi_violations=0"
    );
}

#[test]
fn test_m175_12_phase35_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase35Hub::default();
    let _ = (
        &hub.mach_port_set,
        &hub.net_agent_eyeballs,
        &hub.vm_footprint_jetsam,
        &hub.pci_cxl_type3,
        &hub.addrperm_cfi_v34,
    );

    let (pid_exit, pid_keep) = (17520u32, 17521u32);
    hub.addrperm_cfi_v34
        .sign_frame_raw(pid_exit, 1, 0x0000_7FFF_4000_1000, 0x0000_0001_0000_5000)
        .unwrap();
    hub.addrperm_cfi_v34
        .sign_frame_raw(pid_keep, 1, 0x0000_7FFF_4000_2000, 0x0000_0001_0000_6000)
        .unwrap();
    assert_eq!(hub.addrperm_cfi_v34.active_frames_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.addrperm_cfi_v34.active_frames_count(), 1);
    assert!(
        hub.addrperm_cfi_v34
            .format_sysctl_summary()
            .contains("release=v34.0.0 milestones=175 vtd_domains=35 xnu_bsd_syscalls=455/455")
    );
}
