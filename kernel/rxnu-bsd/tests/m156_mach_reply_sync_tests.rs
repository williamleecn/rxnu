//! Stage M156 (`v30.1.0`, Phase XXXII) — External Host Integration Tests for Darwin Mach
//! Strict Reply-Port Defense (`IKOT_SPECIAL_REPLY = 37`, `MPG_FLAGS_STRICT_REPLY = 0x0002`
//! Single-Use Context Guard `EXC_GUARD`), XPC `MACH_SEND_SYNC_OVERRIDE` (`0x0010_0000`)
//! Turnstile QoS Priority Inheritance (`/dev/machreply`), `MachSpecialReplyWire` (`24B`) &
//! `MachReplyRedeemWire` (`24B`) Codecs, Owner-PID Exit Reaping, and `sysctl [1, 237]`
//! (`kern.mach_reply_sync_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_reply_sync::*;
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
fn test_m156_01_mach_reply_sync_constants_and_ioctl_codes() {
    assert_eq!(DEV_MACHREPLY_PATH, "/dev/machreply");
    assert_eq!(KERN_MACH_REPLY_SYNC_SUMMARY_OID, 237);
    assert_eq!(CTL_KERN_MACH_REPLY_SYNC_SUMMARY, 237);
    assert_eq!(IKOT_SPECIAL_REPLY, 37);
    assert_eq!(MPG_FLAGS_STRICT_REPLY, 0x0002);
    assert_eq!(MACH_SEND_SYNC_OVERRIDE, 0x0010_0000);
    assert_eq!(EXC_GUARD_TYPE_MACH_PORT, 1);
    assert_eq!((QOS_CLASS_DEFAULT_RAW, QOS_CLASS_USER_INTERACTIVE_RAW), (21, 33));
    assert_eq!((SPECIAL_REPLY_MAX_SLOTS, SPECIAL_REPLY_PORT_BASE), (64, 0x7101));
    assert_eq!((MACH_SPECIAL_REPLY_WIRE_LEN, MACH_REPLY_REDEEM_WIRE_LEN), (24, 24));
    assert_eq!(
        (MREPLY_IOC_ALLOC_SPECIAL, MREPLY_IOC_REDEEM_REPLY),
        (0xC018_5201, 0xC018_5202)
    );
}

#[test]
fn test_m156_02_mach_special_reply_24b_and_reply_redeem_24b_wire_codecs() {
    assert_eq!(
        (MachSpecialReplyWire::SIZE, core::mem::size_of::<MachSpecialReplyWire>()),
        (24, 24)
    );
    assert_eq!(
        (MachReplyRedeemWire::SIZE, core::mem::size_of::<MachReplyRedeemWire>()),
        (24, 24)
    );

    let mut alloc_wire = MachSpecialReplyWire::new(
        0x1560_0042,
        QOS_CLASS_USER_INTERACTIVE_RAW,
        QOS_CLASS_DEFAULT_RAW,
        MPG_FLAGS_STRICT_REPLY,
        0xCAFE_BABE_1560_2026,
    );
    alloc_wire.out_reply_port = SPECIAL_REPLY_PORT_BASE;
    alloc_wire.out_boosted_qos = u32::from(QOS_CLASS_USER_INTERACTIVE_RAW);
    let alloc_raw = alloc_wire.encode();
    assert_eq!(alloc_raw.len(), 24);
    assert_eq!(&alloc_raw[0..4], &0x1560_0042u32.to_le_bytes());
    assert_eq!((alloc_raw[4], alloc_raw[5]), (33, 21));
    assert_eq!(&alloc_raw[6..8], &MPG_FLAGS_STRICT_REPLY.to_le_bytes());
    assert_eq!(&alloc_raw[8..16], &0xCAFE_BABE_1560_2026u64.to_le_bytes());
    assert_eq!(&alloc_raw[16..20], &SPECIAL_REPLY_PORT_BASE.to_le_bytes());
    assert_eq!(&alloc_raw[20..24], &33u32.to_le_bytes());
    assert_eq!(MachSpecialReplyWire::decode(&alloc_raw), Some(alloc_wire));
    assert_eq!(
        MachSpecialReplyWire::decode(&MachSpecialReplyWire::zeroed().encode()),
        Some(MachSpecialReplyWire::default())
    );
    assert_eq!(
        (MachSpecialReplyWire::decode(&alloc_raw[..23]), MachSpecialReplyWire::decode(&[])),
        (None, None)
    );

    let mut redeem_wire = MachReplyRedeemWire::new(0x7105, 15602, 0xDEAD_BEEF_F00D_CAFE);
    redeem_wire.out_restored_qos = u32::from(QOS_CLASS_DEFAULT_RAW);
    redeem_wire.pad = 0x5A5A;
    let redeem_raw = redeem_wire.encode();
    assert_eq!(redeem_raw.len(), 24);
    assert_eq!(&redeem_raw[0..4], &0x7105u32.to_le_bytes());
    assert_eq!(&redeem_raw[4..8], &15602u32.to_le_bytes());
    assert_eq!(&redeem_raw[8..12], &21u32.to_le_bytes());
    assert_eq!(&redeem_raw[12..16], &0x5A5Au32.to_le_bytes());
    assert_eq!(&redeem_raw[16..24], &0xDEAD_BEEF_F00D_CAFEu64.to_le_bytes());
    assert_eq!(MachReplyRedeemWire::decode(&redeem_raw), Some(redeem_wire));
    assert_eq!(
        MachReplyRedeemWire::decode(&MachReplyRedeemWire::zeroed().encode()),
        Some(MachReplyRedeemWire::default())
    );
    assert_eq!(
        (MachReplyRedeemWire::decode(&redeem_raw[..23]), MachReplyRedeemWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m156_03_allocate_special_reply_port_raw_qos_boost_and_input_validation() {
    let sub = MachReplySyncSubsystem::new();

    // Zero arguments on any required field reject with `Einval`.
    assert_eq!(sub.allocate_special_reply_port_raw(0, 10, 0x99, 33, 21), Err(Errno::Einval));
    assert_eq!(sub.allocate_special_reply_port_raw(15630, 0, 0x99, 33, 21), Err(Errno::Einval));
    assert_eq!(sub.allocate_special_reply_port_raw(15630, 10, 0, 33, 21), Err(Errno::Einval));
    assert_eq!(sub.allocate_special_reply_port_raw(15630, 10, 0x99, 0, 21), Err(Errno::Einval));
    assert_eq!(sub.allocate_special_reply_port_raw(15630, 10, 0x99, 33, 0), Err(Errno::Einval));
    assert_eq!((sub.active_special_ports_count(), sub.special_ports_allocated_count()), (0, 0));

    // UI client (`33`) calling DEFAULT server (`21`) boosts to `33` and increments `sync_qos_overrides_count()`.
    let (p1, boosted1) = sub
        .allocate_special_reply_port_raw(
            15630,
            101,
            0xABCD_0001,
            QOS_CLASS_USER_INTERACTIVE_RAW,
            QOS_CLASS_DEFAULT_RAW,
        )
        .unwrap();
    assert!(p1 >= SPECIAL_REPLY_PORT_BASE);
    assert_eq!(boosted1, 33);
    assert_eq!(sub.sync_qos_overrides_count(), 1);

    // Equal or lower client QoS (`21 <= 21` and `17 < 25`) keeps `server_qos` without incrementing overrides.
    let (p2, boosted2) = sub
        .allocate_special_reply_port_raw(15630, 102, 0xABCD_0002, 21, 21)
        .unwrap();
    let (p3, boosted3) = sub
        .allocate_special_reply_port_raw(15630, 103, 0xABCD_0003, 17, 25)
        .unwrap();
    assert_ne!(p1, p2);
    assert_ne!(p2, p3);
    assert_eq!((boosted2, boosted3), (21, 25));
    assert_eq!(
        (
            sub.active_special_ports_count(),
            sub.special_ports_allocated_count(),
            sub.sync_qos_overrides_count(),
        ),
        (3, 3, 1)
    );
}

#[test]
fn test_m156_04_redeem_strict_reply_raw_single_use_restores_qos_and_rejects_replay() {
    let sub = MachReplySyncSubsystem::new();
    let ctx = 0x1564_C0DE_CAFE_0001u64;

    assert_eq!(sub.redeem_strict_reply_raw(0, 15640, ctx), Err(Errno::Einval));
    assert_eq!(sub.redeem_strict_reply_raw(0x7101, 0, ctx), Err(Errno::Einval));
    assert_eq!(sub.redeem_strict_reply_raw(0x7999, 15640, ctx), Err(Errno::Enoent));

    let (port, boosted) = sub
        .allocate_special_reply_port_raw(15640, 201, ctx, 33, 21)
        .unwrap();
    assert_eq!(boosted, 33);
    assert_eq!(sub.active_special_ports_count(), 1);

    // Valid single-use redemption restores baseline server QoS (`21`) and consumes the port.
    assert_eq!(sub.redeem_strict_reply_raw(port, 15641, ctx), Ok(21));
    assert_eq!(sub.active_special_ports_count(), 0);
    assert_eq!(sub.strict_replies_redeemed_count(), 1);
    assert_eq!(sub.strict_reply_violations_count(), 0);

    // Replay attempt on the already-redeemed `IKOT_SPECIAL_REPLY` port fails with `Enoent`.
    assert_eq!(sub.redeem_strict_reply_raw(port, 15641, ctx), Err(Errno::Enoent));
    assert_eq!(sub.strict_replies_redeemed_count(), 1);
}

#[test]
fn test_m156_05_redeem_strict_reply_raw_mismatched_guard_context_eperm_and_invalidation() {
    let sub = MachReplySyncSubsystem::new();
    let expected_ctx = 0x7777_8888_9999_AAAAu64;
    let (port, _) = sub
        .allocate_special_reply_port_raw(15650, 301, expected_ctx, 33, 21)
        .unwrap();

    // Mismatched `guard_context` triggers `EXC_GUARD` (`Eperm`), invalidates the port, and increments violations.
    assert_eq!(
        sub.redeem_strict_reply_raw(port, 15651, expected_ctx ^ 0x1),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.active_special_ports_count(), 0);
    assert_eq!(sub.strict_reply_violations_count(), 1);
    assert_eq!(sub.strict_replies_redeemed_count(), 0);

    // Because the violated port was immediately burned/invalidated, retrying with the original context returns `Enoent`.
    assert_eq!(
        sub.redeem_strict_reply_raw(port, 15651, expected_ctx),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.strict_reply_violations_count(), 1);
}

#[test]
fn test_m156_06_special_reply_64_slot_capacity_enomem_and_reclaim() {
    let sub = MachReplySyncSubsystem::new();
    let mut first_port = 0u32;

    for idx in 0..SPECIAL_REPLY_MAX_SLOTS {
        let (port, boosted) = sub
            .allocate_special_reply_port_raw(
                15660 + (idx as u32),
                1 + (idx as u32),
                0x5000 + (idx as u64),
                33,
                21,
            )
            .unwrap();
        if idx == 0 {
            first_port = port;
        }
        assert_eq!(boosted, 33);
    }
    assert_eq!(sub.active_special_ports_count(), SPECIAL_REPLY_MAX_SLOTS);
    assert_eq!(
        sub.allocate_special_reply_port_raw(15999, 99, 0x9999, 33, 21),
        Err(Errno::Enomem)
    );

    // Redeeming one active slot frees capacity for a subsequent allocation.
    assert_eq!(sub.redeem_strict_reply_raw(first_port, 1, 0x5000), Ok(21));
    assert_eq!(sub.active_special_ports_count(), SPECIAL_REPLY_MAX_SLOTS - 1);
    let (_, boosted_extra) = sub
        .allocate_special_reply_port_raw(15999, 99, 0x9999, 33, 21)
        .unwrap();
    assert_eq!(boosted_extra, 33);
    assert_eq!(sub.active_special_ports_count(), SPECIAL_REPLY_MAX_SLOTS);
}

#[test]
fn test_m156_07_on_process_exit_reaps_only_exiting_owner_pid_ports() {
    let sub = MachReplySyncSubsystem::new();
    let (pid_drop, pid_keep) = (15670u32, 15671u32);

    let (p_drop1, _) = sub.allocate_special_reply_port_raw(pid_drop, 1, 0x1111, 33, 21).unwrap();
    let (p_drop2, _) = sub.allocate_special_reply_port_raw(pid_drop, 2, 0x2222, 33, 21).unwrap();
    let (p_keep, _) = sub.allocate_special_reply_port_raw(pid_keep, 1, 0x3333, 33, 21).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_special_ports_count(), 3);

    sub.on_process_exit(pid_drop);
    assert_eq!(sub.active_special_ports_count(), 1);
    assert_eq!(sub.redeem_strict_reply_raw(p_drop1, 1, 0x1111), Err(Errno::Enoent));
    assert_eq!(sub.redeem_strict_reply_raw(p_drop2, 1, 0x2222), Err(Errno::Enoent));
    assert_eq!(sub.redeem_strict_reply_raw(p_keep, 1, 0x3333), Ok(21));
    assert_eq!(sub.active_special_ports_count(), 0);
}

#[test]
fn test_m156_08_ioctl_dev_machreply_alloc_redeem_replay_and_guard_violation() {
    let sub = MachReplySyncSubsystem::default();
    let vfs = RamFs::new(false);
    let client_proc = BsdProcess::spawn_new(15680, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let server_proc = BsdProcess::spawn_new(15681, 0, Arc::clone(&vfs), false);

    let client_va = map_user_rw(&client_proc, 0x5200_0000, 4096);
    let server_va = map_user_rw(&server_proc, 0x5200_0000, 4096);

    for cmd in [MREPLY_IOC_ALLOC_SPECIAL, MREPLY_IOC_REDEEM_REPLY] {
        assert_eq!(sub.ioctl_dev_machreply(cmd, 0, &client_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_machreply(0xDEAD_BEEF, client_va, &client_proc), Err(Errno::Enotty));
    assert_eq!(
        sub.ioctl_dev_machreply(MREPLY_IOC_ALLOC_SPECIAL, 0xDEAD_0000, &client_proc),
        Err(Errno::Efault)
    );

    // Client allocates a strict special reply port with QoS 33 -> 21 sync override.
    let guard_ctx = 0x1568_ABCD_EF01_2345u64;
    let alloc_req = MachSpecialReplyWire::new(77, 33, 21, MPG_FLAGS_STRICT_REPLY, guard_ctx);
    write_user_slice(&client_proc, client_va, &alloc_req.encode());
    assert_eq!(sub.ioctl_dev_machreply(MREPLY_IOC_ALLOC_SPECIAL, client_va, &client_proc), Ok(0));
    let alloc_out = MachSpecialReplyWire::decode(&read_user_vec(&client_proc, client_va, 24)).unwrap();
    assert!(alloc_out.out_reply_port >= SPECIAL_REPLY_PORT_BASE);
    assert_eq!(alloc_out.out_boosted_qos, 33);

    // Server redeems with `sender_pid == 0` (auto-filled to `server_proc.pid = 15681`) and matching context.
    let redeem_req = MachReplyRedeemWire::new(alloc_out.out_reply_port, 0, guard_ctx);
    write_user_slice(&server_proc, server_va, &redeem_req.encode());
    assert_eq!(sub.ioctl_dev_machreply(MREPLY_IOC_REDEEM_REPLY, server_va, &server_proc), Ok(0));
    let redeem_out = MachReplyRedeemWire::decode(&read_user_vec(&server_proc, server_va, 24)).unwrap();
    assert_eq!((redeem_out.sender_pid, redeem_out.out_restored_qos), (15681, 21));

    // Replaying the same `MREPLY_IOC_REDEEM_REPLY` fails with `Enoent`.
    assert_eq!(
        sub.ioctl_dev_machreply(MREPLY_IOC_REDEEM_REPLY, server_va, &server_proc),
        Err(Errno::Enoent)
    );

    // Allocate a second port and trigger an `Eperm` strict-reply context mismatch via `ioctl`.
    write_user_slice(&client_proc, client_va + 0x40, &alloc_req.encode());
    assert_eq!(
        sub.ioctl_dev_machreply(MREPLY_IOC_ALLOC_SPECIAL, client_va + 0x40, &client_proc),
        Ok(0)
    );
    let alloc_out2 =
        MachSpecialReplyWire::decode(&read_user_vec(&client_proc, client_va + 0x40, 24)).unwrap();
    let bad_redeem = MachReplyRedeemWire::new(alloc_out2.out_reply_port, 15681, guard_ctx ^ 0xFF);
    write_user_slice(&server_proc, server_va + 0x40, &bad_redeem.encode());
    assert_eq!(
        sub.ioctl_dev_machreply(MREPLY_IOC_REDEEM_REPLY, server_va + 0x40, &server_proc),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.strict_reply_violations_count(), 1);
}

#[test]
fn test_m156_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = MachReplySyncSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_reply_ports=0 allocated=0 redeemed=0 sync_overrides=0 guard_violations=0"
    );

    let (p1, _) = sub.allocate_special_reply_port_raw(15690, 1, 0xA1, 33, 21).unwrap();
    let (p2, _) = sub.allocate_special_reply_port_raw(15690, 2, 0xA2, 21, 21).unwrap();
    let (_p3, _) = sub.allocate_special_reply_port_raw(15691, 3, 0xA3, 33, 21).unwrap();
    assert_eq!(sub.redeem_strict_reply_raw(p1, 1, 0xA1), Ok(21));
    assert_eq!(sub.redeem_strict_reply_raw(p2, 1, 0xBAD), Err(Errno::Eperm));

    let expected =
        "active_reply_ports=1 allocated=3 redeemed=1 sync_overrides=2 guard_violations=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let expected_line = format!("{expected}\n");
    assert_eq!(sub.poll_readiness(), (expected_line.len(), true));
    assert_eq!(sub.read_at(0, &mut []), Ok(0));

    let mut buf = [0u8; 128];
    let n = sub.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..n], expected_line.as_bytes());

    let mut slice_buf = [0u8; 16];
    assert_eq!(sub.read_at(7, &mut slice_buf), Ok(16));
    assert_eq!(&slice_buf, &expected_line.as_bytes()[7..23]);
    assert_eq!(sub.read_at(expected_line.len(), &mut buf), Ok(0));
}
