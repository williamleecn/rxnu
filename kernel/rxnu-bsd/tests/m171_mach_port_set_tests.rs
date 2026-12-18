//! Stage M171 (`v33.1.0`, Phase XXXV) — External Host Integration Tests for Darwin Mach
//! `IKOT_PORT_SET` (`3`) Starvation-Free Round-Robin Multiplexer (`MIG 3201..3203`),
//! `MACH_RCV_SYNC_WAIT` (`0x0000_4000`) Turnstile Receive-Side QoS Inheritance Handoff Engine
//! (`/dev/machportset`), `MachPortSetMemberWire` (`32B`) & `MachPortSetMuxRcvWire` (`32B`)
//! Codecs, Cross-PID `Eperm` Isolation, Process-Exit Reaping, and `sysctl [1, 252]`
//! (`kern.mach_port_set_summary`).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_port_set::*;

const NON_ROOT_EUID: u32 = 501;

fn alloc_pset(sub: &MachPortSetSubsystem, owner_pid: u32) -> u32 {
    let mut buf = MachPortSetMemberWire::new_alloc_set().encode();
    let n = sub
        .ioctl(owner_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)
        .unwrap();
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    MachPortSetMemberWire::decode(&buf).unwrap().pset_name
}

fn alloc_port(sub: &MachPortSetSubsystem, owner_pid: u32) -> u32 {
    let mut buf = MachPortSetMemberWire::new_alloc_port().encode();
    let n = sub
        .ioctl(owner_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)
        .unwrap();
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    MachPortSetMemberWire::decode(&buf).unwrap().port_name
}

fn move_member(
    sub: &MachPortSetSubsystem,
    caller_pid: u32,
    pset_name: u32,
    port_name: u32,
) -> Result<MachPortSetMemberWire, Errno> {
    let mut buf = MachPortSetMemberWire::new_move_member(pset_name, port_name).encode();
    let n = sub.ioctl(caller_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)?;
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    Ok(MachPortSetMemberWire::decode(&buf).unwrap())
}

fn enqueue_tag(
    sub: &MachPortSetSubsystem,
    sender_pid: u32,
    port_name: u32,
    msg_tag: u32,
) -> Result<MachPortSetMemberWire, Errno> {
    let mut buf = MachPortSetMemberWire::new_enqueue_msg(port_name, msg_tag).encode();
    let n = sub.ioctl(sender_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)?;
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    Ok(MachPortSetMemberWire::decode(&buf).unwrap())
}

fn dequeue_rr(
    sub: &MachPortSetSubsystem,
    caller_pid: u32,
    pset_name: u32,
) -> Result<MachPortSetMuxRcvWire, Errno> {
    let mut buf = MachPortSetMuxRcvWire::new_dequeue_rr(pset_name).encode();
    let n = sub.ioctl(caller_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut buf)?;
    assert_eq!(n, MACH_PSET_MUX_WIRE_LEN);
    Ok(MachPortSetMuxRcvWire::decode(&buf).unwrap())
}

#[test]
fn test_m171_01_mach_port_set_constants_mig_ids_and_ioctl_codes() {
    assert_eq!(DEV_MACHPORTSET_PATH, "/dev/machportset");
    assert_eq!(KERN_MACH_PORT_SET_SUMMARY_OID, 252);
    assert_eq!(CTL_KERN_MACH_PORT_SET_SUMMARY, 252);
    assert_eq!(KERN_MACH_PORT_SET_SUMMARY_NAME, "kern.mach_port_set_summary");
    assert_eq!(IKOT_PORT_SET, 3);
    assert_eq!(
        (
            MIG_PORT_INSERT_MEMBER_ID,
            MIG_PORT_EXTRACT_MEMBER_ID,
            MIG_PORT_MOVE_MEMBER_ID,
        ),
        (3201, 3202, 3203)
    );
    assert_eq!((MACH_RCV_SYNC_WAIT, MACH_RCV_SYNC_PEEK), (0x0000_4000, 0x0000_8000));
    assert_eq!(
        (MPSET_MAX_SETS, MPSET_MAX_MEMBERS, MPSET_PORT_QUEUE_CAP),
        (32, 32, 32)
    );
    assert_eq!((MPSET_NAME_BASE, MPSET_PORT_BASE), (0xB101, 0xC101));
    assert_eq!(
        (
            MPSET_OP_ALLOC_SET,
            MPSET_OP_ALLOC_PORT,
            MPSET_OP_MOVE_MEMBER,
            MPSET_OP_EXTRACT_MEMBER,
            MPSET_OP_ENQUEUE_MSG,
        ),
        (1, 2, 3, 4, 5)
    );
    assert_eq!(
        (
            MPSET_MUX_OP_DEQUEUE_RR,
            MPSET_MUX_OP_ARM_SYNC_WAIT,
            MPSET_MUX_OP_COMPLETE_SYNC_WAIT,
        ),
        (1, 2, 3)
    );
    assert_eq!((MACH_PSET_MEMBER_WIRE_LEN, MachPortSetMemberWire::SIZE), (32, 32));
    assert_eq!((MACH_PSET_MUX_WIRE_LEN, MachPortSetMuxRcvWire::SIZE), (32, 32));
    assert_eq!(
        (MPSET_IOC_MEMBER_OP, MPSET_IOC_MUX_SYNC_RCV),
        (0xC020_5301, 0xC020_5302)
    );
}

#[test]
fn test_m171_02_member_32b_and_mux_rcv_32b_wire_codecs_exact_offsets() {
    assert_eq!(core::mem::size_of::<MachPortSetMemberWire>(), 32);
    assert_eq!(core::mem::size_of::<MachPortSetMuxRcvWire>(), 32);

    let mut mw = MachPortSetMemberWire::new_move_member(0xB105, 0xC109);
    mw.msg_tag = 0xCAFE_1234;
    mw.out_member_count = 4;
    mw.out_port_queued = 7;
    mw.out_total_queued = 19;
    mw.reserved = 0x55AA_55AA;
    let mraw = mw.encode();
    assert_eq!(mraw.len(), 32);
    assert_eq!(&mraw[0..4], &MPSET_OP_MOVE_MEMBER.to_le_bytes());
    assert_eq!(&mraw[4..8], &0xB105u32.to_le_bytes());
    assert_eq!(&mraw[8..12], &0xC109u32.to_le_bytes());
    assert_eq!(&mraw[12..16], &0xCAFE_1234u32.to_le_bytes());
    assert_eq!(&mraw[16..20], &4u32.to_le_bytes());
    assert_eq!(&mraw[20..24], &7u32.to_le_bytes());
    assert_eq!(&mraw[24..28], &19u32.to_le_bytes());
    assert_eq!(&mraw[28..32], &0x55AA_55AAu32.to_le_bytes());
    assert_eq!(MachPortSetMemberWire::decode(&mraw), Some(mw));
    assert_eq!(
        MachPortSetMemberWire::decode(&MachPortSetMemberWire::zeroed().encode()),
        Some(MachPortSetMemberWire::default())
    );
    assert_eq!(
        (MachPortSetMemberWire::decode(&mraw[..31]), MachPortSetMemberWire::decode(&[])),
        (None, None)
    );

    let mut xw = MachPortSetMuxRcvWire::new_arm_sync_wait(0xC102, 47, 21);
    xw.out_selected_port = 0xC102;
    xw.out_msg_tag = 0x9988;
    xw.out_boosted_qos = 47;
    xw.out_restored_qos = 21;
    let xraw = xw.encode();
    assert_eq!(xraw.len(), 32);
    assert_eq!(&xraw[0..4], &MPSET_MUX_OP_ARM_SYNC_WAIT.to_le_bytes());
    assert_eq!(&xraw[4..8], &0xC102u32.to_le_bytes());
    assert_eq!(&xraw[8..12], &47u32.to_le_bytes());
    assert_eq!(&xraw[12..16], &21u32.to_le_bytes());
    assert_eq!(&xraw[16..20], &0xC102u32.to_le_bytes());
    assert_eq!(&xraw[20..24], &0x9988u32.to_le_bytes());
    assert_eq!(&xraw[24..28], &47u32.to_le_bytes());
    assert_eq!(&xraw[28..32], &21u32.to_le_bytes());
    assert_eq!(MachPortSetMuxRcvWire::decode(&xraw), Some(xw));
    assert_eq!(
        MachPortSetMuxRcvWire::decode(&MachPortSetMuxRcvWire::zeroed().encode()),
        Some(MachPortSetMuxRcvWire::default())
    );
    assert_eq!(
        (MachPortSetMuxRcvWire::decode(&xraw[..31]), MachPortSetMuxRcvWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m171_03_alloc_set_alloc_port_validation_and_32_pset_enomem_ceiling() {
    let sub = MachPortSetSubsystem::new();

    // `caller_pid == 0` must fail with `Einval` on both `ALLOC_SET` and `ALLOC_PORT`.
    let mut bad_set = MachPortSetMemberWire::new_alloc_set().encode();
    assert_eq!(
        sub.ioctl(0, 0, MPSET_IOC_MEMBER_OP, &mut bad_set),
        Err(Errno::Einval)
    );
    let mut bad_port = MachPortSetMemberWire::new_alloc_port().encode();
    assert_eq!(
        sub.ioctl(0, 0, MPSET_IOC_MEMBER_OP, &mut bad_port),
        Err(Errno::Einval)
    );

    let ps0 = alloc_pset(&sub, 17101);
    let p0 = alloc_port(&sub, 17101);
    assert_eq!((ps0, p0), (MPSET_NAME_BASE, MPSET_PORT_BASE));

    for idx in 1..MPSET_MAX_SETS {
        let ps = alloc_pset(&sub, 17101 + (idx as u32));
        assert_eq!(ps, MPSET_NAME_BASE + (idx as u32));
    }
    assert_eq!(sub.active_psets_count(), MPSET_MAX_SETS);

    // 33rd port-set allocation hits `MPSET_MAX_SETS` (`32`) and fails with `Enomem`.
    let mut overflow_set = MachPortSetMemberWire::new_alloc_set().encode();
    assert_eq!(
        sub.ioctl(17199, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut overflow_set),
        Err(Errno::Enomem)
    );

    sub.reset_for_test();
    assert_eq!((sub.active_psets_count(), sub.active_ports_count()), (0, 0));
    assert_eq!(alloc_pset(&sub, 17101), MPSET_NAME_BASE);
    assert_eq!(alloc_port(&sub, 17101), MPSET_PORT_BASE);
}

#[test]
fn test_m171_04_round_robin_starvation_free_fairness_under_heavy_port_flood() {
    let sub = MachPortSetSubsystem::new();
    let owner_pid = 17110;
    let sender_pid = 17111;

    let pset = alloc_pset(&sub, owner_pid);
    let port_a = alloc_port(&sub, owner_pid);
    let port_b = alloc_port(&sub, owner_pid);
    let port_c = alloc_port(&sub, owner_pid);

    // Empty pset dequeue returns `Eagain`.
    assert_eq!(dequeue_rr(&sub, owner_pid, pset), Err(Errno::Eagain));

    assert_eq!(move_member(&sub, owner_pid, pset, port_a).unwrap().out_member_count, 1);
    assert_eq!(move_member(&sub, owner_pid, pset, port_b).unwrap().out_member_count, 2);
    assert_eq!(move_member(&sub, owner_pid, pset, port_c).unwrap().out_member_count, 3);

    // All 3 member queues empty -> `Eagain`.
    assert_eq!(dequeue_rr(&sub, owner_pid, pset), Err(Errno::Eagain));

    // `msg_tag == 0` is rejected with `Einval`.
    assert_eq!(enqueue_tag(&sub, sender_pid, port_a, 0), Err(Errno::Einval));

    // Flood `port_a` with `MPSET_PORT_QUEUE_CAP` (`32`) messages; 33rd fails with `Eagain`.
    for i in 1..=(MPSET_PORT_QUEUE_CAP as u32) {
        let out = enqueue_tag(&sub, sender_pid, port_a, 0xA000 + i).unwrap();
        assert_eq!((out.out_port_queued, out.out_total_queued), (i, i));
    }
    let mut full_buf = MachPortSetMemberWire::new_enqueue_msg(port_a, 0xA999).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut full_buf),
        Err(Errno::Eagain)
    );
    assert_eq!(
        MachPortSetMemberWire::decode(&full_buf).unwrap().out_port_queued,
        MPSET_PORT_QUEUE_CAP as u32
    );

    // Enqueue 4 low-rate messages on `port_b` (while `port_c` remains idle/empty).
    for j in 1..=4u32 {
        let out = enqueue_tag(&sub, sender_pid, port_b, 0xB000 + j).unwrap();
        assert_eq!((out.out_port_queued, out.out_total_queued), (j, 32 + j));
    }

    // First 8 round-robin dequeues MUST strictly alternate `port_a` and `port_b`
    // (skipping empty `port_c`), proving heavy flood on `port_a` never starves `port_b`!
    for step in 1..=4u32 {
        let d_a = dequeue_rr(&sub, owner_pid, pset).unwrap();
        assert_eq!((d_a.out_selected_port, d_a.out_msg_tag), (port_a, 0xA000 + step));
        let d_b = dequeue_rr(&sub, owner_pid, pset).unwrap();
        assert_eq!((d_b.out_selected_port, d_b.out_msg_tag), (port_b, 0xB000 + step));
    }

    // `port_b` and `port_c` are now empty; next dequeue wraps back to `port_a` (`0xA005`),
    // advancing `rr_cursor` to `port_b`'s slot (`idx = 1`).
    let d_a5 = dequeue_rr(&sub, owner_pid, pset).unwrap();
    assert_eq!((d_a5.out_selected_port, d_a5.out_msg_tag), (port_a, 0xA005));

    // Late message arriving on `port_c` (`0xC001`) is served IMMEDIATELY on the very next
    // `DEQUEUE_RR` call ahead of `port_a`'s remaining 27 queued messages!
    enqueue_tag(&sub, sender_pid, port_c, 0xC001).unwrap();
    let d_c1 = dequeue_rr(&sub, owner_pid, pset).unwrap();
    assert_eq!((d_c1.out_selected_port, d_c1.out_msg_tag), (port_c, 0xC001));

    // Drain remaining 27 messages from `port_a`, then verify empty `Eagain`.
    for step in 6..=32u32 {
        let d = dequeue_rr(&sub, owner_pid, pset).unwrap();
        assert_eq!((d.out_selected_port, d.out_msg_tag), (port_a, 0xA000 + step));
    }
    assert_eq!(dequeue_rr(&sub, owner_pid, pset), Err(Errno::Eagain));
    assert_eq!(sub.rr_dequeues_count(), 37);
}

#[test]
fn test_m171_05_atomic_move_member_migration_between_psets_and_mach_port_null_detach() {
    let sub = MachPortSetSubsystem::new();
    let owner_pid = 17120;

    let pset_alpha = alloc_pset(&sub, owner_pid);
    let pset_beta = alloc_pset(&sub, owner_pid);
    let port_1 = alloc_port(&sub, owner_pid);
    let port_2 = alloc_port(&sub, owner_pid);

    enqueue_tag(&sub, owner_pid, port_1, 0x1101).unwrap();
    enqueue_tag(&sub, owner_pid, port_1, 0x1102).unwrap();
    enqueue_tag(&sub, owner_pid, port_2, 0x2201).unwrap();

    let m1 = move_member(&sub, owner_pid, pset_alpha, port_1).unwrap();
    assert_eq!((m1.out_member_count, m1.out_port_queued, m1.out_total_queued), (1, 2, 2));
    let m2 = move_member(&sub, owner_pid, pset_alpha, port_2).unwrap();
    assert_eq!((m2.out_member_count, m2.out_port_queued, m2.out_total_queued), (2, 1, 3));

    // Atomically migrate `port_1` (carrying its 2 queued messages) from `pset_alpha` -> `pset_beta`.
    let mig = move_member(&sub, owner_pid, pset_beta, port_1).unwrap();
    assert_eq!((mig.out_member_count, mig.out_port_queued, mig.out_total_queued), (1, 2, 2));

    // `pset_alpha` now only yields `port_2`'s message (`0x2201`) and then returns `Eagain`.
    let alpha_rcv = dequeue_rr(&sub, owner_pid, pset_alpha).unwrap();
    assert_eq!((alpha_rcv.out_selected_port, alpha_rcv.out_msg_tag), (port_2, 0x2201));
    assert_eq!(dequeue_rr(&sub, owner_pid, pset_alpha), Err(Errno::Eagain));

    // `pset_beta` yields `port_1`'s first message (`0x1101`), keeping `0x1102` queued.
    let beta_rcv = dequeue_rr(&sub, owner_pid, pset_beta).unwrap();
    assert_eq!((beta_rcv.out_selected_port, beta_rcv.out_msg_tag), (port_1, 0x1101));

    // `MIG_PORT_MOVE_MEMBER(port_1, MACH_PORT_NULL = 0)` detaches `port_1` from `pset_beta`.
    let det = move_member(&sub, owner_pid, 0, port_1).unwrap();
    assert_eq!((det.out_member_count, det.out_port_queued, det.out_total_queued), (0, 1, 0));
    assert_eq!(dequeue_rr(&sub, owner_pid, pset_beta), Err(Errno::Eagain));
    assert_eq!(sub.member_moves_count(), 4);
}

#[test]
fn test_m171_06_extract_member_mig_3202_and_32_member_capacity_atomic_enomem() {
    let sub = MachPortSetSubsystem::new();
    let owner_pid = 17130;

    let pset_full = alloc_pset(&sub, owner_pid);
    let pset_src = alloc_pset(&sub, owner_pid);
    let mut members = Vec::new();
    for i in 0..MPSET_MAX_MEMBERS {
        let p = alloc_port(&sub, owner_pid);
        let out = move_member(&sub, owner_pid, pset_full, p).unwrap();
        assert_eq!(out.out_member_count, (i + 1) as u32);
        members.push(p);
    }

    // Place 33rd port into `pset_src` with a queued message, then try moving it into full `pset_full`:
    // MUST fail with `Enomem` AND remain atomically attached to `pset_src`!
    let port_33 = alloc_port(&sub, owner_pid);
    enqueue_tag(&sub, owner_pid, port_33, 0x3333).unwrap();
    move_member(&sub, owner_pid, pset_src, port_33).unwrap();
    assert_eq!(
        move_member(&sub, owner_pid, pset_full, port_33),
        Err(Errno::Enomem)
    );
    let still_in_src = dequeue_rr(&sub, owner_pid, pset_src).unwrap();
    assert_eq!((still_in_src.out_selected_port, still_in_src.out_msg_tag), (port_33, 0x3333));

    // Extract one member from `pset_full` via `MIG 3202` (`MPSET_OP_EXTRACT_MEMBER`), freeing a slot.
    let mut ext_buf = MachPortSetMemberWire::new_extract_member(pset_full, members[0]).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut ext_buf),
        Ok(MACH_PSET_MEMBER_WIRE_LEN)
    );
    assert_eq!(
        MachPortSetMemberWire::decode(&ext_buf).unwrap().out_member_count,
        (MPSET_MAX_MEMBERS - 1) as u32
    );

    // Re-extracting a port that is no longer a member returns `Enoent`.
    let mut ext_again = MachPortSetMemberWire::new_extract_member(pset_full, members[0]).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut ext_again),
        Err(Errno::Enoent)
    );

    // Moving `port_33` into `pset_full` now succeeds (`32` members).
    assert_eq!(
        move_member(&sub, owner_pid, pset_full, port_33).unwrap().out_member_count,
        MPSET_MAX_MEMBERS as u32
    );
}
