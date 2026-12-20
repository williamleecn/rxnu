//! Stage M138 (`v26.3.0`, Phase XXVIII) — External Host Integration Tests for Darwin `dyld`
//! Cross-Process Image Load Notification (`MIG 3434` `task_register_dyld_image_infos`, `Trap #90`
//! `dyld_process_info_notify_get`), Mach Named Memory Entries (`IKOT_NAMED_ENTRY`, `MIG 4815`
//! `mach_make_memory_entry_64`, `MAP_MEM_NAMED_CREATE` Zero-Copy Cross-Task W^X Sharing),
//! `MIG 4813` `mach_vm_region_recurse` (`VmSubmapInfo64Tuple`), `DyldNamedCtlWire` (24B)
//! `sysctl [1, 219]` Codec, and `on_process_exit` Reclamation.

#![forbid(unsafe_code)]

use rxnu_bsd::dyld_named_entry::*;
use rxnu_bsd::errno::Errno;

#[test]
fn test_m138_01_dyld_named_entry_constants_and_mig_identifiers() {
    assert_eq!(KERN_DYLD_NAMED_ENTRY_SUMMARY_OID, 219);
    assert_eq!(CTL_KERN_DYLD_NAMED_ENTRY_SUMMARY, 219);
    assert_eq!(MIG_TASK_REGISTER_DYLD_IMAGE_INFOS, 3434);
    assert_eq!(MIG_MACH_VM_MAP_KERNEL, 4811);
    assert_eq!(MIG_MACH_VM_REGION_RECURSE, 4815);
    assert_eq!(MIG_MACH_MAKE_MEMORY_ENTRY_64, 4817);
    assert_eq!(TRAP_DYLD_PROCESS_INFO_NOTIFY_GET, 90);
    assert_eq!(IKOT_NAMED_ENTRY, 25);
    assert_eq!(MAP_MEM_NAMED_CREATE, 0x0200_0000);
    assert_eq!(
        (
            VM_PROT_NONE,
            VM_PROT_READ,
            VM_PROT_WRITE,
            VM_PROT_EXECUTE,
            VM_PROT_DEFAULT,
            VM_PROT_ALL,
        ),
        (0, 1, 2, 4, 3, 7)
    );
    assert_eq!(
        (SM_COW, SM_PRIVATE, SM_EMPTY, SM_SHARED, SM_TRUESHARED),
        (1, 2, 3, 4, 5)
    );
    assert_eq!(
        (
            DYLDMEM_OP_REGISTER_IMAGE_INFOS,
            DYLDMEM_OP_CREATE_NAMED_ENTRY,
            DYLDMEM_OP_MAP_AND_WX_CHECK,
            DYLDMEM_OP_RELEASE_ENTRY,
            DYLD_NAMED_CTL_WIRE_LEN,
        ),
        (1, 2, 3, 4, 24)
    );
}

#[test]
fn test_m138_02_dyld_named_ctl_wire_24b_codec_and_submap_tuple() {
    assert_eq!((DyldNamedCtlWire::WIRE_LEN, DYLD_NAMED_CTL_WIRE_LEN), (24, 24));
    let wire = DyldNamedCtlWire::new(
        DYLDMEM_OP_CREATE_NAMED_ENTRY,
        7,
        MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT,
        1,
        0x0001_0000,
    );
    let raw = wire.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(DyldNamedCtlWire::decode(&raw), Some(wire));
    assert_eq!(
        DyldNamedCtlWire::decode(&DyldNamedCtlWire::default().encode()),
        Some(DyldNamedCtlWire::default())
    );
    assert_eq!(DyldNamedCtlWire::decode(&raw[..23]), None);
    assert_eq!(DyldNamedCtlWire::decode(&[]), None);

    let submap = VmSubmapInfo64Tuple::new(0x0000_0003_0010_0000, 0x4000, VM_PROT_DEFAULT, SM_SHARED, 1);
    assert_eq!(
        (
            submap.address,
            submap.size,
            submap.protection,
            submap.share_mode,
            submap.nesting_depth,
        ),
        (0x0000_0003_0010_0000, 0x4000, VM_PROT_DEFAULT, SM_SHARED, 1)
    );
}

#[test]
fn test_m138_03_register_dyld_image_infos_and_cross_process_notify_fanout() {
    let sub = DyldNamedEntrySubsystem::new();
    let (target_pid, watcher_a, watcher_b) = (13801u32, 13802u32, 13803u32);

    // Invalid user VA or out-of-range size (`32..=65536`) rejected with `Einval`.
    assert_eq!(sub.register_dyld_image_infos_raw(target_pid, 0x800, 128), Err(Errno::Einval));
    assert_eq!(
        sub.register_dyld_image_infos_raw(target_pid, DYLD_IMAGE_INFOS_MAX_VA_EXCL, 128),
        Err(Errno::Einval)
    );
    assert_eq!(sub.register_dyld_image_infos_raw(target_pid, 0x2000, 16), Err(Errno::Einval));
    assert_eq!(sub.register_dyld_image_infos_raw(target_pid, 0x2000, 65537), Err(Errno::Einval));

    assert_eq!(
        sub.register_dyld_image_infos_raw(target_pid, 0x0000_0001_0000_4000, 256),
        Ok(())
    );
    assert_eq!(
        sub.inspect_dyld_image_infos(target_pid),
        Some((0x0000_0001_0000_4000, 256, 0))
    );
    assert_eq!(
        (sub.dyld_registered_tasks_count(), sub.dyld_registrations_count()),
        (1, 1)
    );

    // Null Mach port name (`0`) fails with `Einval`; subscribed ports receive fan-out notifications.
    assert_eq!(
        sub.subscribe_dyld_notify_port_raw(watcher_a, target_pid, 0),
        Err(Errno::Einval)
    );
    assert_eq!(sub.emit_dyld_image_load_notify_raw(99999, 3), 0);

    sub.subscribe_dyld_notify_port_raw(watcher_a, target_pid, 0x1101).unwrap();
    sub.subscribe_dyld_notify_port_raw(watcher_b, target_pid, 0x2202).unwrap();
    assert_eq!(sub.emit_dyld_image_load_notify_raw(target_pid, 14), 2);
    assert_eq!(
        sub.inspect_dyld_image_infos(target_pid),
        Some((0x0000_0001_0000_4000, 256, 14))
    );
    assert_eq!(sub.inspect_watcher_delivery(target_pid, watcher_a, 0x1101), Some((1, 14)));
    assert_eq!(sub.inspect_watcher_delivery(target_pid, watcher_b, 0x2202), Some((1, 14)));
    assert_eq!(sub.dyld_notifications_count(), 2);
}

#[test]
fn test_m138_04_make_named_memory_entry_64_page_alignment_and_wx_eacces() {
    let sub = DyldNamedEntrySubsystem::new();
    let owner_pid = 13810u32;

    // Zero size, non-4KiB-aligned size, oversized (> 64 MiB), or invalid prot bits -> `Einval`.
    for (bad_sz, bad_prot) in [
        (0u64, VM_PROT_READ),
        (0x1800, VM_PROT_READ),
        (NAMED_ENTRY_MAX_BYTES + 0x1000, VM_PROT_READ),
        (0x1000, VM_PROT_NONE),
        (0x1000, 0x8),
    ] {
        assert_eq!(
            sub.make_named_memory_entry_64_raw(owner_pid, bad_sz, bad_prot),
            Err(Errno::Einval)
        );
    }

    // Strict Framekernel W^X enforcement: `VM_PROT_WRITE | VM_PROT_EXECUTE` -> `Eacces` + `wx_rejects`.
    assert_eq!(
        sub.make_named_memory_entry_64_raw(owner_pid, 0x4000, VM_PROT_WRITE | VM_PROT_EXECUTE),
        Err(Errno::Eacces)
    );
    assert_eq!(
        sub.make_named_memory_entry_64_raw(owner_pid, 0x4000, VM_PROT_ALL),
        Err(Errno::Eacces)
    );
    assert_eq!((sub.wx_rejects_count(), sub.active_named_entries_count()), (2, 0));

    let e_rw = sub
        .make_named_memory_entry_64_raw(owner_pid, 0x4000, VM_PROT_READ | VM_PROT_WRITE)
        .unwrap();
    let e_rx = sub
        .make_named_memory_entry_64_raw(owner_pid, 0x2000, VM_PROT_READ | VM_PROT_EXECUTE)
        .unwrap();
    assert_eq!((e_rw, e_rx), (1, 2));
    assert_eq!(sub.inspect_named_entry(e_rw), Some((owner_pid, 0x4000, VM_PROT_DEFAULT, 0)));
    assert_eq!((sub.active_named_entries_count(), sub.entries_created_count()), (2, 2));
}

#[test]
fn test_m138_05_map_named_entry_into_pid_permission_escalation_and_cross_pid_shared_va() {
    let sub = DyldNamedEntrySubsystem::new();
    let (owner_pid, peer_pid) = (13820u32, 13821u32);

    let ro_id = sub.make_named_memory_entry_64_raw(owner_pid, 0x2000, VM_PROT_READ).unwrap();
    let rw_id = sub
        .make_named_memory_entry_64_raw(owner_pid, 0x8000, VM_PROT_READ | VM_PROT_WRITE)
        .unwrap();

    assert_eq!(sub.map_named_entry_into_pid_raw(peer_pid, 999, VM_PROT_READ), Err(Errno::Enoent));
    assert_eq!(sub.map_named_entry_into_pid_raw(peer_pid, ro_id, 0), Err(Errno::Einval));
    assert_eq!(sub.map_named_entry_into_pid_raw(peer_pid, ro_id, 0x10), Err(Errno::Einval));

    // W^X mapping request rejected with `Eacces` and increments `wx_rejects_count()`.
    assert_eq!(
        sub.map_named_entry_into_pid_raw(peer_pid, rw_id, VM_PROT_WRITE | VM_PROT_EXECUTE),
        Err(Errno::Eacces)
    );
    assert_eq!(sub.wx_rejects_count(), 1);

    // Permission escalation (`WRITE` or `EXEC` on a `VM_PROT_READ`-only entry) rejected with `Eacces`.
    assert_eq!(
        sub.map_named_entry_into_pid_raw(peer_pid, ro_id, VM_PROT_READ | VM_PROT_WRITE),
        Err(Errno::Eacces)
    );
    assert_eq!(
        sub.map_named_entry_into_pid_raw(peer_pid, ro_id, VM_PROT_EXECUTE),
        Err(Errno::Eacces)
    );
    assert_eq!(sub.cross_maps_count(), 0);

    // Valid cross-PID zero-copy shared mapping resolves deterministic canonical shared VA.
    let expected_va = NAMED_ENTRY_MAP_BASE_VA + (rw_id as u64) * NAMED_ENTRY_MAP_STRIDE;
    let va_owner = sub
        .map_named_entry_into_pid_raw(owner_pid, rw_id, VM_PROT_READ | VM_PROT_WRITE)
        .unwrap();
    let va_peer = sub
        .map_named_entry_into_pid_raw(peer_pid, rw_id, VM_PROT_READ)
        .unwrap();
    assert_eq!((va_owner, va_peer), (expected_va, expected_va));
    assert_eq!(sub.inspect_named_entry(rw_id), Some((owner_pid, 0x8000, VM_PROT_DEFAULT, 2)));
    assert_eq!(sub.cross_maps_count(), 2);
}

#[test]
fn test_m138_06_query_vm_region_recurse_and_release_named_entry_lifecycle() {
    let sub = DyldNamedEntrySubsystem::new();
    let (owner_pid, peer_pid) = (13830u32, 13831u32);

    assert_eq!(
        sub.query_vm_region_recurse_raw(peer_pid, USER_CANONICAL_VA_LIMIT, 1),
        Err(Errno::Einval)
    );

    let eid = sub
        .make_named_memory_entry_64_raw(owner_pid, 0x6000, VM_PROT_DEFAULT)
        .unwrap();
    let mapped_va = sub
        .map_named_entry_into_pid_raw(peer_pid, eid, VM_PROT_DEFAULT)
        .unwrap();

    let info = sub.query_vm_region_recurse_raw(peer_pid, mapped_va, 4).unwrap();
    assert_eq!(
        info,
        VmSubmapInfo64Tuple::new(mapped_va, 0x6000, VM_PROT_DEFAULT, SM_SHARED, 1)
    );

    // Probing past all mapped named entries yields private 4 KiB fallback region.
    let high_probe = mapped_va + 0x0100_0000;
    let fallback = sub.query_vm_region_recurse_raw(peer_pid, high_probe, 0).unwrap();
    assert_eq!(
        fallback,
        VmSubmapInfo64Tuple::new(high_probe, 0x1000, VM_PROT_READ, SM_PRIVATE, 0)
    );
    assert_eq!(sub.recurse_queries_count(), 2);

    assert_eq!(sub.release_named_entry_raw(eid), Ok(()));
    assert_eq!(sub.release_named_entry_raw(eid), Err(Errno::Enoent));
    assert_eq!(sub.active_named_entries_count(), 0);

    let after_release = sub.query_vm_region_recurse_raw(peer_pid, mapped_va, 1).unwrap();
    assert_eq!(after_release.share_mode, SM_PRIVATE);
}

#[test]
fn test_m138_07_apply_sysctl_ctl_wire_end_to_end_dispatch() {
    let sub = DyldNamedEntrySubsystem::new();
    let pid = 13840u32;

    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &[0u8; 23]), Err(Errno::Einval));
    assert_eq!(
        sub.apply_sysctl_ctl_wire(pid, &DyldNamedCtlWire::new(99, 0, 0, 0, 0).encode()),
        Err(Errno::Einval)
    );

    // 1. Register `dyld_all_image_infos` (`MIG 3434`).
    let w_reg = DyldNamedCtlWire::new(DYLDMEM_OP_REGISTER_IMAGE_INFOS, 0, 0, 512, 0x0001_2000_0000);
    sub.apply_sysctl_ctl_wire(pid, &w_reg.encode()).unwrap();
    assert_eq!(sub.inspect_dyld_image_infos(pid), Some((0x0001_2000_0000, 512, 0)));

    // 2. Create `IKOT_NAMED_ENTRY` (`MIG 4815`) with `MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT`.
    let w_create = DyldNamedCtlWire::new(
        DYLDMEM_OP_CREATE_NAMED_ENTRY,
        0,
        MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT,
        0,
        0x4000,
    );
    sub.apply_sysctl_ctl_wire(pid, &w_create.encode()).unwrap();
    assert_eq!(sub.active_named_entries_count(), 1);

    // 3. Verify W^X guard (`wx_rejects += 1`), map RW (`cross_maps += 1`), and query submap (`recurse += 1`).
    let w_map = DyldNamedCtlWire::new(DYLDMEM_OP_MAP_AND_WX_CHECK, 1, VM_PROT_DEFAULT, 1, 0);
    sub.apply_sysctl_ctl_wire(pid, &w_map.encode()).unwrap();
    assert_eq!(
        (sub.wx_rejects_count(), sub.cross_maps_count(), sub.recurse_queries_count()),
        (1, 1, 1)
    );

    // 4. Release named entry `1`.
    let w_rel = DyldNamedCtlWire::new(DYLDMEM_OP_RELEASE_ENTRY, 1, 0, 0, 0);
    sub.apply_sysctl_ctl_wire(pid, &w_rel.encode()).unwrap();
    assert_eq!(sub.active_named_entries_count(), 0);
    assert_eq!(sub.apply_sysctl_ctl_wire(pid, &w_rel.encode()), Err(Errno::Enoent));
}

#[test]
fn test_m138_08_on_process_exit_reclaims_dyld_infos_watchers_entries_and_mappings() {
    let sub = DyldNamedEntrySubsystem::new();
    let (pid_exit, pid_keep) = (13880u32, 13881u32);

    sub.register_dyld_image_infos_raw(pid_exit, 0x1000_0000, 128).unwrap();
    sub.register_dyld_image_infos_raw(pid_keep, 0x2000_0000, 256).unwrap();
    sub.subscribe_dyld_notify_port_raw(pid_exit, pid_keep, 0x301).unwrap();
    sub.subscribe_dyld_notify_port_raw(pid_keep, pid_exit, 0x302).unwrap();

    let e_exit = sub.make_named_memory_entry_64_raw(pid_exit, 0x2000, VM_PROT_DEFAULT).unwrap();
    let e_keep = sub.make_named_memory_entry_64_raw(pid_keep, 0x4000, VM_PROT_DEFAULT).unwrap();
    sub.map_named_entry_into_pid_raw(pid_exit, e_keep, VM_PROT_READ).unwrap();
    let va_keep = sub
        .map_named_entry_into_pid_raw(pid_keep, e_keep, VM_PROT_DEFAULT)
        .unwrap();

    sub.on_process_exit(pid_exit);

    assert_eq!(sub.inspect_dyld_image_infos(pid_exit), None);
    assert_eq!(sub.inspect_dyld_image_infos(pid_keep), Some((0x2000_0000, 256, 0)));
    assert_eq!(sub.inspect_watcher_delivery(pid_keep, pid_exit, 0x301), None);
    assert_eq!(sub.inspect_watcher_delivery(pid_exit, pid_keep, 0x302), None);
    assert_eq!(sub.emit_dyld_image_load_notify_raw(pid_keep, 5), 0);
    assert_eq!(sub.inspect_named_entry(e_exit), None);
    assert!(sub.inspect_named_entry(e_keep).is_some());
    assert_eq!(
        sub.query_vm_region_recurse_raw(pid_keep, va_keep, 1).unwrap().share_mode,
        SM_SHARED
    );
}

#[test]
fn test_m138_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = DyldNamedEntrySubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_entries=0 dyld_tasks=0 dyld_notifies=0 entries_created=0 cross_maps=0 wx_rejects=0 recurse_queries=0"
    );

    let (pid_a, pid_b) = (13890u32, 13891u32);
    sub.register_dyld_image_infos_raw(pid_a, 0x1000_8000, 128).unwrap();
    sub.subscribe_dyld_notify_port_raw(pid_b, pid_a, 0x44).unwrap();
    assert_eq!(sub.emit_dyld_image_load_notify_raw(pid_a, 9), 1);

    let eid = sub.make_named_memory_entry_64_raw(pid_a, 0x4000, VM_PROT_DEFAULT).unwrap();
    assert_eq!(
        sub.map_named_entry_into_pid_raw(pid_b, eid, VM_PROT_WRITE | VM_PROT_EXECUTE),
        Err(Errno::Eacces)
    );
    let va = sub.map_named_entry_into_pid_raw(pid_b, eid, VM_PROT_READ).unwrap();
    sub.query_vm_region_recurse_raw(pid_b, va, 1).unwrap();

    let expected =
        "active_entries=1 dyld_tasks=1 dyld_notifies=1 entries_created=1 cross_maps=1 wx_rejects=1 recurse_queries=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
