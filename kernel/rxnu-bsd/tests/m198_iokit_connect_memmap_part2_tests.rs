#![forbid(unsafe_code)]

//! Stage M198 (`v38.3.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 2: `08..12`)
//! for `IOMemoryMap` 32-Backing `Enomem` Capacity, `on_process_exit` Retainer & Backing Reaping,
//! Malformed `ioctl` Guards, `/dev/iomemmap` User-VA `ioctl`, `sysctl [1, 279]`, & Concurrency.

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_connect_memmap::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m198_08_max_32_backings_enomem_and_slot_reuse() {
    let sub = IoKitConnectMemMapSubsystem::new();

    for i in 0..IOMMAP_MAX_BACKINGS {
        let mut cw = IoConnectMapMemoryWire::new_create_backing(0, 4096).encode();
        assert_eq!(sub.ioctl(6001, 501, IOMMAP_IOC_MAP_UNMAP, &mut cw), Ok(48));
        let out = IoConnectMapMemoryWire::decode(&cw).unwrap();
        let expected_id = (i as u32) + 1;
        assert_eq!(out.out_backing_id, expected_id);
        assert_eq!(
            out.out_mapped_uaddr,
            0x0000_0002_4000_0000 + (expected_id as u64) * 0x0100_0000
        );
    }
    assert_eq!(sub.active_backings_count(), 32);

    let mut extra = IoConnectMapMemoryWire::new_create_backing(0, 4096).encode();
    assert_eq!(sub.ioctl(6001, 501, IOMMAP_IOC_MAP_UNMAP, &mut extra), Err(Errno::Enomem));

    let mut d_owner = IoConnectMapMemoryWire::new_destroy_backing(4).encode();
    assert_eq!(sub.ioctl(6001, 501, IOMMAP_IOC_MAP_UNMAP, &mut d_owner), Ok(48));
    let mut d_root = IoConnectMapMemoryWire::new_destroy_backing(5).encode();
    assert_eq!(sub.ioctl(1, 0, IOMMAP_IOC_MAP_UNMAP, &mut d_root), Ok(48));
    assert_eq!(sub.active_backings_count(), 30);

    let mut reuse = IoConnectMapMemoryWire::new_create_backing(KIOMAP_READ_ONLY, 8192).encode();
    assert_eq!(sub.ioctl(6002, 501, IOMMAP_IOC_MAP_UNMAP, &mut reuse), Ok(48));
    assert_eq!(sub.active_backings_count(), 31);
}

#[test]
fn test_m198_09_on_process_exit_releases_cross_task_retainers_and_owned_backings() {
    let sub = IoKitConnectMemMapSubsystem::new();

    let mut b1_w = IoConnectMapMemoryWire::new_create_backing(0, 16_384).encode();
    sub.ioctl(7001, 501, IOMMAP_IOC_MAP_UNMAP, &mut b1_w).unwrap();
    let b1 = IoConnectMapMemoryWire::decode(&b1_w).unwrap().out_backing_id;

    for _ in 0..2 {
        let mut m = IoConnectMapMemoryWire::new_map_into_task(b1, 0, 7002).encode();
        sub.ioctl(7001, 501, IOMMAP_IOC_MAP_UNMAP, &mut m).unwrap();
    }

    let mut b2_w = IoConnectMapMemoryWire::new_create_backing(KIOMAP_READ_ONLY, 4096).encode();
    sub.ioctl(7002, 501, IOMMAP_IOC_MAP_UNMAP, &mut b2_w).unwrap();
    let b2 = IoConnectMapMemoryWire::decode(&b2_w).unwrap().out_backing_id;
    assert_eq!((sub.active_backings_count(), sub.active_retainers_total()), (2, 2));

    sub.on_process_exit(0);
    assert_eq!(sub.active_backings_count(), 2);

    sub.on_process_exit(7002);
    assert_eq!(sub.backing_snapshot(b2), None);
    assert_eq!(sub.backing_snapshot(b1).unwrap().retainer_count, 0);
    let owners: Vec<u32> = sub
        .snapshot_all_backings()
        .into_iter()
        .map(|b| b.owner_pid)
        .collect();
    assert_eq!(owners, vec![7001]);

    let mut destroy_b1 = IoConnectMapMemoryWire::new_destroy_backing(b1).encode();
    assert_eq!(sub.ioctl(7001, 501, IOMMAP_IOC_MAP_UNMAP, &mut destroy_b1), Ok(48));
    assert_eq!(sub.active_backings_count(), 0);
}

#[test]
fn test_m198_10_malformed_ioctls_short_buffers_and_unknown_commands() {
    let sub = IoKitConnectMemMapSubsystem::new();

    assert_eq!(sub.ioctl(800, 0, 0xDEAD_BEEF, &mut [0u8; 64]), Err(Errno::Enotty));
    assert_eq!(sub.ioctl(800, 0, IOMMAP_IOC_MAP_UNMAP, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(800, 0, IOMMAP_IOC_QUERY_BACKING, &mut [0u8; 39]), Err(Errno::Einval));

    for bad_op in [0u32, 5, 99] {
        let mut w = IoConnectMapMemoryWire {
            op: bad_op,
            ..IoConnectMapMemoryWire::zeroed()
        }
        .encode();
        assert_eq!(sub.ioctl(800, 0, IOMMAP_IOC_MAP_UNMAP, &mut w), Err(Errno::Einval));
    }
}

#[test]
fn test_m198_11_dev_iomemmap_user_va_ioctl_read_at_poll_readiness_and_exact_sysctl_summary() {
    let sub = IoKitConnectMemMapSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(19801, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(19802, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_iomemmap(IOMMAP_IOC_MAP_UNMAP, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_iomemmap(0xCAFE_0000, root_va, &root_proc), Err(Errno::Enotty));

    let nc_create =
        IoConnectMapMemoryWire::new_create_backing(KIOMAP_READ_ONLY | KIOMAP_INHIBIT_CACHE, 8192);
    app_proc.task.vm.lock().write_user_bytes(app_va, &nc_create.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iomemmap(IOMMAP_IOC_MAP_UNMAP, app_va, &app_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(root_va, &nc_create.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iomemmap(IOMMAP_IOC_MAP_UNMAP, root_va, &root_proc), Ok(0));
    let created = IoConnectMapMemoryWire::decode(
        &root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(root_va, IOCONNECT_MEMMAP_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((created.out_backing_id, created.out_mapped_uaddr), (1, 0x0000_0002_4100_0000));

    let map_ro = IoConnectMapMemoryWire::new_map_into_task(1, KIOMAP_READ_ONLY, app_proc.pid);
    for _ in 0..2 {
        app_proc.task.vm.lock().write_user_bytes(app_va + 0x80, &map_ro.encode()).unwrap();
        assert_eq!(sub.ioctl_dev_iomemmap(IOMMAP_IOC_MAP_UNMAP, app_va + 0x80, &app_proc), Ok(0));
    }
    let unmap_one = IoConnectMapMemoryWire::new_unmap_task(1, app_proc.pid);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x100, &unmap_one.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iomemmap(IOMMAP_IOC_MAP_UNMAP, app_va + 0x100, &app_proc), Ok(0));

    let destroy_req = IoConnectMapMemoryWire::new_destroy_backing(1);
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &destroy_req.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iomemmap(IOMMAP_IOC_MAP_UNMAP, root_va + 0x80, &root_proc),
        Err(Errno::Ebusy)
    );

    let q_req = IoMemoryMapQueryWire::new_query(1);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x180, &q_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iomemmap(IOMMAP_IOC_QUERY_BACKING, app_va + 0x180, &app_proc), Ok(0));
    let q_resp = IoMemoryMapQueryWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x180, IOMEMMAP_QUERY_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            q_resp.out_retainer_count,
            q_resp.out_owner_pid,
            q_resp.out_ebusy_interlocks,
            q_resp.out_guard_denials,
        ),
        (1, root_proc.pid, 1, 1)
    );

    let expected_summary =
        "active_backings=1 mappings_established=2 unmaps_completed=1 ebusy_teardown_interlocks=1 guard_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_IOMEMMAP_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 24];
    let n_slice = sub.read_at(4, &mut slice_buf).unwrap();
    assert_eq!(&slice_buf[..n_slice], &sub.format_status().as_bytes()[4..4 + n_slice]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 16, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m198_12_global_static_and_multithreaded_cross_task_map_unmap_concurrency() {
    GLOBAL_IOKIT_CONNECT_MEMMAP.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_CONNECT_MEMMAP.format_sysctl_summary(),
        "active_backings=0 mappings_established=0 unmaps_completed=0 ebusy_teardown_interlocks=0 guard_denials=0"
    );

    let mut cw = IoConnectMapMemoryWire::new_create_backing(KIOMAP_READ_ONLY, 4096).encode();
    GLOBAL_IOKIT_CONNECT_MEMMAP
        .ioctl(9800, 501, IOMMAP_IOC_MAP_UNMAP, &mut cw)
        .unwrap();
    let bid = IoConnectMapMemoryWire::decode(&cw).unwrap().out_backing_id;
    assert_eq!(GLOBAL_IOKIT_CONNECT_MEMMAP.backing_snapshot(0), None);
    assert_eq!(GLOBAL_IOKIT_CONNECT_MEMMAP.backing_snapshot(bid).unwrap().owner_pid, 9800);
    GLOBAL_IOKIT_CONNECT_MEMMAP.reset_for_test();

    let shared = Arc::new(IoKitConnectMemMapSubsystem::new());
    let mut base_w = IoConnectMapMemoryWire::new_create_backing(0, 65_536).encode();
    shared.ioctl(9900, 0, IOMMAP_IOC_MAP_UNMAP, &mut base_w).unwrap();
    let shared_bid = IoConnectMapMemoryWire::decode(&base_w).unwrap().out_backing_id;

    let mut handles = Vec::new();
    for t in 0..4u32 {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            let client_pid = 9910 + t;
            for _ in 0..50u32 {
                let mut mw =
                    IoConnectMapMemoryWire::new_map_into_task(shared_bid, 0, client_pid).encode();
                s.ioctl(client_pid, 501, IOMMAP_IOC_MAP_UNMAP, &mut mw).unwrap();
                let mut qw = IoMemoryMapQueryWire::new_query(shared_bid).encode();
                s.ioctl(client_pid, 501, IOMMAP_IOC_QUERY_BACKING, &mut qw).unwrap();
                let mut uw =
                    IoConnectMapMemoryWire::new_unmap_task(shared_bid, client_pid).encode();
                s.ioctl(client_pid, 501, IOMMAP_IOC_MAP_UNMAP, &mut uw).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let snap = shared.state_snapshot();
    assert_eq!(
        (
            snap.active_backings,
            snap.active_retainers_total,
            snap.mappings_established,
            snap.unmaps_completed,
        ),
        (1, 0, 200, 200)
    );
    let mut destroy = IoConnectMapMemoryWire::new_destroy_backing(shared_bid).encode();
    assert_eq!(shared.ioctl(9900, 0, IOMMAP_IOC_MAP_UNMAP, &mut destroy), Ok(48));
    assert_eq!(shared.active_backings_count(), 0);
}
