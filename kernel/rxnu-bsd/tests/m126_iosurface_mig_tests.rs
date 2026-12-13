//! Stage M126 (`v24.1.0`, Phase XXVI) — External Host Integration Tests for Darwin IOKit
//! `IOUserClient` External Selector Extensions (`MIG 2862..2875`), `IOSurfaceRootUserClient`
//! Shared Surface Lock / Mutation `seed` / 4-State Purgeable Aperture Engine, W^X Aperture
//! Enforcement, `/dev/iosurface` `ioctl` Bridge (`IosurfCreateWire` 24B, `IosurfLockWire` 16B,
//! `IosurfPurgeableWire` 12B), Process-Exit Reference Detachment, and `sysctl [1, 207]` Summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iosurface_mig::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m126_01_iosurface_mig_constants_and_routine_bounds() {
    assert_eq!(DEV_IOSURFACE_PATH, "/dev/iosurface");
    assert_eq!(KERN_IOSURFACE_MIG_SUMMARY_OID, 207);
    assert_eq!(CTL_KERN_IOSURFACE_MIG_SUMMARY, 207);

    assert_eq!(MIG_IO_CONNECT_MAP_MEMORY, 2862);
    assert_eq!(MIG_IO_CONNECT_UNMAP_MEMORY, 2863);
    assert_eq!(MIG_IO_CONNECT_METHOD, 2865);
    assert_eq!(MIG_IO_CONNECT_ASYNC_METHOD, 2866);
    assert_eq!(MIG_IO_CONNECT_METHOD_VAR_OUTPUT, 2872);
    assert_eq!(MIG_IO_CONNECT_SET_PROPERTIES, 2874);
    assert_eq!(MIG_IO_CONNECT_ADD_CLIENT, 2875);

    for routine in MIG_IO_CONNECT_MAP_MEMORY..=MIG_IO_CONNECT_ADD_CLIENT {
        assert!(IosurfaceMigSubsystem::is_io_connect_mig_routine(routine));
    }
    assert!(!IosurfaceMigSubsystem::is_io_connect_mig_routine(2861));
    assert!(!IosurfaceMigSubsystem::is_io_connect_mig_routine(2876));

    assert_eq!(IOSURFACE_SEL_CREATE, 0);
    assert_eq!(IOSURFACE_SEL_RELEASE, 1);
    assert_eq!(IOSURFACE_SEL_LOCK, 2);
    assert_eq!(IOSURFACE_SEL_UNLOCK, 3);
    assert_eq!(IOSURFACE_SEL_LOOKUP, 4);
    assert_eq!(IOSURFACE_SEL_SET_PURGEABLE, 11);

    assert_eq!(IOSURFACE_LOCK_READ_ONLY, 1);
    assert_eq!(IOSURFACE_LOCK_AVOID_SYNC, 2);
    assert_eq!(IOSURFACE_LOCK_VALID_MASK, 3);
    assert_eq!(IOSURFACE_PIXEL_BGRA8888, 0x4247_5241);

    assert_eq!(IOSURF_IOC_CREATE, 0xC018_5301);
    assert_eq!(IOSURF_IOC_LOCK_UNLOCK, 0xC010_5302);
    assert_eq!(IOSURF_IOC_SET_PURGEABLE, 0xC00C_5303);
    assert_eq!(IOSURF_IOC_RELEASE, 0x8004_5304);
    assert_eq!(
        (
            IOSURF_CREATE_WIRE_LEN,
            IOSURF_LOCK_WIRE_LEN,
            IOSURF_PURGEABLE_WIRE_LEN,
            IOSURF_RELEASE_WIRE_LEN,
        ),
        (24, 16, 12, 4)
    );
}

#[test]
fn test_m126_02_create_24b_lock_16b_and_purgeable_12b_wire_roundtrips() {
    assert_eq!((IosurfCreateWire::SIZE, core::mem::size_of::<IosurfCreateWire>()), (24, 24));
    assert_eq!((IosurfLockWire::SIZE, core::mem::size_of::<IosurfLockWire>()), (16, 16));
    assert_eq!((IosurfPurgeableWire::SIZE, core::mem::size_of::<IosurfPurgeableWire>()), (12, 12));

    let mut create_w = IosurfCreateWire::new_req(1920, 1080, 4, IOSURFACE_PIXEL_BGRA8888);
    create_w.out_surface_id = 7;
    create_w.out_alloc_pages = 2025;
    let create_bytes = create_w.encode();
    assert_eq!(create_bytes.len(), 24);
    assert_eq!(IosurfCreateWire::decode(&create_bytes), Some(create_w));
    assert_eq!(
        IosurfCreateWire::decode(&IosurfCreateWire::zeroed().encode()),
        Some(IosurfCreateWire::default())
    );
    assert_eq!(IosurfCreateWire::decode(&create_bytes[..23]), None);
    assert_eq!(IosurfCreateWire::decode(&[]), None);

    let mut lock_w = IosurfLockWire::new_req(7, 1, IOSURFACE_LOCK_READ_ONLY);
    lock_w.out_seed = 42;
    let lock_bytes = lock_w.encode();
    assert_eq!(lock_bytes.len(), 16);
    assert_eq!(IosurfLockWire::decode(&lock_bytes), Some(lock_w));
    assert_eq!(
        IosurfLockWire::decode(&IosurfLockWire::zeroed().encode()),
        Some(IosurfLockWire::default())
    );
    assert_eq!(IosurfLockWire::decode(&lock_bytes[..15]), None);
    assert_eq!(IosurfLockWire::decode(&[]), None);

    let mut purg_w = IosurfPurgeableWire::new_req(7, IOSURFACE_PURGEABLE_VOLATILE);
    purg_w.out_old_state = IOSURFACE_PURGEABLE_NONVOLATILE;
    let purg_bytes = purg_w.encode();
    assert_eq!(purg_bytes.len(), 12);
    assert_eq!(IosurfPurgeableWire::decode(&purg_bytes), Some(purg_w));
    assert_eq!(
        IosurfPurgeableWire::decode(&IosurfPurgeableWire::zeroed().encode()),
        Some(IosurfPurgeableWire::default())
    );
    assert_eq!(IosurfPurgeableWire::decode(&purg_bytes[..11]), None);
    assert_eq!(IosurfPurgeableWire::decode(&[]), None);
}

#[test]
fn test_m126_03_create_surface_raw_1920x1080_alignment_and_invalid_geometry() {
    let sub = IosurfaceMigSubsystem::new();
    let pid = 12603u32;

    // 1920 * 4 = 7680 (64B aligned); 7680 * 1080 = 8,294,400 = 2025 * 4096 (4KiB page aligned).
    let hd = sub
        .create_surface_raw(pid, 1920, 1080, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap();
    assert_eq!(
        hd,
        IoSurfaceDescriptor {
            surface_id: 1,
            owner_pid: pid,
            width: 1920,
            height: 1080,
            bytes_per_row: 7680,
            alloc_bytes: 8_294_400,
            pixel_format: IOSURFACE_PIXEL_BGRA8888,
            seed: 1,
            lock_count: 0,
            write_locked: false,
            purgeable_state: IOSURFACE_PURGEABLE_NONVOLATILE,
            ref_count: 1,
        }
    );
    assert_eq!(hd.bytes_per_row as usize % IOSURFACE_ROW_ALIGN_BYTES, 0);
    assert_eq!(hd.alloc_bytes % IOSURFACE_PAGE_ALIGN_BYTES, 0);

    // Odd geometry: 13 * 4 = 52 -> 64B row pitch; 64 * 7 = 448 -> 4096B single-page allocation.
    let odd = sub
        .create_surface_raw(pid, 13, 7, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap();
    assert_eq!((odd.surface_id, odd.bytes_per_row, odd.alloc_bytes), (2, 64, 4096));
    assert_eq!(sub.create_ops_count(), 2);

    for (w, h, bpe) in [
        (0, 1080, 4),
        (1920, 0, 4),
        (MAX_IOSURFACE_DIM + 1, 64, 4),
        (64, MAX_IOSURFACE_DIM + 1, 4),
        (64, 64, 0),
        (64, 64, 3),
        (64, 64, 5),
        (64, 64, 32),
    ] {
        assert_eq!(
            sub.create_surface_raw(pid, w, h, bpe, IOSURFACE_PIXEL_BGRA8888),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.create_ops_count(), 2);
}

#[test]
fn test_m126_04_cross_pid_lookup_surface_and_ref_counted_release() {
    let sub = IosurfaceMigSubsystem::new();
    let (pid_owner, pid_client, pid_stranger) = (12640u32, 12641u32, 12642u32);

    let created = sub
        .create_surface_raw(pid_owner, 256, 256, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap();
    let sid = created.surface_id;

    assert_eq!(sub.lookup_surface_for_pid_raw(pid_client, 9999), Err(Errno::Enoent));

    let shared = sub.lookup_surface_for_pid_raw(pid_client, sid).unwrap();
    assert_eq!(shared.ref_count, 2);
    // Repeat lookup by an already-attached PID increments `lookup_ops` without double-counting `ref_count`.
    let shared_again = sub.lookup_surface_for_pid_raw(pid_client, sid).unwrap();
    assert_eq!(shared_again.ref_count, 2);
    assert_eq!(sub.lookup_ops_count(), 2);

    assert_eq!(sub.release_surface_raw(pid_stranger, sid), Err(Errno::Eperm));
    assert_eq!(sub.release_surface_raw(pid_owner, 9999), Err(Errno::Enoent));

    assert_eq!(sub.release_surface_raw(pid_owner, sid), Ok(false));
    assert_eq!(sub.inspect_surface(sid).unwrap().ref_count, 1);
    assert_eq!(sub.active_surfaces_count(), 1);

    assert_eq!(sub.release_surface_raw(pid_client, sid), Ok(true));
    assert_eq!(sub.inspect_surface(sid), None);
    assert_eq!(sub.active_surfaces_count(), 0);
    assert_eq!(sub.release_ops_count(), 2);
}

#[test]
fn test_m126_05_lock_and_unlock_read_only_vs_write_lock_seed_increment() {
    let sub = IosurfaceMigSubsystem::new();
    let sid = sub
        .create_surface_raw(12650, 640, 480, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap()
        .surface_id;

    assert_eq!(sub.lock_surface_raw(9999, 0), Err(Errno::Enoent));
    assert_eq!(sub.lock_surface_raw(sid, 0x04), Err(Errno::Einval));
    assert_eq!(sub.unlock_surface_raw(sid, 0), Err(Errno::Einval));

    // Concurrent read-only locks succeed and leave `seed` unchanged (`1`) upon read-only unlock.
    assert_eq!(sub.lock_surface_raw(sid, IOSURFACE_LOCK_READ_ONLY), Ok(1));
    assert_eq!(
        sub.lock_surface_raw(sid, IOSURFACE_LOCK_READ_ONLY | IOSURFACE_LOCK_AVOID_SYNC),
        Ok(1)
    );
    let ro_snap = sub.inspect_surface(sid).unwrap();
    assert_eq!((ro_snap.lock_count, ro_snap.write_locked, ro_snap.seed), (2, false, 1));

    assert_eq!(sub.unlock_surface_raw(sid, IOSURFACE_LOCK_READ_ONLY), Ok(1));
    assert_eq!(sub.unlock_surface_raw(sid, IOSURFACE_LOCK_READ_ONLY), Ok(1));
    assert_eq!(sub.inspect_surface(sid).unwrap().seed, 1);

    // Exclusive write lock rejects double write lock with `Ebusy`, and write-unlock increments `seed` (`1 -> 2`).
    assert_eq!(sub.lock_surface_raw(sid, 0), Ok(1));
    assert!(sub.inspect_surface(sid).unwrap().write_locked);
    assert_eq!(sub.lock_surface_raw(sid, 0), Err(Errno::Ebusy));

    assert_eq!(sub.unlock_surface_raw(sid, 0), Ok(2));
    let after_w = sub.inspect_surface(sid).unwrap();
    assert_eq!((after_w.lock_count, after_w.write_locked, after_w.seed), (0, false, 2));

    // Subsequent write cycle increments `seed` (`2 -> 3`).
    assert_eq!(sub.lock_surface_raw(sid, IOSURFACE_LOCK_AVOID_SYNC), Ok(2));
    assert_eq!(sub.unlock_surface_raw(sid, IOSURFACE_LOCK_AVOID_SYNC), Ok(3));
    assert_eq!((sub.lock_ops_count(), sub.unlock_ops_count()), (4, 4));
}

#[test]
fn test_m126_06_set_surface_purgeable_4_state_transitions_and_deny_lock() {
    let sub = IosurfaceMigSubsystem::new();
    let sid = sub
        .create_surface_raw(12660, 512, 512, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap()
        .surface_id;

    assert_eq!(sub.set_surface_purgeable_raw(9999, IOSURFACE_PURGEABLE_VOLATILE), Err(Errno::Enoent));
    assert_eq!(sub.set_surface_purgeable_raw(sid, -1), Err(Errno::Einval));
    assert_eq!(sub.set_surface_purgeable_raw(sid, 4), Err(Errno::Einval));

    // `NONVOLATILE (0) -> VOLATILE (1) -> EMPTY (2) -> NONVOLATILE (0)` returning previous `EMPTY` (`2`).
    assert_eq!(
        sub.set_surface_purgeable_raw(sid, IOSURFACE_PURGEABLE_VOLATILE),
        Ok(IOSURFACE_PURGEABLE_NONVOLATILE)
    );
    assert_eq!(
        sub.set_surface_purgeable_raw(sid, IOSURFACE_PURGEABLE_EMPTY),
        Ok(IOSURFACE_PURGEABLE_VOLATILE)
    );
    // `EMPTY -> VOLATILE` preserves `EMPTY` so purged contents cannot silently resurrect.
    assert_eq!(
        sub.set_surface_purgeable_raw(sid, IOSURFACE_PURGEABLE_VOLATILE),
        Ok(IOSURFACE_PURGEABLE_EMPTY)
    );
    assert_eq!(sub.inspect_surface(sid).unwrap().purgeable_state, IOSURFACE_PURGEABLE_EMPTY);

    assert_eq!(
        sub.set_surface_purgeable_raw(sid, IOSURFACE_PURGEABLE_NONVOLATILE),
        Ok(IOSURFACE_PURGEABLE_EMPTY)
    );
    assert_eq!(sub.inspect_surface(sid).unwrap().purgeable_state, IOSURFACE_PURGEABLE_NONVOLATILE);

    // `DENY (3)` is a permanent one-way lock.
    assert_eq!(
        sub.set_surface_purgeable_raw(sid, IOSURFACE_PURGEABLE_DENY),
        Ok(IOSURFACE_PURGEABLE_NONVOLATILE)
    );
    for forbidden in [
        IOSURFACE_PURGEABLE_NONVOLATILE,
        IOSURFACE_PURGEABLE_VOLATILE,
        IOSURFACE_PURGEABLE_EMPTY,
    ] {
        assert_eq!(sub.set_surface_purgeable_raw(sid, forbidden), Err(Errno::Einval));
    }
    assert_eq!(
        sub.set_surface_purgeable_raw(sid, IOSURFACE_PURGEABLE_DENY),
        Ok(IOSURFACE_PURGEABLE_DENY)
    );
}

#[test]
fn test_m126_07_map_aperture_wx_check_raw_rejects_prot_exec() {
    let sub = IosurfaceMigSubsystem::new();

    assert_eq!(sub.map_aperture_wx_check_raw(0), Ok(()));
    assert_eq!(sub.map_aperture_wx_check_raw(IOSURFACE_APERTURE_PROT_READ), Ok(()));
    assert_eq!(
        sub.map_aperture_wx_check_raw(IOSURFACE_APERTURE_PROT_READ | IOSURFACE_APERTURE_PROT_WRITE),
        Ok(())
    );
    assert_eq!(sub.aperture_maps_count(), 3);

    for exec_mask in [
        IOSURFACE_APERTURE_PROT_EXEC,
        IOSURFACE_APERTURE_PROT_READ | IOSURFACE_APERTURE_PROT_EXEC,
        IOSURFACE_APERTURE_PROT_READ | IOSURFACE_APERTURE_PROT_WRITE | IOSURFACE_APERTURE_PROT_EXEC,
    ] {
        assert_eq!(sub.map_aperture_wx_check_raw(exec_mask), Err(Errno::Eacces));
    }
    assert_eq!(sub.aperture_maps_count(), 3);
}

#[test]
fn test_m126_08_ioctl_dev_iosurface_create_lock_purgeable_and_release() {
    let sub = IosurfaceMigSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12680, 501, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc, 0x4A00_0000, 4096);

    for cmd in [
        IOSURF_IOC_CREATE,
        IOSURF_IOC_LOCK_UNLOCK,
        IOSURF_IOC_SET_PURGEABLE,
        IOSURF_IOC_RELEASE,
    ] {
        assert_eq!(sub.ioctl_dev_iosurface(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_iosurface(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_CREATE, 0xDEAD_0000, &proc), Err(Errno::Efault));

    let req = IosurfCreateWire::new_req(1920, 1080, 4, IOSURFACE_PIXEL_BGRA8888);
    proc.task.vm.lock().write_user_bytes(va, &req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_CREATE, va, &proc), Ok(0));
    let created = IosurfCreateWire::decode(&read_user_vec(&proc, va, IOSURF_CREATE_WIRE_LEN)).unwrap();
    assert_eq!((created.out_surface_id, created.out_alloc_pages), (1, 2025));

    let lock_va = va + 0x40;
    let wlock = IosurfLockWire::new_req(1, 0, 0);
    proc.task.vm.lock().write_user_bytes(lock_va, &wlock.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_LOCK_UNLOCK, lock_va, &proc), Ok(0));
    assert_eq!(
        IosurfLockWire::decode(&read_user_vec(&proc, lock_va, IOSURF_LOCK_WIRE_LEN)).unwrap().out_seed,
        1
    );

    let wunlock = IosurfLockWire::new_req(1, 1, 0);
    proc.task.vm.lock().write_user_bytes(lock_va, &wunlock.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_LOCK_UNLOCK, lock_va, &proc), Ok(0));
    assert_eq!(
        IosurfLockWire::decode(&read_user_vec(&proc, lock_va, IOSURF_LOCK_WIRE_LEN)).unwrap().out_seed,
        2
    );

    let bad_op = IosurfLockWire::new_req(1, 2, 0);
    proc.task.vm.lock().write_user_bytes(lock_va, &bad_op.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_LOCK_UNLOCK, lock_va, &proc), Err(Errno::Einval));

    let purg_va = va + 0x80;
    for (next_state, expected_prev) in [
        (IOSURFACE_PURGEABLE_VOLATILE, IOSURFACE_PURGEABLE_NONVOLATILE),
        (IOSURFACE_PURGEABLE_EMPTY, IOSURFACE_PURGEABLE_VOLATILE),
        (IOSURFACE_PURGEABLE_NONVOLATILE, IOSURFACE_PURGEABLE_EMPTY),
    ] {
        let pw = IosurfPurgeableWire::new_req(1, next_state);
        proc.task.vm.lock().write_user_bytes(purg_va, &pw.encode()).unwrap();
        assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_SET_PURGEABLE, purg_va, &proc), Ok(0));
        let out_pw =
            IosurfPurgeableWire::decode(&read_user_vec(&proc, purg_va, IOSURF_PURGEABLE_WIRE_LEN))
                .unwrap();
        assert_eq!(out_pw.out_old_state, expected_prev);
    }

    let rel_va = va + 0xC0;
    proc.task.vm.lock().write_user_bytes(rel_va, &1u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_iosurface(IOSURF_IOC_RELEASE, rel_va, &proc), Ok(0));
    assert_eq!(sub.active_surfaces_count(), 0);
}

#[test]
fn test_m126_09_on_process_exit_shared_survival_and_format_summary() {
    let sub = IosurfaceMigSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_surfaces=0 create_ops=0 lookup_ops=0 lock_ops=0 unlock_ops=0 purgeable_ops=0 aperture_maps=0"
    );

    let (pid_exit, pid_keep) = (12690u32, 12691u32);
    let solo = sub
        .create_surface_raw(pid_exit, 128, 128, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap();
    let shared = sub
        .create_surface_raw(pid_exit, 320, 240, 4, IOSURFACE_PIXEL_BGRA8888)
        .unwrap();
    assert_eq!(
        sub.lookup_surface_for_pid_raw(pid_keep, shared.surface_id).unwrap().ref_count,
        2
    );
    assert_eq!(sub.lock_surface_raw(shared.surface_id, 0), Ok(1));
    assert_eq!(sub.unlock_surface_raw(shared.surface_id, 0), Ok(2));
    assert_eq!(
        sub.set_surface_purgeable_raw(shared.surface_id, IOSURFACE_PURGEABLE_VOLATILE),
        Ok(IOSURFACE_PURGEABLE_NONVOLATILE)
    );
    sub.map_aperture_wx_check_raw(IOSURFACE_APERTURE_PROT_READ | IOSURFACE_APERTURE_PROT_WRITE)
        .unwrap();

    sub.on_process_exit(pid_exit);

    assert_eq!(sub.inspect_surface(solo.surface_id), None);
    let survivor = sub.inspect_surface(shared.surface_id).unwrap();
    assert_eq!((survivor.ref_count, survivor.seed), (1, 2));

    let expected =
        "active_surfaces=1 create_ops=2 lookup_ops=1 lock_ops=1 unlock_ops=1 purgeable_ops=1 aperture_maps=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
