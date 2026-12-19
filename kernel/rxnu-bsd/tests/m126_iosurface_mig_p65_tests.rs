//! Stage M126 (`v24.1.0`, Phase XXVI) — External Host Integration Tests for Darwin IOKit
//! `IOUserClient` External Selector Extensions (`MIG 2862..2875`), `IOSurfaceRootUserClient`
//! Shared Surface Lock / Mutation `seed` / 4-State Purgeable Aperture Engine, W^X Aperture
//! Enforcement, `/dev/iosurface` `ioctl` Bridge (`IosurfCreateWire` 24B, `IosurfLockWire` 16B,
//! `IosurfPurgeableWire` 12B), Process-Exit Reference Detachment, and `sysctl [1, 207]` Summary.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).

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
