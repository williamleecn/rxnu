#![forbid(unsafe_code)]

//! Stage M188 (`v36.3.0`, Phase XXXVIII) — Extended Integration Tests for Darwin 24.2 IOKit
//! `IoKitIoMemPoolSubsystem` Capacity & Slot Reuse, `on_process_exit` Teardown, Malformed
//! Ioctl Guards, `/dev/iomempool` User-VA `ioctl`, and `GLOBAL_IOKIT_IOMEM_POOL` Lifecycle.

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_iomem_pool::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m188_07_max_64_descs_enomem_cap_and_slot_reuse() {
    let sub = IoKitIoMemPoolSubsystem::new();

    let mut first_id = 0u32;
    for i in 0..IOMPOOL_MAX_DESCS {
        let mut w = IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 4096).encode();
        assert_eq!(sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut w), Ok(48));
        let out = IoBufferPoolAllocSliceWire::decode(&w).unwrap();
        if i == 0 {
            first_id = out.out_desc_id;
        }
        assert_eq!(out.out_active_descs, (i as u32) + 1);
    }
    assert_eq!(sub.active_descs_count(), 64);

    // 65th root allocation AND 65th subslice allocation both fail with Errno::Enomem.
    let mut extra_root =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 4096).encode();
    assert_eq!(
        sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut extra_root),
        Err(Errno::Enomem)
    );
    let mut extra_sub =
        IoBufferPoolAllocSliceWire::new_create_subslice(first_id, IOMEM_DIR_IN_RO, 0, 2048)
            .encode();
    assert_eq!(
        sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut extra_sub),
        Err(Errno::Enomem)
    );

    // Release one descriptor -> slot immediately reusable for a subslice!
    let mut rel = IoBufferPoolAllocSliceWire::new_release_desc(2).encode();
    assert_eq!(sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel), Ok(48));
    assert_eq!(sub.active_descs_count(), 63);
    assert_eq!(sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut extra_sub), Ok(48));
    assert_eq!(sub.active_descs_count(), 64);
}

#[test]
fn test_m188_08_on_process_exit_unpins_and_releases_subslices_then_roots_including_cross_pid() {
    let sub = IoKitIoMemPoolSubsystem::new();

    // PID 6001 owns shared root R1; PID 6002 creates pinned subslice S_shared on R1 AND owns its own pinned root R2 + subslice S2.
    let mut r1_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 65_536).encode();
    sub.ioctl(6001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut r1_w).unwrap();
    let r1 = IoBufferPoolAllocSliceWire::decode(&r1_w).unwrap().out_desc_id;

    let mut s_shared_w =
        IoBufferPoolAllocSliceWire::new_create_subslice(r1, IOMEM_DIR_IN_RO, 4096, 8192).encode();
    sub.ioctl(6002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut s_shared_w).unwrap();
    let s_shared = IoBufferPoolAllocSliceWire::decode(&s_shared_w).unwrap().out_desc_id;

    let mut r2_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 16_384).encode();
    sub.ioctl(6002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut r2_w).unwrap();
    let r2 = IoBufferPoolAllocSliceWire::decode(&r2_w).unwrap().out_desc_id;

    let mut s2_w =
        IoBufferPoolAllocSliceWire::new_create_subslice(r2, IOMEM_DIR_OUT_WO, 0, 4096).encode();
    sub.ioctl(6002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut s2_w).unwrap();
    let s2 = IoBufferPoolAllocSliceWire::decode(&s2_w).unwrap().out_desc_id;

    for id in [s_shared, r2, s2] {
        let mut pin = IoDmaCommandSegmentWire::new_prepare_pin(id, 0x0FFF, 4096).encode();
        sub.ioctl(6002, 501, IOMPOOL_IOC_DMA_PREPARE, &mut pin).unwrap();
    }
    assert_eq!((sub.active_descs_count(), sub.pinned_descs_count()), (4, 3));
    assert_eq!(sub.desc_snapshot(r1).unwrap().child_count, 1);

    // Exiting pid 0 is a no-op; exiting crashed PID 6002 unpins & reaps s_shared, s2, r2 AND decrements r1.child_count -> 0!
    sub.on_process_exit(0);
    assert_eq!(sub.active_descs_count(), 4);
    sub.on_process_exit(6002);
    assert_eq!((sub.active_descs_count(), sub.pinned_descs_count()), (1, 0));
    assert_eq!(sub.desc_snapshot(r1).unwrap().child_count, 0);

    // Now PID 6001 can cleanly release R1 without Ebusy!
    let mut rel_r1 = IoBufferPoolAllocSliceWire::new_release_desc(r1).encode();
    assert_eq!(sub.ioctl(6001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_r1), Ok(48));
    assert_eq!(sub.active_descs_count(), 0);
}

#[test]
fn test_m188_09_malformed_ioctls_unknown_cmds_and_opcodes() {
    let sub = IoKitIoMemPoolSubsystem::new();

    assert_eq!(sub.ioctl(700, 0, 0xDEAD_BEEF, &mut [0u8; 64]), Err(Errno::Enotty));
    assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_DMA_PREPARE, &mut [0u8; 39]), Err(Errno::Einval));

    for bad_op in [0u32, 4, 99] {
        let mut w = IoBufferPoolAllocSliceWire {
            op: bad_op,
            ..IoBufferPoolAllocSliceWire::zeroed()
        }
        .encode();
        assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut w), Err(Errno::Einval));
    }

    for bad_dma_op in [0u32, 3, 77] {
        let mut w = IoDmaCommandSegmentWire {
            op: bad_dma_op,
            ..IoDmaCommandSegmentWire::zeroed()
        }
        .encode();
        assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_DMA_PREPARE, &mut w), Err(Errno::Einval));
    }

    let mut unpin_zero = IoDmaCommandSegmentWire::new_complete_unpin(0).encode();
    assert_eq!(
        sub.ioctl(700, 0, IOMPOOL_IOC_DMA_PREPARE, &mut unpin_zero),
        Err(Errno::Enoent)
    );
}

#[test]
fn test_m188_10_dev_iomempool_user_va_ioctl_read_at_poll_readiness_and_exact_sysctl_summary() {
    let sub = IoKitIoMemPoolSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(18801, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(18802, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, 0, &root_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_iomempool(0xCAFE_0000, root_va, &root_proc),
        Err(Errno::Enotty)
    );

    // App tries unprivileged 2 MiB CONTIGUOUS_WIRED -> Eperm (guard_denials = 1).
    let deny_w = IoBufferPoolAllocSliceWire::new_alloc_buffer(
        IOMEM_DIR_IN_RO | IOMEM_OPT_CONTIGUOUS_WIRED,
        2 * 1024 * 1024,
    );
    app_proc.task.vm.lock().write_user_bytes(app_va, &deny_w.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, app_va, &app_proc),
        Err(Errno::Eperm)
    );

    // Root allocates 2 MiB CONTIGUOUS_WIRED RO buffer (active_descs = 1).
    root_proc.task.vm.lock().write_user_bytes(root_va, &deny_w.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, root_va, &root_proc),
        Ok(0)
    );
    let root_resp = IoBufferPoolAllocSliceWire::decode(
        &root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(root_va, IOBUFFER_ALLOC_SLICE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((root_resp.out_desc_id, root_resp.out_iova_base), (1, 0x5800_0000));

    // App creates a 64 KiB RO zero-copy subslice at offset 0x1_0000 and pins it via user VA.
    let sub_req = IoBufferPoolAllocSliceWire::new_create_subslice(
        root_resp.out_desc_id,
        IOMEM_DIR_IN_RO,
        0x1_0000,
        65_536,
    );
    app_proc
        .task
        .vm
        .lock()
        .write_user_bytes(app_va + 0x80, &sub_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, app_va + 0x80, &app_proc),
        Ok(0)
    );
    let sub_resp = IoBufferPoolAllocSliceWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x80, IOBUFFER_ALLOC_SLICE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sub_resp.out_iova_base, 0x5801_0000);

    let dma_req = IoDmaCommandSegmentWire::new_prepare_pin(sub_resp.out_desc_id, 0xFFFF, 16_384);
    app_proc
        .task
        .vm
        .lock()
        .write_user_bytes(app_va + 0x100, &dma_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_DMA_PREPARE, app_va + 0x100, &app_proc),
        Ok(0)
    );
    let dma_resp = IoDmaCommandSegmentWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x100, IODMA_COMMAND_SEG_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (dma_resp.out_seg0_iova, dma_resp.out_seg0_len, dma_resp.out_segment_count),
        (0x5801_0000, 16_384, 4)
    );

    let expected_summary =
        "active_descs=2 subslices_created=1 dma_prepares=1 pinned_descs=1 guard_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_IOMEMPOOL_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 24];
    let n_slice = sub.read_at(6, &mut slice_buf).unwrap();
    assert_eq!(
        &slice_buf[..n_slice],
        &sub.format_status().as_bytes()[6..6 + n_slice]
    );
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 8, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m188_11_global_iokit_iomem_pool_static_lifecycle_snapshots_and_reset() {
    GLOBAL_IOKIT_IOMEM_POOL.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_IOMEM_POOL.format_sysctl_summary(),
        "active_descs=0 subslices_created=0 dma_prepares=0 pinned_descs=0 guard_denials=0"
    );

    let mut alloc_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 16_384).encode();
    GLOBAL_IOKIT_IOMEM_POOL
        .ioctl(9100, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut alloc_w)
        .unwrap();
    let root_id = IoBufferPoolAllocSliceWire::decode(&alloc_w).unwrap().out_desc_id;

    let snap = GLOBAL_IOKIT_IOMEM_POOL.desc_snapshot(root_id).unwrap();
    assert_eq!(
        (snap.owner_pid, snap.length_bytes, snap.iova_base, snap.pinned),
        (9100, 16_384, 0x5800_0000, false)
    );
    assert_eq!(GLOBAL_IOKIT_IOMEM_POOL.snapshot_all_descs().len(), 1);
    assert_eq!(GLOBAL_IOKIT_IOMEM_POOL.desc_snapshot(0), None);

    GLOBAL_IOKIT_IOMEM_POOL.reset_for_test();
    let idle = GLOBAL_IOKIT_IOMEM_POOL.state_snapshot();
    assert_eq!(
        (idle.active_descs, idle.pinned_descs, idle.total_root_bytes),
        (0, 0, 0)
    );
    assert_eq!(
        GLOBAL_IOKIT_IOMEM_POOL.format_summary(),
        "active_descs=0 subslices_created=0 dma_prepares=0 pinned_descs=0 guard_denials=0"
    );
}
