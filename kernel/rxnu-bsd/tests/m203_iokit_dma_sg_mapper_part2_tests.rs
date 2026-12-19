#![forbid(unsafe_code)]

//! Stage M203 (`v39.3.0`, Phase XLI) — External Host Integration Tests (Part 2: `08..12`) for
//! `IODMACommand` 64-Spec `Enomem` Capacity & Ownership Release, `on_process_exit`, Malformed
//! `ioctl` Guards, `/dev/iodmasg` User-VA `ioctl`, `sysctl [1, 284]`, and 4-Thread Concurrency.

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_dma_sg_mapper::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m203_08_complete_release_ownership_perm_denials_and_64_spec_enomem_capacity() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    for i in 1..=(IODMA_MAX_SPECS as u32) {
        let mut cw = IoDmaCommandSpecWire::new_create_spec(i, 64, 16, 0, 4096, 16_384, i as u64)
            .encode();
        assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw), Ok(48));
        assert_eq!(IoDmaCommandSpecWire::decode(&cw).unwrap().out_active_specs, i);
    }
    assert_eq!(sub.active_specs_count(), 64);

    let mut extra = IoDmaCommandSpecWire::new_create_spec(65, 64, 16, 0, 4096, 16_384, 65).encode();
    assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut extra), Err(Errno::Enomem));

    let mut hijack = IoDmaCommandSpecWire::new_create_spec(1, 64, 16, 0, 4096, 32_768, 99).encode();
    assert_eq!(sub.ioctl(5999, 501, IODMASG_IOC_PREPARE_SPEC, &mut hijack), Err(Errno::Eperm));
    assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut hijack), Ok(48));

    let mut rel_unpriv = IoDmaCommandSpecWire::new_complete_release(2).encode();
    assert_eq!(sub.ioctl(5999, 501, IODMASG_IOC_PREPARE_SPEC, &mut rel_unpriv), Err(Errno::Eperm));
    assert_eq!(sub.perm_denials_count(), 2);

    assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut rel_unpriv), Ok(48));
    let mut rel_root = IoDmaCommandSpecWire::new_complete_release(3).encode();
    assert_eq!(sub.ioctl(1, 0, IODMASG_IOC_PREPARE_SPEC, &mut rel_root), Ok(48));
    assert_eq!(sub.active_specs_count(), 62);

    assert_eq!(sub.ioctl(5002, 501, IODMASG_IOC_PREPARE_SPEC, &mut extra), Ok(48));
    assert_eq!(sub.active_specs_count(), 63);
}

#[test]
fn test_m203_09_on_process_exit_reaps_only_exiting_pid_specs() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    for (cid, pid) in [(101u32, 6001u32), (102, 6002), (103, 6002), (104, 6003)] {
        let mut cw = IoDmaCommandSpecWire::new_create_spec(cid, 64, 8, 0, 4096, 4096, 0).encode();
        sub.ioctl(pid, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw).unwrap();
    }
    assert_eq!(sub.active_specs_count(), 4);

    sub.on_process_exit(0);
    assert_eq!(sub.active_specs_count(), 4);

    sub.on_process_exit(6002);
    assert_eq!(sub.active_specs_count(), 2);
    let remaining: Vec<u32> = sub
        .snapshot_all_specs()
        .into_iter()
        .map(|s| s.cmd_id)
        .collect();
    assert_eq!(remaining, vec![101, 104]);
}

#[test]
fn test_m203_10_malformed_ioctls_short_buffers_unknown_cmds_and_missing_cmd_ids() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    assert_eq!(sub.ioctl(700, 0, 0xDEAD_BEEF, &mut [0u8; 64]), Err(Errno::Enotty));
    assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_PREPARE_SPEC, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_GEN_SEGMENTS, &mut [0u8; 39]), Err(Errno::Einval));

    for bad_op in [0u32, 3, 99] {
        let mut w = IoDmaCommandSpecWire {
            op: bad_op,
            ..IoDmaCommandSpecWire::zeroed()
        }
        .encode();
        assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_PREPARE_SPEC, &mut w), Err(Errno::Einval));
    }

    for missing_id in [0u32, 404] {
        let mut rel = IoDmaCommandSpecWire::new_complete_release(missing_id).encode();
        assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_PREPARE_SPEC, &mut rel), Err(Errno::Enoent));
        let mut gen = IoDmaSegmentGenWire::new_single_run(missing_id, 0x1000, 4096).encode();
        assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_GEN_SEGMENTS, &mut gen), Err(Errno::Enoent));
    }

    let mut cw = IoDmaCommandSpecWire::new_create_spec(7, 64, 8, 0, 4096, 4096, 0).encode();
    sub.ioctl(700, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw).unwrap();
    let mut len0 = IoDmaSegmentGenWire::new_single_run(7, 0x1000, 0).encode();
    assert_eq!(sub.ioctl(700, 501, IODMASG_IOC_GEN_SEGMENTS, &mut len0), Err(Errno::Einval));
}

#[test]
fn test_m203_11_dev_iodmasg_user_va_ioctl_read_at_poll_readiness_and_exact_summary() {
    let sub = IoKitDmaSgMapperSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(20301, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(20302, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_PREPARE_SPEC, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_iodmasg(0xCAFE_0000, root_va, &root_proc), Err(Errno::Enotty));

    let raw_spec = IoDmaCommandSpecWire::new_create_spec(
        203,
        IODMA_ADDR_BITS_64,
        16,
        IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT | IODMA_FLAG_RAW_PHYS_BYPASS,
        4096,
        65_536,
        0xCAFE_0203,
    );
    app_proc.task.vm.lock().write_user_bytes(app_va, &raw_spec.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_PREPARE_SPEC, app_va, &app_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(root_va, &raw_spec.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_PREPARE_SPEC, root_va, &root_proc), Ok(0));

    let gen_ok =
        IoDmaSegmentGenWire::new_two_runs(203, 0xFFFF_C000, 0x4000, 0x1_0000_0000, 0x4000);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x80, &gen_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_GEN_SEGMENTS, app_va + 0x80, &app_proc), Ok(0));
    let gen_resp = IoDmaSegmentGenWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x80, IODMASG_GEN_SEGMENTS_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (gen_resp.out_emitted_segments, gen_resp.out_coalesced_merges, gen_resp.out_first_seg_len),
        (2, 1, 0x4000)
    );

    let gen_bad = IoDmaSegmentGenWire::new_single_run(203, 0x5200_0040, 0x1000);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x100, &gen_bad.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iodmasg(IODMASG_IOC_GEN_SEGMENTS, app_va + 0x100, &app_proc),
        Err(Errno::Einval)
    );

    let expected_summary =
        "active_specs=1 sg_lists_generated=1 coalesced_merges=1 boundary_splits=1 alignment_mask_rejects=1 perm_denials=1";
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_IODMASG_PATH));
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
fn test_m203_12_global_static_and_multithreaded_sg_generation_concurrency() {
    GLOBAL_IOKIT_DMA_SG_MAPPER.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_DMA_SG_MAPPER.format_summary(),
        "active_specs=0 sg_lists_generated=0 coalesced_merges=0 boundary_splits=0 alignment_mask_rejects=0 perm_denials=0"
    );

    let mut cw = IoDmaCommandSpecWire::new_create_spec(9, 64, 16, 0, 4096, 4096, 0).encode();
    GLOBAL_IOKIT_DMA_SG_MAPPER
        .ioctl(9300, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw)
        .unwrap();
    assert_eq!(GLOBAL_IOKIT_DMA_SG_MAPPER.spec_snapshot(0), None);
    assert_eq!(GLOBAL_IOKIT_DMA_SG_MAPPER.spec_snapshot(9).unwrap().owner_pid, 9300);
    GLOBAL_IOKIT_DMA_SG_MAPPER.reset_for_test();

    let shared = Arc::new(IoKitDmaSgMapperSubsystem::new());
    let mut base_spec = IoDmaCommandSpecWire::new_create_spec(
        300,
        IODMA_ADDR_BITS_64,
        16,
        IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT,
        4096,
        65_536,
        0,
    )
    .encode();
    shared.ioctl(9400, 0, IODMASG_IOC_PREPARE_SPEC, &mut base_spec).unwrap();

    let mut handles = Vec::new();
    for _ in 0..4u32 {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..40u32 {
                let mut req = IoDmaSegmentGenWire::new_two_runs(
                    300,
                    0xFFFF_C000,
                    0x4000,
                    0x1_0000_0000,
                    0x4000,
                )
                .encode();
                s.ioctl(9400, 501, IODMASG_IOC_GEN_SEGMENTS, &mut req).unwrap();
                let out = IoDmaSegmentGenWire::decode(&req).unwrap();
                assert_eq!((out.out_emitted_segments, out.out_coalesced_merges), (2, 1));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let snap = shared.state_snapshot();
    assert_eq!(
        (
            snap.active_specs,
            snap.sg_lists_generated,
            snap.coalesced_merges,
            snap.boundary_splits,
        ),
        (1, 160, 160, 160)
    );
}
