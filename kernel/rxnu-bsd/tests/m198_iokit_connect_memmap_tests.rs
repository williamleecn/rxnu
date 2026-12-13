#![forbid(unsafe_code)]

//! Stage M198 (`v38.3.0`, Bicentennial Phase XL) — External Host Integration Tests for Darwin 24.2
//! IOKit `IOMemoryMap` / `IOConnectMapMemory64` (`MIG 2872`) Cross-Task Shared Mapping Table,
//! `EBUSY` Active-Retainer Teardown Interlock & `kIOMapReadOnly` W^X Auditor (`/dev/iomemmap`,
//! `IoKitConnectMemMapSubsystem`, `GLOBAL_IOKIT_CONNECT_MEMMAP`, `IoConnectMapMemoryWire` `48B`,
//! `IoMemoryMapQueryWire` `40B`, and `sysctl [1, 279]` `kern.iokit_connect_memmap_summary`).

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_connect_memmap::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m198_01_constants_oids_options_ops_limits_and_ioctls() {
    assert_eq!(DEV_IOMEMMAP_PATH, "/dev/iomemmap");
    assert_eq!(KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID, 279);
    assert_eq!(CTL_KERN_IOKIT_CONNECT_MEMMAP_SUMMARY, 279);
    assert_eq!(SYSCTL_IOKIT_CONNECT_MEMMAP_SUMMARY_NAME, "kern.iokit_connect_memmap_summary");
    assert_eq!(SYSCTL_KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_NAME, "kern.iokit_connect_memmap_summary");
    assert_eq!((MIG_IO_CONNECT_MAP_MEMORY_64_ID, IOMMAP_MAX_BACKINGS), (2872, 32));
    assert_eq!(
        (KIOMAP_READ_ONLY, KIOMAP_INHIBIT_CACHE, KIOMAP_ILLEGAL_WX_EXEC, IOMMAP_VALID_OPTIONS_MASK),
        (1 << 0, 1 << 1, 1 << 2, 0x07)
    );
    assert_eq!(
        (
            IOMMAP_OP_CREATE_BACKING,
            IOMMAP_OP_MAP_INTO_TASK,
            IOMMAP_OP_UNMAP_TASK,
            IOMMAP_OP_DESTROY_BACKING,
        ),
        (1, 2, 3, 4)
    );
    assert_eq!((IOMMAP_IOC_MAP_UNMAP, IOCONNECT_MEMMAP_WIRE_LEN), (0xC030_4D01, 48));
    assert_eq!((IOMMAP_IOC_QUERY_BACKING, IOMEMMAP_QUERY_WIRE_LEN), (0x4028_4D02, 40));
    assert_eq!((IOMMAP_MIN_BYTE_LEN, IOMMAP_MAX_BYTE_LEN, IOMMAP_PAGE_SIZE), (4096, 16_777_216, 4096));
    assert_eq!(synthesize_backing_uaddr(1), 0x0000_0002_4100_0000);
    assert_eq!(synthesize_backing_uaddr(32), 0x0000_0002_6000_0000);
    assert_eq!(
        [0, 1, 2, 3, 4, 5].map(iommap_op_name),
        ["InvalidOp", "CreateBacking", "MapIntoTask", "UnmapTask", "DestroyBacking", "InvalidOp"]
    );
}

#[test]
fn test_m198_02_wire_codecs_exact_48b_and_40b_little_endian_offsets() {
    assert_eq!(
        (IoConnectMapMemoryWire::SIZE, core::mem::size_of::<IoConnectMapMemoryWire>()),
        (48, 48)
    );
    assert_eq!(
        (IoMemoryMapQueryWire::SIZE, core::mem::size_of::<IoMemoryMapQueryWire>()),
        (40, 40)
    );

    let map_w = IoConnectMapMemoryWire {
        op: IOMMAP_OP_MAP_INTO_TASK,
        backing_id_in: 19,
        map_options: KIOMAP_READ_ONLY | KIOMAP_INHIBIT_CACHE,
        target_pid: 4242,
        byte_len: 65_536,
        out_mapped_uaddr: 0x0000_0002_5300_0000,
        out_backing_id: 19,
        out_retainer_count: 3,
        reserved_out: 0x0102_0304_0506_0708,
    };
    let raw48 = map_w.encode();
    assert_eq!(u32::from_le_bytes(raw48[0..4].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw48[4..8].try_into().unwrap()), 19);
    assert_eq!(u32::from_le_bytes(raw48[8..12].try_into().unwrap()), 0x03);
    assert_eq!(u32::from_le_bytes(raw48[12..16].try_into().unwrap()), 4242);
    assert_eq!(u64::from_le_bytes(raw48[16..24].try_into().unwrap()), 65_536);
    assert_eq!(u64::from_le_bytes(raw48[24..32].try_into().unwrap()), 0x0000_0002_5300_0000);
    assert_eq!(u32::from_le_bytes(raw48[32..36].try_into().unwrap()), 19);
    assert_eq!(u32::from_le_bytes(raw48[36..40].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(raw48[40..48].try_into().unwrap()), 0x0102_0304_0506_0708);
    assert_eq!(IoConnectMapMemoryWire::decode(&raw48), Some(map_w));
    assert_eq!(IoConnectMapMemoryWire::decode(&raw48[..47]), None);

    let q_w = IoMemoryMapQueryWire {
        backing_id: 7,
        out_retainer_count: 5,
        out_map_options: KIOMAP_READ_ONLY,
        out_owner_pid: 1337,
        out_byte_len: 1_048_576,
        out_mapped_uaddr: 0x0000_0002_4700_0000,
        out_ebusy_interlocks: 4,
        out_guard_denials: 9,
    };
    let raw40 = q_w.encode();
    assert_eq!(u32::from_le_bytes(raw40[0..4].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(raw40[4..8].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(raw40[8..12].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw40[12..16].try_into().unwrap()), 1337);
    assert_eq!(u64::from_le_bytes(raw40[16..24].try_into().unwrap()), 1_048_576);
    assert_eq!(u64::from_le_bytes(raw40[24..32].try_into().unwrap()), 0x0000_0002_4700_0000);
    assert_eq!(u32::from_le_bytes(raw40[32..36].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(raw40[36..40].try_into().unwrap()), 9);
    assert_eq!(IoMemoryMapQueryWire::decode(&raw40), Some(q_w));
    assert_eq!(IoMemoryMapQueryWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m198_03_create_backing_alignment_bounds_wx_and_inhibit_cache_privilege_guards() {
    let sub = IoKitConnectMemMapSubsystem::new();

    let mut pid0 = IoConnectMapMemoryWire::new_create_backing(0, 4096).encode();
    assert_eq!(sub.ioctl(0, 0, IOMMAP_IOC_MAP_UNMAP, &mut pid0), Err(Errno::Einval));

    for bad_opts in [0x08u32, 0x10, 0xFFFF_FFF8] {
        let mut bad = IoConnectMapMemoryWire::new_create_backing(bad_opts, 4096).encode();
        assert_eq!(sub.ioctl(1001, 0, IOMMAP_IOC_MAP_UNMAP, &mut bad), Err(Errno::Einval));
    }
    for bad_len in [0u64, 2048, 4095, 4097, 8190, 16_777_216 + 4096] {
        let mut bad = IoConnectMapMemoryWire::new_create_backing(0, bad_len).encode();
        assert_eq!(sub.ioctl(1001, 0, IOMMAP_IOC_MAP_UNMAP, &mut bad), Err(Errno::Einval));
    }
    assert_eq!(sub.guard_denials_count(), 0);

    for opts in [KIOMAP_ILLEGAL_WX_EXEC, KIOMAP_READ_ONLY | KIOMAP_ILLEGAL_WX_EXEC] {
        let mut wx = IoConnectMapMemoryWire::new_create_backing(opts, 4096).encode();
        assert_eq!(sub.ioctl(1001, 0, IOMMAP_IOC_MAP_UNMAP, &mut wx), Err(Errno::Eperm));
    }
    assert_eq!(sub.guard_denials_count(), 2);

    let mut unpriv_nc =
        IoConnectMapMemoryWire::new_create_backing(KIOMAP_INHIBIT_CACHE, 8192).encode();
    assert_eq!(sub.ioctl(1002, 501, IOMMAP_IOC_MAP_UNMAP, &mut unpriv_nc), Err(Errno::Eperm));
    assert_eq!(sub.guard_denials_count(), 3);

    let mut root_nc = IoConnectMapMemoryWire::new_create_backing(
        KIOMAP_READ_ONLY | KIOMAP_INHIBIT_CACHE,
        16_777_216,
    )
    .encode();
    assert_eq!(sub.ioctl(1001, 0, IOMMAP_IOC_MAP_UNMAP, &mut root_nc), Ok(48));
    let created = IoConnectMapMemoryWire::decode(&root_nc).unwrap();
    assert_eq!(
        (created.out_backing_id, created.out_mapped_uaddr, created.out_retainer_count),
        (1, 0x0000_0002_4100_0000, 0)
    );
}

#[test]
fn test_m198_04_cross_task_map_and_unmap_retainer_accounting_and_underflow() {
    let sub = IoKitConnectMemMapSubsystem::new();

    let mut cw = IoConnectMapMemoryWire::new_create_backing(0, 65_536).encode();
    sub.ioctl(2000, 501, IOMMAP_IOC_MAP_UNMAP, &mut cw).unwrap();
    let created = IoConnectMapMemoryWire::decode(&cw).unwrap();
    let bid = created.out_backing_id;
    assert_eq!((bid, created.out_mapped_uaddr), (1, 0x0000_0002_4100_0000));

    let mut unmap_zero = IoConnectMapMemoryWire::new_unmap_task(bid, 2001).encode();
    assert_eq!(sub.ioctl(2000, 501, IOMMAP_IOC_MAP_UNMAP, &mut unmap_zero), Err(Errno::Einval));

    for (idx, tpid) in [2001u32, 2002, 2003].into_iter().enumerate() {
        let mut mw = IoConnectMapMemoryWire::new_map_into_task(bid, 0, tpid).encode();
        assert_eq!(sub.ioctl(2000, 501, IOMMAP_IOC_MAP_UNMAP, &mut mw), Ok(48));
        let mapped = IoConnectMapMemoryWire::decode(&mw).unwrap();
        assert_eq!(
            (mapped.out_backing_id, mapped.out_mapped_uaddr, mapped.out_retainer_count),
            (bid, 0x0000_0002_4100_0000, (idx as u32) + 1)
        );
    }
    assert_eq!((sub.mappings_established_count(), sub.active_retainers_total()), (3, 3));

    for (rem, tpid) in [(2u32, 2002u32), (1, 2001), (0, 2003)] {
        let mut uw = IoConnectMapMemoryWire::new_unmap_task(bid, tpid).encode();
        assert_eq!(sub.ioctl(2000, 501, IOMMAP_IOC_MAP_UNMAP, &mut uw), Ok(48));
        assert_eq!(IoConnectMapMemoryWire::decode(&uw).unwrap().out_retainer_count, rem);
    }
    assert_eq!((sub.unmaps_completed_count(), sub.active_retainers_total()), (3, 0));

    for missing in [0u32, 404] {
        let mut m = IoConnectMapMemoryWire::new_map_into_task(missing, 0, 2001).encode();
        assert_eq!(sub.ioctl(2000, 501, IOMMAP_IOC_MAP_UNMAP, &mut m), Err(Errno::Enoent));
        let mut u = IoConnectMapMemoryWire::new_unmap_task(missing, 2001).encode();
        assert_eq!(sub.ioctl(2000, 501, IOMMAP_IOC_MAP_UNMAP, &mut u), Err(Errno::Enoent));
    }
}

#[test]
fn test_m198_05_wx_and_kiomap_read_only_writable_elevation_auditor_on_map() {
    let sub = IoKitConnectMemMapSubsystem::new();

    let mut ro_create = IoConnectMapMemoryWire::new_create_backing(KIOMAP_READ_ONLY, 16_384).encode();
    sub.ioctl(3001, 501, IOMMAP_IOC_MAP_UNMAP, &mut ro_create).unwrap();
    let ro_bid = IoConnectMapMemoryWire::decode(&ro_create).unwrap().out_backing_id;

    let mut rw_create = IoConnectMapMemoryWire::new_create_backing(0, 16_384).encode();
    sub.ioctl(3001, 501, IOMMAP_IOC_MAP_UNMAP, &mut rw_create).unwrap();
    let rw_bid = IoConnectMapMemoryWire::decode(&rw_create).unwrap().out_backing_id;

    let mut bad_opt = IoConnectMapMemoryWire::new_map_into_task(ro_bid, 0x08, 3002).encode();
    assert_eq!(sub.ioctl(3001, 0, IOMMAP_IOC_MAP_UNMAP, &mut bad_opt), Err(Errno::Einval));
    assert_eq!(sub.guard_denials_count(), 0);

    for writable_opts in [0u32, KIOMAP_INHIBIT_CACHE] {
        let mut elevate =
            IoConnectMapMemoryWire::new_map_into_task(ro_bid, writable_opts, 3002).encode();
        assert_eq!(sub.ioctl(3001, 0, IOMMAP_IOC_MAP_UNMAP, &mut elevate), Err(Errno::Eperm));
    }
    assert_eq!(sub.guard_denials_count(), 2);

    for (bid, wx_opts) in [
        (rw_bid, KIOMAP_ILLEGAL_WX_EXEC),
        (ro_bid, KIOMAP_READ_ONLY | KIOMAP_ILLEGAL_WX_EXEC),
    ] {
        let mut wx_map = IoConnectMapMemoryWire::new_map_into_task(bid, wx_opts, 3002).encode();
        assert_eq!(sub.ioctl(3001, 0, IOMMAP_IOC_MAP_UNMAP, &mut wx_map), Err(Errno::Eperm));
    }
    assert_eq!((sub.guard_denials_count(), sub.mappings_established_count()), (4, 0));

    let mut ok_ro =
        IoConnectMapMemoryWire::new_map_into_task(ro_bid, KIOMAP_READ_ONLY, 3002).encode();
    assert_eq!(sub.ioctl(3001, 501, IOMMAP_IOC_MAP_UNMAP, &mut ok_ro), Ok(48));

    let mut ok_rw_as_ro =
        IoConnectMapMemoryWire::new_map_into_task(rw_bid, KIOMAP_READ_ONLY, 3002).encode();
    assert_eq!(sub.ioctl(3001, 501, IOMMAP_IOC_MAP_UNMAP, &mut ok_rw_as_ro), Ok(48));
    assert_eq!(sub.mappings_established_count(), 2);
}

#[test]
fn test_m198_06_ebusy_active_retainer_teardown_interlock_and_ownership_checks() {
    let sub = IoKitConnectMemMapSubsystem::new();

    let mut cw = IoConnectMapMemoryWire::new_create_backing(0, 8192).encode();
    sub.ioctl(4001, 501, IOMMAP_IOC_MAP_UNMAP, &mut cw).unwrap();
    let bid = IoConnectMapMemoryWire::decode(&cw).unwrap().out_backing_id;

    for missing in [0u32, 999] {
        let mut dm = IoConnectMapMemoryWire::new_destroy_backing(missing).encode();
        assert_eq!(sub.ioctl(4001, 501, IOMMAP_IOC_MAP_UNMAP, &mut dm), Err(Errno::Enoent));
    }

    for tpid in [4010u32, 4011] {
        let mut mw = IoConnectMapMemoryWire::new_map_into_task(bid, 0, tpid).encode();
        sub.ioctl(4001, 501, IOMMAP_IOC_MAP_UNMAP, &mut mw).unwrap();
    }

    let mut wrong_owner = IoConnectMapMemoryWire::new_destroy_backing(bid).encode();
    assert_eq!(sub.ioctl(4999, 501, IOMMAP_IOC_MAP_UNMAP, &mut wrong_owner), Err(Errno::Eperm));
    assert_eq!((sub.guard_denials_count(), sub.ebusy_teardown_interlocks_count()), (1, 0));

    let mut owner_busy = IoConnectMapMemoryWire::new_destroy_backing(bid).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMMAP_IOC_MAP_UNMAP, &mut owner_busy), Err(Errno::Ebusy));
    let mut root_busy = IoConnectMapMemoryWire::new_destroy_backing(bid).encode();
    assert_eq!(sub.ioctl(1, 0, IOMMAP_IOC_MAP_UNMAP, &mut root_busy), Err(Errno::Ebusy));
    assert_eq!((sub.ebusy_teardown_interlocks_count(), sub.active_backings_count()), (2, 1));

    for tpid in [4010u32, 4011] {
        let mut uw = IoConnectMapMemoryWire::new_unmap_task(bid, tpid).encode();
        sub.ioctl(4001, 501, IOMMAP_IOC_MAP_UNMAP, &mut uw).unwrap();
    }
    let mut clean_destroy = IoConnectMapMemoryWire::new_destroy_backing(bid).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMMAP_IOC_MAP_UNMAP, &mut clean_destroy), Ok(48));
    assert_eq!(sub.active_backings_count(), 0);
}

#[test]
fn test_m198_07_query_backing_wire_telemetry_and_enoent_guards() {
    let sub = IoKitConnectMemMapSubsystem::new();

    let mut cw = IoConnectMapMemoryWire::new_create_backing(KIOMAP_READ_ONLY, 32_768).encode();
    sub.ioctl(5100, 501, IOMMAP_IOC_MAP_UNMAP, &mut cw).unwrap();
    let bid = IoConnectMapMemoryWire::decode(&cw).unwrap().out_backing_id;

    let mut bad_map = IoConnectMapMemoryWire::new_map_into_task(bid, 0, 5101).encode();
    assert_eq!(sub.ioctl(5100, 501, IOMMAP_IOC_MAP_UNMAP, &mut bad_map), Err(Errno::Eperm));

    let mut good_map =
        IoConnectMapMemoryWire::new_map_into_task(bid, KIOMAP_READ_ONLY, 5101).encode();
    sub.ioctl(5100, 501, IOMMAP_IOC_MAP_UNMAP, &mut good_map).unwrap();

    let mut busy_destroy = IoConnectMapMemoryWire::new_destroy_backing(bid).encode();
    assert_eq!(sub.ioctl(5100, 501, IOMMAP_IOC_MAP_UNMAP, &mut busy_destroy), Err(Errno::Ebusy));

    let mut qw = IoMemoryMapQueryWire::new_query(bid).encode();
    assert_eq!(sub.ioctl(5999, 501, IOMMAP_IOC_QUERY_BACKING, &mut qw), Ok(40));
    let q = IoMemoryMapQueryWire::decode(&qw).unwrap();
    assert_eq!(
        (
            q.backing_id,
            q.out_retainer_count,
            q.out_map_options,
            q.out_owner_pid,
            q.out_byte_len,
            q.out_mapped_uaddr,
            q.out_ebusy_interlocks,
            q.out_guard_denials,
        ),
        (1, 1, KIOMAP_READ_ONLY, 5100, 32_768, 0x0000_0002_4100_0000, 1, 1)
    );

    for missing in [0u32, 88] {
        let mut miss = IoMemoryMapQueryWire::new_query(missing).encode();
        assert_eq!(sub.ioctl(5100, 501, IOMMAP_IOC_QUERY_BACKING, &mut miss), Err(Errno::Enoent));
    }
}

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
    let owners: Vec<u32> = sub.snapshot_all_backings().into_iter().map(|b| b.owner_pid).collect();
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
        let mut w = IoConnectMapMemoryWire { op: bad_op, ..IoConnectMapMemoryWire::zeroed() }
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
        &root_proc.task.vm.lock().read_user_bytes(root_va, IOCONNECT_MEMMAP_WIRE_LEN).unwrap(),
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
        &app_proc.task.vm.lock().read_user_bytes(app_va + 0x180, IOMEMMAP_QUERY_WIRE_LEN).unwrap(),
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
    GLOBAL_IOKIT_CONNECT_MEMMAP.ioctl(9800, 501, IOMMAP_IOC_MAP_UNMAP, &mut cw).unwrap();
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
