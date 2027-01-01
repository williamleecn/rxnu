//! Wave 12 Track 4 — External Host Integration Tests for
//! `KauthAclExtSubsystem`, `VfsSnapshotSubsystem`, `VfsQuotaSubsystem`, &
//! `FhMacMountSubsystem` 16-Shard 64B-Aligned & Zero-Active Lock-Free Fast-Paths.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

static TEST_GATE: Mutex<()> = Mutex::new(());

use rxnu_bsd::errno::Errno;
use rxnu_bsd::fh_mac_mount::{
    fh_mac_handle_shard_index, fh_mac_mount_label_shard_align, fh_mac_mount_label_shard_index,
    fh_mac_shard_align, FhMacMountSubsystem, DEFAULT_DATA_MOUNT_MAC_LABEL,
    DEFAULT_ROOT_MOUNT_MAC_LABEL, FH_MAC_SHARDS,
};
use rxnu_bsd::kauth_acl_ext::{
    kauth_acl_ext_shard_align, kauth_acl_ext_shard_index, kauth_acl_ext_umask_shard_align,
    kauth_acl_ext_umask_shard_index, KauthAce, KauthAclExtSubsystem, KauthFileSec,
    KAUTH_ACE_PERMIT, KAUTH_ACL_EXT_SHARDS, KAUTH_DEFAULT_UMASK, KAUTH_VNODE_READ_DATA,
    KAUTH_WKG_EVERYBODY_GUID,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs_quota::{DqBlk64Wire, VfsQuotaSubsystem, GRPQUOTA, USRQUOTA};
use rxnu_bsd::vfs_snapshot::VfsSnapshotSubsystem;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(s.rw_read_fast)
        .saturating_add(s.rw_read_contended)
        .saturating_add(s.rw_write_fast)
        .saturating_add(s.rw_write_contended)
        .saturating_add(s.seqlock_reads)
}

fn assert_zero_lock_acqs(label: &str, f: impl FnOnce()) {
    let _g = TEST_GATE.lock().unwrap();
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_all_acqs(&after).saturating_sub(total_all_acqs(&before)),
        0,
        "{label}: expected 0 lock acquisitions on empty/disabled fast-path"
    );
}

#[test]
fn test_wave12_t4_shard_alignment_and_distribution() {
    assert_eq!(KAUTH_ACL_EXT_SHARDS, 16);
    assert_eq!(FH_MAC_SHARDS, 16);
    assert!(kauth_acl_ext_shard_align() >= 64);
    assert!(kauth_acl_ext_umask_shard_align() >= 64);
    assert!(fh_mac_shard_align() >= 64);
    assert!(fh_mac_mount_label_shard_align() >= 64);

    let mut acl_hits = [false; 16];
    let mut umask_hits = [false; 16];
    let mut fh_hits = [false; 16];
    let mut lbl_hits = [false; 16];
    for i in 0..256u32 {
        let p = format!("/tmp/wave12_t4/item_{i}");
        acl_hits[kauth_acl_ext_shard_index(&p)] = true;
        umask_hits[kauth_acl_ext_umask_shard_index(i)] = true;
        fh_hits[fh_mac_handle_shard_index(i as u64)] = true;
        lbl_hits[fh_mac_mount_label_shard_index(&p)] = true;
    }
    assert!(acl_hits.iter().all(|&x| x));
    assert!(umask_hits.iter().all(|&x| x));
    assert!(fh_hits.iter().all(|&x| x));
    assert!(lbl_hits.iter().all(|&x| x));
}

#[test]
fn test_wave12_t4_kauth_acl_ext_zero_lock_empty_fastpath() {
    let acl = KauthAclExtSubsystem::new();
    assert_zero_lock_acqs("kauth.process_umask", || {
        assert_eq!(acl.process_umask(123), KAUTH_DEFAULT_UMASK);
    });
    assert_zero_lock_acqs("kauth.process_default_filesec", || {
        assert!(acl.process_default_filesec(123).is_none());
    });
    assert_zero_lock_acqs("kauth.get_path_security", || {
        assert!(acl.get_path_security("/tmp/none").is_none());
    });
    assert_zero_lock_acqs("kauth.get_path_filesec_bytes", || {
        assert!(acl.get_path_filesec_bytes("/tmp/none").is_none());
    });
    assert_zero_lock_acqs("kauth.remove_path_acl", || {
        assert!(!acl.remove_path_acl("/tmp/none"));
    });
    assert_zero_lock_acqs("kauth.relocate_path_prefix", || {
        acl.relocate_path_prefix("/tmp/old", "/tmp/new");
    });
    assert_zero_lock_acqs("kauth.evaluate_access", || {
        assert!(acl
            .evaluate_access("/tmp/none", 501, 20, KAUTH_VNODE_READ_DATA, Some((501, 20, 0o644)))
            .is_ok());
    });
    assert_zero_lock_acqs("kauth.inherit_parent_acl_for_child", || {
        assert!(acl.inherit_parent_acl_for_child("/tmp", false).is_none());
    });

    // Insert non-ACL entry; acl_nodes stays 0 so ACL-only lookups still take 0 locks.
    acl.set_path_security("/tmp/plain", 501, 20, 0o644, None);
    assert_eq!(acl.active_entries_count(), 1);
    assert_eq!(acl.acl_nodes_count(), 0);
    assert_zero_lock_acqs("kauth.get_path_filesec_bytes(no_acls)", || {
        assert!(acl.get_path_filesec_bytes("/tmp/plain").is_none());
    });

    // Attach ACL, verify counter updates, relocate, and remove.
    let ace = KauthAce::new(KAUTH_WKG_EVERYBODY_GUID, KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA);
    let fsec = KauthFileSec::from_uid_gid(501, 20, 0, vec![ace]);
    acl.set_path_security("/tmp/dir/a", 501, 20, 0o600, Some(fsec));
    assert_eq!(acl.active_entries_count(), 2);
    assert_eq!(acl.acl_nodes_count(), 1);
    acl.relocate_path_prefix("/tmp/dir", "/tmp/dir2");
    assert_eq!(acl.active_entries_count(), 2);
    assert_eq!(acl.acl_nodes_count(), 1);
    assert!(acl.get_path_filesec_bytes("/tmp/dir2/a").is_some());
    assert!(acl.remove_path_acl("/tmp/dir2/a"));
    assert_eq!(acl.acl_nodes_count(), 0);
}

#[test]
fn test_wave12_t4_vfs_snapshot_zero_lock_empty_fastpath() {
    let snap = VfsSnapshotSubsystem::new();
    let vfs = RamFs::new(false);
    assert_zero_lock_acqs("snap.active_snapshots_count", || {
        assert_eq!(snap.active_snapshots_count(), 0);
    });
    assert_zero_lock_acqs("snap.list_snapshots_raw", || {
        assert!(snap.list_snapshots_raw("/").is_empty());
    });
    assert_zero_lock_acqs("snap.delete_snapshot_raw", || {
        assert_eq!(snap.delete_snapshot_raw(0, "/", "s0"), Err(Errno::Enoent));
    });
    assert_zero_lock_acqs("snap.rename_snapshot_raw", || {
        assert_eq!(snap.rename_snapshot_raw(0, "/", "s0", "s1"), Err(Errno::Enoent));
    });
    assert_zero_lock_acqs("snap.revert_snapshot_raw", || {
        assert_eq!(snap.revert_snapshot_raw(&vfs, 0, "/", "s0"), Err(Errno::Enoent));
    });

    vfs.mkdir("/snap_src").unwrap();
    vfs.insert_file_with_mode("/snap_src/f.txt", 0o644, b"hello".to_vec()).unwrap();
    assert_eq!(snap.create_snapshot_raw(&vfs, 0, "/snap_src", "s0").unwrap(), 1);
    assert_eq!(snap.active_snapshots_count(), 1);
    assert_eq!(snap.list_snapshots_raw("/snap_src"), vec!["s0".to_string()]);
    snap.rename_snapshot_raw(0, "/snap_src", "s0", "s1").unwrap();
    assert_eq!(snap.active_snapshots_count(), 1);
    snap.delete_snapshot_raw(0, "/snap_src", "s1").unwrap();
    assert_eq!(snap.active_snapshots_count(), 0);
}

#[test]
fn test_wave12_t4_vfs_quota_zero_lock_empty_fastpath() {
    let quota = VfsQuotaSubsystem::new();
    assert_zero_lock_acqs("quota.active_quotas_count", || {
        assert_eq!(quota.active_quotas_count(), 0);
    });
    assert_zero_lock_acqs("quota.active_whiteouts_count", || {
        assert_eq!(quota.active_whiteouts_count(), 0);
    });
    assert_zero_lock_acqs("quota.is_quota_enabled", || {
        assert!(!quota.is_quota_enabled(USRQUOTA));
        assert!(!quota.is_quota_enabled(GRPQUOTA));
        assert_eq!(quota.quotas_enabled_mask(), 0);
    });
    assert_zero_lock_acqs("quota.get_quota_raw", || {
        assert_eq!(quota.get_quota_raw(0, 0, USRQUOTA, 501), Err(Errno::Esrch));
    });
    assert_zero_lock_acqs("quota.check_and_charge_write_raw", || {
        assert!(quota.check_and_charge_write_raw(USRQUOTA, 501, 4096, 1).is_ok());
    });
    assert_zero_lock_acqs("quota.format_summary", || {
        assert!(quota.format_summary().contains("active_quotas=0"));
    });

    quota.quota_on_raw(0, USRQUOTA).unwrap();
    assert_eq!(quota.quotas_enabled_mask(), 1);
    // Still 0 entries -> still 0 locks on check_and_charge_write_raw!
    assert_zero_lock_acqs("quota.check_and_charge_write_raw(enabled_empty)", || {
        assert!(quota.check_and_charge_write_raw(USRQUOTA, 501, 4096, 1).is_ok());
    });
    let dq = DqBlk64Wire {
        dqb_bhardlimit: 1024,
        dqb_bsoftlimit: 512,
        dqb_curbytes: 0,
        dqb_ihardlimit: 10,
        dqb_isoftlimit: 5,
        dqb_curinodes: 0,
        dqb_btime: 0,
        dqb_itime: 0,
        dqb_id: 501,
        dqb_flags: 0,
        reserved: [0u8; 16],
    };
    quota.set_quota_raw(0, USRQUOTA, 501, dq).unwrap();
    assert_eq!(quota.active_quotas_count(), 1);
    assert!(quota.check_and_charge_write_raw(USRQUOTA, 501, 512, 1).is_ok());
    assert_eq!(
        quota.check_and_charge_write_raw(USRQUOTA, 501, 600, 0),
        Err(Errno::Enospc)
    );
    quota.quota_off_raw(0, USRQUOTA).unwrap();
    assert_eq!(quota.quotas_enabled_mask(), 0);
}

#[test]
fn test_wave12_t4_fh_mac_mount_zero_lock_empty_fastpath() {
    let fh_mac = FhMacMountSubsystem::new();
    assert_zero_lock_acqs("fh.active_counts", || {
        assert_eq!(fh_mac.active_handles_count(), 0);
        assert_eq!(fh_mac.active_mount_labels_count(), 0);
    });
    assert_zero_lock_acqs("fh.get_mount_mac_label_raw(root)", || {
        assert_eq!(fh_mac.get_mount_mac_label_raw("/"), DEFAULT_ROOT_MOUNT_MAC_LABEL);
    });
    assert_zero_lock_acqs("fh.get_mount_mac_label_raw(data)", || {
        assert_eq!(fh_mac.get_mount_mac_label_raw("/System/Volumes/Data"), DEFAULT_DATA_MOUNT_MAC_LABEL);
    });

    let fake_fh = rxnu_bsd::fh_mac_mount::FhandleWire {
        fh_len: rxnu_bsd::fh_mac_mount::RXNU_CANONICAL_FH_LEN,
        fh_data: [0u8; rxnu_bsd::fh_mac_mount::NFSV4_MAX_FH_SIZE],
    };
    assert_zero_lock_acqs("fh.resolve_fhandle_raw(empty)", || {
        assert_eq!(fh_mac.resolve_fhandle_raw(0, &fake_fh, |_| true), Err(Errno::Estale));
    });

    let issued = fh_mac.issue_fhandle_raw(0, 7, "/tmp/fh_test").unwrap();
    assert_eq!(fh_mac.active_handles_count(), 1);
    assert_eq!(
        fh_mac.resolve_fhandle_raw(0, &issued, |p| p == "/tmp/fh_test").unwrap(),
        "/tmp/fh_test"
    );
    fh_mac.set_mount_mac_label_raw(0, "/Volumes/Work", "work_ro").unwrap();
    assert_eq!(fh_mac.active_mount_labels_count(), 1);
    assert_eq!(fh_mac.get_mount_mac_label_raw("/Volumes/Work"), "work_ro");
}

#[test]
fn test_wave12_t4_concurrent_8_thread_stress() {
    let _g = TEST_GATE.lock().unwrap();
    let acl = Arc::new(KauthAclExtSubsystem::new());
    let snap = Arc::new(VfsSnapshotSubsystem::new());
    let quota = Arc::new(VfsQuotaSubsystem::new());
    let fh_mac = Arc::new(FhMacMountSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let (acl, snap, quota, fh_mac, barrier) = (
            Arc::clone(&acl),
            Arc::clone(&snap),
            Arc::clone(&quota),
            Arc::clone(&fh_mac),
            Arc::clone(&barrier),
        );
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..64u32 {
                let p = format!("/tmp/t{tid}/f{i}");
                acl.set_path_security(&p, 500 + tid, 20, 0o644, None);
                assert!(acl.get_path_security(&p).is_some());

                let _ = snap.list_snapshots_raw(&p);

                let dq = DqBlk64Wire {
                    dqb_bhardlimit: 1_000_000,
                    dqb_bsoftlimit: 500_000,
                    dqb_curbytes: i as u64,
                    dqb_ihardlimit: 1000,
                    dqb_isoftlimit: 500,
                    dqb_curinodes: 1,
                    dqb_btime: 0,
                    dqb_itime: 0,
                    dqb_id: tid * 1000 + i,
                    dqb_flags: 0,
                    reserved: [0u8; 16],
                };
                quota.set_quota_raw(0, USRQUOTA, tid * 1000 + i, dq).unwrap();

                let fh = fh_mac.issue_fhandle_raw(0, 1, &p).unwrap();
                assert_eq!(fh_mac.resolve_fhandle_raw(0, &fh, |_| true).unwrap(), p);
                let mnt = format!("/Volumes/t{tid}_m{i}");
                fh_mac.set_mount_mac_label_raw(0, &mnt, "rw_lbl").unwrap();
                assert_eq!(fh_mac.get_mount_mac_label_raw(&mnt), "rw_lbl");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(acl.active_entries_count(), 8 * 64);
    assert_eq!(quota.active_quotas_count(), 8 * 64);
    assert_eq!(fh_mac.active_handles_count(), 8 * 64);
    assert_eq!(fh_mac.active_mount_labels_count(), 8 * 64);
}
