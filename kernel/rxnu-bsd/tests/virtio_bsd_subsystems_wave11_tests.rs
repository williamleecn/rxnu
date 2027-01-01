//! Wave 11 Track 5 — External Host Integration Tests for VirtIO BSD Subsystems:
//! `VirtioConsoleSubsystem`, `VirtioBalloonSubsystem`, `VirtioScsiSubsystem`, &
//! `VirtioCryptoSubsystem` `IrqRwLock` & `Drop`-Synced Empty Queue Zero-Lock Fast-Paths.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vballoon::{has_hw_vballoon_pci, VirtioBalloonSubsystem, VBALLOON_PAGE_BYTES};
use rxnu_bsd::vconsole::{has_hw_vconsole_pci, VirtioConsoleSubsystem, DEFAULT_VCON_MAX_PORTS};
use rxnu_bsd::vcrypto::{
    has_hw_vcrypto_pci, VcryptoExecOpWire, VcryptoSessionWire, VirtioCryptoSubsystem,
    VCRYPTO_AES_256_KEY_LEN, VCRYPTO_ALGO_AES_256_CTR, VCRYPTO_ALGO_SHA256, VCRYPTO_OP_DECRYPT,
    VCRYPTO_OP_DIGEST, VCRYPTO_OP_ENCRYPT,
};
use rxnu_bsd::vscsi::{
    has_hw_vscsi_pci, VirtioScsiSubsystem, VscsiExecCdbWire, DEFAULT_VSCSI_MAX_TARGET,
    SCSI_OP_INQUIRY, SCSI_OP_READ_10, SCSI_OP_WRITE_10, SCSI_STATUS_GOOD, VSCSI_DIR_IN,
    VSCSI_DIR_OUT, VSCSI_SECTOR_SIZE,
};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

fn total_rw_reads(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast.saturating_add(s.rw_read_contended)
}

fn total_rw_writes(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast.saturating_add(s.rw_write_contended)
}

fn total_spin_rw_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(total_rw_reads(s))
        .saturating_add(total_rw_writes(s))
}

fn assert_zero_locks(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    let delta = total_spin_rw_acqs(&after).saturating_sub(total_spin_rw_acqs(&before));
    assert_eq!(
        delta, 0,
        "{label}: expected 0 spin/rw lock acquisitions, got {delta}"
    );
}

fn assert_shared_read_only(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    let write_delta = total_rw_writes(&after).saturating_sub(total_rw_writes(&before));
    let spin_delta = after
        .spin_fast
        .saturating_add(after.spin_contended)
        .saturating_sub(before.spin_fast.saturating_add(before.spin_contended));
    let read_delta = total_rw_reads(&after).saturating_sub(total_rw_reads(&before));
    assert_eq!(write_delta, 0, "{label}: expected 0 rw write locks");
    assert_eq!(spin_delta, 0, "{label}: expected 0 spin locks");
    assert!(read_delta > 0, "{label}: expected >0 shared rw read locks");
}

#[test]
fn test_wave11_t5_empty_fast_paths_zero_locks() {
    let con = VirtioConsoleSubsystem::new();
    let bal = VirtioBalloonSubsystem::new();
    let scsi = VirtioScsiSubsystem::new();
    let crypto = VirtioCryptoSubsystem::new();

    // VirtioConsoleSubsystem empty paths
    assert_zero_locks("vconsole has_hw_pci", || {
        let _ = has_hw_vconsole_pci();
    });
    assert_zero_locks("vconsole poll_readiness empty", || {
        assert_eq!(con.poll_readiness(), (0, true));
    });
    assert_zero_locks("vconsole read_bytes nonblocking empty", || {
        let mut buf = [0u8; 32];
        assert_eq!(con.read_bytes(&mut buf, true), Err(Errno::Eagain));
    });
    assert_zero_locks("vconsole read_bytes blocking empty", || {
        let mut buf = [0u8; 32];
        assert_eq!(con.read_bytes(&mut buf, false), Ok(0));
    });
    assert_zero_locks("vconsole clear_rx_ring empty", || {
        con.clear_rx_ring();
    });
    assert_zero_locks("vconsole max_ports", || {
        assert_eq!(con.max_ports(), DEFAULT_VCON_MAX_PORTS);
    });
    assert_zero_locks("vconsole pump_hw_rx no hook", || {
        assert_eq!(con.pump_hw_rx(), 0);
    });

    // VirtioBalloonSubsystem empty paths
    assert_zero_locks("vballoon has_hw_pci", || {
        let _ = has_hw_vballoon_pci();
    });
    assert_zero_locks("vballoon current_inflated_bytes", || {
        assert_eq!(bal.current_inflated_bytes(), 0);
    });
    assert_zero_locks("vballoon current_pages", || {
        assert_eq!(bal.current_pages(), 0);
    });
    assert_zero_locks("vballoon current_synthetic_inflated_bytes", || {
        assert_eq!(bal.current_synthetic_inflated_bytes(), 0);
    });
    assert_zero_locks("vballoon held_pfns empty", || {
        assert!(bal.held_pfns().is_empty());
    });
    assert_zero_locks("vballoon pending_events", || {
        assert_eq!(bal.pending_events(), 0);
    });
    assert_zero_locks("vballoon poll_readiness", || {
        let (n, writable) = bal.poll_readiness();
        assert!(n > 0 && writable);
    });
    assert_zero_locks("vballoon deflate_pages empty", || {
        assert_eq!(bal.deflate_pages(4), Ok(0));
    });
    assert_zero_locks("vballoon jetsam_relief empty", || {
        assert_eq!(bal.jetsam_relief(0), Ok(0));
    });

    // VirtioScsiSubsystem empty paths
    assert_zero_locks("vscsi has_hw_pci", || {
        let _ = has_hw_vscsi_pci();
    });
    assert_zero_locks("vscsi active_targets", || {
        assert_eq!(scsi.active_targets(), DEFAULT_VSCSI_MAX_TARGET as usize);
    });
    assert_zero_locks("vscsi allocated_ramdisk_sectors", || {
        assert_eq!(scsi.allocated_ramdisk_sectors(), 0);
    });
    assert_zero_locks("vscsi poll_readiness", || {
        let (n, writable) = scsi.poll_readiness();
        assert!(n > 0 && writable);
    });

    // VirtioCryptoSubsystem empty paths
    assert_zero_locks("vcrypto has_hw_pci", || {
        let _ = has_hw_vcrypto_pci();
    });
    assert_zero_locks("vcrypto active_session_count", || {
        assert_eq!(crypto.active_session_count(), 0);
    });
    assert_zero_locks("vcrypto poll_readiness", || {
        let (n, writable) = crypto.poll_readiness();
        assert!(n > 0 && writable);
    });
    assert_zero_locks("vcrypto destroy_session_id empty", || {
        assert_eq!(crypto.destroy_session_id(42), Err(Errno::Enoent));
    });
    assert_zero_locks("vcrypto execute_op unknown session empty", || {
        let mut req = VcryptoExecOpWire {
            session_id: 99,
            op: VCRYPTO_OP_ENCRYPT,
            algo: VCRYPTO_ALGO_AES_256_CTR,
            data_len: 16,
            out_len: 0,
            iv: [0u8; 16],
            input: [0u8; 256],
            output: [0u8; 256],
            digest: [0u8; 32],
        };
        assert_eq!(crypto.execute_op_wire(&mut req), Err(Errno::Enoent));
    });
}

#[test]
fn test_wave11_t5_shared_read_only_status_and_session_queries() {
    let con = VirtioConsoleSubsystem::new();
    let bal = VirtioBalloonSubsystem::new();
    let scsi = VirtioScsiSubsystem::new();
    let crypto = VirtioCryptoSubsystem::new();

    // Seed balloon so synthetic/held_pfns paths take shared `.read()`.
    assert_eq!(bal.inflate_pages(4).unwrap(), 4);
    assert_eq!(bal.current_pages(), 4);
    assert_eq!(bal.current_inflated_bytes(), 4 * VBALLOON_PAGE_BYTES);
    assert_eq!(bal.pending_events(), 4);

    // Seed one crypto session in shard 1 so shard 2 remains empty (0 locks!).
    let mut sess = VcryptoSessionWire {
        algo: VCRYPTO_ALGO_AES_256_CTR,
        key_len: VCRYPTO_AES_256_KEY_LEN as u32,
        key: [0x5Au8; 32],
        out_session_id: 0,
    };
    let sid = crypto.create_session_wire(&mut sess).unwrap();
    assert_eq!(crypto.active_session_count(), 1);

    assert_shared_read_only("vconsole info_wire", || {
        let _ = con.info_wire();
    });
    assert_shared_read_only("vconsole winsize_bytes", || {
        let _ = con.winsize_bytes();
    });
    assert_shared_read_only("vconsole cols_rows", || {
        let _ = con.cols_rows();
    });
    assert_shared_read_only("vconsole hw_attached", || {
        let _ = con.hw_attached();
    });
    assert_shared_read_only("vconsole loopback_mode", || {
        let _ = con.loopback_mode();
    });

    assert_shared_read_only("vballoon info_wire", || {
        let _ = bal.info_wire();
    });
    assert_shared_read_only("vballoon hw_attached", || {
        let _ = bal.hw_attached();
    });
    assert_shared_read_only("vballoon held_pfns non-empty", || {
        assert_eq!(bal.held_pfns().len(), 4);
    });
    assert_shared_read_only("vballoon current_synthetic_inflated_bytes non-empty", || {
        assert_eq!(bal.current_synthetic_inflated_bytes(), 4 * VBALLOON_PAGE_BYTES);
    });

    assert_shared_read_only("vscsi info_wire", || {
        let _ = scsi.info_wire();
    });
    assert_shared_read_only("vscsi hw_attached", || {
        let _ = scsi.hw_attached();
    });

    assert_shared_read_only("vcrypto info_wire", || {
        assert_eq!(crypto.info_wire().active_sessions, 1);
    });
    assert_shared_read_only("vcrypto hw_attached", || {
        let _ = crypto.hw_attached();
    });
    // Empty shard bypass (session_id in a different shard than `sid`)
    assert_zero_locks("vcrypto destroy_session_id empty shard", || {
        assert_eq!(crypto.destroy_session_id(sid + 1), Err(Errno::Enoent));
    });

    // Clean up and verify return to 0-lock empty fast paths.
    assert_eq!(bal.jetsam_relief(0).unwrap(), 4);
    assert_zero_locks("vballoon post-relief empty", || {
        assert_eq!(bal.current_pages(), 0);
        assert_eq!(bal.pending_events(), 0);
        assert_eq!(bal.deflate_pages(1), Ok(0));
    });

    crypto.destroy_session_id(sid).unwrap();
    assert_zero_locks("vcrypto post-destroy empty", || {
        assert_eq!(crypto.active_session_count(), 0);
        assert_eq!(crypto.destroy_session_id(sid), Err(Errno::Enoent));
    });
}

#[test]
fn test_wave11_t5_eight_thread_barrier_concurrent_stress() {
    let con = Arc::new(VirtioConsoleSubsystem::new());
    let bal = Arc::new(VirtioBalloonSubsystem::new());
    let scsi = Arc::new(VirtioScsiSubsystem::new());
    let crypto = Arc::new(VirtioCryptoSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let con = Arc::clone(&con);
        let bal = Arc::clone(&bal);
        let scsi = Arc::clone(&scsi);
        let crypto = Arc::clone(&crypto);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();

            // 1. VirtioConsole: concurrent writes, polls, reads, and geometry queries
            for i in 0..24u8 {
                let msg = [b'A' + (tid as u8), i];
                let _ = con.write_bytes(&msg).unwrap();
                let _ = con.poll_readiness();
                let _ = con.info_wire();
                let mut rx = [0u8; 8];
                let _ = con.read_bytes(&mut rx, true);
            }

            // 2. VirtioBalloon: concurrent inflate/query/deflate
            for _ in 0..16 {
                assert_eq!(bal.inflate_pages(2).unwrap(), 2);
                let _ = bal.current_pages();
                let _ = bal.current_inflated_bytes();
                let _ = bal.info_wire();
                let _ = bal.deflate_pages(2).unwrap();
            }

            // 3. VirtioScsi: concurrent INQUIRY + WRITE_10 + READ_10 on per-thread LBA
            let lba = tid as u32;
            let mut inq = VscsiExecCdbWire {
                lun: 0,
                cdb_len: 6,
                direction: VSCSI_DIR_IN,
                data_len: 36,
                scsi_status: 0,
                response_code: 0,
                cdb: [SCSI_OP_INQUIRY, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                sense_prefix: [0u8; 16],
                data: [0u8; VSCSI_SECTOR_SIZE],
            };
            scsi.execute_cdb_wire(&mut inq).unwrap();
            assert_eq!(inq.scsi_status, SCSI_STATUS_GOOD);

            let mut wr = VscsiExecCdbWire {
                lun: 0,
                cdb_len: 10,
                direction: VSCSI_DIR_OUT,
                data_len: VSCSI_SECTOR_SIZE as u16,
                scsi_status: 0,
                response_code: 0,
                cdb: [
                    SCSI_OP_WRITE_10,
                    0,
                    0,
                    0,
                    0,
                    lba as u8,
                    0,
                    0,
                    1,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                sense_prefix: [0u8; 16],
                data: [0xC0 | (tid as u8); VSCSI_SECTOR_SIZE],
            };
            scsi.execute_cdb_wire(&mut wr).unwrap();

            let mut rd = wr;
            rd.cdb[0] = SCSI_OP_READ_10;
            rd.direction = VSCSI_DIR_IN;
            rd.data = [0u8; VSCSI_SECTOR_SIZE];
            scsi.execute_cdb_wire(&mut rd).unwrap();
            assert_eq!(rd.data[0], 0xC0 | (tid as u8));
            let _ = scsi.allocated_ramdisk_sectors();

            // 4. VirtioCrypto: concurrent sharded session create, encrypt/decrypt round-trip, hash, destroy
            for iter in 0..8u8 {
                let mut sw = VcryptoSessionWire {
                    algo: VCRYPTO_ALGO_AES_256_CTR,
                    key_len: VCRYPTO_AES_256_KEY_LEN as u32,
                    key: [(tid as u8).wrapping_mul(17).wrapping_add(iter); 32],
                    out_session_id: 0,
                };
                let sid = crypto.create_session_wire(&mut sw).unwrap();

                let mut op = VcryptoExecOpWire {
                    session_id: sid,
                    op: VCRYPTO_OP_ENCRYPT,
                    algo: VCRYPTO_ALGO_AES_256_CTR,
                    data_len: 32,
                    out_len: 0,
                    iv: [iter; 16],
                    input: [0x33u8 ^ (tid as u8); 256],
                    output: [0u8; 256],
                    digest: [0u8; 32],
                };
                crypto.execute_op_wire(&mut op).unwrap();
                let mut dec = op;
                dec.op = VCRYPTO_OP_DECRYPT;
                dec.input = op.output;
                dec.output = [0u8; 256];
                crypto.execute_op_wire(&mut dec).unwrap();
                assert_eq!(&dec.output[..32], &op.input[..32]);

                let mut hash = VcryptoExecOpWire {
                    session_id: 0,
                    op: VCRYPTO_OP_DIGEST,
                    algo: VCRYPTO_ALGO_SHA256,
                    data_len: 16,
                    out_len: 0,
                    iv: [0u8; 16],
                    input: [iter; 256],
                    output: [0u8; 256],
                    digest: [0u8; 32],
                };
                crypto.execute_op_wire(&mut hash).unwrap();
                crypto.destroy_session_id(sid).unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    con.clear_rx_ring();
    assert_eq!(con.poll_readiness(), (0, true));
    assert_eq!(bal.current_pages(), 0);
    assert_eq!(bal.pending_events(), 0);
    assert_eq!(scsi.allocated_ramdisk_sectors(), 8);
    assert_eq!(crypto.active_session_count(), 0);
}
