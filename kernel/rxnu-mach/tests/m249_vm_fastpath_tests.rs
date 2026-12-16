#![forbid(unsafe_code)]

//! Wave 14 (`Phase L`, `M249`, `v49.0.0` GA) Integration Tests:
//! 1. `384 MiB` (`98,304` frames) `IMMUTABLE_RO_FRAME_POOL`, `448 MiB` (`114,688` frames)
//!    `GLOBAL_FILE_PAGE_CACHE`, `1 MiB` (`256` pages) `MAX_EAGER_PREFAULT_CACHED_PAGES`,
//!    and `bootstrap::BootstrapSpace` module split re-export compatibility.
//! 2. Zero-heap range-cursor `lookup_cached_cluster` & `collect_cached_slots_for_mmap`
//!    (`entries.range_mut(...)`), `256`-page eager `mmap` installation via stack-chunked runs,
//!    and single-probe `resident.range(..).next()` partial-resident cluster truncation.
//! 3. Fast exclusive-`CR3` (`Arc::strong_count(up) == 1`) `TaskVmSpace` drop vs. shared-`CR3`
//!    unmap vs. `reset_for_execve` (`is_final_drop == false`).
//! 4. `dead_name_watchers` & `send_possible_watchers` inactive watcher pruning across
//!    9 simulated GUI daemon stages (`launchd`, `WindowServer`, `securityd`).

extern crate alloc;

use alloc::format;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::{PagePerms, UserPmap, PAGE_SIZE};
use rxnu_mach::bootstrap::BootstrapSpace as SplitBootstrapSpace;
use rxnu_mach::vm::*;
use rxnu_mach::*;

struct CountedFileSource {
    cid: u64,
    bytes: Vec<u8>,
    reads: AtomicU64,
    immutable: bool,
}

impl FilePageSource for CountedFileSource {
    fn cache_id(&self) -> u64 {
        self.cid
    }

    fn file_len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let off = file_offset as usize;
        if off >= self.bytes.len() {
            return Ok(0);
        }
        let take = (self.bytes.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&self.bytes[off..off + take]);
        Ok(take)
    }

    fn is_immutable_backing(&self) -> bool {
        self.immutable
    }
}

#[test]
fn test_m249_cache_capacity_constants_and_bootstrap_module_split() {
    assert_eq!(MAX_GLOBAL_PAGE_CACHE_FRAMES, 114_688);
    assert_eq!(MAX_GLOBAL_PAGE_CACHE_FRAMES * PAGE_SIZE, 448 * 1024 * 1024);
    assert_eq!(MAX_IMMUTABLE_RO_CACHE_FRAMES, 98_304);
    assert_eq!(MAX_IMMUTABLE_RO_CACHE_FRAMES * PAGE_SIZE, 384 * 1024 * 1024);
    assert_eq!(MAX_EAGER_PREFAULT_CACHED_PAGES, 256);
    assert_eq!(MAX_EAGER_PREFAULT_CACHED_PAGES * PAGE_SIZE, 1024 * 1024);
    assert_eq!(FAULT_READAHEAD_CLUSTER_PAGES, 32);

    // Verify `rxnu_mach::BootstrapSpace` and `rxnu_mach::bootstrap::BootstrapSpace` are identical.
    let boot: Arc<BootstrapSpace> = SplitBootstrapSpace::new();
    let mut daemon_ipc = IpcSpace::new(1);
    let svc_name = daemon_ipc.allocate_receive_port();
    let svc_port = daemon_ipc.lookup_receive_or_send(svc_name).unwrap();

    assert_eq!(
        boot.register_checked("com.apple.WindowServer", Arc::clone(&svc_port), 501),
        Err(KernReturn::BootstrapNotPrivileged)
    );
    assert_eq!(
        boot.register_checked("org.rxnu.system.securityd", Arc::clone(&svc_port), 501),
        Err(KernReturn::BootstrapNotPrivileged)
    );
    boot.register_checked("com.apple.WindowServer", Arc::clone(&svc_port), 0)
        .unwrap();
    boot.register("org.rxnu.user.agent", Arc::clone(&svc_port))
        .unwrap();
    assert_eq!(
        boot.register_checked("org.rxnu.user.agent", Arc::clone(&svc_port), 501),
        Err(KernReturn::BootstrapServiceActive)
    );
    assert_eq!(
        boot.look_up("com.apple.WindowServer").unwrap().kuid(),
        svc_port.kuid()
    );
}

#[test]
fn test_m249_range_cursor_256_page_eager_prefault_cluster_hits_and_partial_resident_truncation() {
    let cid = alloc_file_page_cache_id();
    let total_pages = 300usize; // > 256-page 1 MiB eager prefault window
    let mut payload = vec![0u8; total_pages * PAGE_SIZE];
    for p in 0..total_pages {
        let marker = format!("M249_PG_{:03}_OK!", p);
        payload[p * PAGE_SIZE..p * PAGE_SIZE + marker.len()].copy_from_slice(marker.as_bytes());
    }
    let raw_src = Arc::new(CountedFileSource {
        cid,
        bytes: payload,
        reads: AtomicU64::new(0),
        immutable: true,
    });
    let src: Arc<dyn FilePageSource> = raw_src.clone();

    // Warm 260 pages into GLOBAL_FILE_PAGE_CACHE (`pages 0..260`).
    assert_eq!(warm_file_page_cache_range(&src, 0, 260, false), 260);
    raw_src.reads.store(0, Ordering::SeqCst);

    // 1. `collect_cached_slots_for_mmap` range cursor + stack-batched `install_cached_slot_runs`
    //    must eagerly install 256 (`1 MiB`) `PTE_BORROWED_RO` pages with 0 BTreeMap entries & 0 faults!
    let mut vm_eager = TaskVmSpace::new(false);
    vm_eager.set_eager_cached_prefault(true);
    let base_eager = vm_eager
        .map_mmap_file_lazy(
            0,
            false,
            total_pages * PAGE_SIZE,
            VmProt::RX,
            Arc::clone(&src),
            0,
            (total_pages * PAGE_SIZE) as u64,
        )
        .unwrap();
    assert_eq!(vm_eager.borrowed_ro_page_count(), 256);
    assert_eq!(vm_eager.resident_btree_entry_count(), 0);
    assert_eq!(vm_eager.demand_faults_resolved, 0);
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 0);

    for &probe_pg in &[0usize, 31, 32, 127, 255] {
        let expected = format!("M249_PG_{:03}_OK!", probe_pg);
        assert_eq!(
            vm_eager
                .read_user_bytes(base_eager + (probe_pg as u64) * (PAGE_SIZE as u64), 15)
                .unwrap(),
            expected.as_bytes()
        );
    }
    assert_eq!(vm_eager.demand_faults_resolved, 0);
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 0);

    // Reading page 256 triggers a 32-page cluster fault (`pages 256..288`):
    // `lookup_cached_cluster` hits cached `pages 256..260` via `entries.range_mut` and coalesces
    // ONE `read_at` for uncached `pages 260..288`!
    assert_eq!(
        &vm_eager
            .read_user_bytes(base_eager + 256 * (PAGE_SIZE as u64), 15)
            .unwrap(),
        b"M249_PG_256_OK!"
    );
    assert_eq!(vm_eager.demand_faults_resolved, 1);
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 1);
    assert_eq!(vm_eager.borrowed_ro_page_count(), 288);
    assert_eq!(
        &vm_eager
            .read_user_bytes(base_eager + 287 * (PAGE_SIZE as u64), 15)
            .unwrap(),
        b"M249_PG_287_OK!"
    );
    assert_eq!(vm_eager.demand_faults_resolved, 1);

    // 2. Partial-resident truncation (`self.resident.range(next_va..window_end_va).next()`):
    //    Map 32 pages lazily without eager install, fault a private CoW write at page +5,
    //    then enable 32-page cluster read-ahead and fault at page 0:
    //    cluster MUST truncate to exact 5 pages (`0..5`) without clobbering private page +5!
    let mut vm_trunc = TaskVmSpace::new(false);
    vm_trunc.set_eager_cached_prefault(false);
    let base_trunc = vm_trunc
        .map_mmap_file_lazy(
            0,
            false,
            32 * PAGE_SIZE,
            VmProt::RW,
            Arc::clone(&src),
            0,
            (32 * PAGE_SIZE) as u64,
        )
        .unwrap();
    assert_eq!(vm_trunc.resident_page_count(), 0);

    let p5_va = base_trunc + 5 * (PAGE_SIZE as u64);
    vm_trunc.write_user_bytes(p5_va, b"PRIVATE_COW_P05").unwrap();
    assert_eq!(vm_trunc.resident_btree_entry_count(), 1);
    assert_eq!(vm_trunc.borrowed_ro_page_count(), 0);

    raw_src.reads.store(0, Ordering::SeqCst);
    vm_trunc.set_eager_cached_prefault(true);
    assert_eq!(
        &vm_trunc.read_user_bytes(base_trunc, 15).unwrap(),
        b"M249_PG_000_OK!"
    );
    assert_eq!(
        raw_src.reads.load(Ordering::SeqCst),
        0,
        "pages 0..5 must come 100% from range-cursor cache hit!"
    );
    assert_eq!(
        vm_trunc.borrowed_ro_page_count(),
        5,
        "resident.range(..).next() must truncate 32-page cluster at already-resident page +5!"
    );
    assert_eq!(vm_trunc.resident_btree_entry_count(), 1);
    assert!(vm_trunc
        .translate_borrowed_ro_vaddr(base_trunc + 4 * (PAGE_SIZE as u64))
        .is_some());
    assert!(vm_trunc.translate_borrowed_ro_vaddr(p5_va).is_none());
    assert!(vm_trunc
        .translate_borrowed_ro_vaddr(base_trunc + 6 * (PAGE_SIZE as u64))
        .is_none());
    assert_eq!(
        &vm_trunc.read_user_bytes(p5_va, 15).unwrap(),
        b"PRIVATE_COW_P05"
    );

    // Faulting at page +6 now installs the remaining 26 cached pages (`6..32`) cleanly!
    assert_eq!(
        &vm_trunc
            .read_user_bytes(base_trunc + 6 * (PAGE_SIZE as u64), 15)
            .unwrap(),
        b"M249_PG_006_OK!"
    );
    assert_eq!(vm_trunc.borrowed_ro_page_count(), 31);
    assert_eq!(vm_trunc.resident_btree_entry_count(), 1);

    invalidate_global_page_cache_file(cid);
}

#[test]
fn test_m249_fast_exclusive_cr3_drop_vs_shared_cr3_and_execve_reset() {
    let base_va = 0x0000_0002_6000_0000u64;
    let mirrored = [
        (base_va, 0x8100_1000u64, PagePerms::USER_RX),
        (base_va + 0x1000, 0x8100_2000, PagePerms::USER_RX),
        (base_va + 0x4000, 0x8100_5000, PagePerms::USER_RW),
    ];

    // 1. Exclusive IsolatedCr3 (`Arc::strong_count == 1`):
    //    - `reset_for_execve()` (`is_final_drop == false`) unmaps PTEs in place without taking drop shortcut.
    //    - Final `Drop` (`is_final_drop == true`) takes the O(R) fast path and drops `UserPmap` directly!
    let up_excl = Arc::new(UserPmap::new_host_simulated());
    let weak_excl: Weak<UserPmap> = Arc::downgrade(&up_excl);
    let mut vm_excl = TaskVmSpace::from_isolated_user_pmap(up_excl);
    assert!(vm_excl.is_isolated_cr3());

    vm_excl.mirror_shared_phys_mappings(&mirrored).unwrap();
    assert_eq!(vm_excl.vma_count(), 2);
    assert_eq!(vm_excl.resident_btree_entry_count(), 3);
    assert_eq!(vm_excl.translate_vaddr(base_va), Some(0x8100_1000));

    let fast_before_exec = fast_exclusive_cr3_drop_count();
    vm_excl.reset_for_execve();
    assert_eq!(
        fast_exclusive_cr3_drop_count(),
        fast_before_exec,
        "reset_for_execve must NOT skip PTE unmapping on live CR3!"
    );
    assert_eq!(vm_excl.vma_count(), 0);
    assert_eq!(vm_excl.resident_page_count(), 0);
    assert_eq!(vm_excl.translate_vaddr(base_va), None);
    assert_eq!(vm_excl.translate_vaddr(base_va + 0x4000), None);

    // Re-populate and drop exclusive CR3 -> must hit fast exclusive-CR3 teardown!
    vm_excl.mirror_shared_phys_mappings(&mirrored).unwrap();
    assert_eq!(vm_excl.translate_vaddr(base_va + 0x1000), Some(0x8100_2000));
    let fast_before_drop = fast_exclusive_cr3_drop_count();
    drop(vm_excl);
    assert_eq!(fast_exclusive_cr3_drop_count(), fast_before_drop + 1);
    assert!(
        weak_excl.upgrade().is_none(),
        "exclusive UserPmap must drop immediately with TaskVmSpace"
    );

    // 2. Shared IsolatedCr3 (`Arc::strong_count == 2`):
    //    Final `Drop` must fall back to VMA range unmap so the surviving observer sees unmapped PTEs!
    let up_shared = Arc::new(UserPmap::new_host_simulated());
    let observer = Arc::clone(&up_shared);
    let mut vm_shared = TaskVmSpace::from_isolated_user_pmap(up_shared);
    vm_shared.mirror_shared_phys_mappings(&mirrored).unwrap();
    assert_eq!(observer.translate(base_va), Some(0x8100_1000));

    let fast_before_shared = fast_exclusive_cr3_drop_count();
    drop(vm_shared);
    assert_eq!(fast_exclusive_cr3_drop_count(), fast_before_shared);
    assert_eq!(observer.translate(base_va), None);
    assert_eq!(observer.translate(base_va + 0x4000), None);
}

#[test]
fn test_m249_dead_name_watcher_pruning_across_9_gui_stages() {
    let mut daemon_ipc = IpcSpace::new(1);
    let launchd_rcv = daemon_ipc.allocate_receive_port();
    let windowserver_rcv = daemon_ipc.allocate_receive_port();
    let securityd_rcv = daemon_ipc.allocate_receive_port();

    let launchd_port = daemon_ipc.lookup_receive_or_send(launchd_rcv).unwrap();
    let windowserver_port = daemon_ipc.lookup_receive_or_send(windowserver_rcv).unwrap();
    let securityd_port = daemon_ipc.lookup_receive_or_send(securityd_rcv).unwrap();

    // Register one persistent live client watcher on `windowserver_port`.
    let mut persistent_client = IpcSpace::new(900);
    let persistent_ws_send = persistent_client
        .insert_send_right(Arc::clone(&windowserver_port))
        .unwrap();
    let persistent_notify = persistent_client.allocate_receive_port();
    persistent_client
        .request_port_notification(persistent_ws_send, MACH_NOTIFY_DEAD_NAME, 0, persistent_notify)
        .unwrap();
    assert_eq!(windowserver_port.dead_name_watcher_count(), 1);

    let mut exited_notify_weaks: Vec<Weak<IpcPort>> = Vec::new();

    // Simulate 9 GUI stages of short-lived clients watching daemon ports in both slot orders
    // (daemon send right before notify receive port, and notify receive port before daemon send right)
    // as well as explicit `deallocate_port` teardown.
    for stage in 1..=9u32 {
        // Client A: inserts daemon send rights FIRST (slots 0..2), allocates notify port AFTER (slot 3),
        // then exits via `Drop` (`teardown_all_rights`).
        {
            let mut client_a = IpcSpace::new(1000 + stage * 10);
            let s_ld = client_a.insert_send_right(Arc::clone(&launchd_port)).unwrap();
            let s_ws = client_a
                .insert_send_right(Arc::clone(&windowserver_port))
                .unwrap();
            let s_sec = client_a
                .insert_send_right(Arc::clone(&securityd_port))
                .unwrap();
            let notify_a = client_a.allocate_receive_port();
            let notify_a_arc = client_a.lookup_receive_only(notify_a).unwrap();
            exited_notify_weaks.push(Arc::downgrade(&notify_a_arc));
            drop(notify_a_arc);

            client_a
                .request_port_notification(s_ld, MACH_NOTIFY_DEAD_NAME, 0, notify_a)
                .unwrap();
            client_a
                .request_port_notification(s_ws, MACH_NOTIFY_DEAD_NAME, 0, notify_a)
                .unwrap();
            client_a
                .request_port_notification(s_sec, MACH_NOTIFY_SEND_POSSIBLE, 0, notify_a)
                .unwrap();
        }

        // Client B: allocates notify port FIRST (slot 0), inserts daemon send right AFTER (slot 1),
        // then explicitly deallocates `notify_b` followed by `s_ld`.
        {
            let mut client_b = IpcSpace::new(1000 + stage * 10 + 1);
            let notify_b = client_b.allocate_receive_port();
            let notify_b_arc = client_b.lookup_receive_only(notify_b).unwrap();
            exited_notify_weaks.push(Arc::downgrade(&notify_b_arc));
            drop(notify_b_arc);

            let s_ld = client_b.insert_send_right(Arc::clone(&launchd_port)).unwrap();
            client_b
                .request_port_notification(s_ld, MACH_NOTIFY_DEAD_NAME, 0, notify_b)
                .unwrap();
            client_b.deallocate_port(notify_b).unwrap();
            client_b.deallocate_port(s_ld).unwrap();
        }
    }

    assert_eq!(launchd_port.dead_name_watcher_count(), 0);
    assert_eq!(securityd_port.dead_name_watcher_count(), 0);
    assert_eq!(
        windowserver_port.dead_name_watcher_count(),
        1,
        "only the 1 live persistent watcher may remain on WindowServer across 9 GUI stages"
    );
    for (idx, weak_np) in exited_notify_weaks.iter().enumerate() {
        assert!(
            weak_np.upgrade().is_none(),
            "exited client watcher #{idx} leaked an Arc<IpcPort> reference!"
        );
    }

    // Finally tearing down `windowserver_rcv` must still deliver `MACH_NOTIFY_DEAD_NAME` (`72`)
    // to the surviving persistent client!
    daemon_ipc.deallocate_port(windowserver_rcv).unwrap();
    let msg = persistent_client
        .try_recv_message(persistent_notify)
        .unwrap()
        .expect("surviving watcher must receive MACH_NOTIFY_DEAD_NAME");
    assert_eq!(msg.msgh_id, MACH_NOTIFY_DEAD_NAME);
    let dead_raw = u32::from_le_bytes(msg.payload[8..12].try_into().unwrap());
    assert_eq!(dead_raw, persistent_ws_send.raw());
}
