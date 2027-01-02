#![forbid(unsafe_code)]

use rxnu_bsd::macos_cli_top_ps::{
    encode_mach_task_basic_info_bytes, encode_task_vm_info_words, SIZEOF_MACH_TASK_BASIC_INFO,
};
use rxnu_bsd::syscall::rlimit_rusage_p66::{encode_darwin_rusage64, RUSAGE_SELF};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::snapshot_lock_stats;
use std::sync::{Arc, Mutex};

static LOCK_STAT_SERIAL: Mutex<()> = Mutex::new(());

fn setup_proc_with_pages(pid: u32, pages: usize) -> Arc<BsdProcess> {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(pid, 501, vfs, false);
    let _va = proc.task.vm.lock().alloc_user_rw_buffer(pages * 4096).unwrap();
    {
        let mut vm = proc.task.vm.lock();
        vm.demand_faults_resolved = 11;
        vm.cow_faults_resolved = 4;
        vm.file_faults_resolved = 6;
    }
    proc
}

#[test]
fn encode_mach_task_basic_info_bytes_is_zero_lock() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = setup_proc_with_pages(1001, 6);
    let before = snapshot_lock_stats();
    let bytes = encode_mach_task_basic_info_bytes(&proc.task);
    let after = snapshot_lock_stats();

    assert_eq!(bytes.len(), SIZEOF_MACH_TASK_BASIC_INFO);
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    let res = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    assert_eq!(res, 6 * 4096);
}

#[test]
fn encode_task_vm_info_words_is_zero_lock() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = setup_proc_with_pages(1002, 8);
    let before = snapshot_lock_stats();
    let words = encode_task_vm_info_words(&proc.task, 40);
    let after = snapshot_lock_stats();

    assert_eq!(words.len(), 40);
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    assert_eq!(words[2], 1); // region_count
    assert_eq!(words[3], 4096); // page_size
}

#[test]
fn encode_darwin_rusage64_vm_reads_are_zero_spin_lock() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = setup_proc_with_pages(1003, 5);
    let before = snapshot_lock_stats();
    let ru = encode_darwin_rusage64(&proc, RUSAGE_SELF).unwrap();
    let after = snapshot_lock_stats();

    assert_eq!(ru.len(), 144);
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
    let maxrss = i64::from_le_bytes(ru[32..40].try_into().unwrap());
    assert_eq!(maxrss, (5 * 4096) as i64);
    let minflt = i64::from_le_bytes(ru[64..72].try_into().unwrap());
    let majflt = i64::from_le_bytes(ru[72..80].try_into().unwrap());
    assert_eq!(minflt, 15);
    assert_eq!(majflt, 6);
}

#[test]
fn uses_hardware_pmap_lockfree_is_zero_lock_after_mapping_pages() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = setup_proc_with_pages(1004, 4);
    let before = snapshot_lock_stats();
    let hw = proc.task.uses_hardware_pmap_lockfree();
    let res = proc.task.resident_page_count_lockfree();
    let cr3 = proc.task.cr3_phys_lockfree();
    let after = snapshot_lock_stats();

    assert!(!hw);
    assert_eq!(res, 4);
    assert_eq!(cr3, 0);
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn rlimit_check_as_limit_uses_lockfree_resident_pages() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = setup_proc_with_pages(1005, 4);
    let before = snapshot_lock_stats();
    let ok = proc.vfs.rlimit_ledger.check_as_limit(proc.pid, &proc.task, 4096);
    let after = snapshot_lock_stats();

    assert!(ok.is_ok());
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn proc_cr3_phys_is_zero_lock_and_matches_task_mirror() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = setup_proc_with_pages(1006, 4);
    let before = snapshot_lock_stats();
    let cr3 = proc.cr3_phys();
    let after = snapshot_lock_stats();

    assert_eq!(cr3, proc.task.cr3_phys_lockfree());
    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn wave30_kevent_id_exdev_and_oneshot_dispatch2_cancel_guard() {
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::kqueue::{
        EV_ADD, EV_DELETE, EV_DISPATCH, EV_ENABLE, EV_ONESHOT, EV_UDATA_SPECIFIC,
        EVFILT_MACHPORT, KeventQosWire, KqueueInstance, MACH_RCV_MSG_FFLAG,
    };
    use rxnu_mach::{IpcSpace, MachMessage, PortName};

    assert_eq!(Errno::Exdev.code(), 18);

    let kq = KqueueInstance::new();
    assert_eq!(kq.bound_servicer_tid(), 0);
    kq.set_bound_servicer_tid(0x420001);
    assert_eq!(kq.bound_servicer_tid(), 0x420001);
    kq.clear_bound_servicer_tid(0x999999);
    assert_eq!(kq.bound_servicer_tid(), 0x420001);
    kq.clear_bound_servicer_tid(0x420001);
    assert_eq!(kq.bound_servicer_tid(), 0);

    // Verify concurrent EV_DELETE | EV_ENABLE cancels in-flight EV_DISPATCH2 | EV_ONESHOT Mach-port delivery
    let mut ipc = IpcSpace::new(777);
    let recv_port = ipc.allocate_receive_port();
    ipc.post_message(
        recv_port,
        MachMessage {
            msgh_bits: 0x13,
            msgh_id: 777,
            remote_port: recv_port,
            local_port: PortName::NULL,
            payload: vec![1, 2, 3, 4],
        },
    )
    .expect("post_message");

    let udata_ptr = 0x6000_005c_f110u64;
    let add_ev = KeventQosWire {
        ident: recv_port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
        qos: 0,
        udata: udata_ptr,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[add_ev], 0, true);
    let mut polled = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(polled.len(), 1);
    assert_eq!(polled[0].udata, udata_ptr);

    // Simulate concurrent thread cancelling & freeing `dmn` via EV_DELETE | EV_ENABLE | EV_UDATA_SPECIFIC
    let cancel_ev = KeventQosWire {
        ident: recv_port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_DELETE | EV_ENABLE | EV_UDATA_SPECIFIC,
        qos: 0,
        udata: udata_ptr,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let err_out = kq.process_qos_full(&ipc, None, None, &[cancel_ev], 4, true);
    assert!(err_out.is_empty());

    // `try_recv_machport_kmsg_if_knote_live` MUST return Err(()) and NOT dequeue or deliver freed `udata`!
    let recv_res = kq.try_recv_machport_kmsg_if_knote_or_in_flight_live(
        &mut ipc,
        polled[0].ident,
        polled[0].udata,
        polled[0].flags,
    );
    assert!(recv_res.is_err());

    // `claim_or_prune_in_flight_oneshots_for_tid` MUST also prune cancelled oneshots before upcall copyout!
    kq.claim_or_prune_in_flight_oneshots_for_tid(0x6c0004, &mut polled);
    assert!(polled.is_empty());
}
