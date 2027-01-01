#![forbid(unsafe_code)]

//! Stages M3–M4 End-to-End IOKit MIG `2800` & Mach-O / BSD Verification Suites.

use super::*;

#[path = "m4_p64.rs"]
mod m4_p64;
pub(crate) use self::m4_p64::*;

pub(crate) fn run_m3_verification_suite(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
) -> Arc<IokitMigServer> {
    const AHCI_SHARED_MEM_MAGIC: u64 = 0x4148_4349_5348_4D33;

    let executor = Arc::new(KernelExecutor::new());
    let mig_server = IokitMigServer::new(Arc::clone(registry), Arc::clone(&executor));

    let task = MachTaskContext::new(777, 501, true);
    let (main_port, task_port, reply_port, wake_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 777,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let wp = ipc.allocate_receive_port();
        let _ = ipc.make_send_from_receive(wp).unwrap();
        (mp, tp, rp, wp)
    };

    let mut match_dict = PropMap::new();
    match_dict.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let match_bin = encode_binary(&match_dict.into_os_value()).unwrap();

    let rep_2881 = mig_server.handle_request_packet(
        &task,
        &build_req_2881_matching_bin(main_port, reply_port, &match_bin),
    );
    let iter_port = parse_single_port_complex_reply(&rep_2881, 2981).expect("MIG 2881 -> 2981");

    let rep_2802 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_port, reply_port),
    );
    let svc_port = parse_single_port_complex_reply(&rep_2802, 2902).expect("MIG 2802 -> 2902");

    let rep_2871 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, svc_port, reply_port),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2871).unwrap().msgh_id, 2971);
    let entry_id = parse_2871_entry_id_reply(&rep_2871).expect("MIG 2871 -> 2971 entry id");
    assert!(entry_id >= 0x1_0000_0100);

    let rep_2878 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(
            MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN,
            svc_port,
            reply_port,
        ),
    );
    let (props_ool_va, props_ool_len) =
        parse_single_ool_complex_reply(&rep_2878, 2978).expect("MIG 2878 -> 2978 OOL");
    let props_user_bytes = task
        .vm
        .lock()
        .read_user_bytes(props_ool_va, props_ool_len)
        .expect("read OOL properties mapped into TaskVmSpace");
    let props_val = decode_binary(&props_user_bytes).unwrap();
    let ahci_vs = props_val
        .dict_get("AHCIVersion")
        .and_then(|v| v.as_u64())
        .unwrap();
    let shm_phys_expected = props_val
        .dict_get("SharedTelemetryPhys")
        .and_then(|v| v.as_u64())
        .unwrap();

    let rep_2862 = mig_server.handle_request_packet(
        &task,
        &build_req_2862_service_open(svc_port, task_port, reply_port, 0),
    );
    let conn_port = parse_single_port_complex_reply(&rep_2862, 2962).expect("MIG 2862 -> 2962");
    kprintln!(
        "[M3 PASS 1/5] MIG 2800 wire router (2881->2802->2871->2878 OOL @ 0x{:x}->2862) verified (entry=0x{:x})",
        props_ool_va,
        entry_id
    );

    let rep_2863 = mig_server.handle_request_packet(
        &task,
        &build_req_2863_map_memory(conn_port, task_port, reply_port, 0, 0),
    );
    let (shm_user_va, shm_size) =
        parse_2863_map_memory_reply(&rep_2863).expect("MIG 2863 -> 2963 map shared memory");
    assert_eq!(shm_size, 4096);
    {
        let vm_guard = task.vm.lock();
        let (frames, writable, in_pmap) = vm_guard
            .shared_region_info(shm_user_va)
            .expect("SharedDriverPhys region tracked");
        assert_eq!(frames, &[shm_phys_expected]);
        assert!(!writable && in_pmap);
    }
    assert_eq!(
        ctx.pmap().read_u64_checked(shm_user_va).unwrap(),
        AHCI_SHARED_MEM_MAGIC
    );
    assert_eq!(ctx.pmap().read_u64_checked(shm_user_va + 8).unwrap(), ahci_vs);
    kprintln!(
        "[M3 PASS 2/5] IOConnectMapMemory64 (MIG 2863) mapped .rkext phys 0x{:x} -> user VA 0x{:x} (magic=0x{:x})",
        shm_phys_expected,
        shm_user_va,
        AHCI_SHARED_MEM_MAGIC
    );

    let small_ool_va = task
        .vm
        .lock()
        .map_ool_readonly(Arc::new(vec![0x11u8; 2048]))
        .unwrap();
    let bad_2865 = mig_server.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            conn_port,
            reply_port,
            3,
            &[],
            &[],
            small_ool_va,
            2048,
            0,
            2,
            0,
            0,
        ),
    );
    assert_eq!(bad_2865.len(), 36);
    assert_eq!(
        i32::from_le_bytes(bad_2865[32..36].try_into().unwrap()),
        KernReturn::IoBadArgument.code()
    );

    let mut bulk_data = vec![0u8; 8192];
    for (i, b) in bulk_data.iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xFF) as u8;
    }
    let expected_fnv = fnv1a_64_expected(&bulk_data);
    let bulk_ool_in_va = task.vm.lock().map_ool_readonly(Arc::new(bulk_data)).unwrap();
    let bulk_ool_out_va = task.vm.lock().alloc_user_rw_buffer(8192).unwrap();

    let rep_2865_ool = mig_server.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            conn_port,
            reply_port,
            3,
            &[],
            &[],
            bulk_ool_in_va,
            8192,
            0,
            2,
            bulk_ool_out_va,
            8192,
        ),
    );
    let (inb_empty, sc_ool, ool_written_sz) =
        parse_2865_connect_method_reply(&rep_2865_ool).expect("MIG 2865 bulk OOL");
    assert!(inb_empty.is_empty());
    assert_eq!(sc_ool, vec![expected_fnv, 8192]);
    assert_eq!(ool_written_sz, 5120);

    let rep_2872 = mig_server.handle_request_packet(
        &task,
        &build_req_2872_var_output(conn_port, reply_port, 3, &[], bulk_ool_in_va, 8192),
    );
    let (var_out_va, var_out_len) =
        parse_single_ool_complex_reply(&rep_2872, 2972).expect("MIG 2872 -> 2972 var_output OOL");
    assert_eq!(var_out_len, 5120);
    assert!(var_out_va >= 0x0000_0002_0000_0000);
    kprintln!(
        "[M3 PASS 3/5] 8192B OOL zero-copy input (FNV1a=0x{:016x}) & 5120B var_output OOL (MIG 2865/2872) verified",
        expected_fnv
    );

    let rep_2867 = mig_server.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(conn_port, wake_port, reply_port, 150, 0x7777),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2867).unwrap().msgh_id, 2967);

    let async_ref: [u64; 8] = [
        wake_port.raw() as u64,
        0xDEAD_BEEF_CAFE_2866,
        0x0000_0000_0000_0042,
        0,
        0,
        0,
        0,
        0,
    ];
    let rep_2866 = mig_server.handle_request_packet(
        &task,
        &build_req_2866_connect_async_method(conn_port, reply_port, wake_port, &async_ref, 2, &[0]),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2866).unwrap().msgh_id, 2966);

    let polled = executor.run_until_idle();
    assert!(polled >= 2);

    let wake_msg = task
        .ipc
        .lock()
        .try_recv_message(wake_port)
        .unwrap()
        .expect("OSNotificationHeader64 queued on wake_port");
    assert_eq!(wake_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    assert_eq!(wake_msg.payload.len(), 100);
    let notif = decode_io_async_completion_payload(&wake_msg.payload).unwrap();
    assert_eq!(notif.async_reference[1], 0xDEAD_BEEF_CAFE_2866);
    assert_eq!(notif.result, 0);
    assert_eq!(notif.args[0], ahci_vs);
    kprintln!(
        "[M3 PASS 4/5] IOConnectCallAsyncMethod (MIG 2866) -> KernelExecutor -> wake_port (msgh_id=53, 100B packed, PI=0x{:x}) verified",
        notif.args[1]
    );

    let mig_buf_va = task.vm.lock().alloc_user_rw_buffer(4096).unwrap();
    let ring3_mig_req = build_req_2865_connect_method(
        conn_port,
        reply_port,
        1,
        &[0x04],
        &[],
        0,
        0,
        0,
        1,
        0,
        0,
    );
    task.vm
        .lock()
        .write_user_bytes(mig_buf_va, &ring3_mig_req)
        .unwrap();

    const RING3_PROGRAM: [u8; 124] = [
        0x49, 0x89, 0xfc, 0x49, 0x89, 0xf5, 0x49, 0x89, 0xd6, 0x49, 0x8b, 0x06, 0x49, 0x89, 0x85,
        0x00, 0x08, 0x00, 0x00, 0x49, 0x8b, 0x46, 0x08, 0x49, 0x89, 0x85, 0x08, 0x08, 0x00, 0x00,
        0xb8, 0x64, 0x00, 0x00, 0x01, 0x4c, 0x89, 0xe7, 0x31, 0xf6, 0xba, 0xaa, 0x55, 0x00, 0x00,
        0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x0f, 0x05, 0x49, 0x89, 0x85, 0x10,
        0x08, 0x00, 0x00, 0xb8, 0x2f, 0x00, 0x00, 0x01, 0x4c, 0x89, 0xef, 0xbe, 0x03, 0x00, 0x00,
        0x00, 0x41, 0x8b, 0x55, 0x04, 0x41, 0xba, 0x00, 0x04, 0x00, 0x00, 0x45, 0x31, 0xc0, 0x45,
        0x31, 0xc9, 0x0f, 0x05, 0x49, 0x89, 0x85, 0x18, 0x08, 0x00, 0x00, 0x41, 0x8b, 0x45, 0x14,
        0x49, 0x89, 0x85, 0x20, 0x08, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x02, 0xbf, 0x33, 0x00,
        0x00, 0x00, 0x0f, 0x05,
    ];

    register_syscall_handler(m3_ring3_syscall_dispatcher);
    {
        let mut g = ACTIVE_RING3_SESSION.write();
        *g = Some(ActiveRing3Session {
        mig_server: Arc::clone(&mig_server),
        task: Arc::clone(&task),
        syscalls_handled: 0,
    });
        crate::HAS_ACTIVE_RING3_SESSION.store(true, core::sync::atomic::Ordering::Release);
    }

    let ring3_exit = execute_ring3_trampoline(
        &RING3_PROGRAM,
        0x0000_0001_0000_0000,
        0x0000_0001_0000_2000,
        conn_port.raw() as u64,
        mig_buf_va,
        shm_user_va,
    )
    .expect("CPL=3 Ring 3 trampoline execution");
    assert_eq!(ring3_exit, 0x33);

    let syscalls_dispatched = {
        let mut g = ACTIVE_RING3_SESSION.write();
        let taken = g.take();
        crate::HAS_ACTIVE_RING3_SESSION.store(false, core::sync::atomic::Ordering::Release);
        taken
        }
        .expect("active session")
        .syscalls_handled;
    assert_eq!(syscalls_dispatched, 2);

    let ring3_obs = task.vm.lock().read_user_bytes(mig_buf_va + 0x800, 40).unwrap();
    let obs_trap100 = u64::from_le_bytes(ring3_obs[16..24].try_into().unwrap());
    assert_eq!(obs_trap100, ahci_vs ^ 0x55aa);

    let mig_reply_raw = task.vm.lock().read_user_bytes(mig_buf_va, 64).unwrap();
    let (_, ring3_ghc_scalars, _) =
        parse_2865_connect_method_reply(&mig_reply_raw).expect("parse Ring 3 MIG 2965 reply");
    assert_ne!(ring3_ghc_scalars[0] & (1 << 31), 0);

    let rep_2864 = mig_server.handle_request_packet(
        &task,
        &build_req_2864_unmap_memory(conn_port, task_port, reply_port, 0, shm_user_va),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2864).unwrap().msgh_id, 2964);
    assert!(ctx.pmap().translate(shm_user_va).is_none());

    let rep_2816 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, conn_port, reply_port),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2816).unwrap().msgh_id, 2916);

    kprintln!(
        "[M3 PASS 5/5] Live CPL=3 Ring 3 SYSCALL/SYSRETQ verified: SHM read + Trap #100 (0x{:x}) + mach_msg2 #47 MIG 2865 (GHC=0x{:08x}) -> SYS_exit(0x{:x})",
        obs_trap100,
        ring3_ghc_scalars[0],
        ring3_exit
    );

    mig_server
}
