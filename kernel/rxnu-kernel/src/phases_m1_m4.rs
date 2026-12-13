//! Stages M1–M4 Hardware TCB, Mach IPC, IOKit MIG `2800` & BSD/Mach-O Verification Suites.

use crate::*;

pub(crate) fn run_m1_regression_checks(ctx: &HalContext) {
    let before = allocated_frame_count();
    let f1 = alloc_frame().unwrap();
    let pa = f1.phys_addr();
    dealloc_frame(f1);
    let f2 = alloc_frame().unwrap();
    assert_eq!(f2.phys_addr(), pa);

    let pmap = ctx.pmap();
    let wx_bad = PagePerms {
        writable: true,
        executable: true,
        user: false,
        uncacheable: false,
    };
    assert_eq!(pmap.map_4k(RKEXT_LOAD_BASE, pa, wx_bad), Err(HalError::WxViolation));
    pmap.map_4k(COMM_PAGE64_BASE_ADDR, pa, PagePerms::USER_RO_COMMPAGE)
        .unwrap();
    pmap.unmap_4k(COMM_PAGE64_BASE_ADDR).unwrap();
    dealloc_frame(f2);
    assert!(allocated_frame_count() <= before + 3);

    trigger_breakpoint_selftest();
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MACH, 100)),
        XnuSyscall::IokitUserClientTrap
    );
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_UNIX, 536)),
        XnuSyscall::UnixBsd(536)
    );
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MDEP, 3)),
        XnuSyscall::MachineDep(3)
    );

    let io = Revocable::new(IoMem::alloc_ram_backed_test_window(64).unwrap());
    io.try_access().unwrap().write_u32(0, 0xCAFE_BABE).unwrap();
    assert!(io.revoke());
    assert!(io.try_access().is_none());

    let mut dma: DmaCoherent<[u64; 4]> = DmaCoherent::alloc_zeroed().unwrap();
    dma.write([1, 2, 3, 4]);
    assert_eq!(dma.read(), [1, 2, 3, 4]);

    let exec = KernelExecutor::new();
    let counter = Arc::new(AtomicU64::new(0));
    let c2 = Arc::clone(&counter);
    exec.spawn(async move {
        YieldOnce::new().await;
        c2.fetch_add(42, Ordering::SeqCst);
    });
    exec.run_until_idle();
    assert_eq!(counter.load(Ordering::SeqCst), 42);
    assert!(monotonic_ns() > 0 && snapshot_commpage_time(1).nt_scale != 0);

    let mut btree = BTreeMap::new();
    btree.insert(1u32, vec![10u8, 20u8]);
    assert_eq!(btree.get(&1).unwrap().len(), 2);

    kprintln!("[M1 REGRESSION PASS] TCB memory, W^X Pmap, IDT, Revocable, DMA & Async Executor OK");
}

pub(crate) fn m2_test_1_osserialize_binary_and_xml() {
    let mut dict = PropMap::new();
    dict.insert("IOProviderClass", OsValue::sym("IOPCIDevice"));
    dict.insert("vendor-id", OsValue::u32(0x8086));
    dict.insert("device-id", OsValue::u32(0x2922));
    let val = dict.into_os_value();

    let bin = encode_binary(&val).expect("OSSerializeBinary encode");
    assert_eq!(&bin[0..4], &[0xD3, 0x00, 0x00, 0x00]);
    let roundtrip = decode_binary(&bin).expect("OSSerializeBinary decode");
    assert_eq!(roundtrip, val);

    let xml = b"<dict><key>IOProviderClass</key><string>Q35AhciController</string></dict>\0";
    let parsed_xml = decode_auto(xml).expect("XML decode");
    assert_eq!(
        parsed_xml.dict_get("IOProviderClass").and_then(|v| v.as_str()),
        Some("Q35AhciController")
    );
    kprintln!(
        "[M2 PASS 1/5] rxnu-osserialize Binary (0x000000D3, {} bytes) & XML codecs verified",
        bin.len()
    );
}

pub(crate) fn m2_test_2_mach_ipc_space_and_wake_port() {
    let mut task_space = IpcSpace::new(42);
    let wake_port = task_space.allocate_receive_port();
    let send_once = task_space.make_send_once(wake_port).unwrap();

    task_space
        .post_message(
            send_once,
            MachMessage {
                msgh_bits: 0x12,
                msgh_id: 2866,
                remote_port: send_once,
                local_port: wake_port,
                payload: vec![0xAA, 0xBB, 0xCC, 0xDD],
            },
        )
        .unwrap();

    let msg = task_space
        .try_recv_message(wake_port)
        .unwrap()
        .expect("wake_port message queued");
    assert_eq!(msg.msgh_id, 2866);
    assert_eq!(msg.payload, vec![0xAA, 0xBB, 0xCC, 0xDD]);

    task_space.deallocate_port(wake_port).unwrap();
    let next_port = task_space.allocate_receive_port();
    assert_ne!(next_port.generation(), wake_port.generation());
    assert_eq!(
        task_space.try_recv_message(wake_port),
        Err(KernReturn::InvalidName)
    );
    kprintln!("[M2 PASS 2/5] rxnu-mach generational IpcSpace, ABA defense & wake_port queue verified");
}

pub(crate) fn m2_test_3_pcie_ecam_enumeration(
    ctx: &HalContext,
) -> (Arc<IoRegistry>, Arc<BusManager<PciBus>>) {
    let registry = IoRegistry::new();
    let pci_mgr = BusManager::new(PciBus, &registry);
    let plat = ctx.boot_info().platform;

    let count = enumerate_pcie_ecam(
        plat.pcie_ecam_phys,
        plat.pcie_ecam_start_bus,
        plat.pcie_ecam_end_bus,
        &pci_mgr,
    )
    .expect("PCIe ECAM enumeration must succeed on Q35");
    assert!(count >= 3, "Q35 root bus must expose >= 3 PCIe functions");

    let match_xml =
        b"<dict><key>IOProviderClass</key><string>IOPCIDevice</string><key>IOPCIMatch</key><string>0x29228086</string></dict>";
    let match_dict = decode_auto(match_xml).unwrap();
    let iter = registry.find_matching_services(&match_dict);
    assert_eq!(iter.len(), 1, "must locate Intel ICH9 AHCI 8086:2922 in IoRegistry");
    let ahci_pci_node = iter.next().unwrap();
    kprintln!(
        "[M2 PASS 3/5] bus-pcie scanned ECAM 0x{:x}: {} functions registered, matched {} (entry_id=0x{:x})",
        plat.pcie_ecam_phys,
        count,
        ahci_pci_node.name(),
        ahci_pci_node.entry_id()
    );

    (registry, pci_mgr)
}

pub(crate) fn m2_test_4_dynamic_rkext_load_and_bind(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    pci_mgr: &Arc<BusManager<PciBus>>,
) -> rxnu_rkext_loader::LoadedRkextModule {
    let rkext_bytes = ctx
        .boot_archive_bytes()
        .expect("\\EFI\\RXNU\\INITRD.RKX (.rkext module) must be preloaded by rxnu-boot-uefi");

    let allowlist = default_kernel_symbol_allowlist();
    let loaded = load_rkext_elf(rkext_bytes, &allowlist)
        .expect("rxnu-rkext-loader must validate ABI, relocate & W^X lock q35_ahci.rkext");

    assert!(loaded.base_vaddr() >= RKEXT_DYNAMIC_WINDOW_START);
    kprintln!(
        "[rxnu-rkext-loader] Loaded '{}' ({}) at 0x{:x} ({} KiB, entry=0x{:x}) with strict W^X",
        loaded.metadata.module_name,
        loaded.metadata.bundle_id,
        loaded.base_vaddr(),
        loaded.mapped_size_bytes() / 1024,
        loaded.entry_vaddr()
    );

    let kapi = PciRkextKernelApi {
        registry: Arc::clone(registry),
        pci_manager: Arc::clone(pci_mgr),
        register_pci_driver: kernel_register_pci_driver,
    };
    loaded
        .run_init(&kapi)
        .expect("q35_ahci.rkext __rkext_module_init must succeed");

    kprintln!("[M2 PASS 4/5] Native ELF64 .rkext dynamically relocated, W^X locked & bound to live PCIe hardware");
    loaded
}

pub(crate) fn m2_test_5_end_to_end_iokit_connect_call(registry: &Arc<IoRegistry>) {
    let mut user_space = IpcSpace::new(501);
    let creds = TaskCredentials {
        pid: 501,
        uid: 501,
        is_root: false,
    };

    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let req_bin = encode_binary(&match_map.into_os_value()).unwrap();
    let decoded_req = decode_binary(&req_bin).unwrap();

    let iter_obj = registry.find_matching_services(&decoded_req);
    let iter_port_name = user_space
        .insert_send_right(iter_obj.into_iterator_port())
        .unwrap();

    let iter_port = user_space.lookup_send(iter_port_name).unwrap();
    let KernelObject::IoIterator(ref k_iter) = *iter_port.kobject() else {
        panic!("expected IoIterator kobject");
    };
    let reg_iter = k_iter
        .as_any()
        .downcast_ref::<RegistryIterator>()
        .unwrap();
    let svc_entry = reg_iter
        .next()
        .expect("Q35AhciController must be present in IoRegistry");
    assert!(reg_iter.next().is_none());

    let svc_port_name = user_space
        .insert_send_right(svc_entry.into_service_port())
        .unwrap();

    let svc_port = user_space.lookup_send(svc_port_name).unwrap();
    let KernelObject::IoService(ref k_svc) = *svc_port.kobject() else {
        panic!("expected IoService kobject");
    };
    let entry_ref = k_svc.as_any().downcast_ref::<RegistryEntry>().unwrap();
    let props_bin = entry_ref.serialize_properties_binary().unwrap();
    let props_decoded = decode_binary(&props_bin).unwrap();
    let ahci_vs_prop = props_decoded
        .dict_get("AHCIVersion")
        .and_then(|v| v.as_u64())
        .expect("AHCIVersion property exported");
    assert!(ahci_vs_prop >= 0x0001_0000, "valid AHCI spec version >= 1.0");

    let connect_port = entry_ref.open_user_client(&creds, 0, None).unwrap();
    let io_connect_t = user_space.insert_send_right(connect_port).unwrap();

    {
        let conn = user_space.lookup_send(io_connect_t).unwrap();
        let KernelObject::IoUserClient(ref k_uc) = *conn.kobject() else {
            panic!("expected IoUserClient kobject");
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client();

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        let mut args0 = MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut scalars_out,
            struct_out: &mut struct_out,
        };
        dispatch_sync_checked(uc.as_ref(), 0, &mut args0).expect("Selector 0 call_sync");
        assert_eq!(scalars_out.len(), 4);
        assert_eq!(scalars_out[0], ahci_vs_prop);

        let mut reg_out = Vec::new();
        let mut empty_struct = Vec::new();
        let mut args1 = MethodArgs {
            scalars_in: &[0x04],
            struct_in: &[],
            scalars_out: &mut reg_out,
            struct_out: &mut empty_struct,
        };
        dispatch_sync_checked(uc.as_ref(), 1, &mut args1).expect("Selector 1 read GHC");
        assert_ne!(reg_out[0] & (1 << 31), 0, "GHC.AE bit must be active in live ABAR");

        let mut bad_out = Vec::new();
        let mut bad_args = MethodArgs {
            scalars_in: &[1, 2, 3],
            struct_in: &[],
            scalars_out: &mut bad_out,
            struct_out: &mut empty_struct,
        };
        assert_eq!(
            dispatch_sync_checked(uc.as_ref(), 1, &mut bad_args),
            Err(KernReturn::IoBadArgument)
        );

        let trap_vs = uc.call_trap(0, 0, 0, 0, 0, 0, 0).expect("Mach Trap #100");
        assert_eq!(trap_vs, ahci_vs_prop);
    }

    user_space.deallocate_port(io_connect_t).unwrap();
    let post_close_props = decode_binary(&entry_ref.serialize_properties_binary().unwrap()).unwrap();
    assert_eq!(
        post_close_props
            .dict_get("ClosedClientSessions")
            .and_then(|v| v.as_u64()),
        Some(1),
        "dropping last io_connect_t send right must invoke .rkext UserClient::client_close"
    );

    kprintln!(
        "[M2 PASS 5/5] Full IOKit workflow verified: OSSerialize match -> IOServiceOpen -> IOConnectCall & Trap #100 (AHCI VS=0x{:08x}) -> IOServiceClose",
        ahci_vs_prop
    );
}

pub(crate) fn fnv1a_64_expected(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub(crate) fn build_req_2867_set_notification_port(
    connect_port: PortName,
    notify_port: PortName,
    reply_port: PortName,
    notification_type: u32,
    reference: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: notify_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&notification_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&reference.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub(crate) fn build_req_2864_unmap_memory(
    connect_port: PortName,
    from_task_port: PortName,
    reply_port: PortName,
    memory_type: u32,
    address: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: from_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&memory_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&address.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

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
    *ACTIVE_RING3_SESSION.lock() = Some(ActiveRing3Session {
        mig_server: Arc::clone(&mig_server),
        task: Arc::clone(&task),
        syscalls_handled: 0,
    });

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

    let syscalls_dispatched = ACTIVE_RING3_SESSION
        .lock()
        .take()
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

pub(crate) fn run_m4_verification_suite(
    ctx: &HalContext,
    mig_server: &Arc<IokitMigServer>,
) -> MappedCommpage {
    let ram_bytes = ctx.boot_info().total_usable_ram_bytes();

    // --- [M4 TEST 1/5] Global 64-bit XNU `Commpage` v14 at `0x0000_7FFF_FFE0_0000` ---
    let commpage = MappedCommpage::install_global(ram_bytes, 1, 0x0000_0001)
        .expect("install global 64-bit Commpage");
    let mut cp_hdr = [0u8; 0x70];
    ctx.pmap()
        .copy_from_mapped_vaddr(commpage.base_vaddr(), &mut cp_hdr)
        .unwrap();
    assert_eq!(&cp_hdr[0..16], COMM_PAGE64_SIGNATURE_BYTES);
    let cp_ver = u16::from_le_bytes([cp_hdr[0x1E], cp_hdr[0x1F]]);
    let cp_nt_scale = u32::from_le_bytes(cp_hdr[0x58..0x5C].try_into().unwrap());
    let cp_nt_gen = u32::from_le_bytes(cp_hdr[0x68..0x6C].try_into().unwrap());
    assert_eq!(cp_ver, COMM_PAGE_THIS_VERSION);
    assert!(cp_nt_scale != 0 && cp_nt_gen == 2);
    kprintln!(
        "[M4 PASS 1/5] Global 64-bit Commpage v{} mapped at 0x{:x} (phys=0x{:x}, nt_scale=0x{:08x})",
        cp_ver,
        commpage.base_vaddr(),
        commpage.phys_addr(),
        cp_nt_scale
    );

    // --- [M4 TEST 2/5] Modular `RamFs` VFS & POSIX File Descriptor Table ---
    let vfs = RamFs::new(true);
    populate_standard_system_ramfs(&vfs).expect("populate system RamFs");
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        assert_eq!(fds.open("/nonexistent", O_RDONLY), Err(Errno::Enoent));
        let fd = fds.open("/etc/rxnu-release", O_RDONLY).unwrap();
        let mut buf = [0u8; 64];
        let n = fds.read(fd, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().starts_with("RXNU 4.0.0"));
        assert_eq!(fds.lseek(fd, 0, SEEK_SET), Ok(0));
        fds.close(fd).unwrap();
    }
    kprintln!(
        "[M4 PASS 2/5] rxnu-bsd RamFs VFS mounted (/dev/console, /usr/lib/dyld, dyld_shared_cache_x86_64, /sbin/iokit_diag)"
    );

    // --- [M4 TEST 3/5] Dual-Stage 64-bit `Mach-O` (`MH_EXECUTE | MH_PIE`) + `/usr/lib/dyld` `execve` ---
    let proc = BsdProcess::spawn_new(1001, 501, Arc::clone(&vfs), true);
    let launch = proc
        .execve_from_vfs(
            PATH_IOKIT_DIAG,
            &[PATH_IOKIT_DIAG, "--ahci"],
            &["TERM=xterm-256color", "DYLD_SHARED_REGION=use"],
        )
        .expect("execve /sbin/iokit_diag with /usr/lib/dyld");

    let expected_exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;
    assert_eq!(launch.mh_execute_header_vaddr, expected_exe_base);
    assert_eq!(launch.dyld_header_vaddr, Some(DYLD_LINK_BASE));
    assert_eq!(launch.entry_rip, DYLD_LINK_BASE + 0x200);
    assert_eq!(launch.initial_user_rsp & 0xF, 0);
    kprintln!(
        "[M4 PASS 3/5] execve loaded PIE Mach-O '{}' @ 0x{:x} + dyld @ 0x{:x} (entry=0x{:x}, rsp=0x{:x})",
        PATH_IOKIT_DIAG,
        launch.mh_execute_header_vaddr,
        DYLD_LINK_BASE,
        launch.entry_rip,
        launch.initial_user_rsp
    );

    // --- [M4 TEST 4/5] Live CPL=3 Ring 3 Execution (`/usr/lib/dyld` -> `#536` -> `LC_MAIN` -> IOKit -> `stdout`) ---
    let router = XnuSyscallRouter::new(Arc::clone(mig_server));
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    router.push_active_process(Arc::clone(&proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&router),
        stats: SyscallStats::default(),
    });

    let exit_code = run_mapped_ring3_process(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
    )
    .expect("run /usr/lib/dyld -> /sbin/iokit_diag in CPL=3 Ring 3");

    let _ = router.pop_active_process();
    let final_stats = ACTIVE_BSD_SESSION
        .lock()
        .take()
        .expect("BSD session")
        .stats;
    assert_eq!(
        exit_code, 0,
        "CPL=3 /usr/lib/dyld -> /sbin/iokit_diag must exit cleanly with status 0"
    );
    kprintln!(
        "[M4 PASS 4/5] CPL=3 PID={} exited with code {} (MachTraps={}, BsdSyscalls={}, MdepTraps={})",
        proc.pid,
        exit_code,
        final_stats.mach_traps,
        final_stats.bsd_syscalls,
        final_stats.mdep_traps
    );

    // --- [M4 TEST 5/5] Audit Ring 3 `dyld`, `#536` Shared Cache Slide, TLS `%gs`, & IOKit AHCI Telemetry ---
    let dyld_obs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(DYLD_LINK_BASE + 0x1180, 40)
        .unwrap();
    let dyld_cp_ver = u64::from_le_bytes(dyld_obs[0..8].try_into().unwrap());
    let dyld_gs_tls = u64::from_le_bytes(dyld_obs[8..16].try_into().unwrap());
    let dyld_sr_errno = u64::from_le_bytes(dyld_obs[16..24].try_into().unwrap());
    let dyld_sr_base = u64::from_le_bytes(dyld_obs[24..32].try_into().unwrap());
    let dyld_main_va = u64::from_le_bytes(dyld_obs[32..40].try_into().unwrap());

    assert_eq!(dyld_cp_ver, COMM_PAGE_THIS_VERSION as u64);
    assert_eq!(dyld_gs_tls, DYLD_TLS_CANARY);
    assert_eq!(dyld_sr_errno, Errno::Einval.code() as u64);
    assert_eq!(
        dyld_sr_base,
        SHARED_REGION_BASE_X86_64 + (DYLD_SHARED_CACHE_SLIDE as u64)
    );
    assert_eq!(dyld_main_va, expected_exe_base + 0x200);

    let diag_bss_va = expected_exe_base + 0x2000;
    let diag_obs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(diag_bss_va + 0x400, 64)
        .unwrap();
    let obs_argc = u64::from_le_bytes(diag_obs[0..8].try_into().unwrap());
    let obs_pid = u64::from_le_bytes(diag_obs[8..16].try_into().unwrap());
    let obs_sc_magic = u64::from_le_bytes(diag_obs[16..24].try_into().unwrap());
    let obs_entropy = u64::from_le_bytes(diag_obs[24..32].try_into().unwrap());
    let obs_ahci_vs = u64::from_le_bytes(diag_obs[32..40].try_into().unwrap());
    let obs_ahci_pi = u64::from_le_bytes(diag_obs[48..56].try_into().unwrap());
    let obs_trap100 = u64::from_le_bytes(diag_obs[56..64].try_into().unwrap());

    assert_eq!(obs_argc, 2);
    assert_eq!(obs_pid, 1001);
    assert_eq!(obs_sc_magic, SHARED_CACHE_TAG_MAGIC);
    assert_ne!(obs_entropy, 0);
    assert!(obs_ahci_vs >= 0x0001_0000);
    assert_ne!(obs_ahci_pi, 0);
    assert_eq!(obs_trap100, obs_ahci_vs ^ 0xa5a5);
    assert_eq!(vfs.captured_console_output(), USER_STDOUT_BANNER);

    kprintln!(
        "[M4 PASS 5/5] Verified dyld TLS gs:[0]=0x{:x}, #536 SharedCache @ 0x{:x} (rebased 'SHCACHE4'), & User IOKit AHCI VS=0x{:08x} PI=0x{:x}",
        dyld_gs_tls,
        dyld_sr_base,
        obs_ahci_vs,
        obs_ahci_pi
    );

    commpage
}
