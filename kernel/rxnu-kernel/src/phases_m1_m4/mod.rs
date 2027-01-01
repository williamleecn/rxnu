#![forbid(unsafe_code)]

//! Stages M1–M4 Hardware TCB, Mach IPC, IOKit MIG `2800` & BSD/Mach-O Verification Suites.

use crate::*;

mod m3_m4;
pub(crate) use self::m3_m4::{run_m3_verification_suite, run_m4_verification_suite};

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
        write_combining: false,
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
