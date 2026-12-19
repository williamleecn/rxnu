#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{OsValue, PropMap};

fn call_uc(
    uc: &dyn UserClient,
    selector: u32,
    scalars_in: &[u64],
    struct_in: &[u8],
) -> Result<(Vec<u64>, Vec<u8>), KernReturn> {
    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in,
        struct_in,
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    dispatch_sync_checked(uc, selector, &mut args)?;
    Ok((scalars_out, struct_out))
}

#[test]
fn test_iohid_ring_pop_and_wraparound() {
    let hid = IoHidSystemService::new();
    let uc = hid.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_USER_CONNECT_TYPE, None).unwrap();

    let (sh, _) = call_uc(uc.as_ref(), K_IOHID_UC_CREATE_SHMEM, &[], &[]).unwrap();
    assert_eq!(sh, vec![(EV_GLOBALS_PAGES * 4096) as u64, EV_GLOBALS_RING_CAPACITY as u64, EV_GLOBALS_HEADER_SIZE as u64]);

    for i in 0..245u64 {
        hid.post_evdev_event(EV_KEY, 30, 1, 10_000 + i);
    }
    let (head, tail, total) = hid.event_counts();
    assert_eq!(total, 245);
    assert_ne!(head, tail);

    let (pop_sc, pop_st) = call_uc(uc.as_ref(), K_IOHID_UC_POP_EVENT, &[], &[]).unwrap();
    assert_eq!((pop_sc, pop_st.len()), (vec![1], NX_EQ_ELEMENT_SIZE));
    let popped = NxEventRecord::decode(&pop_st).unwrap();
    assert_eq!((popped.ev_type, popped.data0, popped.uni_chars[0]), (NX_KEYDOWN, 1 | ((b'a' as u64) << 48), b'a' as u16));

    let (st_sc, _) = call_uc(uc.as_ref(), K_IOHID_UC_GET_EVENT_STATUS, &[], &[]).unwrap();
    assert_eq!(st_sc[6], 245);
}

struct DelegatingPciHidDevice {
    hid: IrqSpinLock<Option<Arc<IoHidSystemService>>>,
}

impl ServiceInstance for DelegatingPciHidDevice {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }
    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        let svc = self.hid.lock().clone().ok_or(KernReturn::IoUnsupported)?;
        svc.new_user_client(creds, connect_type, init_props)
    }
}

#[test]
fn test_iohid_nxopen_event_status_mig_2809_2862_2817_with_pci_delegator() {
    use rxnu_mach::wire::{
        finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
    };
    use rxnu_mach::{IpcPort, KernelObject};
    use rxnu_osserialize::decode_binary;

    let registry = IoRegistry::new();
    let pci_bus = RegistryEntry::new("PCI", "AppleACPIPCI", PropMap::new());
    RegistryEntry::attach_child(registry.root(), Arc::clone(&pci_bus));
    let pci_hid_svc = Arc::new(DelegatingPciHidDevice {
        hid: IrqSpinLock::new(None),
    });
    let pci_hid_entry = pci_bus.publish_named_child(
        "virtio-hid@0",
        "com.rxnu.drv.virtio-hid",
        Arc::clone(&pci_hid_svc) as Arc<dyn ServiceInstance>,
    );

    // Publish canonical IOHIDSystem AFTER PCI + virtio-hid (reproducing production_boot order).
    let (hid_svc, hid_entry) = publish_hid_system(&registry);
    *pci_hid_svc.hid.lock() = Some(Arc::clone(&hid_svc));

    // 1. IOServiceMatching("IOHIDSystem") resolves to canonical `/IOResources/IOHIDSystem` FIRST!
    let match_dict = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::string("IOHIDSystem"),
    )]);
    assert_eq!(
        registry.find_matching_services(&match_dict).next().unwrap().entry_id(),
        hid_entry.entry_id()
    );

    // 2. MIG 2809("IOService:/IOResources/IOHIDSystem") -> MIG 2862(type=0 & type=1) -> MIG 2817 -> MIG 2879("HIDParameters")
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(32, 88, false);
    let main_port = task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();

    let mut req_2809 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: main_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
    }
    .encode(&mut req_2809);
    req_2809.extend_from_slice(&NDR_RECORD_X86_64);
    let path_b = b"IOService:/IOResources/IOHIDSystem";
    req_2809.extend_from_slice(&0u32.to_le_bytes());
    req_2809.extend_from_slice(&((path_b.len() + 1) as u32).to_le_bytes());
    req_2809.extend_from_slice(path_b);
    req_2809.push(0);
    while (req_2809.len() & 3) != 0 {
        req_2809.push(0);
    }
    finalize_mach_msg_size(&mut req_2809);
    let svc_port = parse_single_port_complex_reply(
        &mig.handle_request_packet(&task, &req_2809),
        MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH + 100,
    )
    .unwrap();

    // Also verify opening user client on `pci_hid_entry` STILL yields `hid_entry` on MIG 2817!
    let pci_port = task.ipc.lock().insert_send_right(pci_hid_entry.into_service_port()).unwrap();
    for (open_target, conn_type) in [(svc_port, 0u32), (svc_port, 1u32), (pci_port, 1u32)] {
        let conn = parse_single_port_complex_reply(
            &mig.handle_request_packet(
                &task,
                &build_req_2862_service_open(open_target, PortName::NULL, reply_port, conn_type),
            ),
            MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
        )
        .unwrap();

        let mut req_2817 = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: conn,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2817,
        }
        .encode(&mut req_2817);
        finalize_mach_msg_size(&mut req_2817);
        let owner_port = parse_single_port_complex_reply(
            &mig.handle_request_packet(&task, &req_2817),
            2917,
        )
        .unwrap();
        let port_arc = task.ipc.lock().lookup_send(owner_port).unwrap();
        let kobj = port_arc.kobject();
        let KernelObject::IoService(ops) = kobj else {
            panic!("expected IoService on MIG 2817");
        };
        let owner_entry = ops.as_any().downcast_ref::<RegistryEntry>().unwrap();
        assert_eq!(owner_entry.entry_id(), hid_entry.entry_id());

        let props = owner_entry.snapshot_user_properties();
        assert_eq!(
            props.get("HIDClickTime").and_then(|v| v.as_u64()),
            Some(500_000_000)
        );
        let Some(OsValue::Array(click_space)) = props.get("HIDClickSpace") else {
            panic!("expected 2-element Array for HIDClickSpace");
        };
        assert_eq!(click_space.len(), 2);
        let bin = owner_entry.serialize_properties_binary().unwrap();
        let decoded = decode_binary(&bin).unwrap();
        let hid_params = decoded.dict_get("HIDParameters").expect("HIDParameters dict");
        assert_eq!(hid_params.dict_get("HIDClickTime").and_then(|v| v.as_u64()), Some(500_000_000));
        assert!(matches!(hid_params.dict_get("HIDClickSpace"), Some(OsValue::Array(a)) if a.len() == 2));
    }
}
