#![forbid(unsafe_code)]

//! Wave 13 (`Phase XLIX`) — `IODeviceTree` Plane (`/`, `/options`, `/efi`, `/efi/platform`,
//! `/rom@0`, `/rom@e0000`, `/chosen/asmb`, `/filesystems`), `IONVRAMController` Conformance,
//! `MIG 2841` (`io_registry_entry_get_child_entry`), `MIG 2842`/`2883` (`io_service_match_property_table*`),
//! `MIG 2854` (`Partition ID` fallback), `MIG 2861` (`CFBundleIdentifier`), & `MIG 2887` External Tests.

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MACH_MSG_VIRTUAL_COPY, MachMsgHeaderWire, MachOolDescriptor64Wire, NDR_RECORD_X86_64,
    finalize_mach_msg_size, mach_msgh_bits,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH, MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ENTRY,
    MIG_IOKIT_REGISTRY_ENTRY_GET_LOCATION_IN_PLANE, MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE,
    MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_OOL,
};
use rxnu_mig_iokit::client_wire::{build_req_simple_no_args, parse_single_port_complex_reply};
use rxnu_osserialize::{OsValue, PropMap, encode_binary};
use std::sync::Arc;

fn push_mig_cstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((bytes.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

fn build_cstr_req(msgh_id: i32, target: PortName, reply: PortName, arg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + arg.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstr(&mut out, arg);
    finalize_mach_msg_size(&mut out);
    out
}

fn parse_mig_cstr_reply(rep: &[u8], expected_id: i32) -> String {
    let hdr = MachMsgHeaderWire::decode(rep).unwrap();
    assert_eq!(hdr.msgh_id, expected_id);
    assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), 0);
    let cnt = u32::from_le_bytes(rep[40..44].try_into().unwrap()) as usize;
    let raw = &rep[44..44 + cnt];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn parse_mig_u32_reply(rep: &[u8], expected_id: i32) -> u32 {
    let hdr = MachMsgHeaderWire::decode(rep).unwrap();
    assert_eq!(hdr.msgh_id, expected_id);
    assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), 0);
    u32::from_le_bytes(rep[36..40].try_into().unwrap())
}

#[test]
fn test_wave13_mig_2841_child_entry_2842_2883_match_table_and_2854_partition_id_fallback() {
    let reg = IoRegistry::new();
    let mut vol_props = PropMap::new();
    vol_props.insert("BSD Name", OsValue::string("disk3s1"));
    vol_props.insert("Partition ID", OsValue::u64(1));
    let apfs_vol = RegistryEntry::new("Macintosh HD - Data", "AppleAPFSVolume", vol_props);
    RegistryEntry::attach_child(reg.root(), Arc::clone(&apfs_vol));

    let unlocated = RegistryEntry::new("AppleAPFSMedia", "AppleAPFSMedia", PropMap::new());
    RegistryEntry::attach_child(reg.root(), Arc::clone(&unlocated));

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(902, 0, false);
    let (main_port, reply_port, vol_port, unloc_port, pe_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let vp = ipc.insert_send_right(apfs_vol.into_service_port()).unwrap();
        let up = ipc.insert_send_right(unlocated.into_service_port()).unwrap();
        let pp = ipc
            .insert_send_right(reg.platform_expert_entry().into_service_port())
            .unwrap();
        (mp, rp, vp, up, pp)
    };

    // 1. `MIG 2854` (`IORegistryEntryGetLocationInPlane`) falls back to `"Partition ID"` -> `"1"`!
    let loc_vol = parse_mig_cstr_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_REGISTRY_ENTRY_GET_LOCATION_IN_PLANE,
                vol_port,
                reply_port,
                "IOService",
            ),
        ),
        2954,
    );
    assert_eq!(loc_vol, "1");

    // Node without `@`, `"IOLocation"`, or `"Partition ID"` still returns `KernReturn::IoNotFound`
    let rep_unloc = srv.handle_request_packet(
        &task,
        &build_cstr_req(
            MIG_IOKIT_REGISTRY_ENTRY_GET_LOCATION_IN_PLANE,
            unloc_port,
            reply_port,
            "IOService",
        ),
    );
    assert_eq!(
        i32::from_le_bytes(rep_unloc[32..36].try_into().unwrap()),
        KernReturn::IoNotFound.code()
    );

    // 2. `MIG 2841` (`io_registry_entry_get_child_entry`)
    let efi_port = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
                main_port,
                reply_port,
                "IODeviceTree:/efi",
            ),
        ),
        2909,
    )
    .unwrap();
    let efi_child_iter = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ENTRY,
                efi_port,
                reply_port,
                "IODeviceTree",
            ),
        ),
        2913,
    )
    .unwrap();
    let efi_child_port = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2802, efi_child_iter, reply_port)),
        2902,
    )
    .unwrap();
    let efi_child_name = parse_mig_cstr_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2810, efi_child_port, reply_port)),
        2910,
    );
    assert_eq!(efi_child_name, "platform");

    // `MIG 2813` + `2802` on `platform_expert_entry` returns first child, and leaf iterator yields NULL
    let pe_child_iter = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ENTRY,
                pe_port,
                reply_port,
                "IODeviceTree",
            ),
        ),
        2913,
    )
    .unwrap();
    let pe_child = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2802, pe_child_iter, reply_port)),
        2902,
    )
    .unwrap();
    assert_ne!(pe_child, PortName::NULL);

    let leaf_iter = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ENTRY,
                efi_child_port,
                reply_port,
                "IODeviceTree",
            ),
        ),
        2913,
    )
    .unwrap();
    let leaf_next = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &build_req_simple_no_args(2802, leaf_iter, reply_port)),
        2902,
    )
    .unwrap();
    assert_eq!(leaf_next, PortName::NULL);

    // 3. `MIG 2844` (`io_service_match_property_table` XML) & `MIG 2858` (`_ool`)
    let xml_yes = "<dict><key>IOProviderClass</key><string>IOMedia</string><key>BSD Name</key><string>disk3s1</string></dict>";
    let xml_no = "<dict><key>IOProviderClass</key><string>IOFramebuffer</string></dict>";
    assert_eq!(
        parse_mig_u32_reply(
            &srv.handle_request_packet(
                &task,
                &build_cstr_req(MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE, vol_port, reply_port, xml_yes)
            ),
            2944
        ),
        1
    );
    assert_eq!(
        parse_mig_u32_reply(
            &srv.handle_request_packet(
                &task,
                &build_cstr_req(MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE, vol_port, reply_port, xml_no)
            ),
            2944
        ),
        0
    );

    let match_dict = OsValue::Dict(vec![
        ("IOProviderClass".to_string(), OsValue::sym("IOStorage")),
        ("BSD Name".to_string(), OsValue::string("disk3s1")),
    ]);
    let match_bin = encode_binary(&match_dict).unwrap();
    let ool_va = task
        .vm
        .lock()
        .map_ool_readonly(Arc::new(match_bin.clone()))
        .unwrap();
    let mut req_2883 = Vec::with_capacity(56);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: vol_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_OOL,
    }
    .encode(&mut req_2883);
    req_2883.extend_from_slice(&1u32.to_le_bytes());
    MachOolDescriptor64Wire {
        address: ool_va,
        deallocate: false,
        copy_options: MACH_MSG_VIRTUAL_COPY,
        size: match_bin.len() as u32,
    }
    .encode(&mut req_2883);
    req_2883.extend_from_slice(&NDR_RECORD_X86_64);
    req_2883.extend_from_slice(&(match_bin.len() as u32).to_le_bytes());
    finalize_mach_msg_size(&mut req_2883);

    let rep_2883 = srv.handle_request_packet(&task, &req_2883);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2883).unwrap().msgh_id, 2958);
    assert_eq!(i32::from_le_bytes(rep_2883[32..36].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(rep_2883[36..40].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(rep_2883[40..44].try_into().unwrap()), 1);
}
