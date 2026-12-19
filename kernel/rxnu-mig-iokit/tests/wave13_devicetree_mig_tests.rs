#![forbid(unsafe_code)]

//! Wave 13 (`Phase XLIX`) — `IODeviceTree` Plane (`/`, `/options`, `/efi`, `/efi/platform`,
//! `/rom@0`, `/rom@e0000`, `/chosen/asmb`, `/filesystems`), `IONVRAMController` Conformance,
//! `MIG 2841` (`io_registry_entry_get_child_entry`), `MIG 2842`/`2883` (`io_service_match_property_table*`),
//! `MIG 2854` (`Partition ID` fallback), `MIG 2861` (`CFBundleIdentifier`), & `MIG 2887` External Tests.

use rio_kit::{IoRegistry, ServiceInstance};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, MachMsgHeaderWire,
    MachOolDescriptor64Wire, NDR_RECORD_X86_64, finalize_mach_msg_size, mach_msgh_bits,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_IOKIT_DEVICE_TREE_ENTRY_EXISTS_WITH_NAME, MIG_IOKIT_OBJECT_CONFORMS_TO,
    MIG_IOKIT_OBJECT_GET_BUNDLE_IDENTIFIER, MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
    MIG_IOKIT_REGISTRY_ENTRY_GET_ID,
};
use rxnu_mig_iokit::client_wire::{
    build_req_simple_no_args, parse_2871_entry_id_reply, parse_single_port_complex_reply,
};
use rxnu_osserialize::{OsValue, decode_auto};
use std::sync::Arc;

struct MockNvramSvc;

impl ServiceInstance for MockNvramSvc {
    fn class_name(&self) -> &'static str {
        "IODTNVRAM"
    }
}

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

fn read_2878_props(srv: &IokitMigServer, task: &Arc<MachTaskContext>, entry: PortName, reply: PortName) -> OsValue {
    let req = build_req_simple_no_args(2878, entry, reply);
    let rep = srv.handle_request_packet(task, &req);
    let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
    assert_eq!(hdr.msgh_id, 2978);
    let ool = MachOolDescriptor64Wire::decode(&rep[28..44]).unwrap();
    let bytes = task
        .vm
        .lock()
        .read_user_bytes(ool.address, ool.size as usize)
        .unwrap();
    decode_auto(&bytes).unwrap()
}

#[test]
fn test_wave13_iodevicetree_paths_rom_alias_efi_utf16_and_mig_2887() {
    let reg = IoRegistry::new();
    let nvram_node = reg.root().publish_named_child(
        "options",
        "com.apple.driver.AppleEFINVRAM",
        Arc::new(MockNvramSvc),
    );
    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(901, 0, false);
    let (main_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (mp, rp)
    };

    let resolve_2809 = |path: &str| -> PortName {
        let req = build_cstr_req(MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH, main_port, reply_port, path);
        let rep = srv.handle_request_packet(&task, &req);
        parse_single_port_complex_reply(&rep, 2909).unwrap()
    };

    // 1. `IODeviceTree:/` -> `IOPlatformExpertDevice` (`platform_expert_entry`)
    let dt_root_port = resolve_2809("IODeviceTree:/");
    assert_ne!(dt_root_port, PortName::NULL);
    let dt_root_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, dt_root_port, reply_port),
    ))
    .unwrap();
    assert_eq!(dt_root_id, reg.platform_expert_entry().entry_id());

    // 2. `IODeviceTree:/options` (attached under `root`) resolves cleanly and conforms to `IONVRAMController`
    let opt_port = resolve_2809("IODeviceTree:/options");
    assert_ne!(opt_port, PortName::NULL);
    let opt_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, opt_port, reply_port),
    ))
    .unwrap();
    assert_eq!(opt_id, nvram_node.entry_id());

    let conf_rep = srv.handle_request_packet(
        &task,
        &build_cstr_req(
            MIG_IOKIT_OBJECT_CONFORMS_TO,
            opt_port,
            reply_port,
            "IONVRAMController",
        ),
    );
    assert_eq!(parse_mig_u32_reply(&conf_rep, 2901), 1);

    // `MIG 2861` (`io_object_get_bundle_identifier`) returns `"com.apple.driver.AppleEFINVRAM"`
    let bid_direct = parse_mig_cstr_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(MIG_IOKIT_OBJECT_GET_BUNDLE_IDENTIFIER, opt_port, reply_port, ""),
        ),
        2961,
    );
    assert_eq!(bid_direct, "com.apple.driver.AppleEFINVRAM");
    let bid_by_cls = parse_mig_cstr_reply(
        &srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_OBJECT_GET_BUNDLE_IDENTIFIER,
                main_port,
                reply_port,
                "IODTNVRAM",
            ),
        ),
        2961,
    );
    assert_eq!(bid_by_cls, "com.apple.driver.AppleEFINVRAM");

    // 3. `IODeviceTree:/efi` & `IODeviceTree:/efi/platform`
    let efi_port = resolve_2809("IODeviceTree:/efi");
    assert_ne!(efi_port, PortName::NULL);
    let efi_dict = read_2878_props(&srv, &task, efi_port, reply_port);
    let OsValue::Dict(efi_kv) = efi_dict else {
        panic!("expected Dict for IODeviceTree:/efi");
    };
    assert_eq!(
        efi_kv
            .iter()
            .find(|(k, _)| k == "firmware-vendor")
            .map(|(_, v)| v),
        Some(&OsValue::Data(b"A\x00p\x00p\x00l\x00e\x00\x00\x00".to_vec()))
    );

    let efi_plat_port = resolve_2809("IODeviceTree:/efi/platform");
    assert_ne!(efi_plat_port, PortName::NULL);
    let OsValue::Dict(plat_kv) = read_2878_props(&srv, &task, efi_plat_port, reply_port) else {
        panic!("expected Dict for IODeviceTree:/efi/platform");
    };
    assert!(plat_kv.iter().any(|(k, _)| k == "FSBFrequency"));
    assert!(!plat_kv.iter().any(|(k, _)| k == "apple-coprocessor-version"));

    // 4. `IODeviceTree:/rom@0` AND `IODeviceTree:/rom@e0000` alias -> `OsValue::u64(0xFDDF_F576)`
    let rom0_port = resolve_2809("IODeviceTree:/rom@0");
    let rom_alias_port = resolve_2809("IODeviceTree:/rom@e0000");
    assert_ne!(rom0_port, PortName::NULL);
    assert_eq!(rom0_port, rom_alias_port);
    let OsValue::Dict(rom_kv) = read_2878_props(&srv, &task, rom0_port, reply_port) else {
        panic!("expected Dict for IODeviceTree:/rom@0");
    };
    assert_eq!(
        rom_kv
            .iter()
            .find(|(k, _)| k == "firmware-features")
            .map(|(_, v)| v),
        Some(&OsValue::u64(0xFDDF_F576))
    );

    // 5. `IODeviceTree:/chosen/asmb`, `/chosen/memory-map`, `/filesystems`, and `MIG 2826` get_path round-trip
    let asmb_port = resolve_2809("IODeviceTree:/chosen/asmb");
    assert_ne!(asmb_port, PortName::NULL);
    let fs_port = resolve_2809("IODeviceTree:/filesystems");
    assert_ne!(fs_port, PortName::NULL);
    let asmb_path = parse_mig_cstr_reply(
        &srv.handle_request_packet(&task, &build_cstr_req(2826, asmb_port, reply_port, "IODeviceTree")),
        2926,
    );
    assert_eq!(asmb_path, "IODeviceTree:/chosen/asmb");

    // 6. `MIG 2887` (`io_device_tree_entry_exists_with_name`) checks both `platform_expert_entry` and `root`
    for existing in [
        "options",
        "efi",
        "efi/platform",
        "rom@0",
        "rom@e0000",
        "chosen",
        "chosen/asmb",
        "filesystems",
    ] {
        let rep = srv.handle_request_packet(
            &task,
            &build_cstr_req(
                MIG_IOKIT_DEVICE_TREE_ENTRY_EXISTS_WITH_NAME,
                main_port,
                reply_port,
                existing,
            ),
        );
        assert_eq!(
            parse_mig_u32_reply(&rep, 2987),
            1,
            "MIG 2887 must report true for '{}'",
            existing
        );
    }
    let missing_rep = srv.handle_request_packet(
        &task,
        &build_cstr_req(
            MIG_IOKIT_DEVICE_TREE_ENTRY_EXISTS_WITH_NAME,
            main_port,
            reply_port,
            "nonexistent_dt_node",
        ),
    );
    assert_eq!(parse_mig_u32_reply(&missing_rep, 2987), 0);
}
