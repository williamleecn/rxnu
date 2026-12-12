//! Stage M61 (`v11.1.0`) — Host Unit & Integration Tests for Apple `IODTNVRAM` (`IODeviceTree:/options`),
//! `RXNV` IEEE CRC-32 Codec, Base64 `<data>` OSSerialize, GUID Aliasing, Privilege Guards & MIG `2812`/`2828`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::nvram::{
    crc32_ieee, decode_rxnv_image, encode_rxnv_disk_block, encode_rxnv_image, normalize_nvram_key,
    nvram_telemetry_summary, register_iodtnvram_service, register_nvram_persist_hook,
};
use rxnu_bsd::nvram_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, encode_base64, encode_binary, OsValue, PropMap};

static PERSIST_HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);
static LAST_PERSISTED_LEN: AtomicUsize = AtomicUsize::new(0);

fn test_persist_hook(block: &[u8]) -> bool {
    if block.len() != RXNV_DISK_BYTES || &block[0..4] != b"RXNV" {
        return false;
    }
    if decode_rxnv_image(block).is_err() {
        return false;
    }
    LAST_PERSISTED_LEN.store(block.len(), Ordering::SeqCst);
    PERSIST_HOOK_CALLS.fetch_add(1, Ordering::SeqCst);
    true
}

fn push_mig_cstr(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let cnt = (b.len() + 1) as u32;
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.extend_from_slice(b);
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

#[test]
fn test_m61_rxnv_crc32_roundtrip_corruption_rejection_and_guid_normalization() {
    assert_eq!(
        normalize_nvram_key("7C436110-AB2A-4BBB-A880-FE41995C9F82:boot-args"),
        "boot-args"
    );
    assert_eq!(
        normalize_nvram_key("7c436110-ab2a-4bbb-a880-fe41995c9f82:MyCustomVar"),
        "MyCustomVar"
    );
    assert_eq!(
        normalize_nvram_key("40a0ddd2-77f8-4392-b4a3-1e7304206516:boot-volume"),
        "40A0DDD2-77F8-4392-B4A3-1E7304206516:boot-volume"
    );

    let mut props = PropMap::new();
    props.insert("boot-args", OsValue::string("dyld_flags=0x00000008"));
    props.insert(
        "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent",
        OsValue::Data(vec![0x01, 0x00]),
    );
    props.insert("auto-boot?", OsValue::Bool(true));

    let (mut img, crc) = encode_rxnv_image(&props);
    assert_eq!(&img[0..4], b"RXNV");
    assert_eq!(
        crc,
        crc32_ieee(&img[RXNV_HEADER_SIZE..])
    );

    let decoded = decode_rxnv_image(&img).expect("valid RXNV image should decode");
    assert_eq!(
        decoded.get("boot-args").and_then(|v| v.as_str()),
        Some("dyld_flags=0x00000008")
    );
    assert_eq!(
        decoded.get("8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent"),
        Some(&OsValue::Data(vec![0x01, 0x00]))
    );
    assert_eq!(decoded.get("auto-boot?"), Some(&OsValue::Bool(true)));

    // Flip 1 bit in payload -> strict IEEE CRC-32 verification must reject corruption!
    let last = img.len() - 1;
    img[last] ^= 0x01;
    assert_eq!(decode_rxnv_image(&img), Err("rxnv_crc_mismatch"));

    // Base64 `<data>` XML OSSerialize round-trip
    let b64 = encode_base64(b"RXNU_NVRAM_M61");
    let xml = format!(
        "<plist version=\"1.0\"><dict><key>blob</key><data>\n  {}\n</data><key>empty</key><data/></dict></plist>",
        b64
    );
    let parsed = decode_auto(xml.as_bytes()).expect("parse XML <data>");
    let OsValue::Dict(d) = parsed else {
        panic!("expected dict");
    };
    assert_eq!(
        d.iter().find(|(k, _)| k == "blob").map(|(_, v)| v),
        Some(&OsValue::Data(b"RXNU_NVRAM_M61".to_vec()))
    );
    assert_eq!(
        d.iter().find(|(k, _)| k == "empty").map(|(_, v)| v),
        Some(&OsValue::Data(Vec::new()))
    );
}

#[test]
fn test_m61_iodtnvram_mig_2809_2811_2812_2828_guards_persist_and_sysctl() {
    PERSIST_HOOK_CALLS.store(0, Ordering::SeqCst);
    LAST_PERSISTED_LEN.store(0, Ordering::SeqCst);

    let registry = IoRegistry::new();
    let mut uefi_seed = PropMap::new();
    uefi_seed.insert(
        "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent",
        OsValue::Data(vec![0x02, 0x00]),
    );
    let (boot_rxnv, _) = encode_rxnv_disk_block(&uefi_seed);
    let _nvram_node = register_iodtnvram_service(&registry, Some(&boot_rxnv));
    register_nvram_persist_hook(Some(test_persist_hook));

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();

    let root_proc = BsdProcess::spawn_new(6101, 0, Arc::clone(&vfs), false);
    mig.register_task(&root_proc.task);
    let reply_p = root_proc.task.ipc.lock().allocate_receive_port();

    // 1. `MIG 2809`: `io_registry_entry_from_path("IODeviceTree:/options")`
    let mut req_2809 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: root_proc.host_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 2809,
    }
    .encode(&mut req_2809);
    req_2809.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstr(&mut req_2809, "IODeviceTree:/options");
    finalize_mach_msg_size(&mut req_2809);
    let rep_2809 = mig.handle_request_packet(&root_proc.task, &req_2809);
    let opt_port = PortName(u32::from_le_bytes(rep_2809[28..32].try_into().unwrap()));
    assert!(opt_port != PortName::NULL, "IODeviceTree:/options must resolve");

    // 2. `MIG 2811` (`get_properties` XML OOL): synthetic `IOClass` omitted, UEFI `BootCurrent` `<data>` present!
    let mut req_2811 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: opt_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 2811,
    }
    .encode(&mut req_2811);
    finalize_mach_msg_size(&mut req_2811);
    let rep_2811 = mig.handle_request_packet(&root_proc.task, &req_2811);
    let ool_va = u64::from_le_bytes(rep_2811[28..36].try_into().unwrap());
    let ool_sz = u32::from_le_bytes(rep_2811[40..44].try_into().unwrap()) as usize;
    let xml_bytes = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(ool_va, ool_sz)
        .unwrap();
    let xml_str = String::from_utf8_lossy(&xml_bytes);
    assert!(!xml_str.contains("<key>IOClass</key>"));
    assert!(xml_str.contains("8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent"));
    assert!(xml_str.contains("<data>AgA=</data>"));

    // 3. `MIG 2828` (`io_registry_entry_set_properties`) using Binary `kOSSerializeBinarySignature`
    let mut write_map = PropMap::new();
    write_map.insert("m61_bin_key", OsValue::Data(b"BIN_PAYLOAD".to_vec()));
    write_map.insert(
        "7C436110-AB2A-4BBB-A880-FE41995C9F82:m61_str_key",
        OsValue::string("aliased_ok"),
    );
    let bin_payload = encode_binary(&write_map.into_os_value()).unwrap();

    let mut req_2828 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: opt_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 2828,
    }
    .encode(&mut req_2828);
    req_2828.extend_from_slice(&NDR_RECORD_X86_64);
    req_2828.extend_from_slice(&(bin_payload.len() as u32).to_le_bytes());
    req_2828.extend_from_slice(&bin_payload);
    while (req_2828.len() & 3) != 0 {
        req_2828.push(0);
    }
    finalize_mach_msg_size(&mut req_2828);
    let rep_2828 = mig.handle_request_packet(&root_proc.task, &req_2828);
    assert_eq!(rep_2828.len(), 40);
    assert_eq!(i32::from_le_bytes(rep_2828[32..36].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(rep_2828[36..40].try_into().unwrap()), 0);
    assert!(PERSIST_HOOK_CALLS.load(Ordering::SeqCst) >= 1);
    assert_eq!(LAST_PERSISTED_LEN.load(Ordering::SeqCst), RXNV_DISK_BYTES);

    // 4. `MIG 2812` (`io_registry_entry_get_property_bytes`): read `m61_str_key` unprefixed!
    let mut req_2812 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: opt_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 2812,
    }
    .encode(&mut req_2812);
    req_2812.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstr(&mut req_2812, "m61_str_key");
    req_2812.extend_from_slice(&512u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_2812);
    let rep_2812 = mig.handle_request_packet(&root_proc.task, &req_2812);
    let byte_cnt = u32::from_le_bytes(rep_2812[36..40].try_into().unwrap()) as usize;
    assert_eq!(&rep_2812[40..40 + byte_cnt], b"aliased_ok\0");

    // 5. Drop privileges via `SYS_SETUID` (`#23`) to `uid = 501` and verify `MIG 2828` returns `IoNotPrivileged`!
    let user_proc = BsdProcess::spawn_new(6102, 0, Arc::clone(&vfs), false);
    mig.register_task(&user_proc.task);
    assert!(matches!(
        router.dispatch(&user_proc, &bsd_frame(23, 501, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(user_proc.task.effective_uid(), 501);
    let user_opt_port = {
        let mut r = req_2809.clone();
        r[8..12].copy_from_slice(&user_proc.host_self_port.raw().to_le_bytes());
        let rep = mig.handle_request_packet(&user_proc.task, &r);
        PortName(u32::from_le_bytes(rep[28..32].try_into().unwrap()))
    };
    let mut unpriv_req = req_2828.clone();
    unpriv_req[8..12].copy_from_slice(&user_opt_port.raw().to_le_bytes());
    let unpriv_rep = mig.handle_request_packet(&user_proc.task, &unpriv_req);
    assert_eq!(
        i32::from_le_bytes(unpriv_rep[36..40].try_into().unwrap()),
        KernReturn::IoNotPrivileged.code()
    );

    // 6. Verify `sysctl kern.nvram_summary` (`[1, 142]`)
    let ubuf = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();
    let mib_bytes = [1i32.to_le_bytes(), 142i32.to_le_bytes()].concat();
    root_proc.task.vm.lock().write_user_bytes(ubuf, &mib_bytes).unwrap();
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(ubuf + 16, &512u64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(202, ubuf, 2, ubuf + 64, ubuf + 16, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let out_len = u64::from_le_bytes(
        root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(ubuf + 16, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let out_raw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf + 64, out_len)
        .unwrap();
    let summary = String::from_utf8_lossy(&out_raw);
    assert!(summary.contains("writes=") && summary.contains("flushes="));
    assert!(nvram_telemetry_summary().contains("denials="));

    register_nvram_persist_hook(None);
}
