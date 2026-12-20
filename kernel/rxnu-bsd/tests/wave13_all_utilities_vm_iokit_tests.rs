#![forbid(unsafe_code)]

//! Wave 13 (`Phase XLIX`, `M241 -> M245`, `v48.0.0` GA) External Integration Tests (Part 1):
//! `IODeviceTree`, `IODTNVRAM`, `#483 SYS_CSRCTL`, `disk3s1` `MIG 2854`, `MIG 2841`, and `MIG 2861`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials};
use rxnu_bsd::nvram::register_iodtnvram_service;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::SYS_CSRCTL;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

const CSR_SYSCALL_CHECK: u64 = 0;
const CSR_SYSCALL_GET_ACTIVE_CONFIG: u64 = 1;
const CSR_SYSCALL_GET_PENDING_CONFIG: u64 = 2;
const CSR_ALLOW_TASK_FOR_PID: u32 = 0x0000_0004;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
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

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

type TestEnv = (
    Arc<IoRegistry>,
    Arc<IokitMigServer>,
    Arc<RamFs>,
    Arc<XnuSyscallRouter>,
    Arc<BsdProcess>,
);

fn new_test_env(pid: u32) -> TestEnv {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(true);
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    (reg, mig, vfs, router, proc)
}

fn vm_alloc(proc: &BsdProcess, size: usize) -> u64 {
    proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, size, 0, VmProt::RW).unwrap()
}

fn vm_write(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

fn push_mig_cstring(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&((b.len() + 1) as u32).to_le_bytes());
    buf.extend_from_slice(b);
    buf.push(0);
    while (buf.len() & 3) != 0 {
        buf.push(0);
    }
}

fn mig_call(mig: &IokitMigServer, task: &Arc<MachTaskContext>, remote: PortName, id: i32, payload: &[u8]) -> Vec<u8> {
    let reply_pn = task.ipc.lock().allocate_receive_port();
    let mut pkt = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply_pn,
        msgh_voucher_port: 0,
        msgh_id: id,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&NDR_RECORD_X86_64);
    pkt.extend_from_slice(payload);
    finalize_mach_msg_size(&mut pkt);
    mig.handle_request_packet(task, &pkt)
}

fn decode_single_port_reply(reply: &[u8], expected_reply_id: i32) -> PortName {
    let hdr = MachMsgHeaderWire::decode(reply).expect("decode MIG reply header");
    assert_eq!(hdr.msgh_id, expected_reply_id);
    if !hdr.is_complex() {
        let ret = if reply.len() >= 36 {
            i32::from_le_bytes([reply[32], reply[33], reply[34], reply[35]])
        } else {
            -1
        };
        panic!("expected complex MIG reply {expected_reply_id}, got error ret={ret}");
    }
    assert_eq!(u32::from_le_bytes([reply[24], reply[25], reply[26], reply[27]]), 1);
    MachPortDescriptorWire::decode(&reply[28..40]).expect("decode port descriptor").name
}

fn decode_mig_cstring_reply(reply: &[u8], expected_reply_id: i32) -> Result<String, i32> {
    let hdr = MachMsgHeaderWire::decode(reply).expect("decode MIG cstring reply header");
    assert_eq!(hdr.msgh_id, expected_reply_id);
    let ret = i32::from_le_bytes([reply[32], reply[33], reply[34], reply[35]]);
    if ret != 0 {
        return Err(ret);
    }
    let cnt = u32::from_le_bytes([reply[40], reply[41], reply[42], reply[43]]) as usize;
    let raw = &reply[44..44 + cnt];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Ok(String::from_utf8_lossy(&raw[..end]).into_owned())
}

fn mig_2809_entry_from_path(reg: &IoRegistry, mig: &IokitMigServer, task: &Arc<MachTaskContext>, path: &str) -> PortName {
    let main_pn = task.ipc.lock().insert_send_right(reg.root().into_service_port()).unwrap();
    let mut arg = Vec::new();
    push_mig_cstring(&mut arg, path);
    decode_single_port_reply(&mig_call(mig, task, main_pn, 2809, &arg), 2909)
}

fn mig_2879_get_property_bin(mig: &IokitMigServer, task: &Arc<MachTaskContext>, entry_pn: PortName, plane: &str, prop_name: &str) -> OsValue {
    let mut arg = Vec::new();
    push_mig_cstring(&mut arg, plane);
    push_mig_cstring(&mut arg, prop_name);
    arg.extend_from_slice(&0u32.to_le_bytes());
    let reply = mig_call(mig, task, entry_pn, 2879, &arg);
    let hdr = MachMsgHeaderWire::decode(&reply).unwrap();
    assert_eq!(hdr.msgh_id, 2979);
    assert!(hdr.is_complex());
    let ool = MachOolDescriptor64Wire::decode(&reply[28..44]).unwrap();
    let raw = task.vm.lock().read_user_bytes(ool.address, ool.size as usize).unwrap();
    decode_auto(&raw).expect("decode binary OSSerialize property")
}

fn entry_from_port(task: &Arc<MachTaskContext>, pn: PortName) -> Arc<RegistryEntry> {
    assert_ne!(pn, PortName::NULL, "expected non-null IORegistry port");
    let port = task.ipc.lock().lookup_send(pn).expect("lookup send right");
    let KernelObject::IoService(ref k_svc) = *port.kobject() else {
        panic!("expected KernelObject::IoService");
    };
    k_svc.as_any().downcast_ref::<RegistryEntry>().unwrap().upgrade_self().unwrap()
}

fn os_val_to_u64_le(v: &OsValue) -> u64 {
    match v {
        OsValue::Number { value, .. } => *value,
        OsValue::Data(b) if b.len() >= 8 => u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        OsValue::Data(b) if b.len() >= 4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
        other => panic!("expected numeric or LE Data OsValue, got {:?}", other),
    }
}

struct CustomBundleTestService;
impl ServiceInstance for CustomBundleTestService {
    fn class_name(&self) -> &'static str {
        "Wave13CustomBundleService"
    }
}

#[test]
fn test_m241_iodevicetree_rom_firmware_features_cfnumber_and_platform_expert_root() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1301);

    let dt_root_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/");
    let dt_root = entry_from_port(&proc.task, dt_root_pn);
    assert!(dt_root.conforms_to("IOPlatformExpertDevice"), "got class={}", dt_root.class_name());
    let root_props = dt_root.snapshot_properties();
    for key in ["model", "board-id", "compatible"] {
        assert!(root_props.get(key).is_some(), "missing {key} on IOPlatformExpertDevice");
    }

    let rom_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/rom@0");
    let rom = entry_from_port(&proc.task, rom_pn);
    let fw_prop = rom.snapshot_properties().get("firmware-features").cloned().expect("rom@0 firmware-features");
    let wire_fw_prop = mig_2879_get_property_bin(&mig, &proc.task, rom_pn, "IODeviceTree", "firmware-features");

    for prop in [&fw_prop, &wire_fw_prop] {
        match *prop {
            OsValue::Number { value, bit_width } => {
                assert_eq!(bit_width, 64, "firmware-features must be 64-bit CFNumber");
                assert_ne!(value & 0x000C_0000, 0, "bits 18..19 missing: {value:#x}");
                assert_eq!((value >> 20) & 1, 1, "bit 20 must be 1 in firmware-features: {value:#x}");
                assert_eq!(value & 0x0041_0000, 0x0041_0000, "bits 0x0041_0000 missing: {value:#x}");
            }
            ref other => panic!("firmware-features must be OsValue::Number(64), got {other:?}"),
        }
    }
}

#[test]
fn test_m242_iodevicetree_efi_utf16le_apple_and_non_t2_platform_node() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1302);

    let efi_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/efi");
    let efi_props = entry_from_port(&proc.task, efi_pn).snapshot_properties();
    assert_eq!(efi_props.get("firmware-vendor"), Some(&OsValue::Data(b"A\0p\0p\0l\0e\0\0\0".to_vec())));
    assert!(efi_props.get("firmware-abi").is_some());

    let plat_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/efi/platform");
    let plat_props = entry_from_port(&proc.task, plat_pn).snapshot_properties();
    assert!(plat_props.get("FSBFrequency").is_some());
    assert!(plat_props.get("DevicePathsSupported").is_some());
    assert!(plat_props.get("apple-coprocessor-version").is_none());

    for dt_path in ["IODeviceTree:/chosen", "IODeviceTree:/chosen/asmb", "IODeviceTree:/filesystems"] {
        let pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, dt_path);
        assert_ne!(pn, PortName::NULL, "{dt_path} must exist");
        let _ = entry_from_port(&proc.task, pn);
    }
}

#[test]
fn test_m242_iodtnvram_case_insensitive_guid_firmware_features_and_secure_var_write() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1303);
    let nvram_entry = register_iodtnvram_service(&reg, None);
    assert!(nvram_entry.conforms_to("IONVRAMController"));
    assert!(nvram_entry.conforms_to("IODTNVRAM"));
    assert_ne!(mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/options"), PortName::NULL);

    let fw_feat = nvram_entry
        .lookup_service_property("4d1ede05-38c7-4a6a-9cc6-4bcca8b38c14:FirmwareFeatures")
        .expect("lowercase FirmwareFeatures");
    let fw_mask = nvram_entry
        .lookup_service_property("4d1ede05-38c7-4a6a-9cc6-4bcca8b38c14:FirmwareFeaturesMask")
        .expect("lowercase FirmwareFeaturesMask");
    assert_eq!(os_val_to_u64_le(&fw_feat) & os_val_to_u64_le(&fw_mask) & 0x0041_0000, 0x0041_0000);

    for key in [
        "94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy",
        "5eeb160f-45fb-4ce9-b4e3-610359abf6f8:StartupManagerPolicy",
    ] {
        assert!(nvram_entry.lookup_service_property(key).is_some(), "missing {key}");
    }

    let test_var = "94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureVariableWriteInRecoveryTest";
    let mut write_map = PropMap::new();
    write_map.insert(test_var, OsValue::Data(alloc::vec![0xAA]));
    let root_creds = TaskCredentials { pid: 1303, uid: 0, is_root: true };
    nvram_entry.set_properties(&root_creds, &write_map.into_os_value()).expect("root secure var write");
    assert_eq!(nvram_entry.lookup_service_property(test_var), Some(OsValue::Data(alloc::vec![0xAA])));
}

#[test]
fn test_m242_csrctl_op0_op1_op2_pending_config_and_disk3s1_iolocation() {
    let (reg, mig, _vfs, router, proc) = new_test_env(1304);
    let mut st = SyscallStats::default();
    let va = vm_alloc(&proc, 4096);

    vm_write(&proc, va, &CSR_ALLOW_TASK_FOR_PID.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CSRCTL, CSR_SYSCALL_CHECK, va, 4, 0, 0, 0), &mut st), 0);

    for (off, op) in [(16u64, CSR_SYSCALL_GET_ACTIVE_CONFIG), (32u64, CSR_SYSCALL_GET_PENDING_CONFIG)] {
        vm_write(&proc, va + off, &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(call_ok(&router, &proc, bsd(SYS_CSRCTL, op, va + off, 4, 0, 0, 0), &mut st), 0);
        let cfg = u32::from_le_bytes(vm_read(&proc, va + off, 4).try_into().unwrap());
        assert_ne!(cfg, 0xDEAD_BEEF);
    }

    register_iostorage_hierarchy(&reg, 2_147_483_648);
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("AppleAPFSVolume"));
    let iter = reg.find_matching_services(&match_map.into_os_value());
    let mut disk3s1_opt = None;
    while let Some(ent) = iter.next() {
        if ent.snapshot_properties().get("BSD Name").and_then(|v| v.as_str()) == Some("disk3s1") {
            disk3s1_opt = Some(ent);
            break;
        }
    }
    let disk3s1 = disk3s1_opt.expect("synthesized disk3s1 AppleAPFSVolume");
    let d3_pn = proc.task.ipc.lock().insert_send_right(disk3s1.into_service_port()).unwrap();
    let mut arg = Vec::new();
    push_mig_cstring(&mut arg, "IOService");
    let loc = decode_mig_cstring_reply(&mig_call(&mig, &proc.task, d3_pn, 2854, &arg), 2954)
        .expect("MIG 2854 on disk3s1 must not return IoNotFound (-536870160)");
    assert_eq!(loc, "1");
}

#[test]
fn test_m242_mig_2841_get_child_entry_and_2861_bundle_identifier() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1305);

    let efi_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/efi");
    let mut arg_2813 = Vec::new();
    push_mig_cstring(&mut arg_2813, "IODeviceTree");
    let iter_pn = decode_single_port_reply(&mig_call(&mig, &proc.task, efi_pn, 2813, &arg_2813), 2913);
    let child_pn = decode_single_port_reply(&mig_call(&mig, &proc.task, iter_pn, 2802, &[]), 2902);
    assert_eq!(entry_from_port(&proc.task, child_pn).name(), "platform");

    let custom_entry = reg.platform_expert_entry().publish_named_child(
        "Wave13CustomBundleNode",
        "com.apple.driver.Wave13CustomBundle",
        Arc::new(CustomBundleTestService),
    );
    let custom_pn = proc.task.ipc.lock().insert_send_right(custom_entry.into_service_port()).unwrap();
    let mut arg_2861 = Vec::new();
    push_mig_cstring(&mut arg_2861, "Wave13CustomBundleService");
    let bundle_id = decode_mig_cstring_reply(&mig_call(&mig, &proc.task, custom_pn, 2861, &arg_2861), 2961)
        .expect("MIG 2861 reply");
    assert_eq!(bundle_id, "com.apple.driver.Wave13CustomBundle");
}
