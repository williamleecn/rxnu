//! Wave 13 (`Phase XLIX`, `M241 -> M245`, `v48.0.0` GA) External Integration Tests (`tests/` only):
//! - `IODeviceTree:/` (`IOPlatformExpertDevice`), `IODeviceTree:/rom@0` 64-bit `CFNumber`
//!   `"firmware-features"`, `IODeviceTree:/efi` UTF-16LE `"Apple"` & non-T2 `efi/platform`,
//!   `IODeviceTree:/chosen`, `chosen/asmb`, and `IODeviceTree:/filesystems`.
//! - `IODTNVRAM` (`IONVRAMController` inheritance, case-insensitive GUID `FirmwareFeatures`,
//!   `FirmwareFeaturesMask`, `AppleSecureBootPolicy`, `StartupManagerPolicy`, & root secure write).
//! - `#483 SYS_CSRCTL` (`op = 0, 1, 2` `CSR_SYSCALL_GET_PENDING_CONFIG`) & `disk3s1` `MIG 2854` `"IOLocation"`.
//! - `MIG 2841` (`io_registry_entry_get_child_entry`) & `MIG 2861` (`io_object_get_bundle_identifier`).
//! - Chunked `> 64 KiB` (`96 KiB`) single-call `SYS_WRITE` / `SYS_READ` & `#381 SYS_MAC_SYSCALL`
//!   (`"Sandbox"`, `0x105` `_rootless_set_storage_class` -> `"com.apple.rootless"` xattr).
//! - `dylib_cache::is_cacheable_immutable_hfs_path` for `/System/Cryptexes/` & `/Applications/`.
//! - Live `kern.bootargs` NVRAM reflection, `machdep.cpu.*`, `security.mac.*`, and declarative `rootfs_26/`.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::path::Path;

use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials};
use rxnu_bsd::dylib_cache::is_cacheable_immutable_hfs_path;
use rxnu_bsd::nvram::register_iodtnvram_service;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CLOSE, SYS_CSRCTL, SYS_FGETXATTR, SYS_GETXATTR, SYS_LSEEK, SYS_MAC_SYSCALL, SYS_MKDIR,
    SYS_OPEN, SYS_READ, SYS_SYSCTL, SYS_SYSCTLBYNAME, SYS_WRITE,
};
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
const DARWIN_O_RDWR: u64 = 0x0002;
const DARWIN_O_CREAT: u64 = 0x0200;
const DARWIN_O_TRUNC: u64 = 0x0400;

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

fn write_user_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    vm_write(proc, va, &bytes);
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

fn sysctlbyname_bytes(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, name: &str) -> Vec<u8> {
    let (name_va, len_va, out_va) = (sc, sc + 0x100, sc + 0x200);
    write_user_cstr(proc, name_va, name);
    vm_write(proc, len_va, &512u64.to_le_bytes());
    assert_eq!(call_ok(router, proc, bsd(SYS_SYSCTLBYNAME, name_va, name.len() as u64, out_va, len_va, 0, 0), st), 0);
    let actual_len = u64::from_le_bytes(vm_read(proc, len_va, 8).try_into().unwrap()) as usize;
    vm_read(proc, out_va, actual_len)
}

fn trim_nul_str(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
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
    let mut arg_2841 = Vec::new();
    push_mig_cstring(&mut arg_2841, "IODeviceTree");
    let child_pn = decode_single_port_reply(&mig_call(&mig, &proc.task, efi_pn, 2841, &arg_2841), 2941);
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

#[test]
fn test_m243_chunked_large_sys_write_and_sys_read_96kib_compiled_sandbox() {
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1306);
    let mut st = SyscallStats::default();
    const PAYLOAD_LEN: usize = 98_304; // 96 KiB > 65,536

    let base_va = vm_alloc(&proc, 262_144);
    let (path_va, src_va, dst_va) = (base_va, base_va + 0x1000, base_va + 0x20000);
    write_user_cstr(&proc, path_va, "/private/var/root/w13_compiled_sb_96kib.sb");
    let pattern: Vec<u8> = (0..PAYLOAD_LEN).map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8).collect();
    vm_write(&proc, src_va, &pattern);

    let oflags = DARWIN_O_CREAT | DARWIN_O_RDWR | DARWIN_O_TRUNC;
    let fd = call_ok(&router, &proc, bsd(SYS_OPEN, path_va, oflags, 0o644, 0, 0, 0), &mut st) as u64;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, fd, src_va, PAYLOAD_LEN as u64, 0, 0, 0), &mut st), PAYLOAD_LEN as i64);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LSEEK, fd, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_READ, fd, dst_va, PAYLOAD_LEN as u64, 0, 0, 0), &mut st), PAYLOAD_LEN as i64);
    assert_eq!(vm_read(&proc, dst_va, PAYLOAD_LEN), pattern);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut st), 0);
}

#[test]
fn test_m243_sandbox_mac_syscall_0x105_rootless_set_storage_class_xattr() {
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1307);
    let mut st = SyscallStats::default();
    let va = vm_alloc(&proc, 8192);
    let (dir_va, pol_va, cls_va, attr_va, arg_va, out1_va, out2_va) =
        (va, va + 0x100, va + 0x140, va + 0x1C0, va + 0x200, va + 0x300, va + 0x400);

    write_user_cstr(&proc, dir_va, "/private/var/root/w13_webkit_datavault");
    write_user_cstr(&proc, pol_va, "Sandbox");
    write_user_cstr(&proc, cls_va, "WebKitWebContentSandbox");
    write_user_cstr(&proc, attr_va, "com.apple.rootless");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, dir_va, 0o700, 0, 0, 0, 0), &mut st), 0);
    let dir_fd = call_ok(&router, &proc, bsd(SYS_OPEN, dir_va, 0, 0, 0, 0, 0), &mut st) as u64;

    let mut arg_struct = [0u8; 16];
    arg_struct[0..8].copy_from_slice(&dir_fd.to_le_bytes());
    arg_struct[8..16].copy_from_slice(&cls_va.to_le_bytes());
    vm_write(&proc, arg_va, &arg_struct);

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 0x105, arg_va, 0, 0, 0), &mut st), 0);

    let expected = b"WebKitWebContentSandbox";
    let n1 = call_ok(&router, &proc, bsd(SYS_FGETXATTR, dir_fd, attr_va, out1_va, 128, 0, 0), &mut st) as usize;
    assert_eq!(vm_read(&proc, out1_va, n1), expected);
    let n2 = call_ok(&router, &proc, bsd(SYS_GETXATTR, dir_va, attr_va, out2_va, 128, 0, 0), &mut st) as usize;
    assert_eq!(vm_read(&proc, out2_va, n2), expected);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, dir_fd, 0, 0, 0, 0, 0), &mut st), 0);
}

#[test]
fn test_m244_dylib_cache_cryptex_and_applications_immutable_paths() {
    for immutable_path in [
        "/System/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
        "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility",
        "/System/Applications/Utilities/Startup Security Utility.app/Contents/MacOS/Startup Security Utility",
        "/Applications/Safari.app/Contents/MacOS/Safari",
    ] {
        assert!(is_cacheable_immutable_hfs_path(immutable_path), "expected cacheable: {immutable_path}");
    }
    assert!(!is_cacheable_immutable_hfs_path("/private/var/root/mutable.txt"));
}

#[test]
fn test_m244_sysctl_live_nvram_bootargs_machdep_cpu_and_security_mac() {
    let (reg, _mig, _vfs, router, proc) = new_test_env(1309);
    let nvram_entry = register_iodtnvram_service(&reg, None);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 16384);

    assert_eq!(trim_nul_str(&sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.vendor")), "GenuineIntel");
    let core_raw = sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.core_count");
    assert!(core_raw.len() >= 4 && i32::from_le_bytes([core_raw[0], core_raw[1], core_raw[2], core_raw[3]]) >= 1);
    assert!(!trim_nul_str(&sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.features")).is_empty());
    assert!(!sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.leaf7_features").is_empty());
    for sec_name in ["security.mac.asp.active", "security.mac.vnode_enforce"] {
        assert!(sysctlbyname_bytes(&router, &proc, &mut st, sc, sec_name).len() >= 4);
    }

    let (mib_va, oid_out_va, oid_len_va, qname_va) = (sc + 0x800, sc + 0x840, sc + 0x880, sc + 0x900);
    let mut n2o_bytes = [0u8; 8];
    n2o_bytes[4..8].copy_from_slice(&3i32.to_le_bytes());
    vm_write(&proc, mib_va, &n2o_bytes);
    vm_write(&proc, oid_len_va, &64u64.to_le_bytes());
    write_user_cstr(&proc, qname_va, "kern.bootargs");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTL, mib_va, 2, oid_out_va, oid_len_va, qname_va, 13), &mut st), 0);
    let oid_byte_len = u64::from_le_bytes(vm_read(&proc, oid_len_va, 8).try_into().unwrap()) as usize;
    assert!(oid_byte_len >= 8 && oid_byte_len % 4 == 0);

    let root_creds = TaskCredentials { pid: 1309, uid: 0, is_root: true };
    let custom_bootargs = "dyld_flags=0x00000008 -v rxnu_wave13_bootargs=1";
    let mut nv_upd = PropMap::new();
    nv_upd.insert("boot-args", OsValue::string(custom_bootargs));
    nvram_entry.set_properties(&root_creds, &nv_upd.into_os_value()).unwrap();

    vm_write(&proc, sc + 0xA00, &256u64.to_le_bytes());
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_SYSCTL, oid_out_va, (oid_byte_len / 4) as u64, sc + 0xA40, sc + 0xA00, 0, 0), &mut st),
        0
    );
    assert_eq!(trim_nul_str(&sysctlbyname_bytes(&router, &proc, &mut st, sc, "kern.bootargs")), custom_bootargs);

    let mut nv_restore = PropMap::new();
    nv_restore.insert("boot-args", OsValue::string("dyld_flags=0x00000008"));
    nvram_entry.set_properties(&root_creds, &nv_restore.into_os_value()).unwrap();
}

#[test]
fn test_m245_declarative_rootfs_safari_preferences_and_zero_kernel_hardcoding() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(repo_root.join("scripts/verify_macos26_gui.py").is_file());
    let rootfs_dir = repo_root.join("rootfs_26");
    let browser_xml = std::fs::read_to_string(rootfs_dir.join("profiles/gui/Library/Preferences/com.apple.RecoveryBrowser.plist"))
        .expect("read declarative rootfs_26 com.apple.RecoveryBrowser.plist as valid UTF-8");
    assert!(browser_xml.trim_start().starts_with("<?xml") && browser_xml.contains("<plist"));
    assert!(browser_xml.contains("RecoveryInformationIntel.html"));
    assert!(browser_xml.contains("NewWindowBehavior"));

    let overlay_json_text = std::fs::read_to_string(rootfs_dir.join("overlay.json")).expect("read rootfs_26/overlay.json");
    for required_daemon in ["com.apple.CoreAuthentication.daemon.plist", "com.apple.startupdiskhelper.plist"] {
        assert!(overlay_json_text.contains(required_daemon), "missing {required_daemon} in rootfs_26/overlay.json");
    }
}
