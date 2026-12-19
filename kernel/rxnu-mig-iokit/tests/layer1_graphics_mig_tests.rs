#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::*;
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::*;
use rxnu_osserialize::PropMap;

struct MockFbService;
impl ServiceInstance for MockFbService {
    fn class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOFramebuffer", "IOGraphicsDevice", "IOService"]
    }
}

struct MockDisplayConnectSvc;
impl ServiceInstance for MockDisplayConnectSvc {
    fn class_name(&self) -> &'static str {
        "IODisplayConnect"
    }
}

struct MockAppleDisplaySvc;
impl ServiceInstance for MockAppleDisplaySvc {
    fn class_name(&self) -> &'static str {
        "AppleDisplay"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IODisplay", "IOService"]
    }
}

struct MockAccelService;
impl ServiceInstance for MockAccelService {
    fn class_name(&self) -> &'static str {
        "IntelAccelerator"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &[
            "IOGraphicsAccelerator2",
            "IOAccelerator2",
            "IOAccelerator",
            "IOService",
        ]
    }
}

struct MockHidSystemSvc;
impl ServiceInstance for MockHidSystemSvc {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }
}

fn push_mig_cstring(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let cnt = (b.len() + 1) as u32;
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&cnt.to_le_bytes());
    buf.extend_from_slice(b);
    buf.push(0);
    while (buf.len() & 3) != 0 {
        buf.push(0);
    }
}

fn build_req_cstring_arg(
    msgh_id: i32,
    target_port: PortName,
    reply_port: PortName,
    arg: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstring(&mut out, arg);
    finalize_mach_msg_size(&mut out);
    out
}

fn parse_mig_u32_reply(reply: &[u8], expected_id: i32) -> u32 {
    let hdr = MachMsgHeaderWire::decode(reply).unwrap();
    assert_eq!(hdr.msgh_id, expected_id);
    assert_eq!(i32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    u32::from_le_bytes(reply[36..40].try_into().unwrap())
}

fn parse_mig_cstring_reply(reply: &[u8], expected_id: i32) -> String {
    let hdr = MachMsgHeaderWire::decode(reply).unwrap();
    assert_eq!(hdr.msgh_id, expected_id);
    assert_eq!(i32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    let len = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    let raw = &reply[44..44 + len];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[test]
fn test_mig_2801_2860_graphics_and_hid_conformance_and_superclasses() {
    let reg = IoRegistry::new();
    let pci = RegistryEntry::new("IGPU@2", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(reg.root(), Arc::clone(&pci));
    let fb = pci.publish_named_child(
        "AppleIntelFramebuffer@0",
        "com.apple.driver.AppleIntelKBLGraphicsFramebuffer",
        Arc::new(MockFbService),
    );
    let conn = fb.publish_child(Arc::new(MockDisplayConnectSvc));
    let disp = conn.publish_child(Arc::new(MockAppleDisplaySvc));
    let accel = pci.publish_child(Arc::new(MockAccelService));
    let hid = reg.root().publish_child(Arc::new(MockHidSystemSvc));

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(1001, 501, false);
    let (main_port, reply_port, fb_port, disp_port, accel_port, hid_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let fp = ipc.insert_send_right(fb.into_service_port()).unwrap();
        let dp = ipc.insert_send_right(disp.into_service_port()).unwrap();
        let ap = ipc.insert_send_right(accel.into_service_port()).unwrap();
        let hp = ipc.insert_send_right(hid.into_service_port()).unwrap();
        (mp, rp, fp, dp, ap, hp)
    };

    // MIG 2801 (`io_object_conforms_to`)
    for (port, cls, expected) in [
        (fb_port, "IOFramebuffer", 1),
        (fb_port, "IOGraphicsDevice", 1),
        (fb_port, "IOService", 1),
        (fb_port, "IOAccelerator", 0),
        (disp_port, "IODisplay", 1),
        (disp_port, "IOFramebuffer", 0),
        (accel_port, "IOGraphicsAccelerator2", 1),
        (accel_port, "IOAccelerator2", 1),
        (accel_port, "IOAccelerator", 1),
        (hid_port, "IOHIDSystem", 1),
        (hid_port, "IOService", 1),
    ] {
        let req = build_req_cstring_arg(MIG_IOKIT_OBJECT_CONFORMS_TO, port, reply_port, cls);
        let rep = srv.handle_request_packet(&task, &req);
        assert_eq!(parse_mig_u32_reply(&rep, 2901), expected, "2801 {cls}");
    }

    // MIG 2860 (`io_object_get_superclass`)
    for (cls, expected_sup) in [
        ("AppleIntelFramebuffer", "IOFramebuffer"),
        ("IOFramebuffer", "IOGraphicsDevice"),
        ("IOGraphicsDevice", "IOService"),
        ("AppleDisplay", "IODisplay"),
        ("IODisplay", "IOService"),
        ("IODisplayConnect", "IOService"),
        ("IODisplayWrangler", "IOService"),
        ("IntelAccelerator", "IOGraphicsAccelerator2"),
        ("IOGraphicsAccelerator2", "IOAccelerator2"),
        ("IOAccelerator2", "IOAccelerator"),
        ("IOAccelerator", "IOService"),
        ("IOHIDSystem", "IOService"),
        ("IOHIDEventService", "IOService"),
        ("IOSurfaceRoot", "IOService"),
        ("IOPCIDevice", "IOService"),
        ("IOMedia", "IOStorage"),
        ("AppleGUIDPartitionScheme", "IOPartitionScheme"),
    ] {
        let req = build_req_cstring_arg(MIG_IOKIT_OBJECT_GET_SUPERCLASS, main_port, reply_port, cls);
        let rep = srv.handle_request_packet(&task, &req);
        assert_eq!(
            parse_mig_cstring_reply(&rep, 2960),
            expected_sup,
            "2860 {cls}"
        );
    }
}
