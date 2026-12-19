#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use bus_pcie::{PciBar, PciBdf, PciDevice};
use drv_intel_gpu::*;
use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{OsValue, PropMap};

fn make_intel_pci(
    device_id: u16,
    mggc: u16,
    bgsm: u32,
    bdsm_64: u64,
) -> PciDevice {
    let mut cfg = vec![0u8; 256];
    cfg[0..2].copy_from_slice(&INTEL_VENDOR_ID.to_le_bytes());
    cfg[2..4].copy_from_slice(&device_id.to_le_bytes());
    cfg[PCI_CFG_MGGC..PCI_CFG_MGGC + 2].copy_from_slice(&mggc.to_le_bytes());
    cfg[PCI_CFG_BGSM..PCI_CFG_BGSM + 4].copy_from_slice(&bgsm.to_le_bytes());
    cfg[PCI_CFG_BDSM_LO..PCI_CFG_BDSM_LO + 4].copy_from_slice(&(bdsm_64 as u32).to_le_bytes());
    cfg[PCI_CFG_BDSM_HI..PCI_CFG_BDSM_HI + 4]
        .copy_from_slice(&((bdsm_64 >> 32) as u32).to_le_bytes());

    let mut bars = [None; 6];
    bars[0] = Some(PciBar {
        index: 0,
        phys_addr: 0xDF00_0000,
        size_bytes: BAR0_TOTAL_LEN as u64,
        is_64bit: true,
        prefetchable: false,
    });
    bars[2] = Some(PciBar {
        index: 2,
        phys_addr: 0xC000_0000,
        size_bytes: 256 * 1024 * 1024,
        is_64bit: true,
        prefetchable: true,
    });

    PciDevice::with_simulated_config_space(
        PciBdf {
            bus: 0,
            device: 2,
            function: 0,
        },
        INTEL_VENDOR_ID,
        device_id,
        0x106B,
        device_id,
        0x01,
        0x00,
        0x00,
        PCI_CLASS_DISPLAY,
        11,
        1,
        bars,
        cfg,
    )
}

fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_i32_le(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

#[test]
fn test_full_ioregistry_and_mig_roundtrip_adlp_and_kbl() {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let wrangler = IoDisplayWranglerService::new();

    // Publish ADL-P (`0x46A6`) under a PCI parent node
    let sim = SimulatedMmioBus::new();
    let pci = make_intel_pci(0x46A6, (4 << 8) | (3 << 6), 0x7B00_0000, 0x0000_0004_7000_0000);
    let ctrl = IntelGpuController::from_mmio_and_pci(&pci, Arc::clone(&sim) as Arc<dyn IntelMmioBus>).unwrap();
    let gfx_parent = RegistryEntry::new("IGPU@2", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(registry.root(), Arc::clone(&gfx_parent));
    let published = ctrl.publish_to_registry(&registry, &gfx_parent, Some(&wrangler));

    // Verify full IORegistry hierarchy and experimental properties
    assert_eq!(published.controller_entry.class_name(), "AppleIntelFramebufferController");
    assert_eq!(published.framebuffer_tree.fb_entry.name(), "AppleIntelFramebuffer@0");
    assert_eq!(published.framebuffer_tree.connect_entry.name(), "display0");
    assert_eq!(published.framebuffer_tree.display_entry.name(), "AppleDisplay");
    assert_eq!(published.accel_entry.class_name(), "IntelAccelerator");
    assert!(published.accel_entry.conforms_to("IOGraphicsAccelerator2"));
    assert!(published.framebuffer_tree.fb_entry.conforms_to("IOFramebuffer"));
    assert_eq!(wrangler.attached_framebuffers(), vec![published.framebuffer_tree.fb_entry.entry_id()]);

    let ctrl_props = published.controller_entry.snapshot_properties();
    assert_eq!(
        ctrl_props.get("AAPL,ig-platform-id"),
        Some(&OsValue::Data(0x46A6_0000u32.to_le_bytes().to_vec()))
    );
    assert_eq!(ctrl_props.get("RXNU_Intel_Experimental"), Some(&OsValue::Bool(true)));

    let fb_props = published.framebuffer_tree.fb_entry.snapshot_properties();
    assert_eq!(fb_props.get("AAPL,slot-name"), Some(&OsValue::string("Internal@0,2,0")));
    assert_eq!(fb_props.get("RXNU_Intel_Gen"), Some(&OsValue::string("Gen12.2-ADL-P")));
    assert_eq!(fb_props.get("RXNU_Intel_Experimental"), Some(&OsValue::Bool(true)));

    let acc_props = published.accel_entry.snapshot_properties();
    assert_eq!(
        acc_props.get("MetalPluginName"),
        Some(&OsValue::string("AppleIntelTGLGraphicsMTLDriver"))
    );
    assert_eq!(
        acc_props.get("IOGLBundleName"),
        Some(&OsValue::string("AppleIntelTGLGraphicsGLDriver"))
    );
    assert_eq!(acc_props.get("IOVARendererID"), Some(&OsValue::u32(0x0102_0406)));
    assert_eq!(acc_props.get("RXNU_Experimental"), Some(&OsValue::Bool(true)));

    // IokitMigServer round-trip: open IOFramebufferUserClient + IGAccelSharedUserClient +
    // IGAccelCommandQueue + IOAccelDisplayPipeUserClient2
    let task = MachTaskContext::new(77, 0, false);
    let fb_port = task
        .ipc
        .lock()
        .insert_send_right(published.framebuffer_tree.fb_entry.into_service_port())
        .unwrap();
    let acc_port = task
        .ipc
        .lock()
        .insert_send_right(published.accel_entry.into_service_port())
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let vbl_port = task.ipc.lock().allocate_receive_port();
    let fence_port = task.ipc.lock().allocate_receive_port();

    // 1) IOFramebufferUserClient: mode set, cursor, shmem map, VBL notification
    let fb_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(fb_port, PortName::NULL, reply_port, K_IOFB_SERVER_CONNECT_TYPE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();

    let (va, sz) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &task,
        &build_req_2863_map_memory(fb_uc, PortName::NULL, reply_port, K_IOFB_CURSOR_MEMORY, 0),
    ))
    .unwrap();
    assert!(va != 0 && sz >= 4096 && registry.has_resource("WindowServer"));

    // Mode switch to mode 3 (2560x1440@60) -> programs ADL-P Transcoder A + Primary Plane
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_SET_DISPLAY_MODE, &[3, 0], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    assert_eq!(sim.read_raw_reg(PLANE_SIZE_BASE), ((1440 - 1) << 16) | (2560 - 1));

    // Hardware cursor programming via IOFramebufferUserClient
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 64, 64], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_SET_CURSOR_POSITION, &[320, 240, 0], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    assert_eq!(sim.read_raw_reg(CUR_POS_BASE), (240 << 16) | 320);
    assert_eq!(sim.read_raw_reg(CUR_CTL_BASE), CUR_CTL_MODE_64X64_ARGB | CUR_CTL_ADLP_ENABLE_BIT28);

    // Register VBL port (MIG 2867) -> rendezvous + VBL delivery
    let n_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(fb_uc, vbl_port, reply_port, 0, 0xBEEF_0001),
    );
    assert_eq!(read_i32_le(&n_rep, 32), KernReturn::Success.code());
    let _ = task.ipc.lock().try_recv_message(vbl_port).unwrap().expect("rendezvous");
    let _ = task.ipc.lock().try_recv_message(vbl_port).unwrap().expect("rev");
    published.framebuffer_tree.fb_service.notify_vblank();
    let vbl_msg = task.ipc.lock().try_recv_message(vbl_port).unwrap().expect("VBL msg");
    assert_eq!(vbl_msg.msgh_id, K_IOFB_VBL_NOTIFY_ID);
    assert_eq!(read_u64_le(&vbl_msg.payload, 0), 0xBEEF_0001);

    // 2) IGAccelSharedUserClient: new_resource allocates real GGTT VA with LM == 0!
    let shared_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(acc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_SHARED),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();

    // Allocate an IOSurface-backed resource (type = 0x82, surface_id = 55, 64x64 BGRA)
    let mut new_res_in = Vec::new();
    for w in [K_IOACCEL_RES_TYPE_IOSURFACE, 55, 64, 64, 256, 0x4247_5241] {
        new_res_in.extend_from_slice(&w.to_le_bytes());
    }
    let (res_struct, res_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            shared_uc,
            reply_port,
            K_IOACCEL_SHARED_NEW_RESOURCE,
            &[],
            &new_res_in,
            0,
            0,
            64,
            4,
            0,
            0,
        ),
    ))
    .unwrap();
    let res_id = res_sc[0] as u32;
    let res_ggtt_va = res_sc[1];
    assert!(res_id >= 1 && res_ggtt_va >= GGTT_ALLOC_BASE);
    assert_eq!(read_u32_le(&res_struct, 0), res_id);
    assert_eq!(read_u64_le(&res_struct, 8), res_ggtt_va);
    let pte = ctrl.ggtt().read_pte(res_ggtt_va).unwrap();
    assert_eq!(pte & GGTT_PTE_VALID, 1);
    assert_eq!(pte & GGTT_PTE_GEN12_LM, 0);

    // 3) IGAccelCommandQueue: link shared client, set fence port, submit_command_buffers
    let cmdq_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(acc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_COMMAND_QUEUE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();
    let link_rep = mig.handle_request_packet(
        &task,
        &build_req_2820_connect_add_client(cmdq_uc, shared_uc, reply_port),
    );
    assert_eq!(read_i32_le(&link_rep, 32), KernReturn::Success.code());

    let fn_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(cmdq_uc, fence_port, reply_port, 0, 0xCAFE_1234),
    );
    assert_eq!(read_i32_le(&fn_rep, 32), KernReturn::Success.code());

    let (_, sub_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            cmdq_uc,
            reply_port,
            K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS,
            &[1, 0, 32],
            &[0x11; 16],
            0,
            0,
            0,
            4,
            0,
            0,
        ),
    ))
    .unwrap();
    assert_eq!(sub_sc, vec![1]);
    let fence_msg = task.ipc.lock().try_recv_message(fence_port).unwrap().expect("fence msg");
    assert_eq!(fence_msg.msgh_id, K_IOACCEL_FENCE_NOTIFY_ID);
    assert_eq!(read_u64_le(&fence_msg.payload, 0), 0xCAFE_1234);
    assert_eq!(read_u64_le(&fence_msg.payload, 8), 1);

    // 4) IOAccelDisplayPipeUserClient2: atomic flip arms PLANE_SURF with surface 55's GGTT VA
    let pipe_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(acc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_DISPLAY_PIPE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();
    let (_, flip_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            pipe_uc,
            reply_port,
            K_IOACCEL_PIPE_SET_TRANSACTION,
            &[0, 55, 1, 0],
            &[],
            0,
            0,
            0,
            4,
            0,
            0,
        ),
    ))
    .unwrap();
    assert_eq!(flip_sc, vec![1]);
    assert_eq!(sim.read_raw_reg(PLANE_SURF_BASE), (res_ggtt_va as u32) & PLANE_SURF_ADDR_MASK);

    // Verify matching KBL (`0x3E9B`) registry publication works identically with KBL metadata
    let kbl_sim = SimulatedMmioBus::new();
    let kbl_pci = make_intel_pci(0x3E9B, (2 << 8) | (3 << 6), 0x7C00_0000, 0);
    let kbl_ctrl = IntelGpuController::from_mmio_and_pci(&kbl_pci, Arc::clone(&kbl_sim) as Arc<dyn IntelMmioBus>).unwrap();
    let kbl_parent = RegistryEntry::new("IGPU@2,1", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(registry.root(), Arc::clone(&kbl_parent));
    let kbl_pub = kbl_ctrl.publish_to_registry(&registry, &kbl_parent, None);
    let kbl_acc_props = kbl_pub.accel_entry.snapshot_properties();
    assert_eq!(
        kbl_acc_props.get("MetalPluginName"),
        Some(&OsValue::string("AppleIntelKBLGraphicsMTLDriver"))
    );
    assert_eq!(
        kbl_acc_props.get("AAPL,ig-platform-id"),
        Some(&OsValue::Data(0x3E9B_0000u32.to_le_bytes().to_vec()))
    );
    let match_accel = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::string("IOGraphicsAccelerator2"),
    )]);
    assert_eq!(registry.find_matching_services(&match_accel).len(), 2);
}
