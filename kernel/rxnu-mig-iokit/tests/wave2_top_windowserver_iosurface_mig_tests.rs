#![forbid(unsafe_code)]

//! Wave 2 Track 3 Integration Tests:
//! 1. Kernel-originated Mach notification copyout (`ext: None`) normalizing `msgh_bits` `0x0013` -> `0x1100`
//!    (`MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)`, preserving `MACH_MSGH_BITS_COMPLEX` and `0x1200` send-once).
//! 2. `top` & `libtop` Mach MIG parity:
//!    - `MIG 219` (`host_statistics64`) forwarding `flavor @ 1..=3` (`HOST_LOAD_INFO`, `HOST_VM_INFO`, `HOST_CPU_LOAD_INFO`)
//!    - `MIG 4005` / `MIG 4010` (`processor_set_tasks_with_flavor`) permitting non-root on `TASK_FLAVOR_INSPECT (2)` / `NAME (3)`
//!    - `MIG 3405` (`task_info`) `TASK_VM_INFO (22)` & `TASK_VM_INFO_PURGEABLE (23)` with `words[3] = 4096`,
//!      live non-zero `internal` (`words[16..18]`), `external` (`words[18..20]`), `phys_footprint` (`words[46..48]`),
//!      and `req_cnt.min(93)` truncation.
//! 3. `WindowServer` & `IOSurface` MIG parity:
//!    - `MIG 2878` (`io_registry_entry_get_properties_bin`) 56-byte OOL reply without `RetCode`
//!    - `MIG 2872` (`io_connect_method_var_output`) complex OOL reply without `RetCode` + `inband_outputCnt`/`outputCnt`
//!    - `MIG 2828` (`io_registry_entry_set_properties`) `"IOConsoleUsers"` on `IOResources` / `IODisplayWrangler` / `IOFramebuffer`
//!    - `MIG 2863` (`io_connect_map_memory_into_task`) cross-task `into_task` descriptor, `kIOMapReadOnly`, and fixed `req_addr`
//!    - `MIG 2865` (`io_connect_method`) `IOSurfaceClientData` (`>= 0xE8`B) Ring 3 auto-map (`+0x00`, `+0x08`, `+0x10`),
//!      Mach port send-right minting (`Selector 13`/`35`), cross-task Mach IPC transfer, and `Selector 34` lookup!

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::kmsg::{copyin_mach_message_from_task, copyout_mach_message_with_trailer};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::*;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{decode_auto, encode_binary, OsValue, PropMap};

static MOCK_IOSURFACE_METHODS: [MethodSpec; 5] = [
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 13,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 34,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 35,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 99,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
];

struct MockIoSurfaceUserClient;

impl MockIoSurfaceUserClient {
    fn emit_client_data(sid: u32, struct_out: &mut Vec<u8>) {
        let mut out = vec![0u8; 0xE8];
        out[0x18..0x1C].copy_from_slice(&sid.to_le_bytes());
        out[0x1C..0x20].copy_from_slice(&8192u32.to_le_bytes());
        out[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
        out[0x24..0x28].copy_from_slice(&32u32.to_le_bytes());
        out[0x28..0x2C].copy_from_slice(&256u32.to_le_bytes());
        out[0x30..0x34].copy_from_slice(&0x4247_5241u32.to_le_bytes());
        out[0x38..0x3C].copy_from_slice(&1u32.to_le_bytes());
        struct_out.extend_from_slice(&out);
    }
}

impl UserClient for MockIoSurfaceUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &MOCK_IOSURFACE_METHODS
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 => {
                args.scalars_out.extend_from_slice(&[7, 8192, 256, 2]);
                Self::emit_client_data(7, args.struct_out);
                Ok(())
            }
            13 => {
                if args.scalars_in.is_empty() && args.struct_in.is_empty() {
                    let mut lim = [0u8; 0x18];
                    lim[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
                    args.struct_out.extend_from_slice(&lim);
                } else {
                    let sid = args.scalars_in[0] & 0xFFFF_FFFF;
                    args.scalars_out.push(0x494F_5350_0000_0000 | sid);
                }
                Ok(())
            }
            35 => {
                let sid = args.scalars_in.first().copied().unwrap_or(0) & 0xFFFF_FFFF;
                if sid == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                args.scalars_out.push(0x494F_5350_0000_0000 | sid);
                Ok(())
            }
            34 => {
                let tok = args.scalars_in.first().copied().unwrap_or(0);
                if (tok & 0xFFFF_FFFF_0000_0000) != 0x494F_5350_0000_0000 {
                    return Err(KernReturn::IoNotFound);
                }
                let sid = (tok & 0xFFFF_FFFF) as u32;
                args.scalars_out.extend_from_slice(&[sid as u64, 8192, 256, 2]);
                Self::emit_client_data(sid, args.struct_out);
                Ok(())
            }
            99 => {
                args.scalars_out.extend_from_slice(&[0x1111, 0x2222]);
                args.struct_out.extend_from_slice(b"VAR_OUTPUT_NO_RETCODE_OK");
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        let sid = memory_type & 0x3FFF_FFFF;
        if sid != 7 {
            return Err(KernReturn::IoNotFound);
        }
        let frames = if (memory_type & 0x8000_0000) != 0 {
            vec![0xA700_8000]
        } else if (memory_type & 0x4000_0000) != 0 {
            vec![0xA700_9000]
        } else {
            vec![0xA700_0000, 0xA700_1000]
        };
        Ok(SharedMemGrant::new(frames, true))
    }
}

struct MockIoSurfaceRootSvc;
impl ServiceInstance for MockIoSurfaceRootSvc {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }
    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOSurfaceVersion", OsValue::u32(372));
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(MockIoSurfaceUserClient))
    }
}

struct MockDisplayWranglerSvc;
impl ServiceInstance for MockDisplayWranglerSvc {
    fn class_name(&self) -> &'static str {
        "IODisplayWrangler"
    }
}

fn build_mig_u32_pair_req(
    msgh_id: i32,
    remote: PortName,
    reply: PortName,
    a: u32,
    b: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn test_wave2_kmsg_kernel_notification_msgh_bits_0x1100_and_complex() {
    let task = MachTaskContext::new(301, 501, false);
    let notify_pn = task.ipc.lock().allocate_receive_port();
    let notify_arc = task.ipc.lock().lookup_receive_or_send(notify_pn).unwrap();

    // Enqueue a standard IOKit kernel notification (`ext: None`) using reversed `0x0013`
    notify_arc
        .enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: vec![1, 2, 3, 4, 5, 6, 7, 8],
        })
        .unwrap();
    let (dq, member, ctx) = task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(notify_pn)
        .unwrap()
        .unwrap();
    let wire = copyout_mach_message_with_trailer(&task, dq, member, ctx, 256, 8, 8).ok().unwrap();
    let hdr = MachMsgHeaderWire::decode(&wire).unwrap();
    assert_eq!(hdr.msgh_bits, 0x1100, "kernel notification must copy out as 0x1100");
    assert_eq!(hdr.msgh_local_port, notify_pn);

    // Complex flag must be preserved if set (`0x8000_1100`)
    notify_arc
        .enqueue_message(MachMessage {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: vec![0; 4],
        })
        .unwrap();
    let (dq2, member2, ctx2) = task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(notify_pn)
        .unwrap()
        .unwrap();
    let wire2 = copyout_mach_message_with_trailer(&task, dq2, member2, ctx2, 256, 8, 8).ok().unwrap();
    let hdr2 = MachMsgHeaderWire::decode(&wire2).unwrap();
    assert_eq!(hdr2.msgh_bits, MACH_MSGH_BITS_COMPLEX | 0x1100);
}

#[test]
fn test_wave2_top_libtop_host_stats64_pset_flavor_and_task_vm_info_22_23() {
    let reg = IoRegistry::new();
    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let root_task = MachTaskContext::new(1, 0, false);
    let user_task = MachTaskContext::new(550, 501, false);
    srv.register_task(&root_task);
    srv.register_task(&user_task);

    let (host_port, pset_port, task_port, reply_port) = {
        let mut ipc = user_task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let pp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 550,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, pp, tp, rp)
    };

    // 1. MIG 219 (`host_statistics64`) forwards flavors 1, 2, 3 instead of failing!
    for (flavor, expected_words) in [(1u32, 6usize), (2, 15), (3, 4)] {
        let req = build_mig_u32_pair_req(
            MIG_HOST_STATISTICS64,
            host_port,
            reply_port,
            flavor,
            expected_words as u32,
        );
        let rep = srv.handle_request_packet(&user_task, &req);
        let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
        assert_eq!(hdr.msgh_id, MIG_HOST_STATISTICS64 + 100);
        assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(rep[36..40].try_into().unwrap()) as usize,
            expected_words
        );
    }

    // 2. Non-root (`uid = 501`) on MIG 4005 & MIG 4010 flavor 0 (`CONTROL`) is denied (`NoAccess`),
    //    while MIG 4010 flavor 2 (`TASK_FLAVOR_INSPECT`) and flavor 3 (`TASK_FLAVOR_NAME`) succeed!
    let rep_4005 = srv.handle_request_packet(
        &user_task,
        &build_req_simple_no_args(MIG_PROCESSOR_SET_TASKS, pset_port, reply_port),
    );
    assert_eq!(
        i32::from_le_bytes(rep_4005[32..36].try_into().unwrap()),
        KernReturn::NoAccess.code()
    );

    let mut req_4010_ctl = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: pset_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
    }
    .encode(&mut req_4010_ctl);
    req_4010_ctl.extend_from_slice(&NDR_RECORD_X86_64);
    req_4010_ctl.extend_from_slice(&0u32.to_le_bytes()); // TASK_FLAVOR_CONTROL
    finalize_mach_msg_size(&mut req_4010_ctl);
    let rep_4010_ctl = srv.handle_request_packet(&user_task, &req_4010_ctl);
    assert_eq!(
        i32::from_le_bytes(rep_4010_ctl[32..36].try_into().unwrap()),
        KernReturn::NoAccess.code()
    );

    for allowed_flavor in [2u32, 3u32] {
        let mut req_4010 = req_4010_ctl.clone();
        req_4010[32..36].copy_from_slice(&allowed_flavor.to_le_bytes());
        let rep_4010 = srv.handle_request_packet(&user_task, &req_4010);
        let hdr_4010 = MachMsgHeaderWire::decode(&rep_4010).unwrap();
        assert_eq!(hdr_4010.msgh_id, MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR + 100);
        assert!(hdr_4010.is_complex());
        let task_cnt = u32::from_le_bytes(rep_4010[52..56].try_into().unwrap());
        assert!(task_cnt >= 2);
    }

    // 3. MIG 3405 (`task_info`) flavors 22 (`TASK_VM_INFO`) & 23 (`TASK_VM_INFO_PURGEABLE`):
    for flavor in [22u32, 23u32] {
        let req_3405 = build_mig_u32_pair_req(MIG_TASK_INFO, task_port, reply_port, flavor, 94);
        let rep_3405 = srv.handle_request_packet(&user_task, &req_3405);
        assert_eq!(i32::from_le_bytes(rep_3405[32..36].try_into().unwrap()), 0);
        let out_cnt = u32::from_le_bytes(rep_3405[36..40].try_into().unwrap()) as usize;
        assert_eq!(out_cnt, 93, "must truncate to req_cnt.min(93)");
        let word = |idx: usize| -> u32 {
            let off = 40 + idx * 4;
            u32::from_le_bytes(rep_3405[off..off + 4].try_into().unwrap())
        };
        let word64 = |idx: usize| -> u64 { (word(idx) as u64) | ((word(idx + 1) as u64) << 32) };
        assert_eq!(word(3), 4096, "page_size must be 4096");
        assert!(word64(16) > 0, "internal must be non-zero");
        assert!(word64(18) > 0, "external must be non-zero");
        assert!(word64(46) > 0, "phys_footprint must be non-zero");
    }
}

#[test]
fn test_wave2_windowserver_iosurface_2878_2872_2828_2863_and_2865_automap_machport() {
    let reg = IoRegistry::new();
    let ios_node = RegistryEntry::with_service(
        "IOSurfaceRoot",
        "com.apple.iokit.IOSurface",
        Arc::new(MockIoSurfaceRootSvc),
    );
    let wrangler_node = RegistryEntry::with_service(
        "IODisplayWrangler",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::new(MockDisplayWranglerSvc),
    );
    let io_res_node = RegistryEntry::new("IOResources", "IOResources", PropMap::new());
    RegistryEntry::attach_child(reg.root(), Arc::clone(&ios_node));
    RegistryEntry::attach_child(reg.root(), Arc::clone(&wrangler_node));
    RegistryEntry::attach_child(reg.root(), Arc::clone(&io_res_node));

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let app_task = MachTaskContext::new(410, 501, false);
    let ws_task = MachTaskContext::new(88, 0, false);
    srv.register_task(&app_task);
    srv.register_task(&ws_task);

    let (app_task_port, app_reply, app_ios_svc) = {
        let mut ipc = app_task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 410,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let sp = ipc
            .insert_send_right(ios_node.into_service_port())
            .unwrap();
        (tp, rp, sp)
    };

    let (ws_task_port, ws_app_task_port, ws_reply, ws_ios_svc, ws_res_port, ws_wrangler_port, ws_xfer_recv) = {
        let mut ipc = ws_task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 88, uid: 0 }))
            .unwrap();
        let atp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 410,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let sp = ipc
            .insert_send_right(ios_node.into_service_port())
            .unwrap();
        let res_p = ipc
            .insert_send_right(io_res_node.into_service_port())
            .unwrap();
        let wr_p = ipc
            .insert_send_right(wrangler_node.into_service_port())
            .unwrap();
        let xr = ipc.allocate_receive_port();
        (tp, atp, rp, sp, res_p, wr_p, xr)
    };
    let xfer_arc = ws_task.ipc.lock().lookup_receive_or_send(ws_xfer_recv).unwrap();
    let app_xfer_send = app_task.ipc.lock().insert_send_right(xfer_arc).unwrap();

    // 1. MIG 2878 (`io_registry_entry_get_properties_bin`) MUST be 56B (no spurious 4-byte RetCode!)
    let rep_2878 = srv.handle_request_packet(
        &ws_task,
        &build_req_simple_no_args(
            MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN,
            ws_ios_svc,
            ws_reply,
        ),
    );
    assert_eq!(rep_2878.len(), 56, "MIG 2978 complex OOL reply must be 56B");
    let (props_va, props_len) = parse_single_ool_complex_reply(&rep_2878, 2978).unwrap();
    let props_bytes = ws_task.vm.lock().read_user_bytes(props_va, props_len).unwrap();
    let props_val = decode_auto(&props_bytes).unwrap();
    assert_eq!(
        props_val.dict_get("IOSurfaceVersion").and_then(|v| v.as_u64()),
        Some(372)
    );

    // 2. MIG 2828 (`io_registry_entry_set_properties`) setting `"IOConsoleUsers"` on `IOResources` & `IODisplayWrangler`
    let mut console_props = PropMap::new();
    console_props.insert("IOConsoleUsers", OsValue::Array(vec![OsValue::u32(501)]));
    let console_bin = encode_binary(&console_props.into_os_value()).unwrap();
    for target_svc in [ws_res_port, ws_wrangler_port] {
        let mut req_2828 = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: target_svc,
            msgh_local_port: ws_reply,
            msgh_voucher_port: 0,
            msgh_id: MIG_IOKIT_REGISTRY_ENTRY_SET_PROPERTIES,
        }
        .encode(&mut req_2828);
        req_2828.extend_from_slice(&NDR_RECORD_X86_64);
        req_2828.extend_from_slice(&(console_bin.len() as u32).to_le_bytes());
        req_2828.extend_from_slice(&console_bin);
        while (req_2828.len() & 3) != 0 {
            req_2828.push(0);
        }
        finalize_mach_msg_size(&mut req_2828);
        let rep_2828 = srv.handle_request_packet(&ws_task, &req_2828);
        assert_eq!(rep_2828.len(), 40);
        assert_eq!(i32::from_le_bytes(rep_2828[32..36].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(rep_2828[36..40].try_into().unwrap()), 0);
    }
    assert!(reg.has_resource("IOConsoleUsers"));

    // Open IOSurfaceRootUserClient connections for App & WindowServer
    let app_conn = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &app_task,
            &build_req_2862_service_open(app_ios_svc, app_task_port, app_reply, 0),
        ),
        2962,
    )
    .unwrap();
    let ws_conn = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(ws_ios_svc, ws_task_port, ws_reply, 0),
        ),
        2962,
    )
    .unwrap();

    // 3. MIG 2872 (`io_connect_method_var_output`) with trailing `inband_outputCnt`/`outputCnt` & NO RetCode!
    let req_2872 = build_req_2872_var_output_full(ws_conn, ws_reply, 99, &[1], &[], 0, 0, 128, 4);
    let rep_2872 = srv.handle_request_packet(&ws_task, &req_2872);
    let (var_va, var_len, inb_2872, sc_2872) = parse_2872_var_output_reply(&rep_2872).unwrap();
    assert!(inb_2872.is_empty());
    assert_eq!(sc_2872, vec![0x1111, 0x2222]);
    let var_bytes = ws_task.vm.lock().read_user_bytes(var_va, var_len).unwrap();
    assert_eq!(&var_bytes, b"VAR_OUTPUT_NO_RETCODE_OK");

    // 4. MIG 2865 Selector 0 (`IOSurfaceCreate`): auto-maps `+0x00 user_addr`, `+0x08 state_va`, `+0x10 ts_va`!
    let req_create =
        build_req_2865_connect_method(app_conn, app_reply, 0, &[], &[], 0, 0, 0xE8, 4, 0, 0);
    let (create_out, create_sc, _) =
        parse_2865_connect_method_reply(&srv.handle_request_packet(&app_task, &req_create))
            .unwrap();
    assert_eq!(create_sc[0], 7);
    let app_pix_va = u64::from_le_bytes(create_out[0x00..0x08].try_into().unwrap());
    let app_st_va = u64::from_le_bytes(create_out[0x08..0x10].try_into().unwrap());
    let app_ts_va = u64::from_le_bytes(create_out[0x10..0x18].try_into().unwrap());
    assert_ne!(app_pix_va, 0, "user_addr (+0x00) must be auto-mapped");
    assert_ne!(app_st_va, 0, "shared_state_va (+0x08) must be auto-mapped");
    assert_ne!(app_ts_va, 0, "timestamp_va (+0x10) must be auto-mapped");

    // App writes BGRA pixel data directly into its auto-mapped `app_pix_va`!
    app_task
        .vm
        .lock()
        .write_user_bytes(app_pix_va, &[0x33, 0x22, 0x11, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF])
        .unwrap();

    // 5. MIG 2865 Selector 35 (`s_create_mach_port_with_options`) mints a real Mach send right in `app_task.ipc`,
    //    transfer it via real Mach IPC (`copyin`/`copyout`) to `ws_task`, and look up via Selector 34!
    let req_mkport =
        build_req_2865_connect_method(app_conn, app_reply, 35, &[7], &[], 0, 0, 0, 1, 0, 0);
    let (_, mkport_sc, _) =
        parse_2865_connect_method_reply(&srv.handle_request_packet(&app_task, &req_mkport))
            .unwrap();
    let app_surf_port = PortName(mkport_sc[0] as u32);
    assert_ne!(app_surf_port, PortName::NULL);

    // Send `app_surf_port` across Mach IPC to `ws_task`
    let mut ipc_pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 0,
        msgh_remote_port: app_xfer_send,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 0x7777,
    }
    .encode(&mut ipc_pkt);
    ipc_pkt.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: app_surf_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut ipc_pkt);
    finalize_mach_msg_size(&mut ipc_pkt);

    let (dest_p, qmsg) = copyin_mach_message_from_task(&app_task, &ipc_pkt).unwrap();
    dest_p.enqueue_kmsg(qmsg).unwrap();
    let (dq_ws, mem_ws, ctx_ws) = ws_task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(ws_xfer_recv)
        .unwrap()
        .unwrap();
    let ws_wire = copyout_mach_message_with_trailer(&ws_task, dq_ws, mem_ws, ctx_ws, 256, 0, 0).ok().unwrap();
    let ws_surf_port = MachPortDescriptorWire::decode(&ws_wire[28..40]).unwrap().name;
    assert_ne!(ws_surf_port, PortName::NULL);

    // WindowServer looks up the surface via Selector 34 (`s_lookup_from_mach_port`) using a complex MIG 2865 descriptor!
    let mut req_lookup_complex = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: ws_conn,
        msgh_local_port: ws_reply,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_METHOD,
    }
    .encode(&mut req_lookup_complex);
    req_lookup_complex.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: ws_surf_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut req_lookup_complex);
    req_lookup_complex.extend_from_slice(&NDR_RECORD_X86_64);
    req_lookup_complex.extend_from_slice(&34u32.to_le_bytes());
    req_lookup_complex.extend_from_slice(&0u32.to_le_bytes()); // 0 scalars_in (extracted from port descriptor!)
    req_lookup_complex.extend_from_slice(&0u32.to_le_bytes()); // 0 inband_in
    req_lookup_complex.extend_from_slice(&0u64.to_le_bytes());
    req_lookup_complex.extend_from_slice(&0u64.to_le_bytes());
    req_lookup_complex.extend_from_slice(&(0xE8u32).to_le_bytes());
    req_lookup_complex.extend_from_slice(&4u32.to_le_bytes());
    req_lookup_complex.extend_from_slice(&0u64.to_le_bytes());
    req_lookup_complex.extend_from_slice(&0u64.to_le_bytes());
    finalize_mach_msg_size(&mut req_lookup_complex);

    let (ws_out, ws_sc, _) = parse_2865_connect_method_reply(
        &srv.handle_request_packet(&ws_task, &req_lookup_complex),
    )
    .unwrap();
    assert_eq!(ws_sc[0], 7);
    let ws_pix_va = u64::from_le_bytes(ws_out[0x00..0x08].try_into().unwrap());
    assert_ne!(ws_pix_va, 0);
    // Verify WindowServer sees the exact BGRA pixels written by App zero-copy!
    let ws_pixels = ws_task.vm.lock().read_user_bytes(ws_pix_va, 8).unwrap();
    assert_eq!(&ws_pixels, &[0x33, 0x22, 0x11, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF]);

    // 6. MIG 2863 (`io_connect_map_memory_into_task`): cross-task `into_task` + `kIOMapReadOnly` (`0x0100`) + fixed `req_addr`!
    let fixed_target_va: u64 = 0x0000_5500_0000;
    let req_2863_ro_fixed = build_req_2863_map_memory_at(
        ws_conn,
        ws_app_task_port,
        ws_reply,
        7,
        fixed_target_va,
        8192,
        0x0100, // kIOMapReadOnly (and !kIOMapAnywhere -> fixed address!)
    );
    let (ro_va, ro_sz) = parse_2863_map_memory_reply(
        &srv.handle_request_packet(&ws_task, &req_2863_ro_fixed),
    )
    .unwrap();
    assert_eq!(ro_va, fixed_target_va);
    assert_eq!(ro_sz, 8192);
    // Must be mapped in `app_task.vm` (the `into_task` target!) as read-only!
    assert_eq!(
        &app_task.vm.lock().read_user_bytes(fixed_target_va, 4).unwrap(),
        &[0x33, 0x22, 0x11, 0xFF]
    );
    assert_eq!(
        app_task.vm.lock().write_user_bytes(fixed_target_va, &[1, 2, 3, 4]),
        Err(KernReturn::ProtectionFailure)
    );
}
