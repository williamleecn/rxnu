#![forbid(unsafe_code)]

//! Wave 4 / Wave 6 — `rxnu-mig-iokit` VM Region & `IOSurface-372` Closure Integration Tests (Part 2):
//! 1. `MIG 4816` (`mach_vm_region` flavors `12`, `10`, `9`) & `MIG 4815` (`mach_vm_region_recurse`)
//!    `SM_PRIVATE` (`share_mode == 2`) validation for `top -l 1`.
//! 2. `macOS 15.2` (`IOSurface-372`) `MIG 2865` / `MIG 2872` `scalar_out_max == 0`, `0xC68`/`0xE8`
//!    `IOSurfaceClientData` sizing, and Mach Trap `#100` (`IOConnectTrap3`) `*p3 = seed` + `KERN_SUCCESS` return.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2865_connect_method, build_req_2872_var_output_full,
    parse_2865_connect_method_reply, parse_2872_var_output_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{IokitMigServer, MIG_MACH_VM_REGION, MIG_MACH_VM_REGION_RECURSE};
use rxnu_osserialize::OsValue;

#[test]
fn test_wave6_top_mig_4816_vm_region_top_extended_basic_and_4815_share_mode() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(777, 0, false);
    let mapped_va = task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 16384, 0xFFF, VmProt::RW)
        .unwrap();
    let (task_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 777, uid: 0 }))
                .unwrap(),
            ipc.allocate_receive_port(),
        )
    };

    let build_vm_reg_req = |msgh_id: i32, addr: u64, arg1: u32, req_cnt: u32| -> Vec<u8> {
        let mut out = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: task_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&arg1.to_le_bytes());
        out.extend_from_slice(&req_cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        out
    };

    // 1. `MIG 4816` `flavor = 12` (`VM_REGION_TOP_INFO`, 5 words): `words[4]` low byte == `SM_PRIVATE (2)`
    let rep_top = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION, mapped_va, 12, 5),
    );
    let hdr_top = MachMsgHeaderWire::decode(&rep_top).unwrap();
    assert_eq!(hdr_top.msgh_id, 4916);
    assert!(hdr_top.is_complex());
    let cnt_top = u32::from_le_bytes(rep_top[64..68].try_into().unwrap()) as usize;
    assert_eq!(cnt_top, 5);
    let top_obj_id = u32::from_le_bytes(rep_top[68..72].try_into().unwrap());
    let top_ref_cnt = u32::from_le_bytes(rep_top[72..76].try_into().unwrap());
    let top_priv_pages = u32::from_le_bytes(rep_top[76..80].try_into().unwrap());
    let top_share_mode = rep_top[68 + 16];
    assert!(top_obj_id >= 1 && top_ref_cnt == 1 && top_priv_pages == 4);
    assert_eq!(top_share_mode, 2, "VM_REGION_TOP_INFO share_mode must be SM_PRIVATE (2)");
    assert!((1..=8).contains(&top_share_mode));

    // 2. `MIG 4816` `flavor = 11` (`VM_REGION_EXTENDED_INFO`, 8 words): `words[7]` high byte (`+31`) == `SM_PRIVATE (2)`
    let rep_ext = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION, mapped_va, 11, 11),
    );
    let cnt_ext = u32::from_le_bytes(rep_ext[64..68].try_into().unwrap()) as usize;
    assert_eq!(cnt_ext, 8);
    let ext_pages = u32::from_le_bytes(rep_ext[68 + 8..68 + 12].try_into().unwrap());
    let ext_share_mode = rep_ext[68 + 31];
    assert_eq!(ext_pages, 4);
    assert_eq!(ext_share_mode, 2, "VM_REGION_EXTENDED_INFO share_mode must be SM_PRIVATE (2)");

    // 3. `MIG 4816` `flavor = 9` / `10` (`VM_REGION_BASIC_INFO_64` / `VM_REGION_BASIC_INFO`, 9 words)
    for bas_flavor in [9u32, 10u32] {
        let rep_bas = srv.handle_request_packet(
            &task,
            &build_vm_reg_req(MIG_MACH_VM_REGION, mapped_va, bas_flavor, 9),
        );
        let cnt_bas = u32::from_le_bytes(rep_bas[64..68].try_into().unwrap()) as usize;
        assert_eq!(cnt_bas, 9);
        assert_eq!(u32::from_le_bytes(rep_bas[68..72].try_into().unwrap()), 3); // RW
        assert_eq!(u32::from_le_bytes(rep_bas[72..76].try_into().unwrap()), 7); // max_prot
    }

    // 4. `MIG 4815` (`mach_vm_region_recurse`, 19 words): `words[6] == 4`, `words[11]` high byte (`+47`) == `SM_PRIVATE (2)`
    let rep_rec = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION_RECURSE, mapped_va, 0, 19),
    );
    assert_eq!(i32::from_le_bytes(rep_rec[32..36].try_into().unwrap()), 0);
    let cnt_rec = u32::from_le_bytes(rep_rec[56..60].try_into().unwrap()) as usize;
    assert_eq!(cnt_rec, 19);
    let rec_pages = u32::from_le_bytes(rep_rec[60 + 24..60 + 28].try_into().unwrap());
    let rec_share_mode = rep_rec[60 + 47];
    let rec_is_submap = u32::from_le_bytes(rep_rec[60 + 48..60 + 52].try_into().unwrap());
    assert_eq!(rec_pages, 4);
    assert_eq!(rec_share_mode, 2);
    assert_eq!(rec_is_submap, 0);
}

static IOSURFACE_372_TEST_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 4,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
];

struct Darwin24IoSurface372Client {
    seed: AtomicU32,
    use_count: AtomicU32,
}

impl Darwin24IoSurface372Client {
    fn encode_client_data_0x120(&self, sid: u32) -> Vec<u8> {
        let mut out = vec![0u8; 0x120];
        out[0x18..0x1C].copy_from_slice(&sid.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&8192u64.to_le_bytes());
        out[0x28..0x30].copy_from_slice(&64u64.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&32u64.to_le_bytes());
        out[0x38..0x40].copy_from_slice(&256u64.to_le_bytes());
        out[0x48..0x4C].copy_from_slice(&0x4247_5241u32.to_le_bytes());
        out[0x58..0x5C].copy_from_slice(&1u32.to_le_bytes());
        out[0x60..0x62].copy_from_slice(&4u16.to_le_bytes());
        out[0x62] = 1;
        out[0x63] = 1;
        out[0x68..0x6C].copy_from_slice(&self.seed.load(Ordering::Acquire).to_le_bytes());
        out[0x70..0x78].copy_from_slice(&(0x5258_494F_0000_0000u64 | (sid as u64)).to_le_bytes());
        let b = 0x88;
        out[b..b + 8].copy_from_slice(&64u64.to_le_bytes());
        out[b + 0x08..b + 0x10].copy_from_slice(&32u64.to_le_bytes());
        out[b + 0x10..b + 0x18].copy_from_slice(&8192u64.to_le_bytes());
        out[b + 0x20..b + 0x28].copy_from_slice(&256u64.to_le_bytes());
        out[b + 0x30..b + 0x32].copy_from_slice(&4u16.to_le_bytes());
        out[b + 0x32] = 1;
        out[b + 0x33] = 1;
        out[b + 0x34] = 4;
        out
    }
}

impl UserClient for Darwin24IoSurface372Client {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &IOSURFACE_372_TEST_METHODS
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 | 4 => {
                args.scalars_out.extend_from_slice(&[9, 8192, 256, 2]);
                args.struct_out
                    .extend_from_slice(&self.encode_client_data_0x120(9));
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
    fn call_trap(
        &self,
        index: u32,
        p1: u64,
        p2: u64,
        _p3: u64,
        _p4: u64,
        _p5: u64,
        _p6: u64,
    ) -> Result<u64, KernReturn> {
        if (p1 as u32) != 9 {
            return Err(KernReturn::IoNotFound);
        }
        match index {
            0 => {
                self.use_count.fetch_add(1, Ordering::AcqRel);
                Ok(0)
            }
            1 => {
                self.use_count.fetch_sub(1, Ordering::AcqRel);
                Ok(0)
            }
            2 => Ok(self.seed.load(Ordering::Acquire) as u64),
            3 => {
                let s = if (p2 & 1) != 0 {
                    self.seed.load(Ordering::Acquire)
                } else {
                    self.seed.fetch_add(1, Ordering::AcqRel) + 1
                };
                Ok(s as u64)
            }
            4 | 5 => Ok(0),
            _ => Err(KernReturn::IoUnsupported),
        }
    }
    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if (memory_type & 0x3FFF_FFFF) != 9 {
            return Err(KernReturn::IoNotFound);
        }
        let frames = if (memory_type & 0x8000_0000) != 0 {
            vec![0xB900_8000]
        } else if (memory_type & 0x4000_0000) != 0 {
            vec![0xB900_9000]
        } else {
            vec![0xB900_0000, 0xB900_1000]
        };
        Ok(SharedMemGrant::new(frames, true))
    }
}

struct Darwin24IoSurface372Svc;
impl ServiceInstance for Darwin24IoSurface372Svc {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(Darwin24IoSurface372Client {
            seed: AtomicU32::new(7),
            use_count: AtomicU32::new(0),
        }))
    }
}

#[test]
fn test_macos_15_2_iosurface_372_mig_2865_2872_scalar0_0xc68_and_fast_trap_100() {
    let reg = IoRegistry::new();
    let ios_node = RegistryEntry::with_service(
        "IOSurfaceRoot",
        "com.apple.iokit.IOSurface",
        Arc::new(Darwin24IoSurface372Svc),
    );
    RegistryEntry::attach_child(reg.root(), Arc::clone(&ios_node));
    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(901, 501, false);
    let (task_port, reply_port, ios_svc) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 901,
                uid: 501,
            }))
            .unwrap(),
            ipc.allocate_receive_port(),
            ipc.insert_send_right(ios_node.into_service_port()).unwrap(),
        )
    };
    let conn = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &task,
            &build_req_2862_service_open(ios_svc, task_port, reply_port, 0),
        ),
        2962,
    )
    .unwrap();

    // 1. Real `IOKit.framework` + `IOSurface.framework` MIG 2865 call: `scalar_out_max = 0`, inband `0xC68` (<= 4096) -> resized to `0xC68`, 0 scalars!
    let (inb_c68, sc_empty, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(
        &task,
        &build_req_2865_connect_method(conn, reply_port, 0, &[], &[], 0, 0, 0xC68, 0, 0, 0),
    ))
    .unwrap();
    assert!(sc_empty.is_empty());
    assert_eq!(inb_c68.len(), 0xC68);
    assert_ne!(u64::from_le_bytes(inb_c68[0x00..0x08].try_into().unwrap()), 0);
    assert_ne!(u64::from_le_bytes(inb_c68[0x08..0x10].try_into().unwrap()), 0);
    assert_ne!(u64::from_le_bytes(inb_c68[0x10..0x18].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(inb_c68[0x18..0x1C].try_into().unwrap()), 9);
    assert_eq!(u32::from_le_bytes(inb_c68[0x1C..0x20].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(inb_c68[0x20..0x28].try_into().unwrap()), 8192);
    assert_eq!(u64::from_le_bytes(inb_c68[0x28..0x30].try_into().unwrap()), 64);
    assert_eq!(u64::from_le_bytes(inb_c68[0x30..0x38].try_into().unwrap()), 32);
    assert_eq!(u64::from_le_bytes(inb_c68[0x38..0x40].try_into().unwrap()), 256);
    assert_eq!(inb_c68[0x6D], 0);
    assert_eq!(inb_c68[0xF4], 0);

    // 2. MIG 2865 with `ool_output_addr != 0, ool_output_max = 0xC68, scalar_out_max = 0` -> padded to `0xC68`!
    let ool_buf_va = task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW)
        .unwrap();
    let (inb_none, sc_ool, ool_sz) = parse_2865_connect_method_reply(&srv.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            conn, reply_port, 4, &[9], &[], 0, 0, 0, 0, ool_buf_va, 0xC68,
        ),
    ))
    .unwrap();
    assert!(inb_none.is_empty() && sc_ool.is_empty());
    assert_eq!(ool_sz, 0xC68);
    let ool_read = task.vm.lock().read_user_bytes(ool_buf_va, 0xC68).unwrap();
    assert_ne!(u64::from_le_bytes(ool_read[0x00..0x08].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(ool_read[0x88..0x90].try_into().unwrap()), 64);

    // 3. Legacy MIG 2865 caller with `inband_out_max = 0xE8, scalar_out_max = 4` -> truncated to `0xE8` + 4 scalars!
    let (inb_e8, sc_four, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(
        &task,
        &build_req_2865_connect_method(conn, reply_port, 0, &[], &[], 0, 0, 0xE8, 4, 0, 0),
    ))
    .unwrap();
    assert_eq!(inb_e8.len(), 0xE8);
    assert_eq!(sc_four, vec![9, 8192, 256, 2]);

    // 4. MIG 2872 (`io_connect_method_var_output`) with `scalar_out_max = 0` -> resized to `0xC68`, 0 scalars!
    let (var_va, var_len, var_inb, var_sc) = parse_2872_var_output_reply(
        &srv.handle_request_packet(
            &task,
            &build_req_2872_var_output_full(conn, reply_port, 0, &[], &[], 0, 0, 0, 0),
        ),
    )
    .unwrap();
    assert!(var_inb.is_empty() && var_sc.is_empty());
    assert_eq!(var_len, 0xC68);
    let var_bytes = task.vm.lock().read_user_bytes(var_va, var_len).unwrap();
    assert_ne!(u64::from_le_bytes(var_bytes[0x00..0x08].try_into().unwrap()), 0);

    // 5. Mach Trap `#100` (`IOConnectTrap3` index 2 & 3): returns `KERN_SUCCESS (0)` and writes `u32 seed` into `*p3`!
    let seed_out_va = ool_buf_va + 4096;
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 0, 9, 0, 0, 0, 0, 0), Ok(0));
    assert_eq!(
        srv.handle_fast_trap_100(&task, conn, 2, 9, 0, seed_out_va, 0, 0, 0),
        Ok(0)
    );
    let locked_seed = u32::from_le_bytes(
        task.vm
            .lock()
            .read_user_bytes(seed_out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(locked_seed, 7);
    assert_eq!(
        srv.handle_fast_trap_100(&task, conn, 3, 9, 0, seed_out_va, 0, 0, 0),
        Ok(0)
    );
    let unlocked_seed = u32::from_le_bytes(
        task.vm
            .lock()
            .read_user_bytes(seed_out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(unlocked_seed, 8);
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 1, 9, 0, 0, 0, 0, 0), Ok(0));
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 4, 9, 0, 0, 0, 0, 0), Ok(0));
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 5, 9, 0, 0, 0, 0, 0), Ok(0));
}
