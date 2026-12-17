#![forbid(unsafe_code)]

//! Phase LIV (`M268`, `v53.0.0`) — Darwin 25 (`macOS 26.7.3`) `MIG 227` (`mach_memory_info` for `/usr/bin/zprint`),
//! `MIG 425` (`kext_request` for `_OSKextCopyLoadedKextInfo`), `MIG 2836`/`2847` & `MIG 2838`/`2852`
//! (`io_catalog_send_data` / `io_catalog_get_data`), and `MIG 219` `62`-word `HOST_VM_INFO64`
//! (`/usr/bin/memory_pressure`) Integration Wire Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MACH_MSG_VIRTUAL_COPY, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::zone_memory_mig::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{decode_auto, OsValue};

fn build_simple_req(
    msgh_id: i32,
    remote: PortName,
    reply: PortName,
    payload_after_ndr: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload_after_ndr.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !payload_after_ndr.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(payload_after_ndr);
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[inline]
fn rd_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn new_server_and_task() -> (Arc<IokitMigServer>, Arc<MachTaskContext>, PortName, PortName, PortName) {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(268, 0, false);
    let (host_port, self_task_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 268, uid: 0 }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, tp, rp)
    };
    (srv, task, host_port, self_task_port, reply_port)
}

#[test]
fn test_phase54_mig_227_mach_memory_info_darwin25_zprint_wire_contract() {
    let (srv, task, host_port, self_task_port, reply_port) = new_server_and_task();

    // Task port must continue rejecting `MIG 227` with `KernReturn::NotSupported` (`46`).
    let rep_task = srv.handle_request_packet(
        &task,
        &build_simple_req(MIG_MACH_MEMORY_INFO, self_task_port, reply_port, &[]),
    );
    assert_eq!((rep_task.len(), rd_i32(&rep_task, 32)), (36, KernReturn::NotSupported.code()));

    // Both `KernelObject::Host` send rights and special host port handles return the 96-byte 3-OOL reply.
    for hp in [host_port, PortName(0x203)] {
        let req = build_simple_req(MIG_MACH_MEMORY_INFO, hp, reply_port, &[]);
        assert_eq!(req.len(), 24);
        let rep = srv.handle_request_packet(&task, &req);
        assert_eq!(rep.len(), MIG_227_REPLY_BYTES);

        let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
        assert_ne!(hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
        assert_eq!(hdr.msgh_size as usize, 0x60);
        assert_eq!(hdr.msgh_local_port, PortName::NULL);
        assert_eq!(hdr.msgh_id, 327);
        assert_eq!(rd_u32(&rep, 0x18), 3);

        // Exact Darwin 25 `libsystem_kernel.dylib` `_mach_memory_info @ 0x7ff800756550` checks:
        assert_eq!(rep[0x27], 1, "ool_desc[0].type must be MACH_MSG_OOL_DESCRIPTOR");
        assert_eq!(rep[0x37], 1, "ool_desc[1].type must be MACH_MSG_OOL_DESCRIPTOR");
        assert_eq!(rep[0x47], 1, "ool_desc[2].type must be MACH_MSG_OOL_DESCRIPTOR");

        let ool0 = MachOolDescriptor64Wire::decode(&rep[0x1c..0x2c]).unwrap();
        let ool1 = MachOolDescriptor64Wire::decode(&rep[0x2c..0x3c]).unwrap();
        let ool2 = MachOolDescriptor64Wire::decode(&rep[0x3c..0x4c]).unwrap();
        let names_cnt = rd_u32(&rep, 0x54);
        let info_cnt = rd_u32(&rep, 0x58);
        let mem_cnt = rd_u32(&rep, 0x5c);

        assert!(names_cnt >= 8);
        assert_eq!(names_cnt, info_cnt, "zprint requires namesCnt == infoCnt");
        assert!(mem_cnt >= 3);

        let div80 = (((ool0.size as u64).wrapping_mul(0xCCCC_CCCD)) >> 38) as u32;
        let div64 = ool1.size >> 6;
        let div176 = (((ool2.size as u64).wrapping_mul(0xBA2E_8BA3)) >> 39) as u32;
        assert_eq!((div80, div64, div176), (names_cnt, info_cnt, mem_cnt));

        // Verify zone names (`80` B stride), `zprint` non-zero `elem_size` & non-underflowing sizes, and RW mapping.
        let names_bytes = task
            .vm
            .lock()
            .read_user_bytes(ool0.address, ool0.size as usize)
            .unwrap();
        let info_bytes = task
            .vm
            .lock()
            .read_user_bytes(ool1.address, ool1.size as usize)
            .unwrap();
        let mem_bytes = task
            .vm
            .lock()
            .read_user_bytes(ool2.address, ool2.size as usize)
            .unwrap();

        let mut zone_names = Vec::new();
        for i in 0..(names_cnt as usize) {
            let nb = &names_bytes[i * MACH_ZONE_NAME_BYTES..(i + 1) * MACH_ZONE_NAME_BYTES];
            let nul = nb.iter().position(|&c| c == 0).unwrap_or(nb.len());
            zone_names.push(std::str::from_utf8(&nb[..nul]).unwrap().to_string());

            let ib = i * MACH_ZONE_INFO_BYTES;
            let count = rd_u64(&info_bytes, ib);
            let cur_size = rd_u64(&info_bytes, ib + 8);
            let max_size = rd_u64(&info_bytes, ib + 16);
            let elem_size = rd_u64(&info_bytes, ib + 24);
            let alloc_size = rd_u64(&info_bytes, ib + 32);
            let sum_size = rd_u64(&info_bytes, ib + 40);
            let collectable = rd_u64(&info_bytes, ib + 56);
            assert!(elem_size > 0, "elem_size must be > 0 to avoid zprint div-by-zero");
            assert!(alloc_size >= 4096);
            assert!(cur_size >= count * elem_size + (collectable >> 1));
            assert!(max_size >= cur_size);
            assert!(sum_size >= count);
        }
        for required in ["kalloc.16", "kalloc.64", "ipc.ports", "vm.pages", "vfs.vnodes"] {
            assert!(
                zone_names.iter().any(|z| z == required),
                "missing expected RXNU zone {required}"
            );
        }
        assert_eq!(mem_bytes.len(), (mem_cnt as usize) * MACH_MEMORY_INFO_BYTES);
        assert!(rd_u64(&mem_bytes, 16) > 0, "wired site byte size must be > 0");

        // All 3 OOL mappings must be writable (`map_ool_copy_rw`) and cleanly deallocatable via `MIG 4801`.
        for (va, sz) in [
            (ool0.address, ool0.size as u64),
            (ool1.address, ool1.size as u64),
            (ool2.address, ool2.size as u64),
        ] {
            task.vm.lock().write_user_bytes(va, &[0x5Au8; 4]).unwrap();
            let mut dealloc_args = [0u8; 16];
            dealloc_args[0..8].copy_from_slice(&va.to_le_bytes());
            dealloc_args[8..16].copy_from_slice(&sz.to_le_bytes());
            let rep_dealloc = srv.handle_request_packet(
                &task,
                &build_simple_req(MIG_MACH_VM_DEALLOCATE, self_task_port, reply_port, &dealloc_args),
            );
            assert_eq!(rd_i32(&rep_dealloc, 32), 0);
        }
    }
}

#[test]
fn test_phase54_kext_request_425_and_io_catalog_2836_2838_2847_2852() {
    let (srv, task, host_port, _self_task_port, reply_port) = new_server_and_task();

    // 1. `MIG 425` (`kext_request` for `_OSKextCopyLoadedKextInfo` in default `zprint`): 80-byte 2-OOL reply.
    let in_xml = b"<plist version=\"1.0\"><dict></dict></plist>\0".to_vec();
    let in_len = in_xml.len() as u32;
    let in_va = task.vm.lock().map_ool_copy_rw(Arc::new(in_xml)).unwrap();
    let mut req_425 = Vec::with_capacity(60);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: host_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_HOST_KEXT_REQUEST,
    }
    .encode(&mut req_425);
    req_425.extend_from_slice(&1u32.to_le_bytes());
    MachOolDescriptor64Wire {
        address: in_va,
        deallocate: true,
        copy_options: MACH_MSG_VIRTUAL_COPY,
        size: in_len,
    }
    .encode(&mut req_425);
    req_425.extend_from_slice(&NDR_RECORD_X86_64);
    req_425.extend_from_slice(&0u32.to_le_bytes());
    req_425.extend_from_slice(&in_len.to_le_bytes());
    finalize_mach_msg_size(&mut req_425);
    assert_eq!(req_425.len(), 0x3c);

    let rep_425 = srv.handle_request_packet(&task, &req_425);
    assert_eq!(rep_425.len(), MIG_425_REPLY_BYTES);
    let hdr_425 = MachMsgHeaderWire::decode(&rep_425).unwrap();
    assert_eq!((hdr_425.msgh_id, hdr_425.msgh_size as usize, rd_u32(&rep_425, 0x18)), (525, 0x50, 2));
    assert_eq!((rep_425[0x27], rep_425[0x37]), (1, 1));
    let resp_ool = MachOolDescriptor64Wire::decode(&rep_425[0x1c..0x2c]).unwrap();
    let log_ool = MachOolDescriptor64Wire::decode(&rep_425[0x2c..0x3c]).unwrap();
    assert_eq!(resp_ool.size, rd_u32(&rep_425, 0x44));
    assert_eq!((log_ool.address, log_ool.size, rd_u32(&rep_425, 0x48)), (0, 0, 0));
    assert_eq!(rd_i32(&rep_425, 0x4c), 0, "op_result must be KERN_SUCCESS");

    let resp_raw = task
        .vm
        .lock()
        .read_user_bytes(resp_ool.address, resp_ool.size as usize)
        .unwrap();
    assert!(matches!(decode_auto(&resp_raw).unwrap(), OsValue::Dict(m) if m.is_empty()));
    task.vm.lock().write_user_bytes(resp_ool.address, &[b'<']).unwrap();

    // 2. `MIG 2836` & `MIG 2847` (`io_catalog_send_data`): 40-byte `[Header, NDR, RetCode=0, result=0]`.
    for mig_id in [MIG_IO_CATALOG_SEND_DATA, MIG_IO_CATALOG_SEND_DATA_LEGACY] {
        let rep = srv.handle_request_packet(
            &task,
            &build_simple_req(mig_id, host_port, reply_port, &1u32.to_le_bytes()),
        );
        assert_eq!(rep.len(), MIG_IO_CATALOG_SEND_REPLY_BYTES);
        assert_eq!((rd_i32(&rep, 20), rd_i32(&rep, 32), rd_u32(&rep, 36)), (mig_id + 100, 0, 0));
    }

    // 3. `MIG 2838` & `MIG 2852` (`io_catalog_get_data`): 56-byte complex 1-OOL RW dictionary reply.
    for mig_id in [MIG_IO_CATALOG_GET_DATA, MIG_IO_CATALOG_GET_DATA_LEGACY] {
        let rep = srv.handle_request_packet(
            &task,
            &build_simple_req(mig_id, host_port, reply_port, &1u32.to_le_bytes()),
        );
        assert_eq!(rep.len(), MIG_IO_CATALOG_GET_REPLY_BYTES);
        assert_eq!((rd_i32(&rep, 20), rd_u32(&rep, 24), rep[0x27]), (mig_id + 100, 1, 1));
        let ool = MachOolDescriptor64Wire::decode(&rep[0x1c..0x2c]).unwrap();
        assert_eq!(ool.size, rd_u32(&rep, 0x34));
        let raw = task.vm.lock().read_user_bytes(ool.address, ool.size as usize).unwrap();
        assert!(matches!(decode_auto(&raw).unwrap(), OsValue::Dict(m) if m.is_empty()));
        task.vm.lock().write_user_bytes(ool.address, &[b'<']).unwrap();
    }
}

#[test]
fn test_phase54_mig_219_host_vm_info64_darwin25_62_words_and_40_word_compat() {
    let (srv, task, host_port, _self_task_port, reply_port) = new_server_and_task();

    for req_words in [40u32, 62u32, 80u32] {
        let mut args = [0u8; 8];
        args[0..4].copy_from_slice(&4u32.to_le_bytes()); // HOST_VM_INFO64
        args[4..8].copy_from_slice(&req_words.to_le_bytes());
        let rep = srv.handle_request_packet(
            &task,
            &build_simple_req(MIG_HOST_STATISTICS64, host_port, reply_port, &args),
        );
        let expected_words = req_words.min(62) as usize;
        assert_eq!(rep.len(), 40 + expected_words * 4);
        assert_eq!((rd_i32(&rep, 32), rd_u32(&rep, 36) as usize), (0, expected_words));
        assert!(rd_u32(&rep, 40) > 0, "free_count must be > 0");
        assert!(rd_u32(&rep, 44) > 0, "active_count must be > 0");
        if expected_words == 62 {
            for w_idx in 40..62 {
                assert_eq!(
                    rd_u32(&rep, 40 + w_idx * 4),
                    0,
                    "Darwin 25 tail word {w_idx} must be zero-initialized"
                );
            }
        }
    }
}
