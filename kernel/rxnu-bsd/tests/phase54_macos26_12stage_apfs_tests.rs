//! Phase LIV (`M266`, `v53.0.0`) — macOS 26.7.3 Tahoe `APFS.framework` (`2811.160.7`),
//! `DiskManagement.framework` (`DMAPFS`), & `storagekitd` (`SKAPFSContainerDisk`) Host Integration Tests:
//! 1. `AppleAPFSUserClient` (`IOServiceOpen` via `MIG 2815`) on both `disk4` (Boot System
//!    APFS Container, `3,686,400 * 512` B, `RoleValue = 0x0001`) and `disk3` (Data APFS Container,
//!    `4,194,304 * 512` B, `RoleValue = 0x0040`).
//! 2. `MIG 2865` (`io_connect_method`) verification for `0x06` (`_APFSContainerGetSpaceInfo`, `0x978` B),
//!    `0x07` (`_APFSVolumeGetSpaceInfo`, `16` B + `fs_index != 0` `IoNotFound`), `0x09` (`_APFSVolumeRole`),
//!    `0x22` (`_APFSContainerGetMinimalSize`), `0x2D` (`_APFSContainerVolumeGroupGetFirmlinks`, `0x408` B),
//!    and read-only status selectors (`0x04`, `0x0C`, `0x12`, `0x13`, `0x17`, `0x19`, `0x37`, `0x38`, `0x44`, `0x47`).
//! 3. `MIG 2872` (`io_connect_method_var_output`) OOL XML dictionary verification for `0x08` & `0x41`,
//!    enforcing that EVERY top-level value is an `NSDictionary` (`OsValue::Dict`) for `storagekitd`
//!    `_addToExtendedDiskInfoCacheWithDictionary:` safety, plus `"fs_used"`, `"fs_reserve"`, `"fs_quota"`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_bsd::vfs::disk_consts::{UUID_STR_APFS_VOLUME, UUID_STR_HFS_PLUS};
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy_for_root;
use rxnu_bsd::vfs::disk_dev_apfs::apfs_user_client::{
    APFS_CRYPTO_PROGRESS_STRUCT_BYTES, APFS_FIRMLINKS_STRUCT_BYTES, APFS_ROLE_VALUE_DATA,
    APFS_ROLE_VALUE_SYSTEM, APFS_SPACE_INFO_STRUCT_BYTES, APFS_UC_SEL_CONTAINER_EFI_GET_VERSION,
    APFS_UC_SEL_CONTAINER_GET_DEFRAG, APFS_UC_SEL_CONTAINER_GET_MINIMAL_SIZE,
    APFS_UC_SEL_CONTAINER_GET_SPACE_INFO, APFS_UC_SEL_CONTAINER_RESIZE_PROGRESS,
    APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER, APFS_UC_SEL_EXTENDED_SPACE_INFO_VOLUME,
    APFS_UC_SEL_VOLGROUP_GET_FIRMLINKS, APFS_UC_SEL_VOLGROUP_GET_VOLUMES,
    APFS_UC_SEL_VOLUME_GET_DEFRAG, APFS_UC_SEL_VOLUME_GET_PURGEABLE_SPACE,
    APFS_UC_SEL_VOLUME_GET_SIDP_STATE, APFS_UC_SEL_VOLUME_GET_SPACE_INFO,
    APFS_UC_SEL_VOLUME_GET_VEK_STATE, APFS_UC_SEL_VOLUME_LIST_UNLOCK_RECORD_UUIDS,
    APFS_UC_SEL_VOLUME_NEEDS_CRYPTO_MIGRATION, APFS_UC_SEL_VOLUME_QUERY_CRYPTO_PROGRESS,
    APFS_UC_SEL_VOLUME_ROLE,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::MachMsgHeaderWire;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::client_wire::{
    build_req_2815_service_open, build_req_2865_connect_method, build_req_2872_var_output_full,
    build_req_simple_no_args, parse_2865_connect_method_reply, parse_2871_entry_id_reply,
    parse_2872_var_output_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::consts::{MIG_IOKIT_REGISTRY_ENTRY_GET_ID, MIG_IOKIT_SERVICE_OPEN};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

fn find_iomedia_by_bsd_name(reg: &Arc<IoRegistry>, target_bsd: &str) -> Option<Arc<RegistryEntry>> {
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let it = reg.find_matching_services(&mm.into_os_value());
    while let Some(ent) = it.next() {
        if ent.snapshot_properties().get("BSD Name").and_then(|v| v.as_str()) == Some(target_bsd) {
            return Some(ent);
        }
    }
    None
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn read_mig_err_code(reply: &[u8]) -> i32 {
    i32::from_le_bytes(reply[32..36].try_into().unwrap())
}

fn call_2865(
    srv: &IokitMigServer,
    task: &Arc<MachTaskContext>,
    conn: PortName,
    reply_port: PortName,
    selector: u32,
    in_bytes: &[u8],
    out_max: u32,
) -> Vec<u8> {
    let pkt = build_req_2865_connect_method(conn, reply_port, selector, &[], in_bytes, 0, 0, out_max, 0, 0, 0);
    parse_2865_connect_method_reply(&srv.handle_request_packet(task, &pkt)).unwrap().0
}

#[allow(clippy::too_many_arguments)]
fn verify_apfs_container_user_client_over_mig(
    reg: &Arc<IoRegistry>,
    srv: &IokitMigServer,
    task: &Arc<MachTaskContext>,
    task_port: PortName,
    reply_port: PortName,
    container_bsd: &str,
    volume_bsd: &str,
    expected_vol_name: &str,
    expected_total_bytes: u64,
    expected_role: u16,
) {
    let media = find_iomedia_by_bsd_name(reg, container_bsd)
        .unwrap_or_else(|| panic!("missing AppleAPFSMedia {container_bsd}"));
    assert_eq!(media.class_name(), "AppleAPFSMedia");
    let cont = &media.children()[0];
    assert_eq!(cont.class_name(), "AppleAPFSContainer");
    assert!(cont.conforms_to("AppleAPFSContainer") && cont.conforms_to("IOStorage") && cont.conforms_to("IOService"));

    let vol = &cont.children()[0];
    assert_eq!(vol.class_name(), "AppleAPFSVolume");
    let vol_props = vol.snapshot_properties();
    assert_eq!(vol_props.get("BSD Name").and_then(|v| v.as_str()), Some(volume_bsd));
    assert_eq!(vol_props.get("Content").and_then(|v| v.as_str()), Some(UUID_STR_APFS_VOLUME));
    assert_eq!(vol_props.get("FullName").and_then(|v| v.as_str()), Some(expected_vol_name));
    assert_eq!(vol_props.get("Volume Name").and_then(|v| v.as_str()), Some(expected_vol_name));

    let svc_port = task.ipc.lock().insert_send_right(cont.into_service_port()).unwrap();
    let entry_id = parse_2871_entry_id_reply(&srv.handle_request_packet(
        task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, svc_port, reply_port),
    ))
    .unwrap();
    assert_eq!(entry_id, cont.entry_id());

    let mut id_match = PropMap::new();
    id_match.insert("IORegistryEntryID", OsValue::u64(entry_id));
    assert_eq!(reg.find_matching_services(&id_match.into_os_value()).len(), 1);

    for wait_mig_id in [2832_i32, 2890_i32] {
        let rep_wait = srv.handle_request_packet(task, &build_req_simple_no_args(wait_mig_id, svc_port, reply_port));
        assert_eq!(MachMsgHeaderWire::decode(&rep_wait).unwrap().msgh_id, wait_mig_id + 100);
        assert_eq!(read_mig_err_code(&rep_wait), 0);
    }

    let rep_open = srv.handle_request_packet(task, &build_req_2815_service_open(svc_port, task_port, reply_port, 0));
    let conn = parse_single_port_complex_reply(&rep_open, MIG_IOKIT_SERVICE_OPEN + 100).unwrap();

    // Selector `0x06` (`_APFSContainerGetSpaceInfo`): `0x978` (`2424` B) output struct.
    let sp_buf = call_2865(srv, task, conn, reply_port, APFS_UC_SEL_CONTAINER_GET_SPACE_INFO, &[], APFS_SPACE_INFO_STRUCT_BYTES as u32);
    assert_eq!(sp_buf.len(), APFS_SPACE_INFO_STRUCT_BYTES);
    let block_size = read_u64_le(&sp_buf, 0x08);
    assert_eq!(block_size, 4096);
    let total_bytes = (read_u64_le(&sp_buf, 0x28) + read_u64_le(&sp_buf, 0x4d0)) * block_size;
    let free_bytes = (read_u64_le(&sp_buf, 0x20) + read_u64_le(&sp_buf, 0x30) + read_u64_le(&sp_buf, 0x4d8)) * block_size;
    assert_eq!(total_bytes, expected_total_bytes);
    assert!(free_bytes > 0 && free_bytes < total_bytes);
    let expected_used = total_bytes - free_bytes;

    // Selector `0x07` (`_APFSVolumeGetSpaceInfo`): `4 B` `fs_index = 0` -> `16 B` `[used, free]`.
    let vol_sp = call_2865(srv, task, conn, reply_port, APFS_UC_SEL_VOLUME_GET_SPACE_INFO, &0u32.to_le_bytes(), 16);
    assert_eq!(read_u64_le(&vol_sp, 0), expected_used);
    assert_eq!(read_u64_le(&vol_sp, 8), free_bytes);
    let rep_07_bad = srv.handle_request_packet(
        task,
        &build_req_2865_connect_method(conn, reply_port, APFS_UC_SEL_VOLUME_GET_SPACE_INFO, &[], &1u32.to_le_bytes(), 0, 0, 16, 0, 0, 0),
    );
    assert_eq!(read_mig_err_code(&rep_07_bad), KernReturn::IoNotFound.code());

    // Selector `0x08` (`_APFSExtendedSpaceInfo` Container) via `MIG 2872` (`var_output` OOL XML).
    // Every top-level value MUST be `OsValue::Dict` so `storagekitd` `_addToExtendedDiskInfoCacheWithDictionary:`
    // never encounters an `NSNumber` at top level!
    let (ool_va_08, ool_len_08, _, _) = parse_2872_var_output_reply(&srv.handle_request_packet(
        task,
        &build_req_2872_var_output_full(conn, reply_port, APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER, &[], &[], 0, 0, 4096, 0),
    ))
    .unwrap();
    let raw_xml_08 = task.vm.lock().read_user_bytes(ool_va_08, ool_len_08).unwrap();
    assert_eq!(*raw_xml_08.last().unwrap(), 0u8);
    let xml_str_08 = core::str::from_utf8(&raw_xml_08[..raw_xml_08.len() - 1]).unwrap();
    assert!(!xml_str_08.contains(concat!("<!DOC", "TYPE")));
    let dict_08 = decode_auto(&raw_xml_08).unwrap();
    let OsValue::Dict(ref top_entries_08) = dict_08 else { panic!("expected top-level Dict"); };
    assert_eq!(top_entries_08.len(), 2);
    for (k, v) in top_entries_08 {
        assert!(matches!(v, OsValue::Dict(_)), "top-level key {k} in 0x08 must map to Dict, got {v:?}");
    }
    let cont_sub = dict_08.dict_get(container_bsd).expect("missing container sub-dict");
    assert_eq!(cont_sub.dict_get("size").and_then(|v| v.as_u64()), Some(total_bytes));
    assert_eq!(cont_sub.dict_get("used").and_then(|v| v.as_u64()), Some(expected_used));
    assert_eq!(cont_sub.dict_get("reserve").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(cont_sub.dict_get("Max volume count").and_then(|v| v.as_u64()), Some(100));
    let vol_sub_08 = dict_08.dict_get(volume_bsd).expect("missing volume sub-dict");
    assert_eq!(vol_sub_08.dict_get("fs_used").and_then(|v| v.as_u64()), Some(expected_used));
    assert_eq!(vol_sub_08.dict_get("fs_reserve").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(vol_sub_08.dict_get("fs_quota").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(vol_sub_08.dict_get("size").and_then(|v| v.as_u64()), Some(total_bytes));

    // Selector `0x41` (`_APFSExtendedSpaceInfo` Volume) via `MIG 2872`.
    let (ool_va_41, ool_len_41, _, _) = parse_2872_var_output_reply(&srv.handle_request_packet(
        task,
        &build_req_2872_var_output_full(conn, reply_port, APFS_UC_SEL_EXTENDED_SPACE_INFO_VOLUME, &[], &0u32.to_le_bytes(), 0, 0, 4096, 0),
    ))
    .unwrap();
    let dict_41 = decode_auto(&task.vm.lock().read_user_bytes(ool_va_41, ool_len_41).unwrap()).unwrap();
    let OsValue::Dict(ref top_entries_41) = dict_41 else { panic!("expected top-level Dict"); };
    for (k, v) in top_entries_41 {
        assert!(matches!(v, OsValue::Dict(_)), "top-level key {k} in 0x41 must map to Dict");
    }
    assert_eq!(dict_41.dict_get(volume_bsd).and_then(|d| d.dict_get("fs_used")).and_then(|v| v.as_u64()), Some(expected_used));

    // Selectors `0x09` (`_APFSVolumeRole`), `0x22` (`_APFSContainerGetMinimalSize`), & `0x2D` (`Firmlinks` `0x408` B).
    let role_out = call_2865(srv, task, conn, reply_port, APFS_UC_SEL_VOLUME_ROLE, &[0u8; 8], 2);
    assert_eq!(u16::from_le_bytes([role_out[0], role_out[1]]), expected_role);
    let min_out = call_2865(srv, task, conn, reply_port, APFS_UC_SEL_CONTAINER_GET_MINIMAL_SIZE, &[], 8);
    assert_eq!(read_u64_le(&min_out, 0), expected_used);
    let fl_out = call_2865(srv, task, conn, reply_port, APFS_UC_SEL_VOLGROUP_GET_FIRMLINKS, &[0u8; 17], APFS_FIRMLINKS_STRUCT_BYTES as u32);
    assert_eq!(fl_out.len(), APFS_FIRMLINKS_STRUCT_BYTES);
    assert_eq!(fl_out[0], 0);

    // Secondary status selectors (`0x04`, `0x0C`, `0x12`, `0x13`, `0x17`, `0x19`, `0x37`, `0x38`, `0x44`, `0x47`).
    let mut crypto_in = [0u8; 8];
    crypto_in[4..8].copy_from_slice(&4u32.to_le_bytes());
    for &(sel, in_bytes, out_max) in &[
        (APFS_UC_SEL_CONTAINER_RESIZE_PROGRESS, &[][..], 4u32),
        (APFS_UC_SEL_CONTAINER_EFI_GET_VERSION, &[0u8; 16][..], 8u32),
        (APFS_UC_SEL_CONTAINER_GET_DEFRAG, &[][..], 4u32),
        (APFS_UC_SEL_VOLUME_QUERY_CRYPTO_PROGRESS, &crypto_in[..], APFS_CRYPTO_PROGRESS_STRUCT_BYTES as u32),
        (APFS_UC_SEL_VOLUME_GET_VEK_STATE, &0u32.to_le_bytes()[..], 2u32),
        (APFS_UC_SEL_VOLUME_GET_DEFRAG, &0u32.to_le_bytes()[..], 4u32),
        (APFS_UC_SEL_VOLUME_LIST_UNLOCK_RECORD_UUIDS, &0u32.to_le_bytes()[..], 8u32),
        (APFS_UC_SEL_VOLUME_GET_SIDP_STATE, &0u32.to_le_bytes()[..], 1u32),
        (APFS_UC_SEL_VOLUME_NEEDS_CRYPTO_MIGRATION, &0u32.to_le_bytes()[..], 1u32),
        (APFS_UC_SEL_VOLUME_GET_PURGEABLE_SPACE, &0u32.to_le_bytes()[..], 8u32),
    ] {
        let st_out = call_2865(srv, task, conn, reply_port, sel, in_bytes, out_max);
        assert_eq!(st_out.len(), out_max as usize);
        assert!(st_out.iter().all(|&b| b == 0), "selector {sel:#x} expected zeroed state");
    }

    let (vg_va, vg_len, _, _) = parse_2872_var_output_reply(&srv.handle_request_packet(
        task,
        &build_req_2872_var_output_full(conn, reply_port, APFS_UC_SEL_VOLGROUP_GET_VOLUMES, &[], &[0u8; 16], 0, 0, 4096, 0),
    ))
    .unwrap();
    assert!(decode_auto(&task.vm.lock().read_user_bytes(vg_va, vg_len).unwrap()).is_ok());
}

fn new_mig_task(pid: u32) -> (Arc<MachTaskContext>, PortName, PortName) {
    let task = MachTaskContext::new(pid, 0, false);
    let mut ipc = task.ipc.lock();
    let tp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid, uid: 0 })).unwrap();
    let rp = ipc.allocate_receive_port();
    drop(ipc);
    (task, tp, rp)
}

#[test]
fn test_phase54_m266_apfs_userclient_space_info_and_extended_xml_on_disk4_and_disk3() {
    let reg = IoRegistry::new();
    let boot_bytes = 3_686_400_u64 * 512;
    let data_bytes = 4_194_304_u64 * 512;
    register_iostorage_hierarchy_for_root(&reg, boot_bytes, data_bytes, true);

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let (task, task_port, reply_port) = new_mig_task(266);

    verify_apfs_container_user_client_over_mig(
        &reg, &srv, &task, task_port, reply_port, "disk4", "disk4s1", "macOS Base System", boot_bytes, APFS_ROLE_VALUE_SYSTEM,
    );
    verify_apfs_container_user_client_over_mig(
        &reg, &srv, &task, task_port, reply_port, "disk3", "disk3s1", "Macintosh HD - Data", data_bytes, APFS_ROLE_VALUE_DATA,
    );
}

#[test]
fn test_phase54_m266_macos15_hfs_root_backward_compat_with_disk3_apfs_userclient() {
    let reg = IoRegistry::new();
    let hfs_bytes = 4_194_304_u64 * 512;
    let data_bytes = 4_194_304_u64 * 512;
    register_iostorage_hierarchy_for_root(&reg, hfs_bytes, data_bytes, false);

    let disk0s2 = find_iomedia_by_bsd_name(&reg, "disk0s2").expect("missing disk0s2");
    assert_eq!(disk0s2.snapshot_properties().get("Content").and_then(|v| v.as_str()), Some(UUID_STR_HFS_PLUS));
    assert!(disk0s2.children().is_empty() && find_iomedia_by_bsd_name(&reg, "disk4").is_none());

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let (task, task_port, reply_port) = new_mig_task(267);
    verify_apfs_container_user_client_over_mig(
        &reg, &srv, &task, task_port, reply_port, "disk3", "disk3s1", "Macintosh HD - Data", data_bytes, APFS_ROLE_VALUE_DATA,
    );
}

#[test]
fn test_phase54_ev_dispatch2_defer_delete_einprogress_and_enable_ack() {
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_READ, EV_ADD, EV_DELETE, EV_DISPATCH, EV_ENABLE,
        EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC,
    };
    use rxnu_mach::IpcSpace;

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(268);
    let dmn_udata: u64 = 0x6000_002a_2da1;
    let reg = KeventQosWire {
        ident: 7,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0x21,
        udata: dmn_udata,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[reg], 4, true).is_empty());

    // Simulate readable PTY delivery -> EV_DISPATCH disables the knote while worker delivers `dmn_udata`.
    let ready_poll = |fd: i32| if fd == 7 { (64usize, true) } else { (0, false) };
    let fired = kq.process_qos_with_fd_poll(&ipc, Some(&ready_poll), &[], 4);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].udata, dmn_udata);

    // Concurrent EV_DELETE without EV_ENABLE on disabled EV_DISPATCH2 knote must return EINPROGRESS (36)
    // and retain the knote in KN_DEFERDELETE state so libdispatch does not free `du` while in flight.
    let del = KeventQosWire {
        flags: EV_DELETE | EV_UDATA_SPECIFIC,
        ..reg
    };
    let err_evs = kq.process_qos_full(&ipc, None, None, &[del], 4, true);
    assert_eq!(err_evs.len(), 1);
    assert_ne!(err_evs[0].flags & EV_ERROR, 0);
    assert_eq!(err_evs[0].data, Errno::Einprogress.code() as i64);
    assert!(!kq.is_empty());

    // Worker re-enables (`EV_ENABLE | EV_UDATA_SPECIFIC`) after finishing merge -> emits `EV_DISPATCH2 | EV_ONESHOT | EV_DELETE` and drops knote.
    let reenable = KeventQosWire {
        flags: EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        ..reg
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[reenable], 4, true).is_empty());
    let ack = kq.process_qos_full(&ipc, None, None, &[], 4, false);
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].udata, dmn_udata);
    assert_eq!(
        ack[0].flags & (EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT | EV_DELETE),
        EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT | EV_DELETE
    );
    assert!(kq.is_empty());
}
