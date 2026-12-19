#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`) Integration Tests (`tests/` only):
//! - Apple `IOStorageFamily` `IORegistry` hierarchy (`IOBlockStorageDevice -> IOBlockStorageDriver ->
//!   whole IOMedia -> AppleGUIDPartitionScheme -> partition IOMedia`), `IOMediaIcon`, `MIG 2833`
//!   recursive parent iterator, `MIG 2889` `#pragma pack(4)` 92-byte `io_registry_entry_get_property_bin_buf`.
//! - `/dev/disk0`, `/dev/rdisk0`, `/dev/disk0s2`, `/dev/disk1s1` IEEE 802.3 CRC-32 Protective MBR +
//!   Primary/Backup GPT envelope (`EFI PART` + valid CRC-32) & `xnu/bsd/sys/disk.h` `DKIOC*` `ioctl`s.
//! - `#336 proc_info` (`PROC_PIDLISTFDS`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDFDVNODEPATHINFO`,
//!   `PROC_PIDFDSOCKETINFO`, `PROC_PIDFDPIPEINFO`, `PROC_PIDFDKQUEUEINFO`).
//! - `MIG 200/201/204/213/216/219/4000/4009` (`host_kernel_version` variable-length `c_string`,
//!   `host_processor_info`, `host_statistics64`, `processor_set_info`).

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::PortName;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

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

#[test]
fn test_m43_iostorage_hierarchy_iomedia_icon_and_mig_2833_2889_pack4() {
    let registry = IoRegistry::new();
    register_iostorage_hierarchy(&registry, 2_147_483_648);

    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let mut media_names = Vec::new();
    let it = registry.find_matching_services(&mm.into_os_value());
    let mut disk0s2_entry = None;
    while let Some(ent) = it.next() {
        let props = ent.snapshot_properties();
        if let Some(bsd) = props.get("BSD Name").and_then(|v| v.as_str()) {
            if bsd == "disk0s2" {
                disk0s2_entry = Some(Arc::clone(&ent));
            }
            media_names.push(alloc::string::String::from(bsd));
        }
        assert!(props.get("IOMediaIcon").is_some());
    }
    for expected in ["disk0", "disk0s1", "disk0s2", "disk1", "disk1s1"] {
        assert!(media_names.iter().any(|n| n == expected));
    }

    let d0s2 = disk0s2_entry.expect("disk0s2 IOMedia entry");
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4301, 0, vfs, false);
    mig.register_task(&proc.task);

    let media_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(d0s2.into_service_port())
        .expect("insert disk0s2 service port");
    let reply_port = proc.task.ipc.lock().allocate_receive_port();

    // Test MIG `2889` (`io_registry_entry_get_property_bin_buf`): exact 92-byte `#pragma pack(4)` request!
    let buf_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .expect("map user property buffer");
    let mut req_2889 = Vec::with_capacity(92);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: media_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2889,
    }
    .encode(&mut req_2889);
    req_2889.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstring(&mut req_2889, "IOService");
    push_mig_cstring(&mut req_2889, "IOMediaIcon");
    req_2889.extend_from_slice(&3u32.to_le_bytes()); // kIORegistryIterateRecursively | kIORegistryIterateParents
    req_2889.extend_from_slice(&buf_va.to_le_bytes());
    req_2889.extend_from_slice(&512u64.to_le_bytes());
    finalize_mach_msg_size(&mut req_2889);
    assert_eq!(req_2889.len(), 92);

    let rep_2889 = mig.handle_request_packet(&proc.task, &req_2889);
    assert_eq!(rep_2889.len(), 64);
    let out_sz = u64::from_le_bytes(rep_2889[52..60].try_into().unwrap()) as usize;
    assert!(out_sz > 16);
    let icon_bin = proc
        .task
        .vm
        .lock()
        .read_user_bytes(buf_va, out_sz)
        .expect("read serialized IOMediaIcon");
    let decoded_icon = decode_auto(&icon_bin).expect("decode OSSerialize binary IOMediaIcon");
    if let OsValue::Dict(m) = decoded_icon {
        assert_eq!(
            m.iter().find(|(k, _)| k == "IOBundleResourceFile").and_then(|(_, v)| v.as_str()),
            Some("Internal.icns")
        );
    } else {
        panic!("expected IOMediaIcon dict");
    }

    // Test MIG `2833` (`io_registry_entry_create_iterator` with `IterateParents | IterateRecursively = 3`)
    let mut req_2833 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: media_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2833,
    }
    .encode(&mut req_2833);
    req_2833.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstring(&mut req_2833, "IOService");
    req_2833.extend_from_slice(&3u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_2833);
    let rep_2833 = mig.handle_request_packet(&proc.task, &req_2833);
    let iter_port = PortName(u32::from_le_bytes(rep_2833[28..32].try_into().unwrap()));
    assert_ne!(iter_port, PortName::NULL);

    // Drain ancestor iterator via MIG `2802` (`io_iterator_next`) and verify `IOBlockStorageDevice` is reached!
    let mut saw_blk_dev = false;
    for _ in 0..8 {
        let mut req_next = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: iter_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2802,
        }
        .encode(&mut req_next);
        finalize_mach_msg_size(&mut req_next);
        let rep_next = mig.handle_request_packet(&proc.task, &req_next);
        let anc_port = PortName(u32::from_le_bytes(rep_next[28..32].try_into().unwrap()));
        if anc_port == PortName::NULL {
            break;
        }
        let mut req_cls = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: anc_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2800,
        }
        .encode(&mut req_cls);
        finalize_mach_msg_size(&mut req_cls);
        let rep_cls = mig.handle_request_packet(&proc.task, &req_cls);
        if rep_cls.windows(20).any(|w| w == b"IOBlockStorageDevice") {
            saw_blk_dev = true;
        }
    }
    assert!(saw_blk_dev, "recursive parent iterator must reach IOBlockStorageDevice");
}
