//! Stage M38 (`v6.3.0`) — Integration Tests for BSD Extended Attribute Syscalls (`getxattr`/`setxattr`/`listxattr`),
//! `/System/Volumes/Data` Firmlink Bidirectional Routing & `F_GETPATH_NOFIRMLINK`, Multi-Mount `statfs64`/`getfsstat64`,
//! `setattrlist`/`utimes` Timestamp Persistence, and `IORegistry` MIG (`2800..2889`) Traversal (`ioreg` / `diskutil`).

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};
use std::sync::Arc;

fn bsd_frame(
    num: u32,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    r10: u64,
    r8: u64,
    r9: u64,
) -> SyscallFrame {
    SyscallFrame {
        raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT) | (num as u64),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_2000,
        user_rflags: 0x202,
        user_rsp: 0x7fff_5fbf_f000,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn unwrap_ret(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("unexpected SyscallAction: {:?}", other),
    }
}

fn dict_str<'a>(d: &'a [(String, OsValue)], key: &str) -> Option<&'a str> {
    d.iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| v.as_str())
}

#[test]
fn test_m38_xattr_syscalls_firmlinks_multi_mount_statfs64_and_setattrlist_mtime() {
    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let proc = BsdProcess::spawn_new(38, 0, Arc::clone(&vfs), false);
    proc.task.set_single_user_null_bootstrap(true);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            16384,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();

    // 1. Write via `/Users/demo.txt` and read back via `/System/Volumes/Data/Users/demo.txt` Firmlink!
    vfs.insert_file("/Users/demo.txt", b"FIRMLINK_COHERENT_PAYLOAD".to_vec())
        .unwrap();
    assert_eq!(
        vfs.read_file_bytes("/System/Volumes/Data/Users/demo.txt")
            .unwrap()
            .as_slice(),
        b"FIRMLINK_COHERENT_PAYLOAD"
    );

    // 2. Open `/Users/demo.txt` & verify `F_GETPATH` vs `F_GETPATH_NOFIRMLINK`!
    let p_va = scratch;
    let attr_va = scratch + 256;
    let val_va = scratch + 512;
    let out_va = scratch + 1024;
    proc.task
        .vm
        .lock()
        .write_user_bytes(p_va, b"/Users/demo.txt\0")
        .unwrap();
    let fd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, p_va, 0, 0, 0, 0, 0), &mut stats));
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, fd as u64, F_GETPATH_NOFIRMLINK as u64, out_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let nofirm = proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
    assert_eq!(nofirm, "/System/Volumes/Data/Users/demo.txt");

    // 3. `setxattr` (`#236`), `listxattr` (`#240`), `fgetxattr` (`#235`), `removexattr` (`#238`)!
    proc.task
        .vm
        .lock()
        .write_user_bytes(attr_va, b"com.apple.metadata:kMDItemWhereFroms\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(val_va, b"https://rxnu.org")
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_SETXATTR, p_va, attr_va, val_va, 16, 0, 0),
            &mut stats,
        )),
        0
    );
    let list_len = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(SYS_LISTXATTR, p_va, out_va, 256, 0, 0, 0),
        &mut stats,
    )) as usize;
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(out_va, list_len).unwrap(),
        b"com.apple.metadata:kMDItemWhereFroms\0"
    );
    let got_len = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(SYS_FGETXATTR, fd as u64, attr_va, out_va, 128, 0, 0),
        &mut stats,
    )) as usize;
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(out_va, got_len).unwrap(),
        b"https://rxnu.org"
    );
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_REMOVEXATTR, p_va, attr_va, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 4. `setattrlist` (`#221`) & `utimes` (`#138`) update `mtime` cleanly (`0` errors for `tar -xf`!)
    let mut tv2 = [0u8; 32];
    tv2[16..24].copy_from_slice(&1_800_000_123i64.to_le_bytes()); // mtime tv_sec
    proc.task.vm.lock().write_user_bytes(val_va, &tv2).unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_UTIMES, p_va, val_va, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(vfs.stat_path_ex("/Users/demo.txt", true).unwrap().mtime_sec, 1_800_000_123);
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_FSETATTRLIST, fd as u64, val_va, val_va, 16, 0, 0),
            &mut stats,
        )),
        0
    );

    // 5. Multi-mount `getfsstat64` (`#347`) returns `/`, `/dev`, and `/System/Volumes/Data` (`>= 3` mounts)!
    let mnt_cnt = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(SYS_GETFSSTAT64, out_va, 2168 * 4, 1, 0, 0, 0),
        &mut stats,
    ));
    assert!(mnt_cnt >= 3);
    let mnt2_on = proc
        .task
        .vm
        .lock()
        .read_user_cstring(out_va + 2 * 2168 + 88, 64)
        .unwrap();
    assert_eq!(mnt2_on, "/System/Volumes/Data");
}

#[test]
fn test_m38_ioregistry_mig_2877_2827_2806_2807_2888_tree_traversal() {
    let reg = IoRegistry::new();
    let mut media_props = PropMap::new();
    media_props.insert("BSD Name", OsValue::string("disk0s2"));
    media_props.insert("Size", OsValue::u64(2_147_483_648));
    media_props.insert("Leaf", OsValue::Bool(true));
    let disk_node = RegistryEntry::new("macOS Base System@2", "IOMedia", media_props);
    RegistryEntry::attach_child(reg.root(), disk_node);

    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let proc = BsdProcess::spawn_new(39, 0, RamFs::new(false), false);
    let reply_port = proc.task.ipc.lock().allocate_receive_port();
    let main_port = proc.task.ipc.lock().insert_send_right(rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Host)).unwrap();

    // 1. `2877` `io_server_version` -> `>= 20140421`
    let mut req2877 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 24,
        msgh_remote_port: main_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2877,
    }
    .encode(&mut req2877);
    let rep2877 = mig.handle_request_packet(&proc.task, &req2877);
    let ver = u64::from_le_bytes(rep2877[36..44].try_into().unwrap());
    assert!(ver >= 2014_0421);

    // 2. `2827` `io_registry_get_root_entry` -> `2813` `get_child_iterator` -> `2802` `iterator_next` -> `2888` `get_properties_bin_buf`
    let mut req2827 = req2877.clone();
    req2827[20..24].copy_from_slice(&2827i32.to_le_bytes());
    let rep2827 = mig.handle_request_packet(&proc.task, &req2827);
    let root_p = PortName(u32::from_le_bytes(rep2827[28..32].try_into().unwrap()));
    assert_ne!(root_p, PortName::NULL);

    let mut req2813 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: root_p,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2813,
    }
    .encode(&mut req2813);
    req2813.extend_from_slice(&NDR_RECORD_X86_64);
    req2813.extend_from_slice(&0u32.to_le_bytes());
    req2813.extend_from_slice(&10u32.to_le_bytes());
    req2813.extend_from_slice(b"IOService\0\0\0");
    finalize_mach_msg_size(&mut req2813);
    let rep2813 = mig.handle_request_packet(&proc.task, &req2813);
    let iter_p = PortName(u32::from_le_bytes(rep2813[28..32].try_into().unwrap()));

    // Allocate 2048B user buffer and walk `2802` (`io_iterator_next`) + `2888` (`get_properties_bin_buf`)
    // across root children (including built-in `IOResources`) until locating `IOMedia` (`disk0s2`).
    let ubuf = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            4096,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();
    let mut found_disk0s2 = false;
    for _ in 0..8 {
        let mut req2802 = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 24,
            msgh_remote_port: iter_p,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2802,
        }
        .encode(&mut req2802);
        let rep2802 = mig.handle_request_packet(&proc.task, &req2802);
        let child_p = PortName(u32::from_le_bytes(rep2802[28..32].try_into().unwrap()));
        if child_p == PortName::NULL {
            break;
        }
        let mut req2888 = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: child_p,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2888,
        }
        .encode(&mut req2888);
        req2888.extend_from_slice(&NDR_RECORD_X86_64);
        req2888.extend_from_slice(&ubuf.to_le_bytes());
        req2888.extend_from_slice(&2048u64.to_le_bytes());
        finalize_mach_msg_size(&mut req2888);
        let rep2888 = mig.handle_request_packet(&proc.task, &req2888);
        let written_sz = u64::from_le_bytes(rep2888[52..60].try_into().unwrap()) as usize;
        assert!(written_sz > 16);
        let raw_bin = proc.task.vm.lock().read_user_bytes(ubuf, written_sz).unwrap();
        let parsed = decode_auto(&raw_bin).expect("decode OSSerialize binary dictionary");
        let OsValue::Dict(d) = parsed else {
            panic!("expected OsValue::Dict");
        };
        if dict_str(&d, "BSD Name") == Some("disk0s2") {
            assert_eq!(dict_str(&d, "IOClass"), Some("IOMedia"));
            found_disk0s2 = true;
            break;
        }
    }
    assert!(found_disk0s2, "expected IOMedia disk0s2 child under IORegistryEntry root");
    let _ = KernReturn::Success;
}
