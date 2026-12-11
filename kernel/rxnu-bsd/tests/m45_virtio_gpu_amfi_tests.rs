//! Stage M45 (`v8.0.0` GA) — Integration Tests for `AppleMobileFileIntegrity` (`AMFI`),
//! `HOST_AMFID_PORT` (`18`) `host_set_special_port` / `host_get_special_port`,
//! `verify_and_cache_macho_path` Full-File SHA-256 Trust Chain, and BSD `#381 __mac_syscall("AMFI")`.

#![forbid(unsafe_code)]

use rio_kit::{IoRegistry, MethodArgs, TaskCredentials};
use rxnu_bsd::amfi::{
    evaluate_mac_syscall, is_cdhash_in_trust_cache, register_amfi_service,
    verify_and_cache_macho_path, AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK,
    AMFI_DYLD_OUTPUT_ALLOW_AT_PATH, AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF, HOST_AMFID_PORT,
    K_AMFI_GET_TRUST_STATE, K_AMFI_VERIFY_CDHASH,
};
use rxnu_bsd::codesign::{build_macho_cs_superblob, CS_ADHOC, CS_RESTRICT, LC_CODE_SIGNATURE};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn build_signed_dummy_macho64(identity: &str) -> Vec<u8> {
    let mut img = vec![0x90u8; 8192];
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[16..20].copy_from_slice(&1u32.to_le_bytes());
    img[20..24].copy_from_slice(&16u32.to_le_bytes());
    let sb = build_macho_cs_superblob(&img, identity, 12, CS_ADHOC, None, None);
    let sig_off = img.len() as u32;
    let sig_len = sb.len() as u32;
    img[32..36].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[36..40].copy_from_slice(&16u32.to_le_bytes());
    img[40..44].copy_from_slice(&sig_off.to_le_bytes());
    img[44..48].copy_from_slice(&sig_len.to_le_bytes());
    let sb_final = build_macho_cs_superblob(&img, identity, 12, CS_ADHOC, None, None);
    img.extend_from_slice(&sb_final);
    img
}

#[test]
fn test_m45_amfi_ioregistry_service_and_full_page_trust_cache_verification() {
    let reg = IoRegistry::new();
    let node = register_amfi_service(&reg);
    assert_eq!(node.class_name(), "AppleMobileFileIntegrity");

    let vfs = RamFs::new(true);
    let signed_bin = build_signed_dummy_macho64("com.apple.m45_ls_verify");
    vfs.insert_file_with_mode("/bin/m45_signed_ls", 0o100755, signed_bin.clone())
        .unwrap();

    let (sig, pages) = verify_and_cache_macho_path(&vfs, "/bin/m45_signed_ls").unwrap();
    assert_eq!(pages, 2);
    assert!(is_cdhash_in_trust_cache(&sig.cdhash));

    // Tamper 1 byte in Page 1 (`offset 5000`) -> AMFI verification MUST reject with `Ebadexec`!
    let mut tampered = signed_bin;
    tampered[5000] ^= 0xFF;
    vfs.insert_file_with_mode("/bin/m45_tampered_ls", 0o100755, tampered)
        .unwrap();
    assert!(verify_and_cache_macho_path(&vfs, "/bin/m45_tampered_ls").is_err());

    let uc_port = node
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let rxnu_mach::KernelObject::IoUserClient(ref k_uc) = *uc_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = k_uc
        .as_any()
        .downcast_ref::<rio_kit::UserClientKObject>()
        .unwrap()
        .client();

    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    uc.call_sync(
        K_AMFI_VERIFY_CDHASH,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &sig.cdhash,
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(sc_out, vec![1]);

    sc_out.clear();
    uc.call_sync(
        K_AMFI_GET_TRUST_STATE,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert!(sc_out[0] >= 1);
    assert_eq!(sc_out[2], HOST_AMFID_PORT as u64);
}

#[test]
fn test_m45_amfi_mac_syscall_dyld_policy_and_host_amfid_port_18_mig() {
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(4501, 0, Arc::clone(&vfs), false);
    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();

    let policy_va = scratch_va;
    let args_va = scratch_va + 0x40;
    let out_va = scratch_va + 0x80;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(policy_va, b"AMFI\0").unwrap();
        let mut args_buf = [0u8; 16];
        args_buf[0..8].copy_from_slice(&0u64.to_le_bytes());
        args_buf[8..16].copy_from_slice(&out_va.to_le_bytes());
        vm.write_user_bytes(args_va, &args_buf).unwrap();
    }

    let rc = evaluate_mac_syscall(&proc, policy_va, AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF, args_va)
        .unwrap();
    assert_eq!(rc, 0);
    let got_unrestricted = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(out_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(got_unrestricted, AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK);

    // Mark process `CS_RESTRICT` and verify AMFI restricts dyld policy to `@rpath`/`@executable_path` only!
    proc.code_sig.lock().status_flags |= CS_RESTRICT;
    evaluate_mac_syscall(&proc, policy_va, AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF, args_va).unwrap();
    let got_restricted = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(out_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(got_restricted, AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);

    // Verify `HOST_AMFID_PORT = 18` via `MIG 413` (`host_set_special_port`) -> `MIG 412` (`host_get_special_port`)
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    mig.register_task(&proc.task);

    let host_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Host))
        .unwrap();
    let amfid_rcv = proc.task.ipc.lock().allocate_receive_port();
    let reply_rcv = proc.task.ipc.lock().allocate_receive_port();

    let mut req_413 = Vec::with_capacity(52);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: host_port,
        msgh_local_port: reply_rcv,
        msgh_voucher_port: 0,
        msgh_id: 413,
    }
    .encode(&mut req_413);
    req_413.extend_from_slice(&1u32.to_le_bytes()); // msgh_descriptor_count = 1
    MachPortDescriptorWire {
        name: amfid_rcv,
        disposition: MACH_MSG_TYPE_MAKE_SEND,
    }
    .encode(&mut req_413);
    req_413.extend_from_slice(&NDR_RECORD_X86_64);
    req_413.extend_from_slice(&(HOST_AMFID_PORT as u32).to_le_bytes());
    finalize_mach_msg_size(&mut req_413);
    let rep_413 = mig.handle_request_packet(&proc.task, &req_413);
    assert_eq!(u32::from_le_bytes(rep_413[32..36].try_into().unwrap()), 0);

    let mut req_412 = Vec::with_capacity(40);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: host_port,
        msgh_local_port: reply_rcv,
        msgh_voucher_port: 0,
        msgh_id: 412,
    }
    .encode(&mut req_412);
    req_412.extend_from_slice(&NDR_RECORD_X86_64);
    req_412.extend_from_slice(&0u32.to_le_bytes()); // node
    req_412.extend_from_slice(&(HOST_AMFID_PORT as u32).to_le_bytes());
    finalize_mach_msg_size(&mut req_412);
    let rep_412 = mig.handle_request_packet(&proc.task, &req_412);
    let rep_pd = MachPortDescriptorWire::decode(&rep_412[28..40]).unwrap();
    assert_ne!(rep_pd.name.raw(), 0);
}

#[test]
fn test_m45_workloop_sync_owner_and_non_enqueued_dq_state_guard() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DELETE, EV_DISABLE, EV_ENABLE,
        NOTE_WL_END_OWNERSHIP, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAKE, NOTE_WL_THREAD_REQUEST,
    };
    use rxnu_mach::IpcSpace;

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let wlh: u64 = 0x7fff_2000_4000;
    let dq_addr: u64 = 0x7fff_2000_4028;
    let sync_tid: u64 = 0x0307;

    // 1. Active SYNC_WAKE owner blocks workloop worker dispatch until SYNC_END removes it.
    let sync_wake = KeventQosWire {
        ident: sync_tid,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: wlh,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[sync_wake], 4, true);
    assert!(kq.has_active_workloop_sync_owner(wlh, None));

    let sync_end = KeventQosWire {
        ident: sync_tid,
        filter: EVFILT_WORKLOOP,
        flags: EV_DELETE | EV_ENABLE,
        qos: 0,
        udata: wlh,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_END_OWNERSHIP,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[sync_end], 4, true);
    assert!(!kq.has_active_workloop_sync_owner(wlh, None));

    // 2. Stale thread request on an already-drained BASE_WLH queue (`0x001ffe20_00000000`, ENQUEUED=0)
    // is suppressed instead of crashing libdispatch with `Invalid wlh state`.
    let drained_state: u64 = 0x001f_fe20_0000_0000;
    let enqueued_state: u64 = 0x001f_fe20_0000_0001;
    let req = KeventQosWire {
        ident: wlh,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: 0x500,
        udata: wlh,
        fflags: NOTE_WL_THREAD_REQUEST | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, dq_addr, 0x1, enqueued_state],
    };
    let _ = kq.process_qos_full(&ipc, None, Some(&|_| Some(enqueued_state)), &[req], 4, true);
    let suppressed = kq.process_qos_full(&ipc, None, Some(&|_| Some(drained_state)), &[], 4, false);
    assert!(suppressed.is_empty(), "non-enqueued BASE_WLH must not deliver stale thread request");
}
