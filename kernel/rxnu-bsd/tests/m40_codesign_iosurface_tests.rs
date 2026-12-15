//! Stage M40 (`v7.0.0` GA) — Integration Tests for Mach-O `LC_CODE_SIGNATURE` (`0x1D`)
//! `CS_SuperBlob` (`0xFADE0CC0`) + `CS_CodeDirectory` SHA-256 Demand-Paged Page-Hash Verifier
//! (`EBADEXEC` on tampered code page!), XML/DER Entitlements Extraction, and `#169 csops`
//! (`CS_OPS_STATUS`, `CS_OPS_CDHASH`, `CS_OPS_IDENTITY`, `CS_OPS_ENTITLEMENTS_BLOB`, `CS_OPS_DER_ENTITLEMENTS_BLOB`).

use rio_kit::IoRegistry;
use rxnu_bsd::codesign::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_crypto::Sha256;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT) | (num as u64),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: 0,
        arg5_r9: 0,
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

/// Builds a minimal valid 64-bit `MH_EXECUTE` Mach-O with an embedded `LC_CODE_SIGNATURE` SuperBlob!
fn build_signed_minimal_macho(identity: &str, xml_ent: &[u8], der_ent: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 8192];
    // Mach-O 64 header (`32` bytes): 3 load commands (`__TEXT`, `LC_MAIN`, `LC_CODE_SIGNATURE`)
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    img[8..12].copy_from_slice(&3u32.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    img[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
    img[20..24].copy_from_slice(&(72u32 + 24 + 16).to_le_bytes()); // sizeofcmds = 112

    // Command 0 (`off 32..104`): `LC_SEGMENT_64` (`0x19`, `72`B) mapping `0x100000000`, `8192`B
    img[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    img[36..40].copy_from_slice(&72u32.to_le_bytes());
    img[40..46].copy_from_slice(b"__TEXT");
    img[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    img[64..72].copy_from_slice(&8192u64.to_le_bytes());
    img[72..80].copy_from_slice(&0u64.to_le_bytes());
    img[80..88].copy_from_slice(&8192u64.to_le_bytes());
    img[88..92].copy_from_slice(&5u32.to_le_bytes()); // maxprot R|X
    img[92..96].copy_from_slice(&5u32.to_le_bytes()); // initprot R|X

    // Command 1 (`off 104..128`): `LC_MAIN` (`0x80000028`, `24`B), entryoff = `0x1000`
    img[104..108].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    img[108..112].copy_from_slice(&24u32.to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());

    // Put sample `ret` (`0xC3`) machine code at `0x1000`
    img[0x1000] = 0xC3;

    // Command 2 (`off 128..144`): `LC_CODE_SIGNATURE` (`0x1D`, `16`B) pointing to `dataoff = 8192`
    let sig_placeholder_off = 8192u32;
    img[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[132..136].copy_from_slice(&16u32.to_le_bytes());
    img[136..140].copy_from_slice(&sig_placeholder_off.to_le_bytes());
    // Compute provisional superblob length first so header bytes `140..144` (`datasize`) are finalized BEFORE hashing!
    let prov = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    img[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());

    let final_sb = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    assert_eq!(final_sb.len(), prov.len());
    img.extend_from_slice(&final_sb);
    img
}

#[test]
fn test_m40_lc_code_signature_sha256_page_hashes_tamper_rejection_and_csops_entitlements() {
    let xml_ent = br#"<?xml version="1.0"?><plist><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>"#;
    let der_ent = b"\x30\x0c\x0c\x0aallow-jit1";
    let signed_bin = build_signed_minimal_macho("org.rxnu.m40.signed", xml_ent, der_ent);

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/bin/m40_signed", 0o100755, signed_bin.clone())
        .unwrap();
    let src = vfs.open_file_page_source("/bin/m40_signed").unwrap();
    let cs = MachOCodeSignature::extract_from_source(&src, true).expect("parse SuperBlob");
    assert_eq!(cs.identity, "org.rxnu.m40.signed");
    assert_eq!(cs.page_sha256_hashes.len(), 2);
    assert_eq!(cs.verify_all_source_pages(&src).unwrap(), 2);

    // Compute expected 20-byte CDHash directly from slot 0 `CodeDirectory`
    let cd_off = 12 + 3 * 8;
    let cd_len =
        u32::from_be_bytes(cs.raw_superblob[cd_off + 4..cd_off + 8].try_into().unwrap()) as usize;
    let expected_cdh = &Sha256::digest(&cs.raw_superblob[cd_off..cd_off + cd_len])[..20];
    assert_eq!(&cs.cdhash, expected_cdh);

    // 1. Activate `/bin/m40_signed` via `execve_replace_image` and query via `#169 SYS_CSOPS`!
    let proc = BsdProcess::spawn_new(70, 0, Arc::clone(&vfs), false);
    let _launch = proc
        .execve_replace_image("/bin/m40_signed", &["/bin/m40_signed"], &[])
        .expect("execve valid signed Mach-O");

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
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

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_CSOPS, 0, CS_OPS_STATUS as u64, ubuf, 4),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let st_val = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(ubuf, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(st_val & (CS_VALID | CS_SIGNED | CS_RUNTIME), 0);

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_CSOPS, 70, CS_OPS_CDHASH as u64, ubuf + 32, 20),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(ubuf + 32, 20).unwrap(),
        expected_cdh
    );

    // XNU 2-step `ERANGE` 8-byte `CS_GenericBlob` length probe!
    let erange_code = Errno::Erange.code();
    assert!(
        matches!(
            router.dispatch(
                &proc,
                &bsd_frame(
                    SYS_CSOPS,
                    0,
                    CS_OPS_ENTITLEMENTS_BLOB as u64,
                    ubuf + 64,
                    8
                ),
                &mut stats
            ),
            SyscallAction::ReturnBsdError(c) if c == erange_code
        )
    );
    let hdr8 = proc.task.vm.lock().read_user_bytes(ubuf + 64, 8).unwrap();
    assert_eq!(
        u32::from_be_bytes(hdr8[0..4].try_into().unwrap()),
        CSMAGIC_EMBEDDED_ENTITLEMENTS
    );
    let ent_total = u32::from_be_bytes(hdr8[4..8].try_into().unwrap()) as usize;
    assert_eq!(ent_total, 8 + xml_ent.len());

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_CSOPS,
                0,
                CS_OPS_ENTITLEMENTS_BLOB as u64,
                ubuf + 128,
                ent_total as u64
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_xml = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf + 128 + 8, xml_ent.len())
        .unwrap();
    assert_eq!(got_xml, xml_ent);

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_CSOPS,
                0,
                CS_OPS_DER_ENTITLEMENTS_BLOB as u64,
                ubuf + 512,
                (8 + der_ent.len()) as u64
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_der = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf + 512 + 8, der_ent.len())
        .unwrap();
    assert_eq!(got_der, der_ent);

    // 2. Flip 1 bit in Page 0 of `/bin/m40_tampered` -> `execve_replace_image` MUST reject with `Errno::Ebadexec`!
    let mut tampered = signed_bin;
    tampered[200] ^= 0xFF;
    vfs.insert_file_with_mode("/bin/m40_tampered", 0o100755, tampered)
        .unwrap();
    let proc_bad = BsdProcess::spawn_new(71, 0, Arc::clone(&vfs), false);
    assert_eq!(
        proc_bad
            .execve_replace_image("/bin/m40_tampered", &["/bin/m40_tampered"], &[])
            .unwrap_err(),
        Errno::Ebadexec
    );
}

#[test]
fn test_wave8p_csops_der_16_zombie_introspection_and_mig_3616_3624_1001() {
    use rxnu_bsd::codesign_consts::{CS_OPS_CLEAR_LV, CS_OPS_DER_ENTITLEMENTS_BLOB};
    use rxnu_bsd::kqueue::{KeventQosWire, EVFILT_PROC, EV_ADD, EV_CLEAR, EV_DELETE, EV_DISPATCH, EV_EOF, EV_ONESHOT, EV_UDATA_SPECIFIC, NOTE_EXIT};
    use rxnu_bsd::macos_cli_top_ps::snapshot_single_live_proc;
    use rxnu_bsd::macos_cli_top_ps_consts::BSD_SZOMB;
    use rxnu_mach::wire::{finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64};
    use rxnu_bsd::syscall::consts::SYS_PROC_INFO;
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
    use rxnu_mach::PortName;

    assert_eq!(CS_OPS_CLEAR_LV, 15);
    assert_eq!(CS_OPS_DER_ENTITLEMENTS_BLOB, 16);

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig.clone());
    let mut st = SyscallStats::default();
    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let child = BsdProcess::spawn_new(38, 88, Arc::clone(&vfs), false);
    let _ = router.dispatch(&child, &bsd_frame(SYS_PROC_INFO, 8, 38, 1, 0x3), &mut st);

    // Register direct EVFILT_PROC knote on launchd's workq_kqueue (`EV_UDATA_SPECIFIC | EV_DISPATCH`)
    let wq_kq = Arc::clone(&launchd.workq_kqueue.lock());
    let add_ev = KeventQosWire {
        ident: 38,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_CLEAR | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0x0000_1500,
        udata: 0x6000_0001_0000,
        fflags: NOTE_EXIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = wq_kq.process_qos_full(&launchd.task.ipc.lock(), None, None, &[add_ev], 0, false);

    // Record child exit before wait4 reap
    vfs.record_child_exit_for_proc(38, 1, 38, 88, 0x0004);
    wq_kq.notify_proc_exit(38, 0x0004);

    let harvested = wq_kq.process_workq_qos_bucket(&launchd.task.ipc.lock(), None, false, 8);
    assert_eq!(harvested.len(), 1);
    assert_ne!(harvested[0].flags & (EV_ONESHOT | EV_EOF | EV_DELETE), 0);
    assert_eq!(harvested[0].flags & EV_DELETE, EV_DELETE);

    // Verify pre-wait4 zombie introspection (dirtycontrol, exitreason -> ENOENT, rusage, shortbsdinfo -> SZOMB)
    assert!(matches!(router.dispatch(&launchd, &bsd_frame(SYS_PROC_INFO, 8, 38, 3, 0), &mut st), SyscallAction::ReturnToUser(v) if v != 0));
    assert_eq!(vfs.query_proc_info_with_arg(2, 38, 25, 0, 24).unwrap_err(), Errno::Enoent);
    assert!(vfs.query_proc_info_with_arg(9, 38, 6, 0, 464).is_ok());
    let zrow = snapshot_single_live_proc(&vfs, 38).unwrap();
    let bsd_bytes = rxnu_bsd::macos_cli_top_ps::encode_proc_bsdinfo_from_row(&zrow);
    assert_eq!(u32::from_le_bytes(bsd_bytes[4..8].try_into().unwrap()), BSD_SZOMB);

    // Reap via wait4 -> subsequent lookup returns Esrch
    assert!(vfs.reap_child_for_parent(1, 1, 38, false).is_some());
    assert_eq!(snapshot_single_live_proc(&vfs, 38).unwrap_err(), Errno::Esrch);

    // Verify MIG 3616 (POLICY_RR = 2, 1 word), MIG 3624 (COMPLEX pset descriptor), and MIG 1001 (clock_get_attributes)
    let thr_port = launchd.thread_self_port;
    let reply_port = launchd.task.ipc.lock().allocate_receive_port();

    let mut req_3616 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: thr_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 3616,
    }.encode(&mut req_3616);
    req_3616.extend_from_slice(&NDR_RECORD_X86_64);
    req_3616.extend_from_slice(&2u32.to_le_bytes()); // POLICY_RR
    req_3616.extend_from_slice(&1u32.to_le_bytes()); // baseCnt = 1
    req_3616.extend_from_slice(&63u32.to_le_bytes()); // priority = 63
    req_3616.extend_from_slice(&0u32.to_le_bytes()); // set_limit = 0
    finalize_mach_msg_size(&mut req_3616);
    let rep_3616 = mig.handle_request_packet(&launchd.task, &req_3616);
    assert_eq!(i32::from_le_bytes(rep_3616[32..36].try_into().unwrap()), 0);

    let mut req_3624 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: thr_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 3624,
    }.encode(&mut req_3624);
    req_3624.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire { name: PortName::NULL, disposition: MACH_MSG_TYPE_COPY_SEND }.encode(&mut req_3624);
    req_3624.extend_from_slice(&NDR_RECORD_X86_64);
    req_3624.extend_from_slice(&2u32.to_le_bytes()); // POLICY_RR
    req_3624.extend_from_slice(&1u32.to_le_bytes());
    req_3624.extend_from_slice(&63u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_3624);
    let rep_3624 = mig.handle_request_packet(&launchd.task, &req_3624);
    assert_eq!(i32::from_le_bytes(rep_3624[32..36].try_into().unwrap()), 0);

    let clk_port = launchd.host_self_port;
    let mut req_1001 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: clk_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 1001,
    }.encode(&mut req_1001);
    req_1001.extend_from_slice(&NDR_RECORD_X86_64);
    req_1001.extend_from_slice(&1u32.to_le_bytes());
    req_1001.extend_from_slice(&1u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_1001);
    let rep_1001 = mig.handle_request_packet(&launchd.task, &req_1001);
    assert_eq!(i32::from_le_bytes(rep_1001[32..36].try_into().unwrap()), 0);
}

#[test]
fn test_wave8q_port_destroyed_rescue_amfi_lwcr_fsgetpath_and_sched_dump() {
    use rxnu_bsd::amfi_consts::{
        AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE, AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS,
    };
    use rxnu_bsd::syscall::consts::{SYS_FSGETPATH, SYS_MAC_SYSCALL, SYS_SYSCTLBYNAME};
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
    use rxnu_mach::MACH_NOTIFY_PORT_DESTROYED;
    use rxnu_mach::kmsg::{
        copyin_port_right, copyout_mach_message_with_trailer, KmsgDescriptor, QueuedKmsg,
        TranslatedKmsgExt,
    };
    use rxnu_mach::wire::{MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_MOVE_RECEIVE};
    use rxnu_mach::{AuditToken, MachMessage, PortName};

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/System/Library/CoreServices/Finder.plist", 0o100644, b"<plist/>".to_vec())
        .unwrap();
    let st_info = vfs
        .stat_path_ex("/System/Library/CoreServices/Finder.plist", false)
        .unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut st = SyscallStats::default();
    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let agent = BsdProcess::spawn_new(46, 0, Arc::clone(&vfs), false);

    // 1. MACH_NOTIFY_PORT_DESTROYED (69) receive-right rescue back to launchd original PortName!
    let (svc_port_name, svc_port_arc, notify_port_name) = {
        let mut ipc1 = launchd.task.ipc.lock();
        let svc_pn = ipc1.allocate_receive_port();
        let _ = ipc1.make_send_from_receive(svc_pn).unwrap();
        let notify_pn = ipc1.allocate_receive_port();
        ipc1.request_port_notification(svc_pn, MACH_NOTIFY_PORT_DESTROYED, 0, notify_pn)
            .unwrap();
        let inflight_rcv = copyin_port_right(&mut ipc1, svc_pn, MACH_MSG_TYPE_MOVE_RECEIVE)
            .unwrap()
            .unwrap();
        let port_arc = Arc::clone(&ipc1.lookup_any_port(svc_pn).unwrap());
        let xfer = QueuedKmsg {
            msg: MachMessage {
                msgh_bits: MACH_MSGH_BITS_COMPLEX | (18u32 << 8),
                msgh_id: 777,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: Vec::new(),
            },
            ext: Some(TranslatedKmsgExt {
                dest_hold: None,
                reply_right: None,
                sender_audit: AuditToken::KERNEL,
                complex_descriptors: Some((
                    vec![KmsgDescriptor::Port(Some(inflight_rcv), MACH_MSG_TYPE_MOVE_RECEIVE)],
                    Vec::new(),
                )),
            }),
        };
        let agent_box = agent.task.ipc.lock().allocate_receive_port();
        let wire_in = copyout_mach_message_with_trailer(&agent.task, xfer, agent_box, 0, 256, 0, 0)
            .ok()
            .unwrap();
        let child_rcv_raw = u32::from_le_bytes(wire_in[28..32].try_into().unwrap());
        assert_ne!(child_rcv_raw, 0);
        (svc_pn, port_arc, notify_pn)
    };

    // Simulate agent exit -> teardown_all_rights -> rescues receive right via msgh_id = 69!
    agent.task.ipc.lock().teardown_all_rights();
    assert!(svc_port_arc.is_active());

    let (qmsg, _, _) = launchd
        .task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(notify_port_name)
        .unwrap()
        .expect("expected MACH_NOTIFY_PORT_DESTROYED");
    assert_eq!(qmsg.msg.msgh_id, MACH_NOTIFY_PORT_DESTROYED);
    assert_ne!(qmsg.msg.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
    let msg40 = copyout_mach_message_with_trailer(&launchd.task, qmsg, notify_port_name, 0, 256, 0, 0)
        .ok()
        .unwrap();
    assert_eq!(u32::from_le_bytes(msg40[4..8].try_into().unwrap()), 40);
    assert_eq!(u32::from_le_bytes(msg40[24..28].try_into().unwrap()), 1);
    let rescued_name = u32::from_le_bytes(msg40[28..32].try_into().unwrap());
    assert_eq!(rescued_name, svc_port_name.raw());
    assert_eq!(msg40[38], 16); // MACH_MSG_TYPE_PORT_RECEIVE

    let ubuf = launchd
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            8192,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();

    // 2. AMFI #381 call=102 (LWCR out_err 5 -> 0) and call=95 (trustcache -> 1u64)
    let pol_va = ubuf + 0x200;
    let arg_va = ubuf + 0x240;
    let out_err_va = ubuf + 0x300;
    launchd.task.vm.lock().write_user_bytes(pol_va, b"AMFI\0").unwrap();
    launchd.task.vm.lock().write_user_bytes(out_err_va, &5u32.to_le_bytes()).unwrap();
    let mut lwcr_arg = [0u8; 64];
    lwcr_arg[48..56].copy_from_slice(&out_err_va.to_le_bytes());
    lwcr_arg[56..64].copy_from_slice(&0x404u64.to_le_bytes());
    launchd.task.vm.lock().write_user_bytes(arg_va, &lwcr_arg).unwrap();
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_MAC_SYSCALL, pol_va, AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS as u64, arg_va, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_err = u32::from_le_bytes(launchd.task.vm.lock().read_user_bytes(out_err_va, 4).unwrap().try_into().unwrap());
    assert_eq!(got_err, 0);

    let tc_va = ubuf + 0x380;
    let mut tc_arg = [0u8; 32];
    tc_arg[0] = 0xAA;
    launchd.task.vm.lock().write_user_bytes(tc_va, &tc_arg).unwrap();
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_MAC_SYSCALL, pol_va, AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE as u64, tc_va, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_tc = u64::from_le_bytes(launchd.task.vm.lock().read_user_bytes(tc_va + 24, 8).unwrap().try_into().unwrap());
    assert_eq!(got_tc, 1);

    // 3. SYS_FSGETPATH (#427) returns path.len() + 1 and writes NUL-terminated path
    let fsp_va = ubuf + 0x400;
    let expected_path = "/System/Library/CoreServices/Finder.plist";
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_FSGETPATH, fsp_va, 256, 0, st_info.ino),
            &mut st,
        ),
        SyscallAction::ReturnToUser(n) if n == (expected_path.len() + 1) as i64
    ));
    let got_p = launchd.task.vm.lock().read_user_cstring(fsp_va, 256).unwrap();
    assert_eq!(got_p, expected_path);

    // 4. sysctlbyname("kern.rxnu_sched_dump")
    let sn_va = ubuf + 0x600;
    let sb_va = ubuf + 0x680;
    let sl_va = ubuf + 0x640;
    launchd.task.vm.lock().write_user_bytes(sn_va, b"kern.rxnu_sched_dump\0").unwrap();
    launchd.task.vm.lock().write_user_bytes(sl_va, &256u64.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_SYSCTLBYNAME, sn_va, 20, sb_va, sl_va),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
}

#[test]
fn test_wave8r_pspa_au_session_inherit_on_fork_sigwait_and_kevent_evptr0() {
    use rxnu_bsd::bsm_audit_consts::{SYS_AUDIT_SESSION_SELF_CMD, SYS_SETAUDIT_ADDR};
    use rxnu_bsd::macos_cli_clang_git::{
        apply_darwin24_posix_spawn_to_child, ParsedPosixSpawnArgsDesc, ParsedSpawnPortAction,
    };
    use rxnu_bsd::macos_cli_clang_git_consts::PSPA_AU_SESSION;
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut st = SyscallStats::default();
    let launchd = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    let recoveryosd = BsdProcess::spawn_new_with_ppid(17, 1, 0, Arc::clone(&vfs), false);

    // 1. recoveryosd creates Aqua audit session (ASID = 100002, ai_flags = 0x30) via setaudit_addr
    let ubuf = recoveryosd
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
    let mut aia_raw = [0u8; 48];
    aia_raw[0..4].copy_from_slice(&0u32.to_le_bytes());
    aia_raw[36..40].copy_from_slice(&100_002i32.to_le_bytes());
    aia_raw[40..48].copy_from_slice(&0x30u64.to_le_bytes());
    recoveryosd
        .task
        .vm
        .lock()
        .write_user_bytes(ubuf, &aia_raw)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &recoveryosd,
            &bsd_frame(SYS_SETAUDIT_ADDR, ubuf, 48, 0, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(recoveryosd.task.current_audit_token().vals[6], 100_002);

    // 2. Direct child of recoveryosd automatically inherits ASID 100002 onto its MachTaskContext!
    let direct_child = BsdProcess::spawn_new_with_ppid(18, 17, 0, Arc::clone(&vfs), false);
    assert_eq!(direct_child.task.current_audit_token().vals[6], 100_002);

    // 3. launchd (PID 1, ASID 100000) spawns RecoveryOS Agent (PID 55) with PSPA_AU_SESSION port!
    let au_port_name = match router.dispatch(
        &recoveryosd,
        &bsd_frame(SYS_AUDIT_SESSION_SELF_CMD, 0, 0, 0, 0),
        &mut st,
    ) {
        SyscallAction::ReturnToUser(pn) => rxnu_mach::PortName(pn as u32),
        other => panic!("expected audit_session_self port, got {:?}", other),
    };
    let au_port_obj = recoveryosd
        .task
        .ipc
        .lock()
        .lookup_receive_or_send(au_port_name)
        .unwrap();
    let launchd_au_pn = launchd
        .task
        .ipc
        .lock()
        .insert_send_right(au_port_obj)
        .unwrap();

    let agent = BsdProcess::spawn_new_with_ppid(55, 1, 0, Arc::clone(&vfs), false);
    assert_eq!(agent.task.current_audit_token().vals[6], 100_000);
    let mut desc = ParsedPosixSpawnArgsDesc::default();
    desc.port_actions.push(ParsedSpawnPortAction {
        port_type: PSPA_AU_SESSION,
        exception_mask: 0,
        new_port: launchd_au_pn.raw(),
        behavior: 0,
        flavor: 0,
        which: 0,
    });
    apply_darwin24_posix_spawn_to_child(&launchd, &agent, &desc, 0o022).unwrap();
    assert_eq!(
        agent.task.current_audit_token().vals[6],
        100_002,
        "PSPA_AU_SESSION must stamp Aqua ASID 100002 onto RecoveryOS Agent MachTaskContext"
    );

    // 4. Grand-child (Language Chooser, PID 58) spawned by RecoveryOS Agent (PID 55) inherits ASID 100002!
    let lang_chooser = BsdProcess::spawn_new_with_ppid(58, 55, 0, Arc::clone(&vfs), false);
    assert_eq!(lang_chooser.task.current_audit_token().vals[6], 100_002);

    // 5. Blocked signal pending check for SYS_SIGWAIT wakeup
    agent.signals.lock().set_blocked_mask(1u32 << (15 - 1));
    agent.signals.lock().post_signal(15).unwrap();
    assert!(!agent.signals.lock().has_deliverable_signal());
    assert!(agent.signals.lock().has_any_pending_raw());
}

#[test]
fn test_wave8s_workloop_discover_owner_0_and_send_possible_dead_name_isolation() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DISABLE,
        NOTE_WL_DISCOVER_OWNER, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAKE,
    };
    use rxnu_mach::{IpcSpace, MACH_NOTIFY_DEAD_NAME, MACH_NOTIFY_SEND_POSSIBLE, PortName};

    // 1. libdispatch __dispatch_event_loop_leave_deferred (EVFILT_WORKLOOP, ident=0, fflags=0x188)
    //    must NEVER poison has_active_workloop_sync_owner!
    let kq = KqueueInstance::new();
    let mut ipc = IpcSpace::new(1);
    let wlh: u64 = 0x7fff_4000_1000;
    let leave_def = KeventQosWire {
        ident: 0,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, wlh + 56, 0x38_0000_0002, 0],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[leave_def], 4, true);
    assert!(!kq.has_active_workloop_sync_owner(wlh, None));
    let read_zero = |_: u64| Some(0u64);
    assert!(!kq.has_active_workloop_sync_owner(wlh, Some(&read_zero)));

    // 2. MACH_NOTIFY_SEND_POSSIBLE (66) arm/cancel must NOT clobber MACH_NOTIFY_DEAD_NAME (72)!
    let mut peer_ipc = IpcSpace::new(2);
    let rcv_pn = peer_ipc.allocate_receive_port();
    let rcv_obj = peer_ipc.lookup_receive_only(rcv_pn).unwrap();
    let tap_pn = ipc.insert_send_right(rcv_obj).unwrap();
    let dn_notify = ipc.allocate_receive_port();
    let sp_notify = ipc.allocate_receive_port();

    assert_eq!(
        ipc.request_port_notification(tap_pn, MACH_NOTIFY_DEAD_NAME, 0, dn_notify)
            .unwrap(),
        None
    );
    // Cancel SEND_POSSIBLE when none was armed -> must return None (NOT dn_notify!)
    assert_eq!(
        ipc.request_port_notification(tap_pn, MACH_NOTIFY_SEND_POSSIBLE, 0, PortName::NULL)
            .unwrap(),
        None
    );
    // Sync=1 SEND_POSSIBLE fires SEND_POSSIBLE on sp_notify without removing dn_notify
    assert_eq!(
        ipc.request_port_notification(tap_pn, MACH_NOTIFY_SEND_POSSIBLE, 1, sp_notify)
            .unwrap(),
        None
    );
    let sp_msg = ipc.try_recv_message(sp_notify).unwrap().expect("expected SEND_POSSIBLE");
    assert_eq!(sp_msg.msgh_id, MACH_NOTIFY_SEND_POSSIBLE);

    // Destroying peer receive right still delivers MACH_NOTIFY_DEAD_NAME to dn_notify!
    peer_ipc.teardown_all_rights();
    let dn_msg = ipc.try_recv_message(dn_notify).unwrap().expect("expected DEAD_NAME");
    assert_eq!(dn_msg.msgh_id, MACH_NOTIFY_DEAD_NAME);
}
