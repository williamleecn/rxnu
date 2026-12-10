//! Stage M41 (`v7.1.0`) — Integration Tests for:
//! 1. Darwin VFS `getattrlist` (`#220`), `fgetattrlist` (`#228`), `getattrlistat` (`#476`), and
//!    `getattrlistbulk` (`#461` 8-byte aligned multi-batch cursor iteration) (`xnu/bsd/vfs/vfs_attrlist.c`).
//! 2. Demand-Paged `#PF` Per-Page SHA-256 Code-Page Verification (`VerifiedCodePageSource` / `ubc_cs_page_validate`),
//!    catching single-bit tampering on non-initial code pages (`Page 1` at `0x1000`) during page-in!
//! 3. `IORegistry` Mach MIG `2856` (`io_service_get_state`) `#pragma pack(4)` exact 56-byte wire format.

use rio_kit::IoRegistry;
use rxnu_bsd::codesign::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::wire::{mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_MAKE_SEND_ONCE};
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
fn bsd_frame6(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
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

fn encode_attrlist(cmn: u32, vol: u32, dir: u32, file: u32, fork: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    b[4..8].copy_from_slice(&cmn.to_le_bytes());
    b[8..12].copy_from_slice(&vol.to_le_bytes());
    b[12..16].copy_from_slice(&dir.to_le_bytes());
    b[16..20].copy_from_slice(&file.to_le_bytes());
    b[20..24].copy_from_slice(&fork.to_le_bytes());
    b
}

#[test]
fn test_m41_getattrlist_volume_file_and_getattrlistbulk_8byte_cursor() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/m41_dir").unwrap();
    vfs.insert_file_with_mode("/m41_dir/alpha.txt", 0o100644, b"hello_alpha".to_vec())
        .unwrap();
    vfs.insert_file_with_mode("/m41_dir/beta.bin", 0o100755, vec![0xAA; 5000])
        .unwrap();
    vfs.mkdir("/m41_dir/sub").unwrap();

    let proc = BsdProcess::spawn_new(80, 0, Arc::clone(&vfs), false);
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
            8192,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();

    // 1. Volume `SYS_GETATTRLIST` on `/` (exact query pattern used by `/bin/df` & `CoreFoundation`!)
    proc.task.vm.lock().write_user_bytes(ubuf, b"/\0").unwrap();
    let vol_req = encode_attrlist(
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME,
        ATTR_VOL_INFO
            | ATTR_VOL_SIZE
            | ATTR_VOL_SPACEFREE
            | ATTR_VOL_SPACEAVAIL
            | ATTR_VOL_SPACEUSED
            | ATTR_VOL_MOUNTPOINT
            | ATTR_VOL_FSTYPENAME,
        0,
        0,
        0,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf + 64, &vol_req)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame6(SYS_GETATTRLIST, ubuf, ubuf + 64, ubuf + 256, 512, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let out = proc.task.vm.lock().read_user_bytes(ubuf + 256, 160).unwrap();
    let rec_len = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
    assert!(rec_len > 64);
    let ret_cmn = u32::from_le_bytes(out[4..8].try_into().unwrap());
    let ret_vol = u32::from_le_bytes(out[8..12].try_into().unwrap());
    assert_eq!(ret_cmn, ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME);
    assert_ne!(ret_vol & (ATTR_VOL_SIZE | ATTR_VOL_SPACEUSED), 0);

    // Verify `attrreference_t` relative pointer math for `ATTR_CMN_NAME` at offset `24..32`!
    let name_rel = i32::from_le_bytes(out[24..28].try_into().unwrap());
    let name_len = u32::from_le_bytes(out[28..32].try_into().unwrap()) as usize;
    let name_pos = (24i64 + name_rel as i64) as usize;
    assert_eq!(
        &out[name_pos..name_pos + name_len - 1],
        b"Macintosh HD"
    );

    // Verify `SPACEUSED` (`out[56..64]`) == `SIZE` (`out[32..40]`) - `SPACEFREE` (`out[40..48]`)
    let v_size = i64::from_le_bytes(out[32..40].try_into().unwrap());
    let v_free = i64::from_le_bytes(out[40..48].try_into().unwrap());
    let v_avail = i64::from_le_bytes(out[48..56].try_into().unwrap());
    let v_used = i64::from_le_bytes(out[56..64].try_into().unwrap());
    assert!(v_size > 0 && v_free > 0 && v_avail == v_free);
    assert_eq!(v_used, v_size - v_free);

    // 1b. Apple `libcopyfile` (`copyfile.c:215`) queries `ATTR_VOL_CAPABILITIES` WITHOUT `ATTR_VOL_INFO`!
    let cf_req = encode_attrlist(0, ATTR_VOL_CAPABILITIES, 0, 0, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf + 64, &cf_req)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame6(SYS_GETATTRLIST, ubuf, ubuf + 64, ubuf + 256, 36, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let cf_out = proc.task.vm.lock().read_user_bytes(ubuf + 256, 36).unwrap();
    assert_eq!(u32::from_le_bytes(cf_out[0..4].try_into().unwrap()), 36);
    assert_ne!(
        u32::from_le_bytes(cf_out[4..8].try_into().unwrap()) & VOL_CAP_FMT_SYMBOLICLINKS,
        0
    );

    // 1c. Requesting `ATTR_CMN_EXTENDED_SECURITY` without `ATTR_CMN_RETURNED_ATTRS` returns `EINVAL`!
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf, b"/m41_dir/alpha.txt\0")
        .unwrap();
    let acl_req = encode_attrlist(ATTR_CMN_EXTENDED_SECURITY, 0, 0, 0, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf + 64, &acl_req)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame6(SYS_GETATTRLIST, ubuf, ubuf + 64, ubuf + 256, 128, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval as u32
    ));

    // 2. Directory `SYS_GETATTRLISTBULK` (`#461`): 8-byte record alignment & stateful EOF (`0`)!
    let dir_fd = proc.fds.lock().open("/m41_dir", 0).unwrap();
    let bulk_req = encode_attrlist(
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_ACCESSMASK,
        0,
        ATTR_DIR_ENTRYCOUNT,
        ATTR_FILE_DATALENGTH,
        0,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(ubuf + 128, &bulk_req)
        .unwrap();

    let act1 = router.dispatch(
        &proc,
        &bsd_frame6(
            SYS_GETATTRLISTBULK,
            dir_fd as u64,
            ubuf + 128,
            ubuf + 1024,
            2048,
            0,
            0,
        ),
        &mut stats,
    );
    assert!(matches!(act1, SyscallAction::ReturnToUser(3)));
    let bulk_bytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf + 1024, 512)
        .unwrap();
    let mut cursor = 0usize;
    let mut names = Vec::new();
    for _ in 0..3 {
        let rlen = u32::from_le_bytes(bulk_bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        assert_eq!(rlen & 7, 0, "getattrlistbulk records must be 8-byte aligned");
        let n_rel =
            i32::from_le_bytes(bulk_bytes[cursor + 24..cursor + 28].try_into().unwrap());
        let n_len =
            u32::from_le_bytes(bulk_bytes[cursor + 28..cursor + 32].try_into().unwrap()) as usize;
        let n_off = ((cursor + 24) as i64 + n_rel as i64) as usize;
        names.push(
            std::str::from_utf8(&bulk_bytes[n_off..n_off + n_len - 1])
                .unwrap()
                .to_string(),
        );
        cursor += rlen;
    }
    assert_eq!(names, vec!["alpha.txt", "beta.bin", "sub"]);

    // Next `getattrlistbulk` call on exhausted directory FD MUST return `0` (EOF)!
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame6(
                SYS_GETATTRLISTBULK,
                dir_fd as u64,
                ubuf + 128,
                ubuf + 1024,
                2048,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
}

#[test]
fn test_m41_demand_paged_verified_code_page_source_catches_page1_tamper_and_mig_2856_pack4() {
    // 1. Build a 2-page (`8192`B) signed Mach-O where Page 0 (`0..4096`) stays valid,
    //    then flip 1 bit in Page 1 (`0x1000`) to test `#PF` demand-paged `VerifiedCodePageSource`!
    let mut code = vec![0u8; 8192];
    code[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    code[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    code[8..12].copy_from_slice(&3u32.to_le_bytes());
    code[12..16].copy_from_slice(&2u32.to_le_bytes());
    code[16..20].copy_from_slice(&3u32.to_le_bytes());
    code[20..24].copy_from_slice(&112u32.to_le_bytes());
    code[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    code[36..40].copy_from_slice(&72u32.to_le_bytes());
    code[40..46].copy_from_slice(b"__TEXT");
    code[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    code[64..72].copy_from_slice(&8192u64.to_le_bytes());
    code[80..88].copy_from_slice(&8192u64.to_le_bytes());
    code[88..92].copy_from_slice(&5u32.to_le_bytes());
    code[92..96].copy_from_slice(&5u32.to_le_bytes());
    code[104..108].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    code[108..112].copy_from_slice(&24u32.to_le_bytes());
    code[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    code[0x1000] = 0xC3;
    code[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    code[132..136].copy_from_slice(&16u32.to_le_bytes());
    code[136..140].copy_from_slice(&8192u32.to_le_bytes());
    let prov = build_macho_cs_superblob(&code, "org.rxnu.m41.pf", 12, CS_ADHOC, None, None);
    code[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());
    let sb = build_macho_cs_superblob(&code, "org.rxnu.m41.pf", 12, CS_ADHOC, None, None);
    code.extend_from_slice(&sb);

    // Tamper ONLY Page 1 (`0x1008`), leaving Page 0 (`0..4096`) 100% intact!
    let mut tampered_p1 = code;
    tampered_p1[0x1008] ^= 0x01;

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/bin/m41_p1_bad", 0o100755, tampered_p1)
        .unwrap();
    let raw_src = vfs.open_file_page_source("/bin/m41_p1_bad").unwrap();
    let cs = MachOCodeSignature::verify_page0_and_extract(&raw_src, true)
        .expect("Page 0 is intact so initial Page-0 check passes");
    let verified_src = MachOCodeSignature::wrap_verified_source(Arc::clone(&raw_src), &cs);

    let mut page_buf = [0u8; 4096];
    // Demand-paging Page 0 (`offset 0`) succeeds cleanly!
    assert_eq!(verified_src.read_at(0, &mut page_buf).unwrap(), 4096);
    // Demand-paging tampered Page 1 (`offset 4096`) MUST fail with `KernReturn::ProtectionFailure`!
    assert_eq!(
        verified_src.read_at(4096, &mut page_buf).unwrap_err(),
        KernReturn::ProtectionFailure
    );
    // And eager `execve_replace_image` also rejects Page-1 tampering with `Errno::Ebadexec`!
    let proc = BsdProcess::spawn_new(81, 0, Arc::clone(&vfs), false);
    assert_eq!(
        proc.execve_replace_image("/bin/m41_p1_bad", &["/bin/m41_p1_bad"], &[])
            .unwrap_err(),
        Errno::Ebadexec
    );

    // 2. Verify MIG `2856` (`io_service_get_state`) exact 56-byte `#pragma pack(4)` reply!
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let root_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(reg.root().into_service_port())
        .unwrap();
    let mut req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(0, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 24,
        msgh_remote_port: root_port,
        msgh_local_port: PortName(0x9903),
        msgh_voucher_port: 0,
        msgh_id: 2856,
    }
    .encode(&mut req);
    let reply = mig.handle_request_packet(&proc.task, &req);
    assert_eq!(reply.len(), 56, "MIG 2856 reply must be 56 bytes under #pragma pack(4)");
    let ret_code = i32::from_le_bytes(reply[32..36].try_into().unwrap());
    let svc_state = u64::from_le_bytes(reply[36..44].try_into().unwrap());
    let busy_state = u32::from_le_bytes(reply[44..48].try_into().unwrap());
    let accum_busy = u64::from_le_bytes(reply[48..56].try_into().unwrap());
    assert_eq!((ret_code, svc_state, busy_state, accum_busy), (0, 6, 0, 0));
}

#[test]
fn test_m41_evfilt_workloop_estale_debounce_preserves_thread_request() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, ESTALE_ERRNO, EVFILT_WORKLOOP, EV_ADD, EV_DELETE, EV_ENABLE,
        EV_ERROR, NOTE_WL_IGNORE_ESTALE, NOTE_WL_THREAD_REQUEST,
    };
    use rxnu_mach::IpcSpace;

    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let wlh: u64 = 0x7fff_1000_2000;
    let dq_state_addr: u64 = 0x7fff_1000_2018;

    let attach = KeventQosWire {
        ident: wlh,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: 0x500,
        udata: wlh,
        fflags: NOTE_WL_THREAD_REQUEST | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, dq_state_addr, 0x1, 0x1],
    };
    let err_out = kq.process_qos_full(&ipc, None, Some(&|_addr| Some(0x1)), &[attach], 4, true);
    assert!(err_out.is_empty());

    let stale_leave = KeventQosWire {
        ident: wlh,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DELETE | EV_ENABLE,
        qos: 0,
        udata: wlh,
        fflags: NOTE_WL_THREAD_REQUEST,
        xflags: 0,
        data: 0,
        ext: [0, dq_state_addr, 0x1, 0x0],
    };
    let stale_out = kq.process_qos_full(&ipc, None, Some(&|_addr| Some(0x1)), &[stale_leave], 4, true);
    assert_eq!(stale_out.len(), 1);
    assert_ne!(stale_out[0].flags & EV_ERROR, 0);
    assert_eq!(stale_out[0].data, ESTALE_ERRNO);
    assert_eq!(stale_out[0].ext[3], 0x1);

    let polled = kq.process_qos_full(&ipc, None, None, &[], 4, false);
    assert_eq!(polled.len(), 1);
    assert_eq!(polled[0].filter, EVFILT_WORKLOOP);
}
