#![forbid(unsafe_code)]

//! Wave 4 Track 8: Darwin 25 `#284 access_extended` (13 XNU extended rights, mixed POSIX+ext,
//! immutable/append BSD flags, `KAUTH_WKG_*` GUIDs) & `#216 open_dprotected_np` tests.

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_acl_ext::{
    AccessxDescriptor, KauthAce, KauthFileSec, ACCESSX_MAX_DESCRIPTORS, ACCESSX_MAX_TABLESIZE,
    ACCESS_EXTENDED_MASK, AD_APPEND_OK, AD_CHOWN_OK, AD_DELETE_OK, AD_EXECUTE_OK, AD_RATTR_OK,
    AD_READ_OK, AD_REXT_OK, AD_RMFILE_OK, AD_RPERM_OK, AD_R_OK, AD_WATTR_OK, AD_WEXT_OK,
    AD_WPERM_OK, AD_WRITE_OK, KAUTH_ACE_PERMIT, KAUTH_ACL_MAX_ENTRIES, KAUTH_FILESEC_MAGIC,
    KAUTH_ID_UNCHANGED, KAUTH_VNODE_READ_DATA, KAUTH_VNODE_WRITE_DATA, KAUTH_WKG_EVERYBODY_GUID,
    KAUTH_WKG_GROUP_GUID, KAUTH_WKG_NOBODY_GUID, KAUTH_WKG_OWNER_GUID,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_ACCESS_EXTENDED, SYS_OPEN_DPROTECTED_NP};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{
    O_CREAT, O_RDWR, SF_APPEND_DARWIN, SF_IMMUTABLE_DARWIN, UF_APPEND_DARWIN, UF_IMMUTABLE_DARWIN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0200,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn new_env(pid: u32, uid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, uid, vfs, false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    (router, proc, va)
}

fn build_accessx_batch(entries: &[(&str, i32)]) -> Vec<u8> {
    let desc_bytes = entries.len() * 16;
    let mut out = Vec::with_capacity(desc_bytes + 64);
    out.resize(desc_bytes, 0);
    for (i, &(path, flags)) in entries.iter().enumerate() {
        let off = if path.is_empty() {
            0u32
        } else {
            let o = out.len() as u32;
            out.extend_from_slice(path.as_bytes());
            out.push(0);
            o
        };
        let d = AccessxDescriptor::new(off, flags).encode();
        out[i * 16..(i + 1) * 16].copy_from_slice(&d);
    }
    out
}

#[test]
fn w4_accessx_constants_and_13_extended_bits() {
    let all_13 = AD_READ_OK
        | AD_WRITE_OK
        | AD_EXECUTE_OK
        | AD_DELETE_OK
        | AD_APPEND_OK
        | AD_RMFILE_OK
        | AD_RATTR_OK
        | AD_WATTR_OK
        | AD_REXT_OK
        | AD_WEXT_OK
        | AD_RPERM_OK
        | AD_WPERM_OK
        | AD_CHOWN_OK;
    assert_eq!(all_13, ACCESS_EXTENDED_MASK);
    assert_eq!(ACCESS_EXTENDED_MASK, 0x003F_FE00);
    assert_eq!(ACCESSX_MAX_DESCRIPTORS, 100);
    assert_eq!(ACCESSX_MAX_TABLESIZE, 16_384);
    assert_eq!(KAUTH_ACL_MAX_ENTRIES, 128);
}

#[test]
fn w4_access_extended_mixed_flags_and_bsd_immutable_append_checks() {
    let (router, proc, va) = new_env(9401, 501);
    let mut st = SyscallStats::default();
    let _ = proc.vfs.mkdir("/w4_dir");
    proc.vfs.insert_file_with_mode("/w4_dir/f.txt", 0o600, b"hi".to_vec()).unwrap();
    let _ = proc.vfs.set_path_owner("/w4_dir", Some(501), Some(20), false);
    let _ = proc.vfs.set_path_owner("/w4_dir/f.txt", Some(501), Some(20), false);

    // Mixed POSIX AD_R_OK | AD_WATTR_OK must succeed for owner.
    let batch = build_accessx_batch(&[
        ("/w4_dir/f.txt", AD_R_OK | AD_WATTR_OK),
        ("", AD_DELETE_OK | AD_WPERM_OK),
    ]);
    proc.task.vm.lock().write_user_bytes(va, &batch).unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_ACCESS_EXTENDED, va, batch.len() as u64, va + 0x400, KAUTH_ID_UNCHANGED as u64, 0, 0), &mut st),
        SyscallAction::ReturnToUser(0)
    ));
    let res = proc.task.vm.lock().read_user_bytes(va + 0x400, 8).unwrap();
    assert_eq!(i32::from_le_bytes(res[0..4].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(res[4..8].try_into().unwrap()), 0);

    // UF_IMMUTABLE / SF_IMMUTABLE block write, append, delete, chown, wattr -> EPERM.
    for imm in [UF_IMMUTABLE_DARWIN, SF_IMMUTABLE_DARWIN] {
        proc.vfs.set_path_bsd_flags("/w4_dir/f.txt", imm, false).unwrap();
        let imm_batch = build_accessx_batch(&[
            ("/w4_dir/f.txt", AD_READ_OK),
            ("", AD_WRITE_OK),
            ("", AD_APPEND_OK),
            ("", AD_DELETE_OK),
            ("", AD_CHOWN_OK),
        ]);
        proc.task.vm.lock().write_user_bytes(va, &imm_batch).unwrap();
        assert!(matches!(
            router.dispatch(&proc, &bsd_frame(SYS_ACCESS_EXTENDED, va, imm_batch.len() as u64, va + 0x400, KAUTH_ID_UNCHANGED as u64, 0, 0), &mut st),
            SyscallAction::ReturnToUser(0)
        ));
        let r = proc.task.vm.lock().read_user_bytes(va + 0x400, 20).unwrap();
        let eperm = Errno::Eperm.code() as i32;
        assert_eq!(i32::from_le_bytes(r[0..4].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(r[4..8].try_into().unwrap()), eperm);
        assert_eq!(i32::from_le_bytes(r[8..12].try_into().unwrap()), eperm);
        assert_eq!(i32::from_le_bytes(r[12..16].try_into().unwrap()), eperm);
        assert_eq!(i32::from_le_bytes(r[16..20].try_into().unwrap()), eperm);
    }

    // UF_APPEND / SF_APPEND block write & delete (-> EPERM) while allowing AD_APPEND_OK.
    for app in [UF_APPEND_DARWIN, SF_APPEND_DARWIN] {
        proc.vfs.set_path_bsd_flags("/w4_dir/f.txt", app, false).unwrap();
        let app_batch = build_accessx_batch(&[
            ("/w4_dir/f.txt", AD_APPEND_OK),
            ("", AD_WRITE_OK),
            ("", AD_DELETE_OK),
        ]);
        proc.task.vm.lock().write_user_bytes(va, &app_batch).unwrap();
        assert!(matches!(
            router.dispatch(&proc, &bsd_frame(SYS_ACCESS_EXTENDED, va, app_batch.len() as u64, va + 0x400, KAUTH_ID_UNCHANGED as u64, 0, 0), &mut st),
            SyscallAction::ReturnToUser(0)
        ));
        let r = proc.task.vm.lock().read_user_bytes(va + 0x400, 12).unwrap();
        let eperm = Errno::Eperm.code() as i32;
        assert_eq!(i32::from_le_bytes(r[0..4].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(r[4..8].try_into().unwrap()), eperm);
        assert_eq!(i32::from_le_bytes(r[8..12].try_into().unwrap()), eperm);
    }
}

#[test]
fn w4_kauth_wellknown_guids_owner_group_nobody_everybody() {
    let (_router, proc, _va) = new_env(9402, 501);
    let subsys = &proc.vfs.phase21.kauth_acl_ext;
    let fsec = KauthFileSec {
        fsec_magic: KAUTH_FILESEC_MAGIC,
        fsec_owner: KAUTH_WKG_OWNER_GUID,
        fsec_group: KAUTH_WKG_GROUP_GUID,
        acl_entrycount: 2,
        acl_flags: 0,
        acl_entries: vec![
            KauthAce {
                ace_applicable: KAUTH_WKG_OWNER_GUID,
                ace_flags: KAUTH_ACE_PERMIT,
                ace_rights: KAUTH_VNODE_WRITE_DATA,
            },
            KauthAce {
                ace_applicable: KAUTH_WKG_GROUP_GUID,
                ace_flags: KAUTH_ACE_PERMIT,
                ace_rights: KAUTH_VNODE_READ_DATA,
            },
        ],
    };
    subsys.set_path_security("/wkg_file", 501, 20, 0o000, Some(fsec));
    // Owner gets WRITE via KAUTH_WKG_OWNER_GUID, group member gets READ via KAUTH_WKG_GROUP_GUID.
    assert_eq!(subsys.evaluate_access("/wkg_file", 501, 99, KAUTH_VNODE_WRITE_DATA, None), Ok(()));
    assert_eq!(subsys.evaluate_access("/wkg_file", 600, 20, KAUTH_VNODE_READ_DATA, None), Ok(()));
    assert_eq!(subsys.evaluate_access("/wkg_file", 600, 99, KAUTH_VNODE_READ_DATA, None), Err(Errno::Eacces));
    assert_ne!(KAUTH_WKG_NOBODY_GUID, KAUTH_WKG_EVERYBODY_GUID);
}

#[test]
fn w4_open_dprotected_np_dpflags_and_class_roundtrip() {
    let (router, proc, va) = new_env(9403, 501);
    let mut st = SyscallStats::default();
    let p = b"/w4_dp_test.bin\0";
    proc.task.vm.lock().write_user_bytes(va, p).unwrap();

    // Valid class=3 (Class C) + O_DP_GETRAWENCRYPTED (0x1) succeeds and persists class.
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_OPEN_DPROTECTED_NP, va, (O_CREAT | O_RDWR) as u64, 3, 0x1, 0o600, 0), &mut st),
        SyscallAction::ReturnToUser(fd) if fd >= 3
    ));
    assert_eq!(proc.vfs.dataprotect_attrtag.get_protection_class_for_canon("/w4_dp_test.bin"), 3);

    // Unknown dpflags bit (0x10) rejected with EINVAL.
    let einval = Errno::Einval.code();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_OPEN_DPROTECTED_NP, va, (O_CREAT | O_RDWR) as u64, 3, 0x10, 0o600, 0), &mut st),
        SyscallAction::ReturnBsdError(e) if e == einval
    ));
}
