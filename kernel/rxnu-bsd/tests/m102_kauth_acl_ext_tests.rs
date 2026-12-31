//! Stage M102 (`v19.2.0`) — Host Integration Tests for Darwin XNU Extended ACL / `xsecurity`
//! (`kauth_filesec` / `kauth_ace` Wire Codec, Explicit `DENY`/`PERMIT` Precedence, POSIX DAC
//! Fallback, `KAUTH_FILESEC_REMOVEACL`, Vectorized `#284 access_extended`, & Telemetry).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_acl_ext::{KauthAce, KauthAclExtSubsystem, KauthFileSec};
use rxnu_bsd::kauth_acl_ext_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const OWNER_UID: u32 = 501;
const STAFF_GID: u32 = 20;
const PEER_UID: u32 = 502;
const GRANTEE_UID: u32 = 503;
const STRANGER_UID: u32 = 504;
const OTHER_GID: u32 = 80;

const fn ace_for_uid(uid: u32, flags: u32, rights: u32) -> KauthAce {
    KauthAce::new(uid_to_darwin_guid(uid), flags, rights)
}

fn staff_fsec(entries: Vec<KauthAce>) -> KauthFileSec {
    KauthFileSec::from_uid_gid(OWNER_UID, STAFF_GID, 0, entries)
}

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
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

fn build_accessx_batch_wire(items: &[(Option<&str>, i32)]) -> Vec<u8> {
    let str_base = items.len() * ACCESSX_DESCRIPTOR_SIZE;
    let mut descs = Vec::with_capacity(str_base);
    let mut strings = Vec::new();
    for &(path_opt, flags) in items {
        let name_off = match path_opt {
            Some(path) => {
                let off = (str_base + strings.len()) as u32;
                strings.extend_from_slice(path.as_bytes());
                strings.push(0);
                off
            }
            None => 0,
        };
        descs.extend_from_slice(&AccessxDescriptor::new(name_off, flags).encode());
    }
    descs.extend_from_slice(&strings);
    descs
}

#[test]
fn test_m102_kauth_filesec_binary_encode_parse_roundtrip() {
    assert_eq!(KAUTH_FILESEC_MAGIC, 0x012c_c16d);
    assert_eq!((KAUTH_FILESEC_HDR_SIZE, KAUTH_ACE_SIZE), (44, 24));

    let (owner_guid, group_guid) = (uid_to_darwin_guid(OWNER_UID), uid_to_darwin_guid(STAFF_GID));
    assert_eq!((darwin_guid_to_uid(&owner_guid), darwin_guid_to_uid(&group_guid)), (Some(OWNER_UID), Some(STAFF_GID)));

    let entries = vec![
        ace_for_uid(PEER_UID, KAUTH_ACE_DENY | KAUTH_ACE_FILE_INHERIT, KAUTH_VNODE_WRITE_DATA | KAUTH_VNODE_DELETE),
        ace_for_uid(GRANTEE_UID, KAUTH_ACE_PERMIT | KAUTH_ACE_DIRECTORY_INHERIT, KAUTH_VNODE_GENERIC_READ_BITS),
        ace_for_uid(OTHER_GID, KAUTH_ACE_AUDIT, KAUTH_VNODE_WRITE_SECURITY),
    ];
    let fsec = KauthFileSec::new(owner_guid, group_guid, 0x0001, entries);
    let wire = fsec.encode_to_bytes();
    assert_eq!(wire.len(), KAUTH_FILESEC_HDR_SIZE + 3 * KAUTH_ACE_SIZE);
    assert_eq!(u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]), KAUTH_FILESEC_MAGIC);

    let parsed = KauthFileSec::parse_from_bytes(&wire).unwrap();
    assert_eq!((&parsed, parsed.acl_entrycount), (&fsec, 3));
    assert_eq!(parsed.acl_entries[0].kind(), KAUTH_ACE_DENY);
    assert_eq!(parsed.acl_entries[1].kind(), KAUTH_ACE_PERMIT);
    assert_eq!(parsed.acl_entries[2].kind(), KAUTH_ACE_AUDIT);

    let mut noacl = staff_fsec(Vec::new());
    noacl.acl_entrycount = KAUTH_FILESEC_NOACL;
    let noacl_wire = noacl.encode_to_bytes();
    assert_eq!((noacl_wire.len(), KauthFileSec::parse_from_bytes(&noacl_wire)), (KAUTH_FILESEC_HDR_SIZE, Ok(noacl)));
}

#[test]
fn test_m102_kauth_filesec_rejects_corrupted_magic_truncated_and_overflow() {
    assert_eq!(KauthFileSec::parse_from_bytes(&[0u8; 43]), Err(Errno::Einval));

    let valid = staff_fsec(vec![
        ace_for_uid(PEER_UID, KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA),
        ace_for_uid(GRANTEE_UID, KAUTH_ACE_DENY, KAUTH_VNODE_WRITE_DATA),
    ]);
    let mut bad_magic = valid.encode_to_bytes();
    bad_magic[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    assert_eq!(KauthFileSec::parse_from_bytes(&bad_magic), Err(Errno::Einval));

    let truncated = &valid.encode_to_bytes()[..KAUTH_FILESEC_HDR_SIZE + KAUTH_ACE_SIZE];
    assert_eq!(KauthFileSec::parse_from_bytes(truncated), Err(Errno::Einval));

    let too_many = (KAUTH_ACL_MAX_ENTRIES + 1) as u32;
    let mut overflow = vec![0u8; KAUTH_FILESEC_HDR_SIZE + (too_many as usize) * KAUTH_ACE_SIZE];
    overflow[0..4].copy_from_slice(&KAUTH_FILESEC_MAGIC.to_le_bytes());
    overflow[36..40].copy_from_slice(&too_many.to_le_bytes());
    assert_eq!(KauthFileSec::parse_from_bytes(&overflow), Err(Errno::Einval));

    let mut bad_kind = valid.encode_to_bytes();
    bad_kind[KAUTH_FILESEC_HDR_SIZE + 16..KAUTH_FILESEC_HDR_SIZE + 20].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(KauthFileSec::parse_from_bytes(&bad_kind), Err(Errno::Einval));
}

#[test]
fn test_m102_explicit_ace_deny_overrides_permit_and_posix_0777() {
    let subsys = KauthAclExtSubsystem::new();
    let rw_generic = KAUTH_VNODE_GENERIC_READ_BITS | KAUTH_VNODE_GENERIC_WRITE_BITS;
    let fsec = staff_fsec(vec![
        ace_for_uid(PEER_UID, KAUTH_ACE_DENY, KAUTH_VNODE_WRITE_DATA),
        ace_for_uid(PEER_UID, KAUTH_ACE_PERMIT, rw_generic),
        ace_for_uid(0, KAUTH_ACE_DENY, KAUTH_VNODE_DELETE),
    ]);
    subsys.set_path_security("/tmp/m102_vault.txt", OWNER_UID, STAFF_GID, 0o777, Some(fsec));

    assert_eq!(
        subsys.evaluate_access("/tmp/m102_vault.txt", PEER_UID, STAFF_GID, KAUTH_VNODE_WRITE_DATA, None),
        Err(Errno::Eacces)
    );
    assert_eq!(subsys.evaluate_access("/tmp/m102_vault.txt", PEER_UID, STAFF_GID, KAUTH_VNODE_READ_DATA, None), Ok(()));
    assert_eq!(subsys.evaluate_access("/tmp/m102_vault.txt", 0, 0, KAUTH_VNODE_DELETE, None), Err(Errno::Eacces));
}

#[test]
fn test_m102_explicit_ace_permit_grants_access_on_posix_0700() {
    let subsys = KauthAclExtSubsystem::new();
    let rx = KAUTH_VNODE_READ_DATA | KAUTH_VNODE_EXECUTE;
    let fsec = staff_fsec(vec![ace_for_uid(GRANTEE_UID, KAUTH_ACE_PERMIT, rx)]);
    subsys.set_path_security("/tmp/m102_secret.db", OWNER_UID, STAFF_GID, 0o700, Some(fsec));

    assert_eq!(subsys.evaluate_access("/tmp/m102_secret.db", GRANTEE_UID, OTHER_GID, rx, None), Ok(()));
    assert_eq!(
        subsys.evaluate_access("/tmp/m102_secret.db", GRANTEE_UID, OTHER_GID, KAUTH_VNODE_WRITE_DATA, None),
        Err(Errno::Eacces)
    );
    assert_eq!(
        subsys.evaluate_access("/tmp/m102_secret.db", STRANGER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None),
        Err(Errno::Eacces)
    );
}

#[test]
fn test_m102_fallback_to_posix_owner_group_other_dac_bits() {
    let subsys = KauthAclExtSubsystem::new();
    let fsec = staff_fsec(vec![
        ace_for_uid(999, KAUTH_ACE_PERMIT, KAUTH_VNODE_WRITE_DATA),
        ace_for_uid(OWNER_UID, KAUTH_ACE_DENY | KAUTH_ACE_ONLY_INHERIT, KAUTH_VNODE_READ_DATA),
    ]);
    subsys.set_path_security("/tmp/m102_dac.sh", OWNER_UID, STAFF_GID, 0o750, Some(fsec));

    let rwx = KAUTH_VNODE_READ_DATA | KAUTH_VNODE_WRITE_DATA | KAUTH_VNODE_EXECUTE;
    let rx = KAUTH_VNODE_READ_DATA | KAUTH_VNODE_EXECUTE;
    assert_eq!(subsys.evaluate_access("/tmp/m102_dac.sh", OWNER_UID, OTHER_GID, rwx, None), Ok(()));
    assert_eq!(subsys.evaluate_access("/tmp/m102_dac.sh", PEER_UID, STAFF_GID, rx, None), Ok(()));
    assert_eq!(
        subsys.evaluate_access("/tmp/m102_dac.sh", PEER_UID, STAFF_GID, KAUTH_VNODE_WRITE_DATA, None),
        Err(Errno::Eacces)
    );
    assert_eq!(
        subsys.evaluate_access("/tmp/m102_dac.sh", STRANGER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None),
        Err(Errno::Eacces)
    );
    assert_eq!((subsys.ace_permits_count(), subsys.ace_denies_count()), (0, 0));
}

#[test]
fn test_m102_remove_path_acl_restores_pure_posix_dac() {
    assert_eq!(KAUTH_FILESEC_REMOVEACL, 1);
    let subsys = KauthAclExtSubsystem::new();
    let deny_r = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_DENY, KAUTH_VNODE_READ_DATA)]);
    let permit_r = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA)]);
    subsys.set_path_security("/tmp/m102_pub.txt", OWNER_UID, STAFF_GID, 0o644, Some(deny_r));
    subsys.set_path_security("/tmp/m102_priv.txt", OWNER_UID, STAFF_GID, 0o600, Some(permit_r));
    assert_eq!(subsys.acl_nodes_count(), 2);

    assert_eq!(
        subsys.evaluate_access("/tmp/m102_pub.txt", PEER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None),
        Err(Errno::Eacces)
    );
    assert_eq!(subsys.evaluate_access("/tmp/m102_priv.txt", PEER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None), Ok(()));

    assert!(subsys.remove_path_acl("/tmp/m102_pub.txt"));
    assert!(subsys.remove_path_acl("/tmp/m102_priv.txt"));
    assert!(!subsys.remove_path_acl("/tmp/m102_pub.txt"));
    assert_eq!((subsys.acl_nodes_count(), subsys.get_path_filesec_bytes("/tmp/m102_pub.txt")), (0, None));

    assert_eq!(subsys.evaluate_access("/tmp/m102_pub.txt", PEER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None), Ok(()));
    assert_eq!(
        subsys.evaluate_access("/tmp/m102_priv.txt", PEER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None),
        Err(Errno::Eacces)
    );
}

#[test]
fn test_m102_vectorized_evaluate_accessx_batch_descriptors() {
    let subsys = KauthAclExtSubsystem::new();
    let permit_r = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA)]);
    let deny_w = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_DENY, KAUTH_VNODE_WRITE_DATA)]);
    subsys.set_path_security("/tmp/readable.txt", OWNER_UID, STAFF_GID, 0o600, Some(permit_r));
    subsys.set_path_security("/tmp/locked_w.txt", OWNER_UID, STAFF_GID, 0o666, Some(deny_w));

    let batch_wire = build_accessx_batch_wire(&[
        (Some("readable.txt"), AD_F_OK),
        (None, AD_R_OK),
        (Some("locked_w.txt"), AD_W_OK),
        (Some("missing_file.txt"), AD_F_OK),
    ]);
    let results = subsys
        .evaluate_accessx_batch("/tmp", &batch_wire, PEER_UID, OTHER_GID, |norm| match norm {
            "/tmp/readable.txt" => Some((OWNER_UID, STAFF_GID, 0o600)),
            "/tmp/locked_w.txt" => Some((OWNER_UID, STAFF_GID, 0o666)),
            _ => None,
        })
        .unwrap();
    assert_eq!(results, vec![0, 0, Errno::Eacces.code() as i32, Errno::Enoent.code() as i32]);
    assert_eq!(
        subsys.evaluate_accessx_batch("/tmp", &[0u8; 8], PEER_UID, OTHER_GID, |_| None),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m102_format_summary_telemetry_counters() {
    let subsys = KauthAclExtSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "acl_nodes=0 filesec_sets=0 filesec_gets=0 accessx_calls=0 ace_permits=0 ace_denies=0"
    );

    let fsec_a = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA)]);
    let fsec_b = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_DENY, KAUTH_VNODE_WRITE_DATA)]);
    subsys.set_path_security("/tmp/node_a", OWNER_UID, STAFF_GID, 0o600, Some(fsec_a));
    subsys.set_path_security("/tmp/node_b", OWNER_UID, STAFF_GID, 0o666, Some(fsec_b));
    assert!(subsys.get_path_filesec_bytes("/tmp/node_a").is_some());

    assert_eq!(subsys.evaluate_access("/tmp/node_a", PEER_UID, OTHER_GID, KAUTH_VNODE_READ_DATA, None), Ok(()));
    assert_eq!(subsys.evaluate_access("/tmp/node_b", PEER_UID, OTHER_GID, KAUTH_VNODE_WRITE_DATA, None), Err(Errno::Eacces));

    let wire = build_accessx_batch_wire(&[(Some("/tmp/node_a"), AD_R_OK), (Some("/tmp/node_b"), AD_W_OK)]);
    let batch = subsys
        .evaluate_accessx_batch("/", &wire, PEER_UID, OTHER_GID, |p| match p {
            "/tmp/node_a" => Some((OWNER_UID, STAFF_GID, 0o600)),
            "/tmp/node_b" => Some((OWNER_UID, STAFF_GID, 0o666)),
            _ => None,
        })
        .unwrap();
    assert_eq!(batch, vec![0, Errno::Eacces.code() as i32]);
    assert!(subsys.remove_path_acl("/tmp/node_b"));

    assert_eq!(
        subsys.format_summary(),
        "acl_nodes=1 filesec_sets=2 filesec_gets=1 accessx_calls=1 ace_permits=2 ace_denies=2"
    );
    assert_eq!(subsys.telemetry_summary(), subsys.format_summary());
}

#[test]
fn test_m102_extended_syscall_handlers_mkdir_readout_and_chmod_removeacl() {
    let subsys = KauthAclExtSubsystem::new();
    let proc = BsdProcess::spawn_new(10209, OWNER_UID, RamFs::new(true), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4A00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let fsec = staff_fsec(vec![ace_for_uid(PEER_UID, KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA)]);
    let fsec_wire = fsec.encode_to_bytes();
    let (path_va, xsec_in_va, xsec_out_va, size_va) = (va, va + 0x40, va + 0x100, va + 0x200);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(path_va, b"/tmp/m102_dir\0").unwrap();
        vm.write_user_bytes(xsec_in_va, &fsec_wire).unwrap();
        vm.write_user_bytes(size_va, &(fsec_wire.len() as u64).to_le_bytes()).unwrap();
    }

    let mk_frame = bsd_frame(
        SYS_MKDIR_EXTENDED, path_va, OWNER_UID as u64, STAFF_GID as u64, 0o700, xsec_in_va, 0,
    );
    assert_eq!(subsys.handle_sys_mkdir_extended(&proc, &mk_frame), Ok(0));
    subsys.handle_sys_xsecurity_readout(&proc, "/tmp/m102_dir", xsec_out_va, size_va).unwrap();
    let read_back = proc.task.vm.lock().read_user_bytes(xsec_out_va, fsec_wire.len()).unwrap();
    assert_eq!(KauthFileSec::parse_from_bytes(&read_back), Ok(fsec));

    let chmod_frame = bsd_frame(
        SYS_CHMOD_EXTENDED, path_va, KAUTH_ID_UNCHANGED as u64, KAUTH_ID_UNCHANGED as u64, 0o755, KAUTH_FILESEC_REMOVEACL, 0,
    );
    assert_eq!(subsys.handle_sys_chmod_extended(&proc, &chmod_frame), Ok(0));
    assert_eq!(subsys.acl_nodes_count(), 0);
}

#[test]
fn test_m102_accessx_extended_rights_delete_write_append_chown() {
    let subsys = KauthAclExtSubsystem::new();
    let batch = build_accessx_batch_wire(&[
        (Some("/tmp/target.csstore"), ACCESSX_DELETE_OK | ACCESSX_WRITE_OK),
        (None, ACCESSX_APPEND_OK | ACCESSX_WATTR_OK),
        (Some("/tmp/target.csstore"), ACCESSX_CHOWN_OK),
        (Some("/tmp/ro_dir/locked"), ACCESSX_DELETE_OK),
    ]);
    let lookup = |p: &str| match p {
        "/tmp" => Some((0, 0, 0o1777)),
        "/tmp/target.csstore" => Some((OWNER_UID, STAFF_GID, 0o600)),
        "/tmp/ro_dir" => Some((0, 0, 0o555)),
        "/tmp/ro_dir/locked" => Some((OWNER_UID, STAFF_GID, 0o666)),
        _ => None,
    };
    let res_owner = subsys.evaluate_accessx_batch("/", &batch, OWNER_UID, STAFF_GID, lookup).unwrap();
    assert_eq!(
        res_owner,
        vec![0, 0, Errno::Eacces.code() as i32, Errno::Eacces.code() as i32]
    );
    let res_root = subsys.evaluate_accessx_batch("/", &batch, 0, 0, lookup).unwrap();
    assert_eq!(res_root, vec![0, 0, 0, 0]);
}

#[test]
fn test_m102_access_extended_var_folders_owner_and_dir_mode_override() {
    let subsys = KauthAclExtSubsystem::new();
    let vfs = RamFs::new(true);
    let dir = "/private/var/folders/24/8j249248sl6j24_n_n_n85040000gn/0/com.apple.LaunchServices.dv";
    let file = "/private/var/folders/24/8j249248sl6j24_n_n_n85040000gn/0/com.apple.LaunchServices.dv/store.csstore";
    vfs.mkdir("/private").unwrap();
    vfs.mkdir("/private/var").unwrap();
    vfs.mkdir("/private/var/folders").unwrap();
    vfs.mkdir("/private/var/folders/24").unwrap();
    vfs.mkdir("/private/var/folders/24/8j249248sl6j24_n_n_n85040000gn").unwrap();
    vfs.mkdir("/private/var/folders/24/8j249248sl6j24_n_n_n85040000gn/0").unwrap();
    vfs.mkdir(dir).unwrap();
    vfs.set_dir_mode_override(dir, 0o700, false).unwrap();
    vfs.insert_file_with_mode(file, 0o100600, b"csstore".to_vec()).unwrap();

    let batch = build_accessx_batch_wire(&[(Some(file), ACCESSX_WRITE_OK | ACCESSX_DELETE_OK)]);
    for (uid, expect) in [(OWNER_UID, 0i32), (PEER_UID, Errno::Eacces.code() as i32)] {
        let proc = BsdProcess::spawn_new(10210 + uid, uid, std::sync::Arc::clone(&vfs), false);
        let va = proc.task.vm.lock()
            .map_mach_vm_anonymous_lazy(0x4B00_0000, false, true, 4096, 0, VmProt::RW).unwrap();
        proc.task.vm.lock().write_user_bytes(va, &batch).unwrap();
        let frame = bsd_frame(SYS_ACCESS_EXTENDED, va, batch.len() as u64, va + 0x400, KAUTH_ID_UNCHANGED as u64, 0, 0);
        assert_eq!(subsys.handle_sys_access_extended(&proc, &frame), Ok(0));
        let out = proc.task.vm.lock().read_user_bytes(va + 0x400, 4).unwrap();
        assert_eq!(i32::from_le_bytes([out[0], out[1], out[2], out[3]]), expect);
    }
}
