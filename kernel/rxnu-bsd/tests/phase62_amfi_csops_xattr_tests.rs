#![forbid(unsafe_code)]

//! Phase LXII (`M306`, `v61.0.0` GA) — Darwin 25 `AppleMobileFileIntegrity` (`AMFI`)
//! Boot-Args & `security.mac.amfi.*` Sysctl Policy Overrides, XML Entitlement Dyld Masks,
//! `#169/#170 csops` `CS_OPS_CLEAR_LV` / `CS_OPS_VALIDATION_CATEGORY`, & Strict `<sys/xattr.h>`
//! Option Engine Integration Tests for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_bsd::amfi::{
    compute_amfi_dyld_policy_self_mask, is_amfi_allow_any_signature,
    is_amfi_dyld_policy_allow_all, is_cdhash_in_trust_cache, parse_bootargs_amfi_override,
    set_amfi_allow_any_signature, set_amfi_dyld_policy_allow_all,
    AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK, AMFI_DYLD_FULL_ALLOW_ALL_MASK,
    AMFI_DYLD_OUTPUT_ALLOW_AT_PATH, AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION,
    AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING, AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF,
};
use rxnu_bsd::codesign::{
    build_macho_cs_superblob, MachOCodeSignature, CS_ADHOC, CS_HARD, CS_OPS_CLEAR_LV,
    CS_OPS_SET_STATUS, CS_OPS_STATUS, CS_OPS_VALIDATION_CATEGORY, CS_PLATFORM_BINARY,
    CS_REQUIRE_LV, CS_RESTRICT, CS_RUNTIME, CS_SIGNED, CS_VALID, CS_VALIDATION_CATEGORY_APP_STORE,
    CS_VALIDATION_CATEGORY_DEVELOPER_ID, CS_VALIDATION_CATEGORY_DEVELOPMENT,
    CS_VALIDATION_CATEGORY_ENTERPRISE, CS_VALIDATION_CATEGORY_INVALID,
    CS_VALIDATION_CATEGORY_LOCAL_SIGNING, CS_VALIDATION_CATEGORY_NONE,
    CS_VALIDATION_CATEGORY_OOPJIT, CS_VALIDATION_CATEGORY_PLATFORM,
    CS_VALIDATION_CATEGORY_ROSETTA, CS_VALIDATION_CATEGORY_TESTFLIGHT, LC_CODE_SIGNATURE,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::nvram::set_kernel_nvram_data;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CSOPS, SYS_CSOPS_AUDITTOKEN, SYS_GETXATTR, SYS_LISTXATTR, SYS_MAC_SYSCALL, SYS_OPEN,
    SYS_REMOVEXATTR, SYS_SETXATTR, SYS_SYSCTL, SYS_SYSCTLBYNAME,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_RDWR, O_SYMLINK};
use rxnu_bsd::vfs::xattr_ext::{
    XATTR_ALL_VALID_OPTIONS, XATTR_CREATE, XATTR_NODEFAULT, XATTR_NOFOLLOW, XATTR_NOSECURITY,
    XATTR_REPLACE, XATTR_SHOWCOMPRESSION,
};
use rxnu_bsd::vfs::{RamFs, VfsEntry};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

static AMFI_TEST_LOCK: Mutex<()> = Mutex::new(());

struct AmfiGlobalResetGuard;

impl AmfiGlobalResetGuard {
    fn acquire() -> (std::sync::MutexGuard<'static, ()>, Self) {
        let guard = AMFI_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        set_amfi_allow_any_signature(false);
        set_amfi_dyld_policy_allow_all(false);
        set_kernel_nvram_data("boot-args", b"dyld_flags=0x00000008");
        (guard, Self)
    }
}

impl Drop for AmfiGlobalResetGuard {
    fn drop(&mut self) {
        set_amfi_allow_any_signature(false);
        set_amfi_dyld_policy_allow_all(false);
        set_kernel_nvram_data("boot-args", b"dyld_flags=0x00000008");
    }
}

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn new_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3A00_0000, false, true, 0x10000, 0, VmProt::RW).unwrap();
    (vfs, router, proc, base)
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_err(act: SyscallAction, want: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, want.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

fn query_dyld_policy_via_mac_syscall(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, base: u64) -> u64 {
    let mut st = SyscallStats::default();
    let (policy_va, args_va, out_va) = (base + 0x100, base + 0x140, base + 0x180);
    write_cstr(proc, policy_va, "AMFI");
    let mut args = [0u8; 16];
    args[8..16].copy_from_slice(&out_va.to_le_bytes());
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(args_va, &args).unwrap();
        vm.write_user_bytes(out_va, &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes()).unwrap();
    }
    let f = frame6(SYS_MAC_SYSCALL, policy_va, AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF as u64, args_va, 0, 0, 0);
    assert_eq!(expect_ok(router.dispatch(proc, &f, &mut st)), 0);
    let raw = proc.task.vm.lock().read_user_bytes(out_va, 8).unwrap();
    u64::from_le_bytes(raw.try_into().unwrap())
}

fn sysctlbyname_i32(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, base: u64, name: &str, new_val: Option<i32>) -> i32 {
    let mut st = SyscallStats::default();
    let (name_va, old_va, oldlen_va, new_va) = (base + 0x200, base + 0x300, base + 0x310, base + 0x320);
    write_cstr(proc, name_va, name);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(old_va, &(-1i32).to_le_bytes()).unwrap();
        vm.write_user_bytes(oldlen_va, &4u64.to_le_bytes()).unwrap();
        if let Some(nv) = new_val {
            vm.write_user_bytes(new_va, &nv.to_le_bytes()).unwrap();
        }
    }
    let (np, nl) = if new_val.is_some() { (new_va, 4) } else { (0, 0) };
    let f = frame6(SYS_SYSCTLBYNAME, name_va, name.len() as u64, old_va, oldlen_va, np, nl);
    assert_eq!(expect_ok(router.dispatch(proc, &f, &mut st)), 0);
    let raw = proc.task.vm.lock().read_user_bytes(old_va, 4).unwrap();
    i32::from_le_bytes(raw.try_into().unwrap())
}

#[test]
fn test_p62_01_amfi_default_unrestricted_and_cs_runtime_restrict_baseline() {
    let (_lock, _reset) = AmfiGlobalResetGuard::acquire();
    let (_vfs, router, proc, base) = new_env(6201);
    assert_eq!(
        AMFI_DYLD_FULL_ALLOW_ALL_MASK,
        AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK
            | AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION
            | AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING
    );
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK);
    proc.code_sig.lock().status_flags |= CS_RUNTIME;
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    proc.code_sig.lock().status_flags = CS_VALID | CS_RESTRICT;
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
}

#[test]
fn test_p62_02_amfi_sysctl_allow_any_signature_read_write_and_dyld_override() {
    let (_lock, _reset) = AmfiGlobalResetGuard::acquire();
    let (_vfs, router, proc, base) = new_env(6202);
    let mut st = SyscallStats::default();
    proc.code_sig.lock().status_flags |= CS_RUNTIME | CS_RESTRICT;
    let oid_name = "security.mac.amfi.allow_any_signature";
    assert_eq!(sysctlbyname_i32(&router, &proc, base, oid_name, None), 0);
    let probe_cdhash = [0x62u8; 20];
    assert!(!is_cdhash_in_trust_cache(&probe_cdhash));

    let (mib_in, mib_out, mib_len_va, name_va) = (base + 0x400, base + 0x420, base + 0x460, base + 0x480);
    write_cstr(&proc, name_va, oid_name);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(mib_in, &0i32.to_le_bytes()).unwrap();
        vm.write_user_bytes(mib_in + 4, &3i32.to_le_bytes()).unwrap();
        vm.write_user_bytes(mib_len_va, &32u64.to_le_bytes()).unwrap();
    }
    expect_ok(router.dispatch(&proc, &frame6(SYS_SYSCTL, mib_in, 2, mib_out, mib_len_va, name_va, oid_name.len() as u64), &mut st));
    let mib_bytes = proc.task.vm.lock().read_user_bytes(mib_out, 16).unwrap();
    let resolved_mib = [
        i32::from_le_bytes(mib_bytes[0..4].try_into().unwrap()),
        i32::from_le_bytes(mib_bytes[4..8].try_into().unwrap()),
        i32::from_le_bytes(mib_bytes[8..12].try_into().unwrap()),
        i32::from_le_bytes(mib_bytes[12..16].try_into().unwrap()),
    ];
    assert_eq!(resolved_mib, [9, 1, 1, 8]);

    assert_eq!(sysctlbyname_i32(&router, &proc, base, oid_name, Some(1)), 1);
    assert!(is_amfi_allow_any_signature());
    assert!(is_cdhash_in_trust_cache(&probe_cdhash));
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_FULL_ALLOW_ALL_MASK);

    assert_eq!(sysctlbyname_i32(&router, &proc, base, oid_name, Some(0)), 0);
    assert!(!is_amfi_allow_any_signature());
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
}

#[test]
fn test_p62_03_amfi_sysctl_dyld_policy_allow_all_read_write_override() {
    let (_lock, _reset) = AmfiGlobalResetGuard::acquire();
    let (_vfs, router, proc, base) = new_env(6203);
    proc.code_sig.lock().status_flags |= CS_RUNTIME;
    let oid = "security.mac.amfi.dyld_policy_allow_all";
    assert_eq!(sysctlbyname_i32(&router, &proc, base, oid, None), 0);
    assert_eq!(sysctlbyname_i32(&router, &proc, base, oid, Some(1)), 1);
    assert!(is_amfi_dyld_policy_allow_all());
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_FULL_ALLOW_ALL_MASK);

    assert_eq!(sysctlbyname_i32(&router, &proc, base, oid, Some(0)), 0);
    assert!(!is_amfi_dyld_policy_allow_all());
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
}

#[test]
fn test_p62_04_amfi_live_nvram_bootargs_get_out_of_my_way_and_allow_any_sig() {
    let (_lock, _reset) = AmfiGlobalResetGuard::acquire();
    let (_vfs, _router, proc, _base) = new_env(6204);
    proc.code_sig.lock().status_flags |= CS_RUNTIME | CS_RESTRICT;
    assert_eq!(parse_bootargs_amfi_override("dyld_flags=0x00000008"), (false, false));
    assert_eq!(parse_bootargs_amfi_override("amfi_get_out_of_my_way=0"), (false, false));
    assert_eq!(parse_bootargs_amfi_override("-v amfi_get_out_of_my_way=1 keepsyms=1"), (true, false));
    assert_eq!(parse_bootargs_amfi_override("amfi_allow_any_signature=1"), (false, true));

    set_kernel_nvram_data("boot-args", b"dyld_flags=0x00000008 amfi_get_out_of_my_way=0");
    assert_eq!(compute_amfi_dyld_policy_self_mask(&proc), AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    set_kernel_nvram_data("boot-args", b"dyld_flags=0x00000008 amfi_get_out_of_my_way=1");
    assert_eq!(compute_amfi_dyld_policy_self_mask(&proc), AMFI_DYLD_FULL_ALLOW_ALL_MASK);
    set_kernel_nvram_data("boot-args", b"amfi_allow_any_signature=1");
    assert_eq!(compute_amfi_dyld_policy_self_mask(&proc), AMFI_DYLD_FULL_ALLOW_ALL_MASK);
}

#[test]
fn test_p62_05_amfi_xml_entitlement_allow_dyld_env_vars_and_get_task_allow() {
    let (_lock, _reset) = AmfiGlobalResetGuard::acquire();
    let (_vfs, router, proc, base) = new_env(6205);
    let dummy_code = [0x90u8; 4096];

    let xml_allow_dyld = b"<plist><dict><key>com.apple.security.cs.allow-dyld-environment-variables</key><true/></dict></plist>";
    let sb1 = build_macho_cs_superblob(&dummy_code, "org.rxnu.dyld_ent", 12, CS_ADHOC | CS_RUNTIME, Some(xml_allow_dyld), None);
    *proc.code_sig.lock() = MachOCodeSignature::parse_superblob(&sb1, false).unwrap();
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_FULL_ALLOW_ALL_MASK);

    let xml_get_task = b"<plist><dict><key>com.apple.security.get-task-allow</key> <true/></dict></plist>";
    let sb2 = build_macho_cs_superblob(&dummy_code, "org.rxnu.debug_ent", 12, CS_ADHOC | CS_RESTRICT, Some(xml_get_task), None);
    *proc.code_sig.lock() = MachOCodeSignature::parse_superblob(&sb2, false).unwrap();
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_FULL_ALLOW_ALL_MASK);

    let xml_false = b"<plist><dict><key>com.apple.security.get-task-allow</key><false/></dict></plist>";
    let sb3 = build_macho_cs_superblob(&dummy_code, "org.rxnu.no_debug", 12, CS_ADHOC | CS_RUNTIME, Some(xml_false), None);
    *proc.code_sig.lock() = MachOCodeSignature::parse_superblob(&sb3, false).unwrap();
    assert_eq!(query_dyld_policy_via_mac_syscall(&router, &proc, base), AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
}

#[test]
fn test_p62_06_csops_constants_and_superblob_cs_require_lv_propagation() {
    assert_eq!(CS_REQUIRE_LV, 0x0000_2000);
    let cats = [
        CS_VALIDATION_CATEGORY_INVALID, CS_VALIDATION_CATEGORY_PLATFORM,
        CS_VALIDATION_CATEGORY_TESTFLIGHT, CS_VALIDATION_CATEGORY_DEVELOPMENT,
        CS_VALIDATION_CATEGORY_APP_STORE, CS_VALIDATION_CATEGORY_ENTERPRISE,
        CS_VALIDATION_CATEGORY_DEVELOPER_ID, CS_VALIDATION_CATEGORY_LOCAL_SIGNING,
        CS_VALIDATION_CATEGORY_ROSETTA, CS_VALIDATION_CATEGORY_OOPJIT,
        CS_VALIDATION_CATEGORY_NONE,
    ];
    assert_eq!(cats, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

    let sb = build_macho_cs_superblob(&[0xCCu8; 4096], "com.apple.tahoe.lvtest", 12, CS_ADHOC | CS_RUNTIME | CS_REQUIRE_LV, None, None);
    let sig = MachOCodeSignature::parse_superblob(&sb, true).unwrap();
    assert_ne!(sig.status_flags & CS_REQUIRE_LV, 0);
}

#[test]
fn test_p62_07_csops_clear_lv_clears_cs_require_lv_via_syscall_169_and_170() {
    let (vfs, router, proc, base) = new_env(6207);
    let child = BsdProcess::spawn_new(6208, 6207, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();
    let (buf_va, atok_va) = (base + 0x500, base + 0x540);

    let set_bits: u32 = CS_REQUIRE_LV | CS_HARD;
    proc.task.vm.lock().write_user_bytes(buf_va, &set_bits.to_le_bytes()).unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_CSOPS, 0, CS_OPS_SET_STATUS as u64, buf_va, 4, 0, 0), &mut st));
    assert_ne!(proc.code_sig.lock().status_flags & CS_REQUIRE_LV, 0);

    expect_ok(router.dispatch(&proc, &frame6(SYS_CSOPS, 0, CS_OPS_CLEAR_LV as u64, 0, 0, 0, 0), &mut st));
    expect_ok(router.dispatch(&proc, &frame6(SYS_CSOPS, 0, CS_OPS_STATUS as u64, buf_va, 4, 0, 0), &mut st));
    let flags_after = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(buf_va, 4).unwrap().try_into().unwrap());
    assert_eq!(flags_after & CS_REQUIRE_LV, 0);
    assert_ne!(flags_after & CS_HARD, 0);

    child.code_sig.lock().status_flags |= CS_REQUIRE_LV | CS_RUNTIME;
    let mut atok = [0u8; 32];
    atok[20..24].copy_from_slice(&6208i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(atok_va, &atok).unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_CSOPS_AUDITTOKEN, 0, CS_OPS_CLEAR_LV as u64, 0, 0, atok_va, 0), &mut st));
    assert_eq!(child.code_sig.lock().status_flags & CS_REQUIRE_LV, 0);
    assert_ne!(child.code_sig.lock().status_flags & CS_RUNTIME, 0);
}

#[test]
fn test_p62_08_csops_validation_category_platform_adhoc_and_developer_id() {
    let (_vfs, router, proc, base) = new_env(6209);
    let mut st = SyscallStats::default();
    let out_va = base + 0x600;
    let read_cat = |p: &Arc<BsdProcess>| -> u32 {
        let mut s = SyscallStats::default();
        expect_ok(router.dispatch(p, &frame6(SYS_CSOPS, 0, CS_OPS_VALIDATION_CATEGORY as u64, out_va, 4, 0, 0), &mut s));
        u32::from_le_bytes(p.task.vm.lock().read_user_bytes(out_va, 4).unwrap().try_into().unwrap())
    };

    proc.code_sig.lock().status_flags = CS_VALID | CS_SIGNED | CS_PLATFORM_BINARY | CS_ADHOC;
    assert_eq!(read_cat(&proc), CS_VALIDATION_CATEGORY_PLATFORM);
    proc.code_sig.lock().status_flags = CS_VALID | CS_SIGNED | CS_ADHOC;
    assert_eq!(read_cat(&proc), CS_VALIDATION_CATEGORY_NONE);
    proc.code_sig.lock().status_flags = CS_VALID | CS_SIGNED | CS_RUNTIME;
    assert_eq!(read_cat(&proc), CS_VALIDATION_CATEGORY_DEVELOPER_ID);
    expect_err(router.dispatch(&proc, &frame6(SYS_CSOPS, 0, CS_OPS_VALIDATION_CATEGORY as u64, out_va, 2, 0, 0), &mut st), Errno::Erange);
}

#[test]
fn test_p62_09_xattr_option_constants_and_create_plus_replace_einval() {
    assert_eq!(
        [XATTR_NOFOLLOW, XATTR_CREATE, XATTR_REPLACE, XATTR_NOSECURITY, XATTR_NODEFAULT, XATTR_SHOWCOMPRESSION, XATTR_ALL_VALID_OPTIONS],
        [0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x003F]
    );
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/p62_einval.txt", 0o100644, b"tahoe".to_vec()).unwrap();
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v1".to_vec(), XATTR_CREATE | XATTR_REPLACE), Err(Errno::Einval));
    vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v1".to_vec(), XATTR_CREATE).unwrap();
    assert_eq!(
        vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v2".to_vec(), XATTR_NOFOLLOW | XATTR_CREATE | XATTR_REPLACE),
        Err(Errno::Einval)
    );
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v2".to_vec(), 0x4000), Err(Errno::Einval));
}

#[test]
fn test_p62_10_xattr_create_eexist_and_replace_enoattr_semantics() {
    let (vfs, router, proc, base) = new_env(6210);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p62_cr.txt", 0o100644, b"payload".to_vec()).unwrap();
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_missing.txt", "user.k", b"x".to_vec(), XATTR_REPLACE), Err(Errno::Enoent));
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_cr.txt", "user.k", b"x".to_vec(), XATTR_REPLACE), Err(Errno::Enoattr));

    let (p_va, n_va, v_va) = (base + 0x700, base + 0x780, base + 0x800);
    write_cstr(&proc, p_va, "/tmp/p62_cr.txt");
    write_cstr(&proc, n_va, "com.apple.FinderInfo");
    proc.task.vm.lock().write_user_bytes(v_va, b"FIRST").unwrap();

    expect_err(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 5, 0, XATTR_REPLACE as u64), &mut st), Errno::Enoattr);
    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 5, 0, XATTR_CREATE as u64), &mut st));
    expect_err(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 5, 0, XATTR_CREATE as u64), &mut st), Errno::Eexist);

    proc.task.vm.lock().write_user_bytes(v_va, b"SECOND").unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 6, 0, XATTR_REPLACE as u64), &mut st));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_cr.txt", "com.apple.FinderInfo", 0).unwrap(), b"SECOND");
}

#[test]
fn test_p62_11_xattr_nofollow_symlink_node_vs_target_isolation() {
    let (vfs, router, proc, base) = new_env(6211);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p62_tgt.txt", 0o100644, b"target".to_vec()).unwrap();
    vfs.insert_symlink("/tmp/p62_sym.txt", "/tmp/p62_tgt.txt").unwrap();

    let (sym_va, attr_va, val_va, out_va) = (base + 0x900, base + 0x960, base + 0x9A0, base + 0xA00);
    write_cstr(&proc, sym_va, "/tmp/p62_sym.txt");
    write_cstr(&proc, attr_va, "org.rxnu.scope");
    proc.task.vm.lock().write_user_bytes(val_va, b"SYMLINK_SELF").unwrap();

    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, sym_va, attr_va, val_va, 12, 0, (XATTR_NOFOLLOW | XATTR_CREATE) as u64), &mut st));
    expect_err(router.dispatch(&proc, &frame6(SYS_GETXATTR, sym_va, attr_va, out_va, 32, 0, 0), &mut st), Errno::Enoattr);

    proc.task.vm.lock().write_user_bytes(val_va, b"TARGET_NODE").unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, sym_va, attr_va, val_va, 11, 0, XATTR_CREATE as u64), &mut st));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", XATTR_NOFOLLOW).unwrap(), b"SYMLINK_SELF");
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", 0).unwrap(), b"TARGET_NODE");

    assert_eq!(expect_ok(router.dispatch(&proc, &frame6(SYS_LISTXATTR, sym_va, out_va, 64, XATTR_NOFOLLOW as u64, 0, 0), &mut st)), 15);
    expect_ok(router.dispatch(&proc, &frame6(SYS_REMOVEXATTR, sym_va, attr_va, XATTR_NOFOLLOW as u64, 0, 0, 0), &mut st));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", XATTR_NOFOLLOW), Err(Errno::Enoattr));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", 0).unwrap(), b"TARGET_NODE");
}

#[test]
fn test_p62_12_xattr_dangling_symlink_nofollow_and_fd_o_symlink_checked() {
    let (vfs, router, proc, base) = new_env(6212);
    let mut st = SyscallStats::default();
    vfs.insert_symlink("/tmp/p62_dangle", "/tmp/p62_does_not_exist").unwrap();
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_dangle", "user.meta", b"d".to_vec(), 0), Err(Errno::Enoent));
    vfs.set_xattr_checked("/tmp/p62_dangle", "user.meta", b"dangling-ok".to_vec(), XATTR_NOFOLLOW).unwrap();

    write_cstr(&proc, base + 0xB00, "/tmp/p62_dangle");
    let sym_fd = expect_ok(router.dispatch(&proc, &frame6(SYS_OPEN, base + 0xB00, O_SYMLINK as u64, 0, 0, 0, 0), &mut st)) as i32;
    let fds = proc.fds.lock();
    assert_eq!(vfs.fget_xattr_checked(&fds, sym_fd, "user.meta", XATTR_NOFOLLOW), Err(Errno::Einval));
    assert_eq!(vfs.fget_xattr_checked(&fds, sym_fd, "user.meta", 0).unwrap(), b"dangling-ok");
    vfs.fset_xattr_checked(&fds, sym_fd, "user.meta", b"updated".to_vec(), XATTR_REPLACE).unwrap();
    assert_eq!(vfs.flist_xattrs_checked(&fds, sym_fd, 0).unwrap(), b"user.meta\0");
    vfs.fremove_xattr_checked(&fds, sym_fd, "user.meta", 0).unwrap();
    assert_eq!(vfs.fget_xattr_checked(&fds, sym_fd, "user.meta", 0), Err(Errno::Enoattr));
}

#[test]
fn test_p62_13_xattr_query_rejects_create_or_replace_and_accepts_nosecurity_nodefault() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/p62_q.txt", 0o100644, b"q".to_vec()).unwrap();
    vfs.set_xattr_checked("/tmp/p62_q.txt", "user.sec", b"ok".to_vec(), XATTR_CREATE | XATTR_NOSECURITY | XATTR_NODEFAULT).unwrap();
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_q.txt", "user.sec", XATTR_NOSECURITY | XATTR_NODEFAULT).unwrap(), b"ok");
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_q.txt", "user.sec", XATTR_CREATE), Err(Errno::Einval));
    assert_eq!(vfs.list_xattrs_checked("/tmp/p62_q.txt", XATTR_REPLACE), Err(Errno::Einval));
    assert_eq!(vfs.remove_xattr_checked("/tmp/p62_q.txt", "user.sec", XATTR_CREATE), Err(Errno::Einval));
}

#[test]
fn test_p62_14_verified_code_page_source_and_fdtable_split_regression() {
    let (vfs, router, proc, base) = new_env(6214);
    let mut st = SyscallStats::default();
    let mut img = vec![0x90u8; 4096];
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[16..20].copy_from_slice(&1u32.to_le_bytes());
    img[20..24].copy_from_slice(&16u32.to_le_bytes());
    let probe = build_macho_cs_superblob(&img, "com.apple.p62_split", 12, CS_ADHOC, None, None);
    let (sig_off, sig_len) = (img.len() as u32, probe.len() as u32);
    img[32..36].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[36..40].copy_from_slice(&16u32.to_le_bytes());
    img[40..44].copy_from_slice(&sig_off.to_le_bytes());
    img[44..48].copy_from_slice(&sig_len.to_le_bytes());
    let sb = build_macho_cs_superblob(&img, "com.apple.p62_split", 12, CS_ADHOC, None, None);
    img.extend_from_slice(&sb);
    vfs.insert_file_with_mode("/bin/p62_signed", 0o100755, img).unwrap();

    let src = vfs.open_file_page_source("/bin/p62_signed").unwrap();
    let sig = MachOCodeSignature::extract_from_source(&src, true).unwrap();
    assert_eq!(sig.verify_all_source_pages(&src).unwrap(), 1);
    let wrapped = MachOCodeSignature::wrap_verified_source(src, &sig);
    let mut page0 = [0u8; 64];
    assert_eq!(wrapped.read_at(0, &mut page0).unwrap(), 64);

    assert!(matches!(vfs.allocate_ptmx_master().unwrap(), VfsEntry::PtyMaster(_)));
    vfs.insert_file_with_mode("/tmp/p62_trunc.bin", 0o100644, vec![1u8; 128]).unwrap();
    write_cstr(&proc, base + 0xC00, "/tmp/p62_trunc.bin");
    let fd = expect_ok(router.dispatch(&proc, &frame6(SYS_OPEN, base + 0xC00, O_RDWR as u64, 0, 0, 0, 0), &mut st)) as i32;
    assert_eq!(proc.fds.lock().get_fd_path(fd).unwrap(), "/tmp/p62_trunc.bin");
    proc.fds.lock().ftruncate(fd, 32).unwrap();
    assert_eq!(vfs.read_file_bytes("/tmp/p62_trunc.bin").unwrap().len(), 32);
}
