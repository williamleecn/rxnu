#![forbid(unsafe_code)]

//! Wave 16 Track 3 — Darwin 25 `bsd/sys/spawn.h` Parity Integration Tests
//! (`xnu-12377.121.6`: `POSIX_SPAWN_SETSCHEDPARAM`/`SETSCHEDULER`,
//! `POSIX_SPAWN_PCONTROL_NONE/THROTTLE/SUSPEND/KILL`, `POSIX_SPAWN_PANIC_ON_*`,
//! and 16-shard zero-lock per-PID spawn policy table).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_clang_git::{
    apply_darwin24_posix_spawn_to_child, ParsedPosixSpawnArgsDesc, ParsedSpawnAttr,
};
use rxnu_bsd::macos_cli_clang_git_consts as c;
use rxnu_bsd::posix_spawn_abi::{
    active_spawn_policy_count, apply_posix_spawn_desc_ext_to_child, clear_spawn_policy_for_pid,
    decode_posix_spawn_args_desc, decode_posix_spawn_args_desc_ext, lookup_spawn_panic_flags,
    lookup_spawn_pcontrol, lookup_spawn_sched, record_spawn_policy_for_pid,
    validate_spawn_pcontrol, SpawnPolicyRecord, POSIX_SPAWN_CLOEXEC_DEFAULT,
    POSIX_SPAWN_DISABLE_ASLR, POSIX_SPAWN_HIGH_BITS_ASLR, POSIX_SPAWN_NANO_ALLOCATOR,
    POSIX_SPAWN_PANIC_ALL_MASK, POSIX_SPAWN_PANIC_ON_CRASH, POSIX_SPAWN_PANIC_ON_EXIT,
    POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT, POSIX_SPAWN_PANIC_ON_SPAWN_FAIL,
    POSIX_SPAWN_PCONTROL_KILL, POSIX_SPAWN_PCONTROL_NONE, POSIX_SPAWN_PCONTROL_SUSPEND,
    POSIX_SPAWN_PCONTROL_THROTTLE, POSIX_SPAWN_RESETIDS, POSIX_SPAWN_SETEXEC,
    POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSCHEDPARAM, POSIX_SPAWN_SETSCHEDULER, POSIX_SPAWN_SETSID,
    POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK, POSIX_SPAWN_START_SUSPENDED,
    PSA_OFFSET_APPTYPE, PSA_OFFSET_CRASH_BEHAVIOR, PSA_OFFSET_PCONTROL, PSA_OFFSET_PRIORITY,
    _POSIX_SPAWN_ALLOW_DATA_EXEC, _POSIX_SPAWN_DISABLE_ASLR, _POSIX_SPAWN_FORCE_4K_PAGES,
    _POSIX_SPAWN_HIGH_BITS_ASLR, _POSIX_SPAWN_NANO_ALLOCATOR, _POSIX_SPAWN_RESLIDE,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

fn write_spawn_desc_with_attr(vm: &mut rxnu_mach::vm::TaskVmSpace, attr_bytes: &[u8]) -> u64 {
    let base_va = vm
        .map_mach_vm_anonymous_lazy(0, true, false, 16384, 0xFFF, VmProt::RW)
        .unwrap();
    let desc_va = base_va;
    let attr_va = base_va + 0x1000;

    let mut hdr = [0u8; 48];
    hdr[0..8].copy_from_slice(&(attr_bytes.len() as u64).to_le_bytes());
    hdr[8..16].copy_from_slice(&attr_va.to_le_bytes());
    vm.write_user_bytes(desc_va, &hdr).unwrap();
    vm.write_user_bytes(attr_va, attr_bytes).unwrap();
    desc_va
}

#[test]
fn wave16_spawn_h_darwin25_constants_match_xnu() {
    assert_eq!(POSIX_SPAWN_RESETIDS, 0x0001);
    assert_eq!(POSIX_SPAWN_SETPGROUP, 0x0002);
    assert_eq!(POSIX_SPAWN_SETSIGDEF, 0x0004);
    assert_eq!(POSIX_SPAWN_SETSIGMASK, 0x0008);
    assert_eq!(POSIX_SPAWN_SETSCHEDPARAM, 0x0010);
    assert_eq!(POSIX_SPAWN_SETSCHEDULER, 0x0020);
    assert_eq!(POSIX_SPAWN_SETEXEC, 0x0040);
    assert_eq!(POSIX_SPAWN_START_SUSPENDED, 0x0080);
    assert_eq!(_POSIX_SPAWN_DISABLE_ASLR, 0x0100);
    assert_eq!(POSIX_SPAWN_DISABLE_ASLR, 0x0100);
    assert_eq!(_POSIX_SPAWN_NANO_ALLOCATOR, 0x0200);
    assert_eq!(POSIX_SPAWN_NANO_ALLOCATOR, 0x0200);
    assert_eq!(POSIX_SPAWN_SETSID, 0x0400);
    assert_eq!(_POSIX_SPAWN_RESLIDE, 0x0800);
    assert_eq!(_POSIX_SPAWN_FORCE_4K_PAGES, 0x1000);
    assert_eq!(_POSIX_SPAWN_ALLOW_DATA_EXEC, 0x2000);
    assert_eq!(POSIX_SPAWN_CLOEXEC_DEFAULT, 0x4000);
    assert_eq!(_POSIX_SPAWN_HIGH_BITS_ASLR, 0x8000);
    assert_eq!(POSIX_SPAWN_HIGH_BITS_ASLR, 0x8000);

    assert_eq!(POSIX_SPAWN_PCONTROL_NONE, 0x0000);
    assert_eq!(POSIX_SPAWN_PCONTROL_THROTTLE, 0x0001);
    assert_eq!(POSIX_SPAWN_PCONTROL_SUSPEND, 0x0002);
    assert_eq!(POSIX_SPAWN_PCONTROL_KILL, 0x0003);

    assert_eq!(POSIX_SPAWN_PANIC_ON_CRASH, 0x1);
    assert_eq!(POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT, 0x2);
    assert_eq!(POSIX_SPAWN_PANIC_ON_EXIT, 0x4);
    assert_eq!(POSIX_SPAWN_PANIC_ON_SPAWN_FAIL, 0x8);
    assert_eq!(POSIX_SPAWN_PANIC_ALL_MASK, 0xF);

    // Mirrored constants in macos_cli_clang_git_consts must stay identical.
    assert_eq!(c::POSIX_SPAWN_SETSCHEDPARAM, POSIX_SPAWN_SETSCHEDPARAM);
    assert_eq!(c::POSIX_SPAWN_SETSCHEDULER, POSIX_SPAWN_SETSCHEDULER);
    assert_eq!(c::POSIX_SPAWN_RESLIDE, _POSIX_SPAWN_RESLIDE);
    assert_eq!(c::POSIX_SPAWN_FORCE_4K_PAGES, _POSIX_SPAWN_FORCE_4K_PAGES);
    assert_eq!(c::POSIX_SPAWN_ALLOW_DATA_EXEC, _POSIX_SPAWN_ALLOW_DATA_EXEC);
    assert_eq!(c::POSIX_SPAWN_HIGH_BITS_ASLR, POSIX_SPAWN_HIGH_BITS_ASLR);
    assert_eq!(c::POSIX_SPAWN_PCONTROL_NONE, POSIX_SPAWN_PCONTROL_NONE);
    assert_eq!(c::POSIX_SPAWN_PCONTROL_THROTTLE, POSIX_SPAWN_PCONTROL_THROTTLE);
    assert_eq!(c::POSIX_SPAWN_PCONTROL_SUSPEND, POSIX_SPAWN_PCONTROL_SUSPEND);
    assert_eq!(c::POSIX_SPAWN_PCONTROL_KILL, POSIX_SPAWN_PCONTROL_KILL);
    assert_eq!(c::POSIX_SPAWN_PANIC_ON_CRASH, POSIX_SPAWN_PANIC_ON_CRASH);
    assert_eq!(
        c::POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT,
        POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT
    );
    assert_eq!(c::POSIX_SPAWN_PANIC_ON_EXIT, POSIX_SPAWN_PANIC_ON_EXIT);
    assert_eq!(
        c::POSIX_SPAWN_PANIC_ON_SPAWN_FAIL,
        POSIX_SPAWN_PANIC_ON_SPAWN_FAIL
    );
    assert_eq!(c::PSA_OFF_PCONTROL, PSA_OFFSET_PCONTROL);
    assert_eq!(c::PSA_OFF_PRIORITY, PSA_OFFSET_PRIORITY);
    assert_eq!(c::PSA_OFF_CRASH_BEHAVIOR, PSA_OFFSET_CRASH_BEHAVIOR);
}

#[test]
fn wave16_pcontrol_application_and_einval_validation() {
    let vfs = RamFs::new(false);
    let parent = BsdProcess::spawn_new(9100, 0, Arc::clone(&vfs), false);

    for (pid, pctl) in [
        (9101u32, POSIX_SPAWN_PCONTROL_NONE),
        (9102, POSIX_SPAWN_PCONTROL_THROTTLE),
        (9103, POSIX_SPAWN_PCONTROL_SUSPEND),
        (9104, POSIX_SPAWN_PCONTROL_KILL),
    ] {
        let child = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
        let desc = ParsedPosixSpawnArgsDesc {
            attr: ParsedSpawnAttr {
                pcontrol: pctl,
                ..Default::default()
            },
            ..Default::default()
        };
        apply_darwin24_posix_spawn_to_child(&parent, &child, &desc, 0o022).unwrap();
        assert_eq!(lookup_spawn_pcontrol(pid), pctl);
        clear_spawn_policy_for_pid(pid);
    }

    // Invalid out-of-range pcontrol must return EINVAL.
    assert_eq!(validate_spawn_pcontrol(-1), Err(Errno::Einval));
    assert_eq!(validate_spawn_pcontrol(4), Err(Errno::Einval));
    assert_eq!(validate_spawn_pcontrol(i32::MAX), Err(Errno::Einval));

    let bad_child = BsdProcess::spawn_new(9105, 0, Arc::clone(&vfs), false);
    let bad_desc = ParsedPosixSpawnArgsDesc {
        attr: ParsedSpawnAttr {
            pcontrol: 99,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        apply_darwin24_posix_spawn_to_child(&parent, &bad_child, &bad_desc, 0o022),
        Err(Errno::Einval)
    );
    clear_spawn_policy_for_pid(9105);

    // Legacy decode_posix_spawn_args_desc must also reject invalid pcontrol with EINVAL.
    let mut attr = [0u8; 160];
    attr[PSA_OFFSET_PCONTROL..PSA_OFFSET_PCONTROL + 4].copy_from_slice(&4i32.to_le_bytes());
    let mut vm = parent.task.vm.lock();
    let desc_va = write_spawn_desc_with_attr(&mut vm, &attr);
    assert_eq!(
        decode_posix_spawn_args_desc(&mut vm, desc_va).err(),
        Some(Errno::Einval)
    );
}

#[test]
fn wave16_setschedparam_and_setscheduler_propagation() {
    let vfs = RamFs::new(false);
    let parent = BsdProcess::spawn_new(9200, 0, Arc::clone(&vfs), false);
    let child = BsdProcess::spawn_new(9201, 0, Arc::clone(&vfs), false);

    let mut attr = [0u8; 160];
    let flags = POSIX_SPAWN_SETSCHEDULER | POSIX_SPAWN_SETSCHEDPARAM;
    attr[0..2].copy_from_slice(&flags.to_le_bytes());
    attr[PSA_OFFSET_APPTYPE..PSA_OFFSET_APPTYPE + 4].copy_from_slice(&2i32.to_le_bytes()); // e.g., SCHED_RR
    attr[PSA_OFFSET_PRIORITY..PSA_OFFSET_PRIORITY + 4].copy_from_slice(&47i32.to_le_bytes());

    let ext = {
        let mut vm = parent.task.vm.lock();
        let desc_va = write_spawn_desc_with_attr(&mut vm, &attr);
        decode_posix_spawn_args_desc_ext(&mut vm, desc_va).unwrap()
    };
    assert_eq!(ext.sched_policy, Some(2));
    assert_eq!(ext.sched_priority, Some(47));

    apply_posix_spawn_desc_ext_to_child(&parent, &child, &ext).unwrap();
    assert_eq!(lookup_spawn_sched(9201), Some((2, 47)));
    clear_spawn_policy_for_pid(9201);
    assert_eq!(lookup_spawn_sched(9201), None);
}

#[test]
fn wave16_panic_on_flags_decoding_and_tracking() {
    let vfs = RamFs::new(false);
    let parent = BsdProcess::spawn_new(9300, 0, Arc::clone(&vfs), false);
    let child = BsdProcess::spawn_new(9301, 0, Arc::clone(&vfs), false);

    let panic_mask = POSIX_SPAWN_PANIC_ON_CRASH
        | POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT
        | POSIX_SPAWN_PANIC_ON_EXIT
        | POSIX_SPAWN_PANIC_ON_SPAWN_FAIL;

    let mut attr = [0u8; 160];
    attr[PSA_OFFSET_PCONTROL..PSA_OFFSET_PCONTROL + 4]
        .copy_from_slice(&POSIX_SPAWN_PCONTROL_KILL.to_le_bytes());
    attr[PSA_OFFSET_CRASH_BEHAVIOR..PSA_OFFSET_CRASH_BEHAVIOR + 4]
        .copy_from_slice(&panic_mask.to_le_bytes());

    let ext = {
        let mut vm = parent.task.vm.lock();
        let desc_va = write_spawn_desc_with_attr(&mut vm, &attr);
        decode_posix_spawn_args_desc_ext(&mut vm, desc_va).unwrap()
    };
    assert_eq!(ext.pcontrol, POSIX_SPAWN_PCONTROL_KILL);
    assert_eq!(ext.panic_flags, panic_mask);

    apply_posix_spawn_desc_ext_to_child(&parent, &child, &ext).unwrap();
    assert_eq!(lookup_spawn_pcontrol(9301), POSIX_SPAWN_PCONTROL_KILL);
    assert_eq!(lookup_spawn_panic_flags(9301), panic_mask);
    clear_spawn_policy_for_pid(9301);
    assert_eq!(lookup_spawn_panic_flags(9301), 0);
}

#[test]
fn wave16_16shard_zero_lock_fast_path_and_cleanup() {
    // Ensure clean baseline for this test.
    let base_count = active_spawn_policy_count();
    assert_eq!(lookup_spawn_pcontrol(99_999), POSIX_SPAWN_PCONTROL_NONE);
    assert_eq!(lookup_spawn_sched(99_999), None);
    assert_eq!(lookup_spawn_panic_flags(99_999), 0);

    // Populate all 16 shards (PIDs 9400..9416).
    for offset in 0..16u32 {
        let pid = 9400 + offset;
        record_spawn_policy_for_pid(
            pid,
            SpawnPolicyRecord {
                pcontrol: (offset % 3 + 1) as i32,
                panic_flags: POSIX_SPAWN_PANIC_ON_CRASH,
                sched_policy: Some(1),
                sched_priority: Some(20 + offset as i32),
            },
        )
        .unwrap();
    }
    assert_eq!(active_spawn_policy_count(), base_count + 16);

    // Default overwrite removes the entry rather than storing empty defaults.
    record_spawn_policy_for_pid(9400, SpawnPolicyRecord::default()).unwrap();
    assert_eq!(lookup_spawn_pcontrol(9400), POSIX_SPAWN_PCONTROL_NONE);
    assert_eq!(active_spawn_policy_count(), base_count + 15);

    for offset in 1..16u32 {
        let pid = 9400 + offset;
        assert_eq!(lookup_spawn_sched(pid), Some((1, 20 + offset as i32)));
        assert_eq!(lookup_spawn_panic_flags(pid), POSIX_SPAWN_PANIC_ON_CRASH);
        clear_spawn_policy_for_pid(pid);
    }
    assert_eq!(active_spawn_policy_count(), base_count);
}
