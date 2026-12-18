//! Stage M181 (`v35.1.0`, Phase XXXVII) — Extended Integration Tests for Darwin 24.2 Mach
//! `MachVoucherRecipeSubsystem` Attribute Extraction, Reference-Counted Release, 64-Voucher
//! Capacity Ceiling, `on_process_exit` Teardown, and `/dev/machvoucher` User-VA `ioctl`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_voucher_recipe::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

#[allow(clippy::too_many_arguments)]
fn compose_recipe(
    sub: &MachVoucherRecipeSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    key_mask: u32,
    importance_boost: u32,
    e_pid: u32,
    pth_qos: u32,
    voucher_id_in: u32,
    atm_aid: u64,
    user_data_tag: u64,
) -> Result<MachVoucherRecipeCreateWire, Errno> {
    let mut buf = MachVoucherRecipeCreateWire::new_compose(
        key_mask,
        importance_boost,
        e_pid,
        pth_qos,
        voucher_id_in,
        atm_aid,
        user_data_tag,
    )
    .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MVCH_IOC_CREATE_RECIPE, &mut buf)?;
    assert_eq!(n, MACH_VOUCHER_CREATE_WIRE_LEN);
    Ok(MachVoucherRecipeCreateWire::decode(&buf).unwrap())
}

fn release_voucher(
    sub: &MachVoucherRecipeSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    voucher_id_in: u32,
) -> Result<MachVoucherRecipeCreateWire, Errno> {
    let mut buf = MachVoucherRecipeCreateWire::new_release(voucher_id_in).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MVCH_IOC_CREATE_RECIPE, &mut buf)?;
    assert_eq!(n, MACH_VOUCHER_CREATE_WIRE_LEN);
    Ok(MachVoucherRecipeCreateWire::decode(&buf).unwrap())
}

fn extract_attr(
    sub: &MachVoucherRecipeSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    voucher_id: u32,
    attr_key: u32,
) -> Result<MachVoucherExtractAttrWire, Errno> {
    let mut buf = MachVoucherExtractAttrWire::new_extract(voucher_id, attr_key).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MVCH_IOC_EXTRACT_ATTR, &mut buf)?;
    assert_eq!(n, MACH_VOUCHER_EXTRACT_WIRE_LEN);
    Ok(MachVoucherExtractAttrWire::decode(&buf).unwrap())
}

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m181_06_extract_attr_per_key_filtering_effective_qos_clamping_and_redeem_all() {
    let sub = MachVoucherRecipeSubsystem::new();
    let pid = 18140u32;

    // Compose with `IMPORTANCE (boost=25) | PTHPRIORITY (qos=50)` -> clamped `min(75, 63) = 63`.
    let v_clamped = compose_recipe(
        &sub,
        pid,
        NON_ROOT_EUID,
        MVCH_KEY_BIT_IMPORTANCE | MVCH_KEY_BIT_PTHPRIORITY,
        25,
        0,
        50,
        0,
        0,
        0,
    )
    .unwrap();

    let e_imp = extract_attr(&sub, pid, NON_ROOT_EUID, v_clamped.out_voucher_id, MVCH_ATTR_IMPORTANCE).unwrap();
    let e_pth = extract_attr(&sub, pid, NON_ROOT_EUID, v_clamped.out_voucher_id, MVCH_ATTR_PTHPRIORITY).unwrap();
    let e_all = extract_attr(&sub, pid, NON_ROOT_EUID, v_clamped.out_voucher_id, MVCH_ATTR_REDEEM_ALL).unwrap();
    assert_eq!(
        (e_imp.out_effective_qos, e_pth.out_effective_qos, e_all.out_effective_qos),
        (63, 63, 63)
    );

    // Unset keys (`ATM = 2`, `BANK = 3`, `USER_DATA = 5`) must fail with `Enoent` and NOT increment `attr_extractions`.
    for missing_key in [MVCH_ATTR_ATM, MVCH_ATTR_BANK, MVCH_ATTR_USER_DATA] {
        assert_eq!(
            extract_attr(&sub, pid, NON_ROOT_EUID, v_clamped.out_voucher_id, missing_key),
            Err(Errno::Enoent)
        );
    }
    assert_eq!(sub.attr_extractions_count(), 3);

    // Unclamped QoS sum (`31 + 10 = 41`).
    let v_unclamped = compose_recipe(
        &sub,
        pid,
        NON_ROOT_EUID,
        MVCH_KEY_BIT_IMPORTANCE | MVCH_KEY_BIT_PTHPRIORITY | MVCH_KEY_BIT_USER_DATA,
        10,
        0,
        31,
        0,
        0,
        0x4242,
    )
    .unwrap();
    let e_ud = extract_attr(&sub, pid, NON_ROOT_EUID, v_unclamped.out_voucher_id, MVCH_ATTR_USER_DATA).unwrap();
    assert_eq!((e_ud.out_effective_qos, e_ud.out_user_data_tag), (41, 0x4242));
    assert_eq!(sub.attr_extractions_count(), 4);
}

#[test]
fn test_m181_07_release_refcount_lifecycle_non_holder_eperm_and_root_override() {
    let sub = MachVoucherRecipeSubsystem::new();
    let (owner_pid, rogue_pid, root_pid) = (18150u32, 18151u32, 1u32);

    let c1 = compose_recipe(&sub, owner_pid, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0xABC, 0).unwrap();
    let c2 = compose_recipe(&sub, owner_pid, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0xABC, 0).unwrap();
    assert_eq!((c2.out_voucher_id, c2.out_dedup_hit), (c1.out_voucher_id, 1));

    // Unprivileged non-holder PID attempting `MVCH_OP_RELEASE` gets `Eperm` (`perm_denials++`).
    assert_eq!(
        release_voucher(&sub, rogue_pid, NON_ROOT_EUID, c1.out_voucher_id),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 1);

    // Owner releases 1 of 2 references -> voucher stays active with `out_ref_count == 1`.
    release_voucher(&sub, owner_pid, NON_ROOT_EUID, c1.out_voucher_id).unwrap();
    assert_eq!(sub.active_vouchers_count(), 1);
    let ext = extract_attr(&sub, owner_pid, NON_ROOT_EUID, c1.out_voucher_id, MVCH_ATTR_ATM).unwrap();
    assert_eq!(ext.out_ref_count, 1);

    // Owner releases final reference -> voucher removed from cache!
    release_voucher(&sub, owner_pid, NON_ROOT_EUID, c1.out_voucher_id).unwrap();
    assert_eq!(sub.active_vouchers_count(), 0);
    assert_eq!(
        release_voucher(&sub, owner_pid, NON_ROOT_EUID, c1.out_voucher_id),
        Err(Errno::Enoent)
    );
    assert_eq!(
        extract_attr(&sub, owner_pid, NON_ROOT_EUID, c1.out_voucher_id, MVCH_ATTR_ATM),
        Err(Errno::Enoent)
    );

    // Root (`euid == 0`) can release an active voucher held by another PID.
    let c3 = compose_recipe(&sub, owner_pid, NON_ROOT_EUID, MVCH_KEY_BIT_USER_DATA, 0, 0, 0, 0, 0, 77).unwrap();
    assert_eq!(c3.out_dedup_hit, 0);
    release_voucher(&sub, root_pid, ROOT_EUID, c3.out_voucher_id).unwrap();
    assert_eq!(sub.active_vouchers_count(), 0);
}

#[test]
fn test_m181_08_64_voucher_capacity_enomem_ceiling_with_dedup_hit_at_full_table() {
    let sub = MachVoucherRecipeSubsystem::new();
    let pid = 18160u32;

    let mut ids = Vec::new();
    for idx in 0..(MVCH_MAX_VOUCHERS as u64) {
        let res = compose_recipe(
            &sub,
            pid,
            NON_ROOT_EUID,
            MVCH_KEY_BIT_USER_DATA,
            0,
            0,
            0,
            0,
            0,
            1000 + idx,
        )
        .unwrap();
        assert_eq!(res.out_dedup_hit, 0);
        ids.push(res.out_voucher_id);
    }
    assert_eq!(sub.active_vouchers_count(), MVCH_MAX_VOUCHERS);

    // 65th distinct recipe hits `MVCH_MAX_VOUCHERS (64)` ceiling -> `Enomem`!
    assert_eq!(
        compose_recipe(&sub, pid, NON_ROOT_EUID, MVCH_KEY_BIT_USER_DATA, 0, 0, 0, 0, 0, 9999),
        Err(Errno::Enomem)
    );

    // Content-addressed dedup hit on an existing active voucher still succeeds when table is full!
    let hit = compose_recipe(&sub, pid, NON_ROOT_EUID, MVCH_KEY_BIT_USER_DATA, 0, 0, 0, 0, 0, 1000).unwrap();
    assert_eq!((hit.out_voucher_id, hit.out_dedup_hit), (ids[0], 1));

    // Releasing an unshared slot (`ids[1]`, `ref_count == 1`) frees capacity for a new recipe.
    release_voucher(&sub, pid, NON_ROOT_EUID, ids[1]).unwrap();
    assert_eq!(sub.active_vouchers_count(), MVCH_MAX_VOUCHERS - 1);
    let fresh = compose_recipe(&sub, pid, NON_ROOT_EUID, MVCH_KEY_BIT_USER_DATA, 0, 0, 0, 0, 0, 9999).unwrap();
    assert_eq!(fresh.out_dedup_hit, 0);
    assert_eq!(sub.active_vouchers_count(), MVCH_MAX_VOUCHERS);
}

#[test]
fn test_m181_09_error_matrix_and_on_process_exit_multi_ref_teardown() {
    let sub = MachVoucherRecipeSubsystem::new();
    let (pid_exit, pid_keep) = (18170u32, 18171u32);

    // `COMPOSE` `Einval` validation matrix (`caller_pid == 0`, `key_mask == 0`, invalid mask bits, `pth_qos > 63`).
    assert_eq!(compose_recipe(&sub, 0, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 1, 0), Err(Errno::Einval));
    assert_eq!(compose_recipe(&sub, pid_exit, NON_ROOT_EUID, 0, 0, 0, 0, 0, 1, 0), Err(Errno::Einval));
    assert_eq!(compose_recipe(&sub, pid_exit, NON_ROOT_EUID, 0x20, 0, 0, 0, 0, 1, 0), Err(Errno::Einval));
    assert_eq!(compose_recipe(&sub, pid_exit, NON_ROOT_EUID, MVCH_KEY_BIT_PTHPRIORITY, 0, 0, 64, 0, 0, 0), Err(Errno::Einval));

    // Invalid `op`, `attr_key > 5`, missing `voucher_id`, short buffers, and unknown `ioctl` (`Enotty`).
    let mut bad_op = MachVoucherRecipeCreateWire::zeroed();
    bad_op.op = 99;
    let mut bad_op_buf = bad_op.encode();
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, MVCH_IOC_CREATE_RECIPE, &mut bad_op_buf), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, 0xDEAD_BEEF, &mut bad_op_buf), Err(Errno::Enotty));

    let mut short_create = [0u8; 47];
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, MVCH_IOC_CREATE_RECIPE, &mut short_create), Err(Errno::Einval));
    let mut short_extract = [0u8; 39];
    assert_eq!(sub.ioctl(pid_exit, NON_ROOT_EUID, MVCH_IOC_EXTRACT_ATTR, &mut short_extract), Err(Errno::Einval));
    assert_eq!(extract_attr(&sub, pid_exit, NON_ROOT_EUID, 1, 6), Err(Errno::Einval));
    assert_eq!(extract_attr(&sub, pid_exit, NON_ROOT_EUID, 0, MVCH_ATTR_REDEEM_ALL), Err(Errno::Enoent));

    // `pid_exit` composes a deduplicated voucher (`ref_count = 3`) plus a second voucher; `pid_keep` composes one.
    let ve1 = compose_recipe(&sub, pid_exit, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0x111, 0).unwrap();
    compose_recipe(&sub, pid_exit, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0x111, 0).unwrap();
    compose_recipe(&sub, pid_exit, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0x111, 0).unwrap();
    let ve2 = compose_recipe(&sub, pid_exit, NON_ROOT_EUID, MVCH_KEY_BIT_USER_DATA, 0, 0, 0, 0, 0, 0x222).unwrap();
    let vk = compose_recipe(&sub, pid_keep, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0x333, 0).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_vouchers_count(), 3);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.active_vouchers_count(), 1);
    assert_eq!(sub.voucher_metadata(ve1.out_voucher_id), None);
    assert_eq!(sub.voucher_metadata(ve2.out_voucher_id), None);
    assert_eq!(sub.voucher_metadata(vk.out_voucher_id), Some((MVCH_KEY_BIT_ATM, 1)));

    // Re-composing `pid_exit`'s recipe after exit must NOT hit stale dedup entry (`out_dedup_hit == 0`).
    let ve1_new = compose_recipe(&sub, pid_exit, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 0, 0x111, 0).unwrap();
    assert_eq!(ve1_new.out_dedup_hit, 0);
}

#[test]
fn test_m181_10_global_singleton_sysctl_262_summary_dev_machvoucher_read_poll_and_user_va_ioctl() {
    GLOBAL_MACH_VOUCHER_RECIPE.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.format_sysctl_summary(),
        "active_vouchers=0 recipes_composed=0 dedup_hits=0 attr_extractions=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let proc_user = BsdProcess::spawn_new(18180, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let proc_peer = BsdProcess::spawn_new(18181, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let user_va = map_user_rw(&proc_user, 0x5600_0000, 4096);
    let peer_va = map_user_rw(&proc_peer, 0x5600_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.ioctl_dev_machvoucher(MVCH_IOC_CREATE_RECIPE, 0, &proc_user),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.ioctl_dev_machvoucher(0xCAFE_BABE, user_va, &proc_user),
        Err(Errno::Enotty)
    );

    // Cross-PID BANK spoof via `ioctl_dev_machvoucher` -> `Eperm` (`perm_denials = 1`).
    let spoof = MachVoucherRecipeCreateWire::new_compose(MVCH_KEY_BIT_BANK, 0, 18181, 0, 0, 0, 0);
    write_user_slice(&proc_user, user_va, &spoof.encode());
    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.ioctl_dev_machvoucher(MVCH_IOC_CREATE_RECIPE, user_va, &proc_user),
        Err(Errno::Eperm)
    );

    // Valid compose + dedup hit via `ioctl_dev_machvoucher`.
    let cw = MachVoucherRecipeCreateWire::new_compose(
        MVCH_KEY_BIT_IMPORTANCE | MVCH_KEY_BIT_ATM | MVCH_KEY_BIT_PTHPRIORITY,
        12,
        0,
        35,
        0,
        0xFACE_CAFE,
        0,
    );
    write_user_slice(&proc_user, user_va, &cw.encode());
    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.ioctl_dev_machvoucher(MVCH_IOC_CREATE_RECIPE, user_va, &proc_user),
        Ok(0)
    );
    let out1 = MachVoucherRecipeCreateWire::decode(&read_user_vec(&proc_user, user_va, 48)).unwrap();
    assert_eq!(out1.out_dedup_hit, 0);

    write_user_slice(&proc_user, user_va, &cw.encode());
    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.ioctl_dev_machvoucher(MVCH_IOC_CREATE_RECIPE, user_va, &proc_user),
        Ok(0)
    );
    let out2 = MachVoucherRecipeCreateWire::decode(&read_user_vec(&proc_user, user_va, 48)).unwrap();
    assert_eq!((out2.out_voucher_id, out2.out_dedup_hit), (out1.out_voucher_id, 1));

    // Peer extracts `ATM` via `ioctl_dev_machvoucher`.
    let ew = MachVoucherExtractAttrWire::new_extract(out1.out_voucher_id, MVCH_ATTR_ATM);
    write_user_slice(&proc_peer, peer_va, &ew.encode());
    assert_eq!(
        GLOBAL_MACH_VOUCHER_RECIPE.ioctl_dev_machvoucher(MVCH_IOC_EXTRACT_ATTR, peer_va, &proc_peer),
        Ok(0)
    );
    let ext = MachVoucherExtractAttrWire::decode(&read_user_vec(&proc_peer, peer_va, 40)).unwrap();
    assert_eq!(
        (ext.out_origin_pid, ext.out_effective_pid, ext.out_effective_qos, ext.out_ref_count, ext.out_atm_aid),
        (18180, 18180, 47, 2, 0xFACE_CAFE)
    );

    let expected =
        "active_vouchers=1 recipes_composed=2 dedup_hits=1 attr_extractions=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_VOUCHER_RECIPE.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_VOUCHER_RECIPE.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_VOUCHER_RECIPE.telemetry_summary(), expected);

    let status = GLOBAL_MACH_VOUCHER_RECIPE.format_status();
    assert!(status.contains(expected));
    assert_eq!(GLOBAL_MACH_VOUCHER_RECIPE.poll_readiness(), (status.len(), true));
    let mut rbuf = [0u8; 256];
    let rn = GLOBAL_MACH_VOUCHER_RECIPE.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], status.as_bytes());
    assert_eq!(GLOBAL_MACH_VOUCHER_RECIPE.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_VOUCHER_RECIPE.reset_for_test();
}
