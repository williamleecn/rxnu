//! Stage M181 (`v35.1.0`, Phase XXXVII) — External Host Integration Tests for Darwin 24.2 Mach
//! `ipc_voucher_attr_control` Multi-Recipe Attribute Manager & `Trap #70/#72` Content-Addressed
//! Deduplication Cache (`/dev/machvoucher`, `MachVoucherRecipeCreateWire` `48B` &
//! `MachVoucherExtractAttrWire` `40B` Codecs, Multi-Key Normalization & Inheritance, Cross-PID
//! `BANK` `euid == 0` Privilege Guard, 64-Voucher Capacity `Enomem` & Dedup Hit at Full Table,
//! Reference-Counted Release, `on_process_exit` Teardown, and `sysctl [1, 262]`
//! `kern.mach_voucher_recipe_summary`).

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
fn test_m181_01_voucher_recipe_constants_key_bits_attr_keys_and_ioctl_codes() {
    assert_eq!(DEV_MACHVOUCHER_PATH, "/dev/machvoucher");
    assert_eq!(KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID, 262);
    assert_eq!(CTL_KERN_MACH_VOUCHER_RECIPE_SUMMARY, 262);
    assert_eq!(
        KERN_MACH_VOUCHER_RECIPE_SUMMARY_NAME,
        "kern.mach_voucher_recipe_summary"
    );
    assert_eq!(
        (
            MVCH_KEY_BIT_IMPORTANCE,
            MVCH_KEY_BIT_ATM,
            MVCH_KEY_BIT_BANK,
            MVCH_KEY_BIT_PTHPRIORITY,
            MVCH_KEY_BIT_USER_DATA,
            MVCH_KEY_MASK_ALL,
        ),
        (1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 0x1F)
    );
    assert_eq!(
        (
            MVCH_ATTR_REDEEM_ALL,
            MVCH_ATTR_IMPORTANCE,
            MVCH_ATTR_ATM,
            MVCH_ATTR_BANK,
            MVCH_ATTR_PTHPRIORITY,
            MVCH_ATTR_USER_DATA,
        ),
        (0, 1, 2, 3, 4, 5)
    );
    assert_eq!(
        (MVCH_MAX_VOUCHERS, MVCH_QOS_MAX, MVCH_OP_COMPOSE, MVCH_OP_RELEASE),
        (64, 63, 1, 2)
    );
    assert_eq!(
        (MACH_VOUCHER_CREATE_WIRE_LEN, MachVoucherRecipeCreateWire::SIZE),
        (48, 48)
    );
    assert_eq!(
        (MACH_VOUCHER_EXTRACT_WIRE_LEN, MachVoucherExtractAttrWire::SIZE),
        (40, 40)
    );
    assert_eq!(
        (MVCH_IOC_CREATE_RECIPE, MVCH_IOC_EXTRACT_ATTR),
        (0xC030_5601, 0xC028_5602)
    );
    assert!(!is_valid_voucher_key_mask(0));
    assert!(is_valid_voucher_key_mask(MVCH_KEY_BIT_IMPORTANCE));
    assert!(is_valid_voucher_key_mask(MVCH_KEY_MASK_ALL));
    assert!(!is_valid_voucher_key_mask(0x20));
    assert!(is_valid_voucher_qos(0) && is_valid_voucher_qos(63) && !is_valid_voucher_qos(64));
    assert!(is_valid_extract_attr_key(0) && is_valid_extract_attr_key(5) && !is_valid_extract_attr_key(6));
}

#[test]
fn test_m181_02_create_48b_and_extract_40b_wire_codecs_exact_byte_offsets() {
    assert_eq!(core::mem::size_of::<MachVoucherRecipeCreateWire>(), 48);
    assert_eq!(core::mem::size_of::<MachVoucherExtractAttrWire>(), 40);

    let mut cw = MachVoucherRecipeCreateWire::new_compose(
        MVCH_KEY_MASK_ALL,
        7,
        18105,
        46,
        3,
        0x0102_0304_0506_0708,
        0xCAFE_BABE_DEAD_BEEF,
    );
    cw.out_voucher_id = 19;
    cw.out_dedup_hit = 1;
    let craw = cw.encode();
    assert_eq!(craw.len(), 48);
    assert_eq!(&craw[0..4], &MVCH_OP_COMPOSE.to_le_bytes());
    assert_eq!(&craw[4..8], &MVCH_KEY_MASK_ALL.to_le_bytes());
    assert_eq!(&craw[8..12], &7u32.to_le_bytes());
    assert_eq!(&craw[12..16], &18105u32.to_le_bytes());
    assert_eq!(&craw[16..20], &46u32.to_le_bytes());
    assert_eq!(&craw[20..24], &3u32.to_le_bytes());
    assert_eq!(&craw[24..32], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&craw[32..40], &0xCAFE_BABE_DEAD_BEEFu64.to_le_bytes());
    assert_eq!(&craw[40..44], &19u32.to_le_bytes());
    assert_eq!(&craw[44..48], &1u32.to_le_bytes());
    assert_eq!(MachVoucherRecipeCreateWire::decode(&craw), Some(cw));
    assert_eq!(
        (
            MachVoucherRecipeCreateWire::decode(&craw[..47]),
            MachVoucherRecipeCreateWire::decode(&[]),
        ),
        (None, None)
    );

    let mut ew = MachVoucherExtractAttrWire::new_extract(19, MVCH_ATTR_ATM);
    ew.out_origin_pid = 18100;
    ew.out_effective_pid = 18105;
    ew.out_effective_qos = 53;
    ew.out_ref_count = 4;
    ew.out_atm_aid = 0x1122_3344_5566_7788;
    ew.out_user_data_tag = 0x99AA_BBCC_DDEE_FF00;
    let eraw = ew.encode();
    assert_eq!(eraw.len(), 40);
    assert_eq!(&eraw[0..4], &19u32.to_le_bytes());
    assert_eq!(&eraw[4..8], &MVCH_ATTR_ATM.to_le_bytes());
    assert_eq!(&eraw[8..12], &18100u32.to_le_bytes());
    assert_eq!(&eraw[12..16], &18105u32.to_le_bytes());
    assert_eq!(&eraw[16..20], &53u32.to_le_bytes());
    assert_eq!(&eraw[20..24], &4u32.to_le_bytes());
    assert_eq!(&eraw[24..32], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&eraw[32..40], &0x99AA_BBCC_DDEE_FF00u64.to_le_bytes());
    assert_eq!(MachVoucherExtractAttrWire::decode(&eraw), Some(ew));
    assert_eq!(
        (
            MachVoucherExtractAttrWire::decode(&eraw[..39]),
            MachVoucherExtractAttrWire::decode(&[]),
        ),
        (None, None)
    );
}

#[test]
fn test_m181_03_compose_normalization_content_addressed_dedup_and_refcount() {
    let sub = MachVoucherRecipeSubsystem::new();
    let (pid_a, pid_b) = (18110u32, 18111u32);
    let mask = MVCH_KEY_BIT_ATM | MVCH_KEY_BIT_USER_DATA;

    // Unset bits (`IMPORTANCE`, `BANK`, `PTHPRIORITY`) carry non-zero noise that must be zeroed.
    let v1 = compose_recipe(
        &sub,
        pid_a,
        NON_ROOT_EUID,
        mask,
        99,
        7777,
        45,
        0,
        0xA11C_E001,
        0xD00D_F00D,
    )
    .unwrap();
    assert!(v1.out_voucher_id >= 1);
    assert_eq!(v1.out_dedup_hit, 0);
    assert_eq!(
        (sub.active_vouchers_count(), sub.recipes_composed_count(), sub.dedup_hits_count()),
        (1, 1, 0)
    );

    // Different noise in unset fields yields the exact same canonical tuple -> dedup hit!
    let v1_dup = compose_recipe(
        &sub,
        pid_a,
        NON_ROOT_EUID,
        mask,
        0,
        0,
        12,
        0,
        0xA11C_E001,
        0xD00D_F00D,
    )
    .unwrap();
    assert_eq!((v1_dup.out_voucher_id, v1_dup.out_dedup_hit), (v1.out_voucher_id, 1));
    assert_eq!(sub.voucher_metadata(v1.out_voucher_id), Some((mask, 2)));
    assert_eq!(
        (sub.active_vouchers_count(), sub.recipes_composed_count(), sub.dedup_hits_count()),
        (1, 2, 1)
    );

    let ext = extract_attr(&sub, pid_a, NON_ROOT_EUID, v1.out_voucher_id, MVCH_ATTR_REDEEM_ALL).unwrap();
    assert_eq!(
        (ext.out_origin_pid, ext.out_effective_pid, ext.out_effective_qos, ext.out_ref_count),
        (pid_a, pid_a, 0, 2)
    );
    assert_eq!((ext.out_atm_aid, ext.out_user_data_tag), (0xA11C_E001, 0xD00D_F00D));

    // Different `caller_pid` (`origin_pid`) produces a distinct canonical tuple -> new voucher!
    let v_other_pid = compose_recipe(
        &sub,
        pid_b,
        NON_ROOT_EUID,
        mask,
        0,
        0,
        0,
        0,
        0xA11C_E001,
        0xD00D_F00D,
    )
    .unwrap();
    assert_ne!(v_other_pid.out_voucher_id, v1.out_voucher_id);
    assert_eq!(v_other_pid.out_dedup_hit, 0);
    assert_eq!(sub.active_vouchers_count(), 2);
}

#[test]
fn test_m181_04_previous_voucher_inheritance_override_and_cross_recipe_dedup() {
    let sub = MachVoucherRecipeSubsystem::new();
    let pid = 18120u32;

    // Missing `voucher_id_in != 0` returns `Enoent`.
    assert_eq!(
        compose_recipe(&sub, pid, NON_ROOT_EUID, MVCH_KEY_BIT_ATM, 0, 0, 0, 999, 0x10, 0),
        Err(Errno::Enoent)
    );

    // Base voucher V1: `IMPORTANCE (boost=8) | ATM (aid=0x7788)`.
    let v_base = compose_recipe(
        &sub,
        pid,
        NON_ROOT_EUID,
        MVCH_KEY_BIT_IMPORTANCE | MVCH_KEY_BIT_ATM,
        8,
        0,
        0,
        0,
        0x7788,
        0,
    )
    .unwrap();

    // Direct target voucher V2: `IMPORTANCE(8) | ATM(0x7788) | PTHPRIORITY(37) | USER_DATA(0xBEEF)`.
    let full_mask = MVCH_KEY_BIT_IMPORTANCE
        | MVCH_KEY_BIT_ATM
        | MVCH_KEY_BIT_PTHPRIORITY
        | MVCH_KEY_BIT_USER_DATA;
    let v_direct = compose_recipe(
        &sub,
        pid,
        NON_ROOT_EUID,
        full_mask,
        8,
        0,
        37,
        0,
        0x7788,
        0xBEEF,
    )
    .unwrap();
    assert_eq!(v_direct.out_dedup_hit, 0);
    assert_ne!(v_direct.out_voucher_id, v_base.out_voucher_id);

    // Compose inheriting unset `IMPORTANCE | ATM` from `v_base.out_voucher_id` while setting
    // `PTHPRIORITY(37) | USER_DATA(0xBEEF)` -> canonical tuple equals `v_direct` -> dedup hit!
    let v_inherited = compose_recipe(
        &sub,
        pid,
        NON_ROOT_EUID,
        MVCH_KEY_BIT_PTHPRIORITY | MVCH_KEY_BIT_USER_DATA,
        999,
        0,
        37,
        v_base.out_voucher_id,
        0xDEAD_DEAD,
        0xBEEF,
    )
    .unwrap();
    assert_eq!(
        (v_inherited.out_voucher_id, v_inherited.out_dedup_hit),
        (v_direct.out_voucher_id, 1)
    );

    // Overriding `ATM` on top of `v_base` mints a distinct voucher while inheriting `IMPORTANCE(8)`.
    let v_override = compose_recipe(
        &sub,
        pid,
        NON_ROOT_EUID,
        MVCH_KEY_BIT_ATM,
        0,
        0,
        0,
        v_base.out_voucher_id,
        0x9999,
        0,
    )
    .unwrap();
    assert_eq!(v_override.out_dedup_hit, 0);
    assert_ne!(v_override.out_voucher_id, v_base.out_voucher_id);
    let ext_ov = extract_attr(&sub, pid, NON_ROOT_EUID, v_override.out_voucher_id, MVCH_ATTR_IMPORTANCE).unwrap();
    assert_eq!((ext_ov.out_effective_qos, ext_ov.out_atm_aid), (8, 0x9999));
}

#[test]
fn test_m181_05_bank_persona_cross_pid_eperm_guard_and_root_delegation() {
    let sub = MachVoucherRecipeSubsystem::new();
    let (client_pid, daemon_pid, target_pid) = (18130u32, 18131u32, 18132u32);

    // Unprivileged self-BANK (`e_pid == 0` and `e_pid == client_pid`) succeeds and deduplicates!
    let b_self0 = compose_recipe(&sub, client_pid, NON_ROOT_EUID, MVCH_KEY_BIT_BANK, 0, 0, 0, 0, 0, 0).unwrap();
    let b_self1 = compose_recipe(
        &sub,
        client_pid,
        NON_ROOT_EUID,
        MVCH_KEY_BIT_BANK,
        0,
        client_pid,
        0,
        0,
        0,
        0,
    )
    .unwrap();
    assert_eq!((b_self1.out_voucher_id, b_self1.out_dedup_hit), (b_self0.out_voucher_id, 1));

    // Unprivileged cross-PID BANK spoofing increments `perm_denials` and fails with `Eperm`.
    assert_eq!(
        compose_recipe(
            &sub,
            client_pid,
            NON_ROOT_EUID,
            MVCH_KEY_BIT_BANK,
            0,
            target_pid,
            0,
            0,
            0,
            0,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 1);

    // Privileged (`euid == 0`) daemon can mint cross-PID `BANK` voucher (`effective_pid = target_pid`).
    let b_root = compose_recipe(
        &sub,
        daemon_pid,
        ROOT_EUID,
        MVCH_KEY_BIT_BANK | MVCH_KEY_BIT_ATM,
        0,
        target_pid,
        0,
        0,
        0x5150,
        0,
    )
    .unwrap();
    let ext = extract_attr(&sub, client_pid, NON_ROOT_EUID, b_root.out_voucher_id, MVCH_ATTR_BANK).unwrap();
    assert_eq!(
        (ext.out_origin_pid, ext.out_effective_pid, ext.out_atm_aid),
        (daemon_pid, target_pid, 0x5150)
    );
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
