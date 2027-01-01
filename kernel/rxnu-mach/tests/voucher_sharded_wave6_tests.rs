//! Wave 6 Track 6 — Host Integration & Concurrency Tests for the 16-Shard 64B-Aligned
//! Mach IPC Voucher Engine (`VOUCHER_SHARDS = 16`), SplitMix64 hashing, Darwin 25 recipe
//! extraction & command semantics (`NOOP` / `COPY` / `REMOVE`), 8-thread concurrent
//! creation/adoption/swap/extraction, and lock-free QoS hook fast-path.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::voucher::{
    create_voucher_from_raw_recipes, extract_voucher_attr_recipe, get_thread_voucher,
    register_thread_voucher_qos_hook, set_thread_voucher, swap_thread_voucher,
    voucher_shard_index, GLOBAL_VOUCHER_TABLE, VOUCHER_SHARDS,
};
use rxnu_mach::voucher_consts::*;
use rxnu_mach::KernReturn;

fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn push_recipe(out: &mut Vec<u8>, key: u32, cmd: u32, prev: u32, content: &[u8]) {
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&prev.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
}

#[test]
fn test_wave6_voucher_16_shard_splitmix64_distribution() {
    assert_eq!(VOUCHER_SHARDS, 16);
    let mut seen = BTreeSet::new();
    for tid in 1000u64..1128u64 {
        let idx = voucher_shard_index(tid);
        assert!(idx < VOUCHER_SHARDS);
        seen.insert(idx);
    }
    assert_eq!(
        seen.len(),
        VOUCHER_SHARDS,
        "SplitMix64 must populate all 16 voucher shards"
    );
}

#[test]
fn test_wave6_voucher_darwin25_recipe_extraction_and_commands() {
    let task = MachTaskContext::new(6601, 501, false);

    let mut recipes = Vec::new();
    push_recipe(
        &mut recipes,
        MACH_VOUCHER_ATTR_KEY_IMPORTANCE,
        MACH_VOUCHER_ATTR_IMPORTANCE_SELF,
        0,
        &3u32.to_le_bytes(),
    );
    push_recipe(
        &mut recipes,
        MACH_VOUCHER_ATTR_KEY_ATM,
        MACH_VOUCHER_ATTR_ATM_CREATE,
        0,
        &0xCAFE_BABEu64.to_le_bytes(),
    );
    push_recipe(
        &mut recipes,
        MACH_VOUCHER_ATTR_KEY_BANK,
        MACH_VOUCHER_ATTR_BANK_CREATE,
        0,
        &6601u32.to_le_bytes(),
    );
    push_recipe(
        &mut recipes,
        MACH_VOUCHER_ATTR_KEY_PTHPRIORITY,
        MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE,
        0,
        &0x2100u32.to_le_bytes(),
    );
    push_recipe(
        &mut recipes,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_USER_DATA_STORE,
        0,
        b"WAVE6_T6",
    );
    push_recipe(
        &mut recipes,
        MACH_VOUCHER_ATTR_KEY_TEST,
        MACH_VOUCHER_ATTR_NOOP,
        0,
        b"IGNORED!",
    );

    let v = create_voucher_from_raw_recipes(&task, &recipes).unwrap();
    assert_eq!(v.attr_count(), 5);
    assert_eq!(v.qos_priority_hint(), Some(47));
    assert_eq!(v.bank_originator_pid(), Some(6601));
    assert!(GLOBAL_VOUCHER_TABLE.lookup_by_id(v.voucher_id()).is_some());

    let expected = [
        (MACH_VOUCHER_ATTR_KEY_IMPORTANCE, MACH_VOUCHER_ATTR_IMPORTANCE_SELF),
        (MACH_VOUCHER_ATTR_KEY_ATM, MACH_VOUCHER_ATTR_ATM_CREATE),
        (MACH_VOUCHER_ATTR_KEY_BANK, MACH_VOUCHER_ATTR_BANK_CREATE),
        (MACH_VOUCHER_ATTR_KEY_PTHPRIORITY, MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE),
        (MACH_VOUCHER_ATTR_KEY_USER_DATA, MACH_VOUCHER_ATTR_USER_DATA_STORE),
    ];
    for (key, expected_cmd) in expected {
        let ext = extract_voucher_attr_recipe(&v, key).unwrap();
        assert_eq!(read_le_u32(&ext, 0), key);
        assert_eq!(read_le_u32(&ext, 4), expected_cmd);
    }

    let noop_ext = extract_voucher_attr_recipe(&v, MACH_VOUCHER_ATTR_KEY_TEST).unwrap();
    assert_eq!(noop_ext.len(), MACH_VOUCHER_RECIPE_HDR_BYTES);
    assert_eq!(read_le_u32(&noop_ext, 0), MACH_VOUCHER_ATTR_KEY_TEST);
    assert_eq!(read_le_u32(&noop_ext, 4), MACH_VOUCHER_ATTR_NOOP);
    assert_eq!(read_le_u32(&noop_ext, 12), 0);

    let mut bad_copy = Vec::new();
    push_recipe(
        &mut bad_copy,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_COPY,
        0,
        b"bad",
    );
    assert_eq!(
        create_voucher_from_raw_recipes(&task, &bad_copy).err(),
        Some(KernReturn::InvalidArgument)
    );

    let mut bad_remove = Vec::new();
    push_recipe(
        &mut bad_remove,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_REMOVE,
        0,
        b"bad",
    );
    assert_eq!(
        create_voucher_from_raw_recipes(&task, &bad_remove).err(),
        Some(KernReturn::InvalidArgument)
    );

    let mut rem_recipes = recipes.clone();
    push_recipe(
        &mut rem_recipes,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_REMOVE,
        0,
        &[],
    );
    let v_rem = create_voucher_from_raw_recipes(&task, &rem_recipes).unwrap();
    assert!(v_rem.extract_content(MACH_VOUCHER_ATTR_KEY_USER_DATA).is_none());
    assert_eq!(v_rem.attr_count(), 4);

    let v_port = GLOBAL_VOUCHER_TABLE
        .create_voucher_port(&task, &recipes)
        .unwrap()
        .0;
    let mut diff_rec = Vec::new();
    push_recipe(
        &mut diff_rec,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_USER_DATA_STORE,
        0,
        b"DIFFERENT",
    );
    push_recipe(
        &mut diff_rec,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_REMOVE,
        v_port.raw(),
        &[],
    );
    let v_kept = create_voucher_from_raw_recipes(&task, &diff_rec).unwrap();
    assert_eq!(
        v_kept.extract_content(MACH_VOUCHER_ATTR_KEY_USER_DATA),
        Some(b"DIFFERENT".as_slice())
    );

    let mut copy_rec = Vec::new();
    push_recipe(
        &mut copy_rec,
        MACH_VOUCHER_ATTR_KEY_TEST,
        MACH_VOUCHER_ATTR_USER_DATA_STORE,
        0,
        b"DROP_ME",
    );
    push_recipe(
        &mut copy_rec,
        MACH_VOUCHER_ATTR_KEY_ALL,
        MACH_VOUCHER_ATTR_COPY,
        v_port.raw(),
        &[],
    );
    let v_copied = create_voucher_from_raw_recipes(&task, &copy_rec).unwrap();
    assert_eq!(v_copied.voucher_id(), v.voucher_id());
}

#[test]
fn test_wave6_voucher_8_thread_concurrent_dedup_adopt_swap_extract() {
    const THREADS: usize = 8;
    const ITERS: usize = 40;

    let before = GLOBAL_VOUCHER_TABLE.telemetry_snapshot();
    let task = MachTaskContext::new(6602, 501, false);
    let barrier = Arc::new(Barrier::new(THREADS));

    let mut shared_recipe = Vec::new();
    push_recipe(
        &mut shared_recipe,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_USER_DATA_STORE,
        0,
        b"SHARED_W6",
    );
    push_recipe(
        &mut shared_recipe,
        MACH_VOUCHER_ATTR_KEY_PTHPRIORITY,
        MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE,
        0,
        &0x1900u32.to_le_bytes(),
    );
    let shared_recipe = Arc::new(shared_recipe);

    let mut handles = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let task = Arc::clone(&task);
        let bar = Arc::clone(&barrier);
        let shared = Arc::clone(&shared_recipe);
        handles.push(thread::spawn(move || {
            let tid = 80_000u64 + (t as u64);
            let mut private_recipe = Vec::new();
            push_recipe(
                &mut private_recipe,
                MACH_VOUCHER_ATTR_KEY_USER_DATA,
                MACH_VOUCHER_ATTR_USER_DATA_STORE,
                0,
                &format!("PRIV_{t:02}").into_bytes(),
            );

            bar.wait();

            let mut shared_id = 0u64;
            for _ in 0..ITERS {
                let v_shared = create_voucher_from_raw_recipes(&task, &shared).unwrap();
                let v_priv = create_voucher_from_raw_recipes(&task, &private_recipe).unwrap();
                if shared_id == 0 {
                    shared_id = v_shared.voucher_id();
                } else {
                    assert_eq!(v_shared.voucher_id(), shared_id);
                }

                set_thread_voucher(tid, Some(Arc::clone(&v_shared)));
                let got = get_thread_voucher(tid).unwrap();
                assert_eq!(got.voucher_id(), shared_id);

                let prev = swap_thread_voucher(tid, Some(Arc::clone(&v_priv))).unwrap();
                assert_eq!(prev.voucher_id(), shared_id);
                assert_eq!(
                    get_thread_voucher(tid).unwrap().voucher_id(),
                    v_priv.voucher_id()
                );

                let ext = extract_voucher_attr_recipe(&v_shared, MACH_VOUCHER_ATTR_KEY_PTHPRIORITY)
                    .unwrap();
                assert_eq!(read_le_u32(&ext, 4), MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE);

                GLOBAL_VOUCHER_TABLE.clear_thread_voucher(tid);
                assert!(get_thread_voucher(tid).is_none());
            }
            shared_id
        }));
    }

    let ids: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(ids.iter().all(|&id| id == ids[0]));

    let after = GLOBAL_VOUCHER_TABLE.telemetry_snapshot();
    assert!(after.dedup_hits >= before.dedup_hits + (THREADS * ITERS) as u64 - 1);
    assert!(after.thread_binds >= before.thread_binds + (THREADS * ITERS) as u64);
    assert!(after.thread_swaps >= before.thread_swaps + (THREADS * ITERS) as u64);
}

static HOOK_CALLS: AtomicU64 = AtomicU64::new(0);
static HOOK_LAST_QOS: AtomicU32 = AtomicU32::new(0xFFFF_FFFF);

fn test_qos_hook(_tid: u64, qos: Option<u8>) {
    HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
    HOOK_LAST_QOS.store(qos.map(u32::from).unwrap_or(0), Ordering::Release);
}

#[test]
fn test_wave6_voucher_lock_free_qos_hook_fast_path() {
    let task = MachTaskContext::new(6603, 501, false);
    let mut rec = Vec::new();
    push_recipe(
        &mut rec,
        MACH_VOUCHER_ATTR_KEY_PTHPRIORITY,
        MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE,
        0,
        &0x2100u32.to_le_bytes(),
    );
    let v = create_voucher_from_raw_recipes(&task, &rec).unwrap();
    let tid = 91_001u64;

    HOOK_CALLS.store(0, Ordering::Relaxed);
    HOOK_LAST_QOS.store(0xFFFF_FFFF, Ordering::Release);

    register_thread_voucher_qos_hook(Some(test_qos_hook));
    set_thread_voucher(tid, Some(v));
    assert!(HOOK_CALLS.load(Ordering::Relaxed) >= 1);
    assert_eq!(HOOK_LAST_QOS.load(Ordering::Acquire), 47);

    let prev = swap_thread_voucher(tid, None);
    assert!(prev.is_some());
    assert_eq!(HOOK_LAST_QOS.load(Ordering::Acquire), 0);

    register_thread_voucher_qos_hook(None);
}
