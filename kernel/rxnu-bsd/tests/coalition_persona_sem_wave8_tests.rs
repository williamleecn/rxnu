//! Wave 8 Track 4 — 16-Shard 64B-Aligned `CoalitionPersonaSubsystem` & `PosixSemSubsystem` Tests.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::coalition_persona::{
    coalition_shard_align, coalition_shard_index_u32, coalition_shard_index_u64,
    persona_shard_align, pid_coalition_shard_align, pid_persona_shard_align,
};
use rxnu_bsd::coalition_persona_consts::*;
use rxnu_bsd::posix_sem::{
    posix_sem_name_shard_index, posix_sem_named_shard_align, posix_sem_pid_shard_index,
    posix_sem_proc_shard_align,
};
use rxnu_bsd::posix_sem_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::consts::{O_CREAT, O_EXCL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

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

fn parse_kv(summary: &str, key: &str) -> u64 {
    let prefix = format!("{key}=");
    summary
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("missing key '{key}' in summary: {summary}"))
}

fn read_u64(proc: &BsdProcess, va: u64) -> u64 {
    let b = proc.task.vm.lock().read_user_bytes(va, 8).unwrap();
    u64::from_le_bytes(b.try_into().unwrap())
}

fn read_u32(proc: &BsdProcess, va: u64) -> u32 {
    let b = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    u32::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn test_w8_t4_shard_alignment_and_16_shard_distribution() {
    assert_eq!(COALITION_PERSONA_SHARDS, 16);
    assert_eq!(POSIX_SEM_SHARDS, 16);

    assert!(coalition_shard_align() >= 64);
    assert!(pid_coalition_shard_align() >= 64);
    assert!(persona_shard_align() >= 64);
    assert!(pid_persona_shard_align() >= 64);
    assert!(posix_sem_named_shard_align() >= 64);
    assert!(posix_sem_proc_shard_align() >= 64);

    // Hash bounds & distribution across all 16 shards
    let mut coal_hits = [0usize; COALITION_PERSONA_SHARDS];
    let mut pid_hits = [0usize; COALITION_PERSONA_SHARDS];
    let mut sem_name_hits = [0usize; POSIX_SEM_SHARDS];
    let mut sem_pid_hits = [0usize; POSIX_SEM_SHARDS];

    for i in 0u64..256 {
        coal_hits[coalition_shard_index_u64(i + 1)] += 1;
        pid_hits[coalition_shard_index_u32((i + 1) as u32)] += 1;
        sem_name_hits[posix_sem_name_shard_index(&format!("/w8.sem.{i}"))] += 1;
        sem_pid_hits[posix_sem_pid_shard_index((i + 1000) as u32)] += 1;
    }

    assert!(coal_hits.iter().all(|&c| c > 0));
    assert!(pid_hits.iter().all(|&c| c > 0));
    assert!(sem_name_hits.iter().all(|&c| c > 0));
    assert!(sem_pid_hits.iter().all(|&c| c > 0));

    // Live distribution in both subsystems
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(8400, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for i in 0..64u32 {
        assert_eq!(
            vfs.coalition_persona
                .handle_coalition(&proc, &bsd_frame(458, COALITION_OP_CREATE as u64, va, 0, 0, 0, 0))
                .unwrap(),
            0
        );
        assert_eq!(
            vfs.coalition_persona
                .handle_persona(&proc, &bsd_frame(494, PERSONA_OP_ALLOC as u64, 0, 0, va + 16, 0, 0))
                .unwrap(),
            0
        );
        let name = format!("/dist_sem_{i}");
        let _h = vfs
            .posix_sem
            .sem_open(8400 + i, &name, O_CREAT | O_EXCL, 0o600, 1)
            .unwrap();
    }

    let coal_counts = vfs.coalition_persona.coalition_shard_counts();
    let pers_counts = vfs.coalition_persona.persona_shard_counts();
    let sem_named_counts = vfs.posix_sem.named_shard_counts();
    let sem_proc_counts = vfs.posix_sem.proc_shard_counts();

    assert_eq!(coal_counts.iter().sum::<usize>(), 65); // 1 kernel + 64 created
    assert_eq!(pers_counts.iter().sum::<usize>(), 65); // 1 system + 64 allocated
    assert_eq!(sem_named_counts.iter().sum::<usize>(), 64);
    assert_eq!(sem_proc_counts.iter().sum::<usize>(), 64);
    assert_eq!(vfs.posix_sem.active_named_count(), 64);

    assert!(coal_counts.iter().filter(|&&c| c > 0).count() >= 12);
    assert!(pers_counts.iter().filter(|&&c| c > 0).count() >= 12);
    assert!(sem_named_counts.iter().filter(|&&c| c > 0).count() >= 12);
    assert!(sem_proc_counts.iter().filter(|&&c| c > 0).count() >= 12);
}

#[test]
fn test_w8_t4_concurrent_8_threads_coalition_and_persona_lifecycle() {
    const THREADS: usize = 8;
    const ITERS: usize = 24;

    let vfs = RamFs::new(true);
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::new();

    for t in 0..THREADS {
        let vfs_t = Arc::clone(&vfs);
        let bar_t = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let base_pid = 9000 + (t as u32) * 100;
            let proc = BsdProcess::spawn_new(base_pid, 0, Arc::clone(&vfs_t), false);
            let va = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(0x3700_0000, false, true, 8192, 0, VmProt::RW)
                .unwrap();
            let cid_va = va;
            let cru_va = va + 64;
            let bufsz_va = va + 512;
            let id_va = va + 528;
            let info_va = va + 600;
            let path_va = va + 1200;

            bar_t.wait();

            for i in 0..ITERS {
                let child_pid = base_pid + 1 + (i as u32);

                // Coalition create -> inherit_on_fork -> resource_usage -> exit -> terminate -> reap
                let flags = COALITION_CREATE_FLAGS_PRIVILEGED
                    | (COALITION_TYPE_JETSAM << COALITION_CREATE_FLAGS_TYPE_SHIFT);
                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_coalition(&proc, &bsd_frame(458, COALITION_OP_CREATE as u64, cid_va, flags as u64, 0, 0, 0))
                        .unwrap(),
                    0
                );
                let cid = read_u64(&proc, cid_va);
                assert!(cid >= 2);

                vfs_t.coalition_persona.inherit_on_fork(proc.pid, child_pid);

                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(bufsz_va, &(COALITION_RESOURCE_USAGE_SIZE as u64).to_le_bytes())
                    .unwrap();
                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_coalition_info(
                            &proc,
                            &bsd_frame(
                                459,
                                COALITION_INFO_RESOURCE_USAGE as u64,
                                cid_va,
                                cru_va,
                                bufsz_va,
                                0,
                                0,
                            ),
                        )
                        .unwrap(),
                    0
                );
                assert_eq!(read_u64(&proc, cru_va), 2); // leader + child

                vfs_t.coalition_persona.record_process_exit(child_pid);

                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_coalition(&proc, &bsd_frame(458, COALITION_OP_TERMINATE as u64, cid_va, 0, 0, 0, 0))
                        .unwrap(),
                    0
                );
                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_coalition(&proc, &bsd_frame(458, COALITION_OP_REAP as u64, cid_va, 0, 0, 0, 0))
                        .unwrap(),
                    0
                );

                // Persona palloc -> info -> getpath -> dealloc
                let path = format!("/var/persona/t{t}_i{i}\0");
                proc.task.vm.lock().write_user_bytes(path_va, path.as_bytes()).unwrap();
                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_persona(&proc, &bsd_frame(494, PERSONA_OP_PALLOC as u64, 0, 0, id_va, 0, path_va))
                        .unwrap(),
                    0
                );
                let pers_id = read_u32(&proc, id_va);
                assert!(pers_id > PERSONA_SYSTEM_ID);

                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(info_va, &PERSONA_INFO_V2.to_le_bytes())
                    .unwrap();
                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_persona(&proc, &bsd_frame(494, PERSONA_OP_INFO as u64, 0, info_va, id_va, 0, 0))
                        .unwrap(),
                    0
                );
                assert_eq!(read_u32(&proc, info_va + 4), pers_id);

                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_persona(&proc, &bsd_frame(494, PERSONA_OP_GETPATH as u64, 0, 0, id_va, 0, path_va + 128))
                        .unwrap(),
                    0
                );
                let got_path = proc.task.vm.lock().read_user_cstring(path_va + 128, 128).unwrap();
                assert_eq!(got_path, format!("/var/persona/t{t}_i{i}"));

                assert_eq!(
                    vfs_t
                        .coalition_persona
                        .handle_persona(&proc, &bsd_frame(494, PERSONA_OP_DEALLOC as u64, 0, 0, id_va, 0, 0))
                        .unwrap(),
                    0
                );
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let summary = vfs.coalition_persona.telemetry_summary();
    let expected = (THREADS * ITERS) as u64;
    assert_eq!(parse_kv(&summary, "active_coalitions"), 1);
    assert_eq!(parse_kv(&summary, "created"), expected);
    assert_eq!(parse_kv(&summary, "terminated"), expected);
    assert_eq!(parse_kv(&summary, "reaped"), expected);
    assert_eq!(parse_kv(&summary, "info_calls"), expected);
    assert_eq!(parse_kv(&summary, "active_personas"), 1);
    assert_eq!(parse_kv(&summary, "personas_alloc"), expected);
    assert_eq!(parse_kv(&summary, "personas_dealloc"), expected);
    assert_eq!(parse_kv(&summary, "persona_ops"), expected * 4);
}

#[test]
fn test_w8_t4_concurrent_8_threads_posix_sem_atomic_conservation() {
    const THREADS: usize = 8;
    const OPS_PER_THREAD: usize = 200;
    const INIT_VAL: i32 = 32;

    let vfs = RamFs::new(true);
    let shared_name = "/w8_shared_cons";
    let creator_h = vfs
        .posix_sem
        .sem_open(10_000, shared_name, O_CREAT | O_EXCL, 0o644, INIT_VAL)
        .unwrap();

    let total_posted = Arc::new(AtomicUsize::new(0));
    let total_acquired = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::new();

    for t in 0..THREADS {
        let vfs_t = Arc::clone(&vfs);
        let bar_t = Arc::clone(&barrier);
        let posted_t = Arc::clone(&total_posted);
        let acquired_t = Arc::clone(&total_acquired);
        handles.push(thread::spawn(move || {
            let pid = 10_100 + (t as u32);
            let h_shared = vfs_t
                .posix_sem
                .sem_open(pid, shared_name, 0, 0, 0)
                .unwrap();

            bar_t.wait();

            let mut local_posts = 0usize;
            let mut local_acqs = 0usize;
            for i in 0..OPS_PER_THREAD {
                // Shared semaphore lock-free post / trywait
                let obj = vfs_t.posix_sem.lookup_handle(pid, h_shared).unwrap();
                obj.try_increment().unwrap();
                vfs_t.posix_sem.note_sem_post(false);
                local_posts += 1;

                if vfs_t.posix_sem.sem_trywait(pid, h_shared).is_ok() {
                    local_acqs += 1;
                }

                // Private per-iteration named sem create -> post -> trywait -> close -> unlink
                if i < 20 {
                    let pname = format!("/w8_p_{t}_{i}");
                    let ph = vfs_t
                        .posix_sem
                        .sem_open(pid, &pname, O_CREAT | O_EXCL, 0o600, 0)
                        .unwrap();
                    let pobj = vfs_t.posix_sem.lookup_handle(pid, ph).unwrap();
                    pobj.try_increment().unwrap();
                    assert!(vfs_t.posix_sem.sem_trywait(pid, ph).is_ok());
                    assert_eq!(pobj.current_value(), 0);
                    vfs_t.posix_sem.sem_close(pid, ph).unwrap();
                    vfs_t.posix_sem.sem_unlink(&pname).unwrap();
                }
            }

            posted_t.fetch_add(local_posts, Ordering::Relaxed);
            acquired_t.fetch_add(local_acqs, Ordering::Relaxed);
            vfs_t.posix_sem.sem_close(pid, h_shared).unwrap();
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let posted = total_posted.load(Ordering::Relaxed) as i32;
    let acquired = total_acquired.load(Ordering::Relaxed) as i32;
    let shared_obj = vfs.posix_sem.lookup_handle(10_000, creator_h).unwrap();
    assert_eq!(posted, (THREADS * OPS_PER_THREAD) as i32);
    assert_eq!(shared_obj.current_value(), INIT_VAL + posted - acquired);
    assert_eq!(shared_obj.open_handle_count(), 1);

    vfs.posix_sem.sem_close(10_000, creator_h).unwrap();
    vfs.posix_sem.sem_unlink(shared_name).unwrap();
    assert_eq!(vfs.posix_sem.active_named_count(), 0);

    let summary = vfs.posix_sem.telemetry_summary(0);
    assert_eq!(parse_kv(&summary, "active_sems"), 0);
    assert_eq!(parse_kv(&summary, "sem_reclaimed"), (THREADS * 20 + 1) as u64);
}
