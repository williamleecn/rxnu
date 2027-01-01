#![forbid(unsafe_code)]

//! Wave 9 Track 4 integration tests for the 16-shard 64B-aligned
//! `MacOsCliGoPyParitySubsystem` and its zero-lock `close(fd)` / `exit()` fast-paths.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::macos_cli_go_py::{
    CLI_PARITY_SHARDS, DARWIN_MINSIGSTKSZ, DARWIN_SIGURG, EVFILT_USER_DARWIN, EV_ADD_DARWIN,
    EV_CLEAR_DARWIN, EV_DELETE_DARWIN, EV_ONESHOT_DARWIN, MacOsCliGoPyParitySubsystem,
    NOTE_FFCOPY, NOTE_TRIGGER, SA_64REGSET, SA_ONSTACK, SS_DISABLE, UC_FLAVOR_64,
};
use rxnu_bsd::macos_cli_go_py_consts::DarwinStackT;
use rxnu_hal::arch::SavedRing3Context;

#[test]
fn wave9_t4_shards_are_64b_aligned_and_distinct() {
    let sub = MacOsCliGoPyParitySubsystem::new();
    let pid_addrs = sub.shard_addrs();
    let ymm_addrs = sub.ymm_shard_addrs();
    assert_eq!(pid_addrs.len(), CLI_PARITY_SHARDS);
    assert_eq!(ymm_addrs.len(), CLI_PARITY_SHARDS);

    for i in 0..CLI_PARITY_SHARDS {
        assert_eq!(pid_addrs[i] % 64, 0, "pid shard {i} is not 64B aligned");
        assert_eq!(ymm_addrs[i] % 64, 0, "ymm shard {i} is not 64B aligned");
        for j in (i + 1)..CLI_PARITY_SHARDS {
            assert_ne!(pid_addrs[i], pid_addrs[j], "pid shards {i} and {j} share address");
            assert_ne!(ymm_addrs[i], ymm_addrs[j], "ymm shards {i} and {j} share address");
        }
    }
}

#[test]
fn wave9_t4_zero_active_fast_paths_and_exact_counter_restoration() {
    let sub = MacOsCliGoPyParitySubsystem::new();

    // Fresh subsystem starts at all zeros and fast-paths safely.
    assert_eq!(sub.active_nosigpipe_fds(), 0);
    assert_eq!(sub.active_altstacks(), 0);
    assert_eq!(sub.active_thread_pending_sigs(), 0);
    assert_eq!(sub.active_pthread_layouts(), 0);
    assert_eq!(sub.active_evfilt_user_knotes(), 0);
    assert_eq!(sub.active_saved_ymm(), 0);

    assert_eq!(sub.get_fd_nosigpipe(10, 3), 0);
    sub.clear_fd_nosigpipe(10, 3);
    sub.set_fd_nosigpipe(10, 3, false);
    assert_eq!(sub.get_thread_sigaltstack(10, 1).ss_flags, SS_DISABLE);
    assert!(!sub.has_thread_pending_signal(10, 1, 0));
    assert_eq!(sub.take_thread_pending_signal(10, 1, 0), None);
    assert!(sub.evfilt_user_poll_ready(10, 1, 8).is_empty());
    sub.on_thread_exit(10, 1);
    sub.on_process_exec(10);
    sub.on_process_exit(10);

    // 1. fd_nosigpipe set / duplicate set / clear / disable / exit reap.
    sub.set_fd_nosigpipe(42, 3, true);
    sub.set_fd_nosigpipe(42, 3, true);
    assert_eq!(sub.active_nosigpipe_fds(), 1);
    assert_eq!(sub.get_fd_nosigpipe(42, 3), 1);
    sub.set_fd_nosigpipe(42, 3, false);
    assert_eq!(sub.active_nosigpipe_fds(), 0);
    assert_eq!(sub.get_fd_nosigpipe(42, 3), 0);

    sub.set_fd_nosigpipe(42, 4, true);
    sub.set_fd_nosigpipe(42, 5, true);
    assert_eq!(sub.active_nosigpipe_fds(), 2);
    sub.clear_fd_nosigpipe(42, 4);
    assert_eq!(sub.active_nosigpipe_fds(), 1);
    sub.on_process_exit(42);
    assert_eq!(sub.active_nosigpipe_fds(), 0);
    assert_eq!(sub.get_fd_nosigpipe(42, 5), 0);

    // 2. sigaltstack + thread pending signals + on_thread_exit / on_process_exit.
    let ss = DarwinStackT::new(0x0000_0001_0000_0000, DARWIN_MINSIGSTKSZ, 0);
    sub.sys_sigaltstack(55, 7, 0x0000_7000_0000_1000, Some(ss))
        .unwrap();
    sub.sys_sigaltstack(55, 8, 0x0000_7000_0000_2000, Some(ss))
        .unwrap();
    assert_eq!(sub.active_altstacks(), 2);

    sub.queue_pthread_kill(55, 7, DARWIN_SIGURG).unwrap();
    sub.queue_pthread_kill(55, 8, DARWIN_SIGURG).unwrap();
    assert_eq!(sub.active_thread_pending_sigs(), 2);
    assert!(sub.has_thread_pending_signal(55, 7, 0));
    assert_eq!(sub.take_thread_pending_signal(55, 7, 0), Some(DARWIN_SIGURG));
    assert_eq!(sub.active_thread_pending_sigs(), 1);

    sub.on_thread_exit(55, 7);
    assert_eq!(sub.active_altstacks(), 1);
    assert_eq!(sub.active_thread_pending_sigs(), 1);

    sub.on_process_exit(55);
    assert_eq!(sub.active_altstacks(), 0);
    assert_eq!(sub.active_thread_pending_sigs(), 0);

    // 3. EVFILT_USER knotes (EV_ADD, NOTE_TRIGGER, EV_ONESHOT, EV_DELETE, exit reap).
    sub.evfilt_user_kevent(77, 1, 100, EV_ADD_DARWIN | EV_CLEAR_DARWIN, NOTE_FFCOPY | 0x3, 0xAA)
        .unwrap();
    sub.evfilt_user_kevent(77, 1, 101, EV_ADD_DARWIN | EV_ONESHOT_DARWIN, NOTE_TRIGGER, 0xBB)
        .unwrap();
    sub.evfilt_user_kevent(77, 1, 102, EV_ADD_DARWIN, 0, 0xCC)
        .unwrap();
    assert_eq!(sub.active_evfilt_user_knotes(), 3);

    let ready = sub.evfilt_user_poll_ready(77, 1, 8);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].ident, 101);
    assert_eq!(ready[0].filter, EVFILT_USER_DARWIN);
    assert_eq!(sub.active_evfilt_user_knotes(), 2);

    sub.evfilt_user_kevent(77, 1, 100, EV_DELETE_DARWIN, 0, 0)
        .unwrap();
    assert_eq!(sub.active_evfilt_user_knotes(), 1);

    sub.on_process_exit(77);
    assert_eq!(sub.active_evfilt_user_knotes(), 0);

    // 4. Signal frame YMM_Hi128 save/restore & bsdthread layout cleanup.
    let mut ctx = SavedRing3Context::new_entry(
        0x0000_0001_0000_2000,
        0x0000_7000_0000_8000,
        0,
        0x1000_0000,
    );
    ctx.ymm_hi.0[0] = 0x5A;
    sub.sys_sigaltstack(88, 1, ctx.rsp, Some(ss)).unwrap();
    let frame = sub
        .build_signal_delivery_frame(
            88,
            1,
            DARWIN_SIGURG,
            SA_ONSTACK | SA_64REGSET,
            0,
            0,
            0x0000_0001_0000_3000,
            0x0000_0001_0000_4000,
            0,
            0,
            0,
            0,
            &ctx,
        )
        .unwrap();
    assert!(frame.switched_to_altstack);
    assert_eq!(sub.active_saved_ymm(), 1);

    let (restored, _) = sub
        .restore_from_sigreturn(
            &frame.ucontext_bytes,
            &frame.mcontext_bytes,
            ctx.cr3_phys,
            ctx.user_gs_base,
            UC_FLAVOR_64,
        )
        .unwrap();
    assert_eq!(restored.ymm_hi.0[0], 0x5A);
    assert_eq!(sub.active_saved_ymm(), 0);

    // Leave one unsigreturned frame behind and verify on_process_exit reaps it cleanly.
    let _ = sub
        .build_signal_delivery_frame(
            88,
            1,
            DARWIN_SIGURG,
            SA_ONSTACK | SA_64REGSET,
            0,
            0,
            0x0000_0001_0000_3000,
            0x0000_0001_0000_4000,
            0,
            0,
            0,
            0,
            &ctx,
        )
        .unwrap();
    assert_eq!(sub.active_saved_ymm(), 1);
    sub.negotiate_bsdthread_register(
        88,
        0x0000_0001_0000_5000,
        0x0000_0001_0000_6000,
        0,
        0,
        0,
        0,
        0,
        None,
    )
    .unwrap();
    assert_eq!(sub.active_pthread_layouts(), 1);
    sub.on_process_exit(88);
    assert_eq!(sub.active_saved_ymm(), 0);
    assert_eq!(sub.active_pthread_layouts(), 0);
    assert_eq!(sub.active_altstacks(), 0);
}

#[test]
fn wave9_t4_concurrent_8_threads_128_pids_stress() {
    let sub = Arc::new(MacOsCliGoPyParitySubsystem::new());
    let num_threads = 8usize;
    let pids_per_thread = 16u32; // 8 * 16 = 128 distinct PIDs
    let barrier = Arc::new(Barrier::new(num_threads));

    let mut handles = Vec::with_capacity(num_threads);
    for t in 0..num_threads {
        let sub = Arc::clone(&sub);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let base_pid = 1000u32 + (t as u32) * pids_per_thread;
            for offset in 0..pids_per_thread {
                let pid = base_pid + offset;
                let tid = (pid as u64) * 10 + 1;
                let ss = DarwinStackT::new(0x0000_0002_0000_0000 + (pid as u64) * 0x10000, DARWIN_MINSIGSTKSZ, 0);

                // fd_nosigpipe lifecycle
                sub.set_fd_nosigpipe(pid, 3, true);
                sub.set_fd_nosigpipe(pid, 4, true);
                assert_eq!(sub.get_fd_nosigpipe(pid, 3), 1);
                sub.clear_fd_nosigpipe(pid, 3);
                assert_eq!(sub.get_fd_nosigpipe(pid, 3), 0);

                // sigaltstack + thread pending signal lifecycle
                sub.sys_sigaltstack(pid, tid, 0x0000_7000_0000_0000, Some(ss))
                    .unwrap();
                sub.queue_pthread_kill(pid, tid, DARWIN_SIGURG).unwrap();
                assert!(sub.has_thread_pending_signal(pid, tid, 0));
                assert_eq!(sub.take_thread_pending_signal(pid, tid, 0), Some(DARWIN_SIGURG));

                // EVFILT_USER lifecycle
                sub.evfilt_user_kevent(
                    pid,
                    1,
                    pid as u64,
                    EV_ADD_DARWIN | EV_ONESHOT_DARWIN,
                    NOTE_TRIGGER,
                    pid as u64,
                )
                .unwrap();
                let ev = sub.evfilt_user_poll_ready(pid, 1, 4);
                assert_eq!(ev.len(), 1);
                assert_eq!(ev[0].ident, pid as u64);

                sub.on_thread_exit(pid, tid);
                // Exit reaps remaining fd=4 entry.
                sub.on_process_exit(pid);
                assert_eq!(sub.get_fd_nosigpipe(pid, 4), 0);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(sub.active_nosigpipe_fds(), 0);
    assert_eq!(sub.active_altstacks(), 0);
    assert_eq!(sub.active_thread_pending_sigs(), 0);
    assert_eq!(sub.active_pthread_layouts(), 0);
    assert_eq!(sub.active_evfilt_user_knotes(), 0);
    assert_eq!(sub.active_saved_ymm(), 0);
}
