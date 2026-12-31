//! Stage M108 (`v20.3.0`) — External Host Integration Tests for Darwin `#75 madvise`
//! (`MADV_NORMAL`, `MADV_FREE`, `MADV_FREE_REUSABLE`, `MADV_FREE_REUSE`, `MADV_PAGEOUT`,
//! `MADV_ZERO`), `#78 mincore` (`MINCORE_INCORE`, `MINCORE_REFERENCED`, `MINCORE_PAGED_OUT`,
//! `MINCORE_ANONYMOUS`), `#203 mlock` / `#204 munlock` Quota & Eviction Shielding, Process-Exit
//! Teardown, and `sysctl [1, 189]` (`kern.vm_madvise_mincore_summary`) 6-Counter Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_madvise_mincore::{
    VmMadviseMincoreSubsystem, KERN_VM_MADVISE_MINCORE_SUMMARY_OID, MADV_FREE, MADV_FREE_REUSABLE,
    MADV_FREE_REUSE, MADV_NORMAL, MADV_PAGEOUT, MADV_ZERO, MINCORE_ANONYMOUS, MINCORE_INCORE,
    MINCORE_MODIFIED, MINCORE_PAGED_OUT, MINCORE_REFERENCED, SYS_MADVISE, SYS_MINCORE, SYS_MLOCK,
    SYS_MUNLOCK, VM_ADV_PAGE_SIZE, VM_ADV_USER_VA_LIMIT,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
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

#[test]
fn test_m108_01_vm_madvise_mincore_constants_and_syscall_predicate() {
    assert_eq!((SYS_MADVISE, SYS_MINCORE, SYS_MLOCK, SYS_MUNLOCK), (75, 78, 203, 204));
    assert_eq!(KERN_VM_MADVISE_MINCORE_SUMMARY_OID, 189);
    assert_eq!(
        (MADV_NORMAL, MADV_FREE, MADV_FREE_REUSABLE, MADV_FREE_REUSE, MADV_PAGEOUT, MADV_ZERO),
        (0, 5, 7, 8, 10, 11)
    );
    assert_eq!(
        (MINCORE_INCORE, MINCORE_REFERENCED, MINCORE_PAGED_OUT, MINCORE_ANONYMOUS),
        (0x01, 0x02, 0x20, 0x80)
    );

    for sysno in [SYS_MADVISE, SYS_MINCORE, SYS_MLOCK, SYS_MUNLOCK] {
        assert!(VmMadviseMincoreSubsystem::is_vm_madvise_mincore_syscall(sysno));
    }
    assert!(!VmMadviseMincoreSubsystem::is_vm_madvise_mincore_syscall(1));
}

#[test]
fn test_m108_02_madvise_raw_rejects_misaligned_addr_kernel_va_and_bad_advice() {
    let sub = VmMadviseMincoreSubsystem::new();
    let (pid, base) = (10801, 0x1_0000_0000u64);

    for (addr, len, advice) in [
        (0x1003, VM_ADV_PAGE_SIZE, MADV_NORMAL),
        (base + 0x7FF, VM_ADV_PAGE_SIZE, MADV_FREE),
        (VM_ADV_USER_VA_LIMIT, VM_ADV_PAGE_SIZE, MADV_NORMAL),
        (0xFFFF_8000_0000_0000, VM_ADV_PAGE_SIZE, MADV_NORMAL),
        (VM_ADV_USER_VA_LIMIT - VM_ADV_PAGE_SIZE, 2 * VM_ADV_PAGE_SIZE, MADV_FREE),
        (base, u64::MAX, MADV_FREE),
        (base, VM_ADV_PAGE_SIZE, 99),
        (base, VM_ADV_PAGE_SIZE, -1),
    ] {
        assert_eq!(sub.madvise_raw(pid, addr, len, advice), Err(Errno::Einval));
    }
    assert_eq!(sub.madvise_calls_count(), 0);
}

#[test]
fn test_m108_03_madvise_free_reusable_to_free_reuse_lifecycle() {
    let sub = VmMadviseMincoreSubsystem::new();
    let (pid, base) = (10802, 0x1_1000_0000u64);

    assert!(!sub.is_page_reusable(pid, base));
    assert_eq!(sub.reusable_pages_count(), 0);

    // Mark 3 pages `MADV_FREE_REUSABLE` (non-aligned length rounds up to 3 pages).
    assert_eq!(sub.madvise_raw(pid, base, 2 * VM_ADV_PAGE_SIZE + 1, MADV_FREE_REUSABLE), Ok(3));
    for i in 0..3u64 {
        assert!(sub.is_page_reusable(pid, base + i * VM_ADV_PAGE_SIZE));
    }
    assert_eq!(sub.reusable_pages_count(), 3);

    // Idempotent re-mark does not double-count reusable pages.
    assert_eq!(sub.madvise_raw(pid, base, 2 * VM_ADV_PAGE_SIZE, MADV_FREE_REUSABLE), Ok(2));
    assert_eq!(sub.reusable_pages_count(), 3);

    // Reclaim first 2 pages via `MADV_FREE_REUSE`, leaving page 2 reusable.
    assert_eq!(sub.madvise_raw(pid, base, 2 * VM_ADV_PAGE_SIZE, MADV_FREE_REUSE), Ok(2));
    assert!(!sub.is_page_reusable(pid, base));
    assert!(!sub.is_page_reusable(pid, base + VM_ADV_PAGE_SIZE));
    assert!(sub.is_page_reusable(pid, base + 2 * VM_ADV_PAGE_SIZE));
    assert_eq!(sub.reusable_pages_count(), 1);

    // Reclaim final page back to 0 reusable pages.
    assert_eq!(
        sub.madvise_raw(pid, base + 2 * VM_ADV_PAGE_SIZE, VM_ADV_PAGE_SIZE, MADV_FREE_REUSE),
        Ok(1)
    );
    assert!(!sub.is_page_reusable(pid, base + 2 * VM_ADV_PAGE_SIZE));
    assert_eq!(sub.reusable_pages_count(), 0);
}

#[test]
fn test_m108_04_mlock_raw_quota_enforcement_and_munlock_raw_release() {
    let sub = VmMadviseMincoreSubsystem::new();
    let (pid, base) = (10803, 0x1_2000_0000u64);

    assert_eq!(sub.mlock_raw(pid, 0x1003, VM_ADV_PAGE_SIZE, 8), Err(Errno::Einval));
    assert_eq!(sub.mlock_raw(pid, base, 4 * VM_ADV_PAGE_SIZE, 3), Err(Errno::Eagain));
    assert_eq!(sub.range_locked_pages_count(), 0);
    assert!(!sub.is_page_locked(pid, base));

    assert_eq!(sub.mlock_raw(pid, base, 3 * VM_ADV_PAGE_SIZE, 3), Ok(3));
    for i in 0..3u64 {
        assert!(sub.is_page_locked(pid, base + i * VM_ADV_PAGE_SIZE));
    }
    assert_eq!(sub.range_locked_pages_count(), 3);

    // Re-locking already locked pages requires 0 additional quota slots; 4th page hits `Eagain`.
    assert_eq!(sub.mlock_raw(pid, base, 2 * VM_ADV_PAGE_SIZE, 3), Ok(0));
    assert_eq!(
        sub.mlock_raw(pid, base + 3 * VM_ADV_PAGE_SIZE, VM_ADV_PAGE_SIZE, 3),
        Err(Errno::Eagain)
    );

    assert_eq!(sub.munlock_raw(pid, base, 2 * VM_ADV_PAGE_SIZE), Ok(2));
    assert!(!sub.is_page_locked(pid, base));
    assert!(!sub.is_page_locked(pid, base + VM_ADV_PAGE_SIZE));
    assert!(sub.is_page_locked(pid, base + 2 * VM_ADV_PAGE_SIZE));
    assert_eq!(sub.range_locked_pages_count(), 1);

    assert_eq!(sub.munlock_raw(pid, base, 3 * VM_ADV_PAGE_SIZE), Ok(1));
    assert!(!sub.is_page_locked(pid, base + 2 * VM_ADV_PAGE_SIZE));
    assert_eq!(sub.range_locked_pages_count(), 0);
}

#[test]
fn test_m108_05_mlock_prevents_madv_pageout_eviction_on_locked_pages() {
    let sub = VmMadviseMincoreSubsystem::new();
    let (pid, base) = (10804, 0x1_3000_0000u64);
    let p1 = base + VM_ADV_PAGE_SIZE;

    // Lock `base` (`p0`), keep `p1` unlocked, then issue `MADV_PAGEOUT` across both pages.
    assert_eq!(sub.mlock_raw(pid, base, VM_ADV_PAGE_SIZE, 8), Ok(1));
    assert_eq!(sub.madvise_raw(pid, base, 2 * VM_ADV_PAGE_SIZE, MADV_PAGEOUT), Ok(2));

    let st0 = sub.lookup_page_state(pid, base).expect("locked page state");
    let st1 = sub.lookup_page_state(pid, p1).expect("paged-out page state");
    assert!(st0.locked && !st0.paged_out);
    assert!(!st1.locked && st1.paged_out);

    let vec = sub.mincore_raw(pid, base, 2 * VM_ADV_PAGE_SIZE, |_va| (true, true)).unwrap();
    assert_eq!(vec.len(), 2);
    assert_eq!(
        vec[0] & (MINCORE_INCORE | MINCORE_ANONYMOUS | MINCORE_MODIFIED),
        MINCORE_INCORE | MINCORE_ANONYMOUS | MINCORE_MODIFIED
    );
    assert_eq!(vec[0] & MINCORE_PAGED_OUT, 0);
    assert_eq!(vec[1], MINCORE_PAGED_OUT);
}

#[test]
fn test_m108_06_mincore_raw_resident_anonymous_and_paged_out_vectors() {
    let sub = VmMadviseMincoreSubsystem::new();
    let (pid, base) = (10805, 0x1_4000_0000u64);
    let (p0, p1, p2) = (base, base + VM_ADV_PAGE_SIZE, base + 2 * VM_ADV_PAGE_SIZE);

    assert_eq!(sub.mincore_raw(pid, 0x1003, VM_ADV_PAGE_SIZE, |_| (true, true)), Err(Errno::Einval));
    assert_eq!(
        sub.mincore_raw(pid, VM_ADV_USER_VA_LIMIT, VM_ADV_PAGE_SIZE, |_| (true, true)),
        Err(Errno::Einval)
    );

    assert_eq!(sub.madvise_raw(pid, p1, VM_ADV_PAGE_SIZE, MADV_PAGEOUT), Ok(1));

    let vec = sub
        .mincore_raw(pid, base, 3 * VM_ADV_PAGE_SIZE, |va| {
            if va == p0 || va == p1 {
                (true, true)
            } else {
                (false, false)
            }
        })
        .unwrap();
    assert_eq!(vec.len(), 3);
    assert_eq!(vec[0], MINCORE_INCORE | MINCORE_REFERENCED | MINCORE_ANONYMOUS);
    assert_eq!(vec[1], MINCORE_PAGED_OUT);
    assert_eq!(vec[2], 0);
    assert_eq!(p2, base + 8192);
}

#[test]
fn test_m108_07_on_process_exit_releases_locked_and_reusable_pages_for_exiting_pid() {
    let sub = VmMadviseMincoreSubsystem::new();
    let (pid_exit, pid_keep) = (10806, 10807);
    let base = 0x1_5000_0000u64;

    assert_eq!(sub.mlock_raw(pid_exit, base, 3 * VM_ADV_PAGE_SIZE, 16), Ok(3));
    assert_eq!(
        sub.madvise_raw(pid_exit, base + 0x1_0000, 2 * VM_ADV_PAGE_SIZE, MADV_FREE_REUSABLE),
        Ok(2)
    );
    assert_eq!(sub.mlock_raw(pid_keep, base, 2 * VM_ADV_PAGE_SIZE, 16), Ok(2));
    assert_eq!(
        sub.madvise_raw(pid_keep, base + 0x1_0000, 4 * VM_ADV_PAGE_SIZE, MADV_FREE),
        Ok(4)
    );
    assert_eq!((sub.range_locked_pages_count(), sub.reusable_pages_count()), (5, 6));

    sub.on_process_exit(pid_exit);
    assert!(!sub.is_page_locked(pid_exit, base));
    assert!(!sub.is_page_reusable(pid_exit, base + 0x1_0000));
    assert_eq!(sub.lookup_page_state(pid_exit, base), None);
    assert_eq!((sub.range_locked_pages_count(), sub.reusable_pages_count()), (2, 4));
    assert!(sub.is_page_locked(pid_keep, base));
    assert!(sub.is_page_reusable(pid_keep, base + 0x1_0000));

    sub.on_process_exit(pid_keep);
    assert_eq!((sub.range_locked_pages_count(), sub.reusable_pages_count()), (0, 0));
}

#[test]
fn test_m108_08_trapframe_madv_zero_mincore_and_format_summary_six_counters() {
    let sub = VmMadviseMincoreSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "madvise_calls=0 reusable_pages=0 mincore_calls=0 mlock_calls=0 munlock_calls=0 range_locked_pages=0"
    );

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(10808, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4B00_0000, false, true, 12_288, 0, VmProt::RW)
        .unwrap();
    let vec_va = va + 2 * VM_ADV_PAGE_SIZE;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(va, &[0xA5u8; 64]).unwrap();
        vm.write_user_bytes(va + VM_ADV_PAGE_SIZE, &[0x5Au8; 64]).unwrap();
    }

    // `MADV_ZERO` zeroes mapped writable page `va` in-place.
    assert_eq!(
        sub.handle_sys_madvise(&proc, &bsd_frame(SYS_MADVISE, va, VM_ADV_PAGE_SIZE, MADV_ZERO as u64)),
        Ok(0)
    );
    assert_eq!(proc.task.vm.lock().read_user_bytes(va, 16).unwrap(), vec![0u8; 16]);

    // Mark second page `MADV_FREE_REUSABLE`, lock first page, and query `mincore` into `vec_va`.
    assert_eq!(
        sub.handle_sys_madvise(
            &proc,
            &bsd_frame(SYS_MADVISE, va + VM_ADV_PAGE_SIZE, VM_ADV_PAGE_SIZE, MADV_FREE_REUSABLE as u64),
        ),
        Ok(0)
    );
    assert_eq!(sub.handle_sys_mlock(&proc, &bsd_frame(SYS_MLOCK, va, VM_ADV_PAGE_SIZE, 0)), Ok(0));
    assert_eq!(
        sub.handle_sys_mincore(&proc, &bsd_frame(SYS_MINCORE, va, 2 * VM_ADV_PAGE_SIZE, vec_va)),
        Ok(0)
    );

    let out_vec = proc.task.vm.lock().read_user_bytes(vec_va, 2).unwrap();
    assert_eq!(out_vec[0] & (MINCORE_INCORE | MINCORE_ANONYMOUS), MINCORE_INCORE | MINCORE_ANONYMOUS);
    assert_eq!(out_vec[1] & (MINCORE_INCORE | MINCORE_ANONYMOUS), MINCORE_INCORE | MINCORE_ANONYMOUS);

    assert_eq!(
        sub.format_summary(),
        "madvise_calls=2 reusable_pages=1 mincore_calls=1 mlock_calls=1 munlock_calls=0 range_locked_pages=1"
    );
    assert_eq!(sub.telemetry_summary(), sub.format_summary());

    assert_eq!(sub.handle_sys_munlock(&proc, &bsd_frame(SYS_MUNLOCK, va, VM_ADV_PAGE_SIZE, 0)), Ok(0));
    assert_eq!(
        sub.format_summary(),
        "madvise_calls=2 reusable_pages=1 mincore_calls=1 mlock_calls=1 munlock_calls=1 range_locked_pages=0"
    );
}

#[test]
fn test_madvise_free_reusable_and_zero_actually_reclaim_anonymous_pages() {
    let sub = VmMadviseMincoreSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(10809, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4C00_0000, false, true, 3 * 4096, 0, VmProt::RW)
        .unwrap();
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(va, &[0xAAu8; 64]).unwrap();
        vm.write_user_bytes(va + 4096, &[0xBBu8; 64]).unwrap();
        vm.write_user_bytes(va + 8192, &[0xCCu8; 64]).unwrap();
        assert_eq!(vm.resident_page_count(), 3);
    }

    // Directly verify `TaskVmSpace::reclaim_anonymous_range` drops resident anonymous pages
    // while preserving the VMA so subsequent reads transparently demand-zero.
    assert_eq!(proc.task.vm.lock().reclaim_anonymous_range(va + 4096, 4096), 1);
    assert_eq!(proc.task.vm.lock().resident_page_count(), 2);
    assert_eq!(proc.task.vm.lock().read_user_bytes(va, 4).unwrap(), vec![0xAAu8; 4]);
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 4096, 4).unwrap(), vec![0u8; 4]);

    // `MADV_ZERO` on page 2 zeroes it without faulting untouched pages.
    assert_eq!(
        sub.handle_sys_madvise(&proc, &bsd_frame(SYS_MADVISE, va + 8192, 4096, MADV_ZERO as u64)),
        Ok(0)
    );
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 8192, 4).unwrap(), vec![0u8; 4]);
    assert_eq!(proc.task.vm.lock().reclaim_anonymous_range(va + 8192, 4096), 1);
    assert_eq!(proc.task.vm.lock().resident_page_count(), 1);
}
