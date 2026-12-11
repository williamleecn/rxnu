//! Stage M51 (`v9.1.0`) Integration Tests:
//! 1. Universal Fat Mach-O (`0xCAFEBABE`) deterministic cross-process `cache_id` & `fat_slice_cache_hits()`.
//! 2. `SharedDylibAccelerator` `cached_streaming_read_at` `pread` page caching & `prewarm_macho_path`.
//! 3. `TaskVmSpace::map_mmap_file_lazy` eager zero-`#PF` cached-page installation & CoW write isolation.
//! 4. `#500 SYS_GETENTROPY` hardware RNG reseed hook + `sysctl kern.dylib_cache_summary` (`[1, 131]`)
//!    & `sysctl kern.virtio_rng_summary` (`[1, 132]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::dylib_cache::{
    cached_streaming_read_at, dylib_cache_stats, dylib_cache_telemetry_summary, prewarm_macho_path,
};
use rxnu_bsd::mach_fat::{
    build_universal_fat_macho, unwrap_fat_macho_source, CPU_SUBTYPE_ARM64_ALL,
    CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64,
};
use rxnu_bsd::macho::{build_macho64_pie_executable, CPU_TYPE_X86_64};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{XnuSyscallRouter, SYS_GETENTROPY, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, eager_mmap_prefault_stats, warm_file_page_cache_range,
    FilePageSource, TaskVmSpace, VmProt,
};
use rxnu_mach::KernReturn;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

struct SyntheticDylibSource {
    cid: u64,
    data: Vec<u8>,
}

impl FilePageSource for SyntheticDylibSource {
    fn cache_id(&self) -> u64 {
        self.cid
    }

    fn file_len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let off = file_offset as usize;
        if off >= self.data.len() {
            return Ok(0);
        }
        let take = (self.data.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&self.data[off..off + take]);
        Ok(take)
    }
}

#[test]
fn test_m51_universal_fat_slice_deterministic_cache_id_across_opens() {
    let x86_macho = build_macho64_pie_executable(
        "/usr/lib/dyld",
        &[0x90, 0xC3],
        &[0x11; 4096],
        [1; 16],
    );
    let arm_stub = vec![0xAAu8; 4096];
    let fat_bytes = build_universal_fat_macho(
        &[
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &arm_stub),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &x86_macho),
        ],
        false,
    );

    let outer: Arc<dyn FilePageSource> = Arc::new(SyntheticDylibSource {
        cid: alloc_file_page_cache_id(),
        data: fat_bytes,
    });

    let before_stats = dylib_cache_stats();
    let s1 = unwrap_fat_macho_source(Arc::clone(&outer)).unwrap();
    let s2 = unwrap_fat_macho_source(Arc::clone(&outer)).unwrap();
    assert_ne!(s1.cache_id(), 0);
    assert_eq!(
        s1.cache_id(),
        s2.cache_id(),
        "Universal Fat x86_64 slice must keep a stable deterministic cache_id across opens/execve!"
    );
    let after_stats = dylib_cache_stats();
    assert!(after_stats.fat_slice_hits >= before_stats.fat_slice_hits + 1);
}

#[test]
fn test_m51_cached_streaming_pread_and_eager_zero_pf_mmap_prefault() {
    let mut payload = vec![0u8; 16 * 1024];
    payload[0..8].copy_from_slice(b"DYLIB_P0");
    payload[4096..4104].copy_from_slice(b"DYLIB_P1");
    payload[8192..8200].copy_from_slice(b"DYLIB_P2");
    payload[12288..12296].copy_from_slice(b"DYLIB_P3");

    let src: Arc<dyn FilePageSource> = Arc::new(SyntheticDylibSource {
        cid: alloc_file_page_cache_id(),
        data: payload,
    });

    // 1. Verify cross-page `cached_streaming_read_at` caches 4 KiB slices in RAM!
    let before = dylib_cache_stats();
    let mut buf_a = [0u8; 4104];
    let got_a = cached_streaming_read_at(&src, 0, &mut buf_a).unwrap();
    assert_eq!(got_a, 4104);
    assert_eq!(&buf_a[0..8], b"DYLIB_P0");
    assert_eq!(&buf_a[4096..4104], b"DYLIB_P1");

    let mut buf_b = [0u8; 8];
    let got_b = cached_streaming_read_at(&src, 4096, &mut buf_b).unwrap();
    assert_eq!(got_b, 8);
    assert_eq!(&buf_b, b"DYLIB_P1");
    let after = dylib_cache_stats();
    assert!(after.pread_page_hits >= before.pread_page_hits + 1);

    // 2. Pre-warm 3 pages (`12 KiB`) into `GLOBAL_FILE_PAGE_CACHE` (Simulated mode)
    let warmed = warm_file_page_cache_range(&src, 0, 3, false);
    assert_eq!(warmed, 3);

    // 3. Enable per-task `eager_cached_prefault` and map `16 KiB` RW (`MAP_PRIVATE` CoW):
    //    the 3 pre-warmed pages must become resident IMMEDIATELY with 0 demand faults!
    let (calls_before, ptes_before) = eager_mmap_prefault_stats();
    let mut vm = TaskVmSpace::new(false);
    vm.set_eager_cached_prefault(true);
    let mapped_va = vm
        .map_mmap_file_lazy(0, false, 16 * 1024, VmProt::RW, Arc::clone(&src), 0, 16 * 1024)
        .unwrap();
    assert_eq!(
        vm.resident_page_count(),
        3,
        "3 pre-warmed pages must be installed eagerly during mmap without #PF!"
    );
    assert_eq!(vm.demand_faults_resolved, 0);
    let (calls_after, ptes_after) = eager_mmap_prefault_stats();
    assert!(calls_after >= calls_before + 1);
    assert!(ptes_after >= ptes_before + 3);

    // Reading pre-warmed pages 0..2 resolves with 0 demand faults; reading uncached page 3 faults lazily!
    assert_eq!(&vm.read_user_bytes(mapped_va, 8).unwrap(), b"DYLIB_P0");
    assert_eq!(&vm.read_user_bytes(mapped_va + 8192, 8).unwrap(), b"DYLIB_P2");
    assert_eq!(vm.demand_faults_resolved, 0);
    assert_eq!(&vm.read_user_bytes(mapped_va + 12288, 8).unwrap(), b"DYLIB_P3");
    assert_eq!(vm.demand_faults_resolved, 1);

    // Private CoW write to eagerly installed page 1 must NOT mutate shared cache for another task!
    vm.write_user_bytes(mapped_va + 4096, b"PRIV_COW").unwrap();
    assert_eq!(vm.cow_faults_resolved, 1);

    let mut vm_peer = TaskVmSpace::new(false);
    vm_peer.set_eager_cached_prefault(true);
    let peer_va = vm_peer
        .map_mmap_file_lazy(0, false, 8192, VmProt::RO, Arc::clone(&src), 0, 8192)
        .unwrap();
    assert_eq!(&vm_peer.read_user_bytes(peer_va + 4096, 8).unwrap(), b"DYLIB_P1");
}

#[test]
fn test_m51_prewarm_macho_getentropy_and_sysctls() {
    let vfs = RamFs::new(false);
    let dylib_macho = build_macho64_pie_executable(
        "/usr/lib/dyld",
        &[0x90, 0xC3],
        &[0x42; 4096],
        [9; 16],
    );
    vfs.insert_file("/usr/lib/libm51_test.dylib", dylib_macho).unwrap();
    assert!(prewarm_macho_path(&vfs, "/usr/lib/libm51_test.dylib", 4, false));

    let summary = dylib_cache_telemetry_summary();
    assert!(summary.contains("prewarmed="));
    assert!(summary.contains("page_cache_pages="));

    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(5101, 0, Arc::clone(&vfs), false);
    let scratch = proc.task.vm.lock().alloc_user_rw_buffer(4096).unwrap();

    // `#500 SYS_GETENTROPY` (`64` bytes)
    let ent_frame = bsd_frame(SYS_GETENTROPY, scratch, 64, 0, 0, 0, 0);
    let mut stats = Default::default();
    assert!(matches!(
        router.dispatch(&proc, &ent_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let rand_bytes = proc.task.vm.lock().read_user_bytes(scratch, 64).unwrap();
    assert!(rand_bytes.iter().any(|&b| b != rand_bytes[0]));

    // `sysctl kern.dylib_cache_summary` (`[1, 131]`) & `kern.virtio_rng_summary` (`[1, 132]`)
    for (mib_leaf, expected_substr) in [(131i32, "prewarmed="), (132i32, "entropy_bytes=")] {
        let mib_va = scratch + 0x200;
        let out_va = scratch + 0x300;
        let len_va = scratch + 0x280;
        let mut mib_raw = [0u8; 8];
        mib_raw[0..4].copy_from_slice(&1i32.to_le_bytes());
        mib_raw[4..8].copy_from_slice(&mib_leaf.to_le_bytes());
        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(mib_va, &mib_raw).unwrap();
            vm.write_user_bytes(len_va, &256u64.to_le_bytes()).unwrap();
        }
        let sc_frame = bsd_frame(SYS_SYSCTL, mib_va, 2, out_va, len_va, 0, 0);
        assert!(matches!(
            router.dispatch(&proc, &sc_frame, &mut stats),
            SyscallAction::ReturnToUser(0)
        ));
        let s = proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
        assert!(
            s.contains(expected_substr),
            "Expected '{}' inside sysctl [1, {}] output '{}'",
            expected_substr,
            mib_leaf,
            s
        );
    }
}
