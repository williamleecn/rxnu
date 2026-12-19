#![forbid(unsafe_code)]

//! Wave 14 (`Phase L`, `M246 -> M250`, `v49.0.0` Semicentennial GA) External Integration Tests
//! (Part 2: `PTE_BORROWED_RO` Zero-Copy Sharing & `2 MiB` CoW Split, `VerifiedCodePageSource`,
//! `dylib_cache` Immutable Paths, and `sysctl.proc_translated`).

extern crate alloc;

use alloc::{format, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::IoRegistry;
use rxnu_bsd::codesign::{build_macho_cs_superblob, MachOCodeSignature, CS_ADHOC, LC_CODE_SIGNATURE};
use rxnu_bsd::dylib_cache::{
    cached_streaming_read_at, insert_cached_hfs_negative_path, insert_cached_hfs_stat,
    invalidate_cached_hfs_path, is_cacheable_immutable_hfs_path, is_cached_hfs_negative_path,
    lookup_cached_hfs_stat,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_CLOSE, SYS_OPEN, SYS_SYSCTL, SYS_SYSCTLBYNAME, SYS_WRITE};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, VfsStatInfo};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::mm::{
    alloc_frame, allocated_frame_count, dealloc_frame, dealloc_frames_batch, with_host_frame_arena,
    PagePerms, PhysFrame, UserPmap, PAGE_SIZE, PTE_BORROWED_RO,
};
use rxnu_hal::HalError;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, warm_file_page_cache_range,
    FilePageSource, TaskVmSpace, VmProt,
};
use rxnu_mach::KernReturn;
use rxnu_mig_iokit::IokitMigServer;

const DARWIN_O_CREAT_RDWR_TRUNC: u64 = 0x0002 | 0x0200 | 0x0400;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}
fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    let SyscallAction::ReturnToUser(v) = r.dispatch(p, &f, st) else { panic!("expected ReturnToUser") };
    v
}
fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    let SyscallAction::ReturnBsdError(c) = r.dispatch(p, &f, st) else { panic!("expected ReturnBsdError") };
    c
}
type TestEnv = (Arc<IoRegistry>, Arc<IokitMigServer>, Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>);
fn new_test_env(pid: u32) -> TestEnv {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(true);
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    (reg, mig, vfs, router, proc)
}
fn vm_alloc(proc: &BsdProcess, size: usize) -> u64 {
    proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, size, 0, VmProt::RW).unwrap()
}
fn vm_write(proc: &BsdProcess, va: u64, data: &[u8]) { proc.task.vm.lock().write_user_bytes(va, data).unwrap(); }
fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> { proc.task.vm.lock().read_user_bytes(va, len).unwrap() }
fn write_user_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    vm_write(proc, va, &b);
}
struct CountingImmutableSource { cid: u64, bytes: Vec<u8>, reads: AtomicU64 }
impl CountingImmutableSource {
    fn from_bytes(bytes: Vec<u8>) -> Arc<Self> { Arc::new(Self { cid: alloc_file_page_cache_id(), bytes, reads: AtomicU64::new(0) }) }
    fn new_patterned(total_pages: usize) -> Arc<Self> {
        let mut bytes = vec![0u8; total_pages * PAGE_SIZE];
        for p in 0..total_pages {
            let tag = format!("W14_P{:03}_SHARED!", p);
            bytes[p * PAGE_SIZE..p * PAGE_SIZE + tag.len()].copy_from_slice(tag.as_bytes());
        }
        Self::from_bytes(bytes)
    }
}
impl FilePageSource for CountingImmutableSource {
    fn cache_id(&self) -> u64 { self.cid }
    fn file_len(&self) -> u64 { self.bytes.len() as u64 }
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let off = file_offset as usize;
        if off >= self.bytes.len() || dst.is_empty() { return Ok(0); }
        let n = (self.bytes.len() - off).min(dst.len());
        dst[..n].copy_from_slice(&self.bytes[off..off + n]);
        Ok(n)
    }
}
fn build_signed_test_macho(code_pages: usize, ident: &str) -> Vec<u8> {
    let text_bytes = code_pages * PAGE_SIZE;
    let mut img = vec![0u8; text_bytes];
    for (off, val) in [(0, 0xFEED_FACFu32), (4, 0x0100_0007), (8, 3), (12, 2), (16, 3), (20, 112), (32, 0x19), (36, 72), (88, 5), (92, 5), (104, 0x8000_0028), (108, 24)] {
        img[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
    img[40..46].copy_from_slice(b"__TEXT");
    img[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    img[64..72].copy_from_slice(&(text_bytes as u64).to_le_bytes());
    img[80..88].copy_from_slice(&(text_bytes as u64).to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    for p in 1..code_pages { img[p * PAGE_SIZE] = 0x90; img[p * PAGE_SIZE + 1] = (p as u8) ^ 0xA5; img[p * PAGE_SIZE + 16] = 0xC3; }
    img[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[132..136].copy_from_slice(&16u32.to_le_bytes());
    img[136..140].copy_from_slice(&(text_bytes as u32).to_le_bytes());
    let prov = build_macho_cs_superblob(&img, ident, 12, CS_ADHOC, None, None);
    img[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());
    img.extend_from_slice(&build_macho_cs_superblob(&img, ident, 12, CS_ADHOC, None, None));
    img
}

#[test]
fn test_m248_pte_borrowed_ro_cross_process_zero_copy_sharing_across_2mib_boundary() {
    let total_pages = 530usize; // > 512 pages: indices 510..516 cross 2 MiB boundary at index 512!
    let raw_src = CountingImmutableSource::new_patterned(total_pages);
    let src: Arc<dyn FilePageSource> = raw_src.clone();
    let (map_len, b1, b2) = (total_pages * PAGE_SIZE, 0x0000_0003_0000_0000u64, 0x0000_0003_4000_0000u64);

    let (mut vm1, mut vm2) = (TaskVmSpace::new(false), TaskVmSpace::new(false));
    vm1.set_eager_cached_prefault(true);
    vm2.set_eager_cached_prefault(true);
    assert_eq!(vm1.map_mmap_file_lazy(b1, true, map_len, VmProt::RX, Arc::clone(&src), 0, map_len as u64).unwrap(), b1);
    assert_eq!(vm2.map_mmap_file_lazy(b2, true, map_len, VmProt::RO, Arc::clone(&src), 0, map_len as u64).unwrap(), b2);

    assert_eq!(&vm1.read_user_bytes(b1 + 510 * (PAGE_SIZE as u64), 16).unwrap(), b"W14_P510_SHARED!");
    assert_eq!(&vm2.read_user_bytes(b2 + 510 * (PAGE_SIZE as u64), 16).unwrap(), b"W14_P510_SHARED!");
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 1);
    assert_eq!((vm1.resident_btree_entry_count(), vm2.resident_btree_entry_count()), (0, 0));

    for idx in 510..516usize {
        let (off, tag) = ((idx * PAGE_SIZE) as u64, format!("W14_P{:03}_SHARED!", idx));
        assert_eq!(vm1.read_user_bytes(b1 + off, 16).unwrap(), tag.as_bytes());
        assert_eq!(vm2.read_user_bytes(b2 + off, 16).unwrap(), tag.as_bytes());
        assert_eq!(vm1.translate_borrowed_ro_vaddr(b1 + off).unwrap(), vm2.translate_borrowed_ro_vaddr(b2 + off).unwrap());
    }
    invalidate_global_page_cache_file(raw_src.cid);
}

#[test]
fn test_m248_pte_borrowed_ro_4level_pmap_and_cow_split_across_2mib_boundary_510_to_516() {
    assert_eq!(PTE_BORROWED_RO, 0x200);
    with_host_frame_arena(128, || {
        let mut shared_frames: Vec<PhysFrame> = (0..6).map(|_| alloc_frame().unwrap()).collect();
        let pas: Vec<u64> = shared_frames.iter().map(|f| f.phys_addr()).collect();
        let cow_priv = alloc_frame().unwrap();
        let (base_2m, span_va) = (0x0000_0001_0000_0000u64, 0x0000_0001_0000_0000u64 + 510 * (PAGE_SIZE as u64));
        {
            let (pmap1, pmap2) = (UserPmap::new().unwrap(), UserPmap::new().unwrap());
            assert_eq!(pmap1.map_4k_borrowed_ro_slice(span_va, &pas, PagePerms::USER_RX).unwrap(), 6);
            assert_eq!(pmap2.map_4k_borrowed_ro_slice(span_va, &pas, PagePerms::USER_RO).unwrap(), 6);
            assert_eq!(pmap2.pt_frame_count(), 4);
            let boundary_va = base_2m + 512 * (PAGE_SIZE as u64);
            assert_eq!(pmap2.set_perms_4k(boundary_va, PagePerms::USER_RW), Err(HalError::WxViolation));

            pmap2.map_4k(boundary_va, cow_priv.phys_addr(), PagePerms::USER_RW).unwrap();
            assert_eq!((pmap2.translate_borrowed_ro_4k(boundary_va), pmap2.translate(boundary_va)), (None, Some(cow_priv.phys_addr())));
            assert_eq!(pmap1.translate_borrowed_ro_4k(boundary_va), Some(pas[2]));
            for (slot, idx) in [(0, 510usize), (1, 511), (3, 513), (4, 514), (5, 515)] {
                assert_eq!(pmap2.translate_borrowed_ro_4k(base_2m + (idx * PAGE_SIZE) as u64), Some(pas[slot]));
            }
        }
        dealloc_frame(cow_priv);
        dealloc_frames_batch(&mut shared_frames);
        assert_eq!(allocated_frame_count(), 0);
    });

    let total_pages = 530usize;
    let raw_src = CountingImmutableSource::new_patterned(total_pages);
    let src: Arc<dyn FilePageSource> = raw_src.clone();
    let (map_len, b1, b2) = (total_pages * PAGE_SIZE, 0x0000_0003_8000_0000u64, 0x0000_0003_C000_0000u64);

    let (mut vm1, mut vm2) = (TaskVmSpace::new(false), TaskVmSpace::new(false));
    vm1.set_eager_cached_prefault(true);
    vm2.set_eager_cached_prefault(true);
    vm1.map_mmap_file_lazy(b1, true, map_len, VmProt::RO, Arc::clone(&src), 0, map_len as u64).unwrap();
    vm2.map_mmap_file_lazy(b2, true, map_len, VmProt::RO, Arc::clone(&src), 0, map_len as u64).unwrap();
    let _ = vm1.read_user_bytes(b1 + 510 * (PAGE_SIZE as u64), 16).unwrap();
    let _ = vm2.read_user_bytes(b2 + 510 * (PAGE_SIZE as u64), 16).unwrap();
    let borrowed_before = vm2.borrowed_ro_page_count();

    vm2.mprotect_region(b2 + 510 * (PAGE_SIZE as u64), 6 * PAGE_SIZE, VmProt::RW).unwrap();
    assert_eq!(vm2.resident_btree_entry_count(), 0);
    let cow_va = b2 + 512 * (PAGE_SIZE as u64);
    vm2.write_user_bytes(cow_va, b"W14_P512_COW_RW!").unwrap();
    assert_eq!((vm2.cow_faults_resolved, vm2.resident_btree_entry_count(), vm2.borrowed_ro_page_count()), (1, 1, borrowed_before - 1));
    assert!(vm2.translate_borrowed_ro_vaddr(cow_va).is_none());
    for idx in [510usize, 511, 513, 514, 515] {
        let off = (idx * PAGE_SIZE) as u64;
        assert_eq!(vm1.translate_borrowed_ro_vaddr(b1 + off), vm2.translate_borrowed_ro_vaddr(b2 + off));
    }
    assert_eq!(&vm2.read_user_bytes(cow_va, 16).unwrap(), b"W14_P512_COW_RW!");
    assert_eq!(&vm1.read_user_bytes(b1 + 512 * (PAGE_SIZE as u64), 16).unwrap(), b"W14_P512_SHARED!");
    invalidate_global_page_cache_file(raw_src.cid);
}

#[test]
fn test_m249_verified_code_page_source_unified_page_cache_read_consistency() {
    let macho = build_signed_test_macho(3, "com.apple.InstallAssistant.w14.unified");
    let count_src = CountingImmutableSource::from_bytes(macho.clone());
    let raw_src: Arc<dyn FilePageSource> = count_src.clone();

    let mut warm_pread = vec![0u8; macho.len()];
    assert_eq!(cached_streaming_read_at(&raw_src, 0, &mut warm_pread).unwrap(), macho.len());
    assert_eq!(warm_file_page_cache_range(&raw_src, 0, 3, false), 3);

    let cs = MachOCodeSignature::verify_page0_and_extract(&raw_src, true).expect("valid Page 0 CS");
    let reads_before_full_verify = count_src.reads.load(Ordering::SeqCst);
    assert_eq!(cs.verify_all_source_pages(&raw_src).unwrap(), 3);
    assert_eq!(count_src.reads.load(Ordering::SeqCst), reads_before_full_verify, "verify_all_source_pages must reuse cache");

    let verified_src = MachOCodeSignature::wrap_verified_source(Arc::clone(&raw_src), &cs);
    assert_eq!(verified_src.cache_id(), raw_src.cache_id());

    let (mut vm_ver, mut vm_raw) = (TaskVmSpace::new(false), TaskVmSpace::new(false));
    vm_ver.set_eager_cached_prefault(true);
    vm_raw.set_eager_cached_prefault(true);
    let va_ver = vm_ver.map_mmap_file_lazy(0, false, 3 * PAGE_SIZE, VmProt::RX, Arc::clone(&verified_src), 0, (3 * PAGE_SIZE) as u64).unwrap();
    let va_raw = vm_raw.map_mmap_file_lazy(0, false, 3 * PAGE_SIZE, VmProt::RO, Arc::clone(&raw_src), 0, (3 * PAGE_SIZE) as u64).unwrap();

    for p in 0..3usize {
        let (off, mut pread_buf) = (p * PAGE_SIZE, vec![0u8; PAGE_SIZE]);
        assert_eq!(cached_streaming_read_at(&verified_src, off as u64, &mut pread_buf).unwrap(), PAGE_SIZE);
        assert_eq!(&pread_buf[..], &macho[off..off + PAGE_SIZE]);
        assert_eq!(vm_ver.read_user_bytes(va_ver + off as u64, PAGE_SIZE).unwrap(), pread_buf);
        assert_eq!(vm_raw.read_user_bytes(va_raw + off as u64, PAGE_SIZE).unwrap(), pread_buf);
        assert_eq!(vm_ver.translate_borrowed_ro_vaddr(va_ver + off as u64), vm_raw.translate_borrowed_ro_vaddr(va_raw + off as u64));
    }
    assert_eq!(count_src.reads.load(Ordering::SeqCst), reads_before_full_verify);
    invalidate_global_page_cache_file(raw_src.cache_id());
}

#[test]
fn test_m249_verified_code_page_source_tampered_byte_eacces_rejection() {
    let mut tampered = build_signed_test_macho(2, "com.apple.StartupDisk.w14.tamper");
    tampered[PAGE_SIZE + 0x10] ^= 0xFF;

    let (_reg, _mig, vfs, router, proc) = new_test_env(1410);
    let bad_path = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk";
    vfs.insert_file_with_mode(bad_path, 0o100755, tampered).unwrap();
    let raw_src = vfs.open_file_page_source(bad_path).unwrap();

    assert_eq!(warm_file_page_cache_range(&raw_src, 0, 2, false), 2);
    let cs = MachOCodeSignature::verify_page0_and_extract(&raw_src, true).expect("Page 0 intact");
    let verified_src = MachOCodeSignature::wrap_verified_source(Arc::clone(&raw_src), &cs);
    assert_ne!(verified_src.cache_id(), raw_src.cache_id());

    let mut probe = [0u8; PAGE_SIZE];
    assert_eq!(verified_src.read_at(0, &mut probe).unwrap(), PAGE_SIZE);
    assert_eq!(verified_src.read_at(PAGE_SIZE as u64, &mut probe), Err(KernReturn::ProtectionFailure));
    assert_eq!(Errno::from_kern_return(KernReturn::ProtectionFailure), Errno::Eacces);

    let mapped_va = proc.task.vm.lock()
        .map_mmap_file_lazy(0, false, 2 * PAGE_SIZE, VmProt::RO, Arc::clone(&verified_src), 0, (2 * PAGE_SIZE) as u64)
        .unwrap();

    let mut st = SyscallStats::default();
    let scratch_va = vm_alloc(&proc, 4096);
    write_user_cstr(&proc, scratch_va, "/private/var/root/w14_cs_sink.bin");
    let sink_fd = call_ok(&router, &proc, bsd(SYS_OPEN, scratch_va, DARWIN_O_CREAT_RDWR_TRUNC, 0o600, 0, 0, 0), &mut st) as u64;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, sink_fd, mapped_va, 64, 0, 0, 0), &mut st), 64);
    assert_eq!(call_err(&router, &proc, bsd(SYS_WRITE, sink_fd, mapped_va + (PAGE_SIZE as u64), 64, 0, 0, 0), &mut st), Errno::Eacces.code());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, sink_fd, 0, 0, 0, 0, 0), &mut st), 0);
    invalidate_global_page_cache_file(raw_src.cache_id());
}

#[test]
fn test_m250_dylib_cache_immutable_paths_and_sysctl_proc_translated_parity() {
    let install_assistant = "/Install macOS Sequoia.app/Contents/MacOS/InstallAssistant";
    let install_fw = "/Install macOS Sequoia.app/Contents/Frameworks/OSInstallerSetup.framework/Versions/A/OSInstallerSetup";
    let startup_disk = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk";
    for path in [install_assistant, install_fw, startup_disk] { assert!(is_cacheable_immutable_hfs_path(path)); }
    for mutable_path in ["/System/Volumes/Data/private/var/db/install.log", "/private/var/root/mutable.plist"] {
        assert!(!is_cacheable_immutable_hfs_path(mutable_path));
    }

    let vol_key = 0x5731_345F_4846_53usize;
    insert_cached_hfs_stat(vol_key, install_assistant, VfsStatInfo { mode: 0o100755, ino: 0x14_0250, size: 196_608, mtime_sec: 1_735_000_000, mtime_nsec: 0 });
    assert_eq!(lookup_cached_hfs_stat(vol_key, install_assistant).map(|s| s.ino), Some(0x14_0250));
    let missing_plug = "/Install macOS Sequoia.app/Contents/PlugIns/NonExistent.bundle";
    insert_cached_hfs_negative_path(vol_key, missing_plug);
    assert!(is_cached_hfs_negative_path(vol_key, missing_plug));
    invalidate_cached_hfs_path(install_assistant);
    invalidate_cached_hfs_path(missing_plug);
    assert!(lookup_cached_hfs_stat(vol_key, install_assistant).is_none() && !is_cached_hfs_negative_path(vol_key, missing_plug));

    let (_reg, _mig, _vfs, router, proc) = new_test_env(1411);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let key = "sysctl.proc_translated";
    write_user_cstr(&proc, sc, key);
    vm_write(&proc, sc + 0x100, &4u64.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTLBYNAME, sc, key.len() as u64, sc + 0x140, sc + 0x100, 0, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(vm_read(&proc, sc + 0x140, 4).try_into().unwrap()), 0);

    let mut n2o = [0u8; 8];
    n2o[4..8].copy_from_slice(&3i32.to_le_bytes());
    vm_write(&proc, sc + 0x200, &n2o);
    vm_write(&proc, sc + 0x240, &64u64.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTL, sc + 0x200, 2, sc + 0x280, sc + 0x240, sc, key.len() as u64), &mut st), 0);
    assert_eq!(u64::from_le_bytes(vm_read(&proc, sc + 0x240, 8).try_into().unwrap()), 8);
}
