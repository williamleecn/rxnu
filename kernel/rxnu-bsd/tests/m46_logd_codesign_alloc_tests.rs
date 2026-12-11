//! Stage M46 (`v8.1.0`) — Integration Tests for:
//! 1. Pure-Rust Mach-O & Universal Fat (`0xCAFEBABE`) `codesign_allocate` engine (`codesign_alloc`).
//! 2. Static signed `MH_EXECUTE | MH_PIE` `exit(0)` boot-task stub & ad-hoc `sign_macho64_bytes_adhoc`.
//! 3. `SYS_FSTAT64_EXTENDED` `*xsecurity_size = 0` (`copyfile` / `codesign -f -s -`), `SYS_GETTIMEOFDAY`
//!    3rd-arg `mach_absolute_time` (`logd` `___gettimeofday_with_mach`), `SYS_SEMWAIT_SIGNAL` `ETIMEDOUT`
//!    (`Libc` `nanosleep`), quiet `kern.bootargs` (no `-v`), and asynchronous UART `Ctrl+C` (`0x03` -> `SIGINT`)!

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::amfi::{
    build_adhoc_signed_static_exit0_macho, is_cdhash_in_trust_cache,
    provision_adhoc_signed_macho_bytes, verify_and_cache_macho_path,
};
use rxnu_bsd::codesign::MachOCodeSignature;
use rxnu_bsd::codesign_alloc::{
    assure_macho64_signature_space, parse_codesign_allocate_cli, remove_macho64_signature_space,
    transform_macho_codesign_space, CodesignArchAllocSpec,
};
use rxnu_bsd::codesign_consts::{
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64_CS, CPU_TYPE_X86_64_CS,
    FAT_MAGIC_BE, LC_CODE_SIGNATURE,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::SIGINT;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_FSTAT64_EXTENDED, SYS_GETTIMEOFDAY, SYS_SEMWAIT_SIGNAL,
    SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDWR};
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;

fn make_syscall_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: 0x0200_0000u64 | (num as u64),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000,
        user_rsp: 0x2000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn make_unsigned_macho64(cputype: u32, cpusubtype: u32) -> Vec<u8> {
    let base_va: u64 = 0x0000_0001_0000_0000;
    let mut cmds = Vec::new();
    let push_seg =
        |c: &mut Vec<u8>, name: &[u8], va: u64, vmsz: u64, foff: u64, fsz: u64, prot: u32| {
            c.extend_from_slice(&0x19u32.to_le_bytes());
            c.extend_from_slice(&72u32.to_le_bytes());
            let mut nb = [0u8; 16];
            nb[..name.len()].copy_from_slice(name);
            c.extend_from_slice(&nb);
            c.extend_from_slice(&va.to_le_bytes());
            c.extend_from_slice(&vmsz.to_le_bytes());
            c.extend_from_slice(&foff.to_le_bytes());
            c.extend_from_slice(&fsz.to_le_bytes());
            c.extend_from_slice(&prot.to_le_bytes());
            c.extend_from_slice(&prot.to_le_bytes());
            c.extend_from_slice(&0u64.to_le_bytes());
        };
    push_seg(&mut cmds, b"__PAGEZERO", 0, base_va, 0, 0, 0);
    push_seg(&mut cmds, b"__TEXT", base_va, 0x1000, 0, 0x1000, 5);
    push_seg(
        &mut cmds,
        b"__DATA",
        base_va + 0x1000,
        0x1000,
        0x1000,
        0x1000,
        3,
    );
    push_seg(
        &mut cmds,
        b"__LINKEDIT",
        base_va + 0x2000,
        0x1000,
        0x2000,
        0x50,
        1,
    );
    cmds.extend_from_slice(&0x8000_0028u32.to_le_bytes()); // LC_MAIN
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&0x400u64.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());

    let mut img = vec![0u8; 0x2050];
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[4..8].copy_from_slice(&cputype.to_le_bytes());
    img[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes());
    img[16..20].copy_from_slice(&5u32.to_le_bytes());
    img[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    img[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes());
    img[32..32 + cmds.len()].copy_from_slice(&cmds);
    img[0x400..0x407].copy_from_slice(&[0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00, 0x02]);
    img
}

#[test]
fn test_m46_codesign_allocate_thin_and_fat_roundtrip() {
    let cli = parse_codesign_allocate_cli(&[
        "/usr/bin/codesign_allocate",
        "-i",
        "/tmp/in.bin",
        "-a",
        "x86_64",
        "1024",
        "-a",
        "arm64",
        "2048",
        "-p",
        "-o",
        "/tmp/out.bin",
    ])
    .expect("parse CLI");
    assert_eq!(cli.input_path, "/tmp/in.bin");
    assert_eq!(cli.output_path, "/tmp/out.bin");
    assert!(!cli.remove_signature);
    assert!(cli.pad_page_align);
    assert_eq!(cli.arch_specs.len(), 2);

    // 1. Thin 64-bit Mach-O allocate -> resize -> remove
    let thin = make_unsigned_macho64(CPU_TYPE_X86_64_CS, CPU_SUBTYPE_X86_64_ALL);
    assert!(MachOCodeSignature::find_lc_code_signature(&thin).is_none());

    let alloc1 = assure_macho64_signature_space(&thin, 1024).expect("alloc 1024B");
    let (sig_off, sig_len) =
        MachOCodeSignature::find_lc_code_signature(&alloc1).expect("LC_CODE_SIGNATURE added");
    assert_eq!(sig_off % 16, 0);
    assert_eq!(sig_len, 1024);
    assert_eq!(alloc1.len(), (sig_off as usize) + 1024);

    let alloc2 = assure_macho64_signature_space(&alloc1, 2048).expect("resize 2048B");
    let (sig_off2, sig_len2) =
        MachOCodeSignature::find_lc_code_signature(&alloc2).expect("LC_CODE_SIGNATURE resized");
    assert_eq!(sig_off2, sig_off);
    assert_eq!(sig_len2, 2048);

    let stripped = remove_macho64_signature_space(&alloc2).expect("remove -r");
    assert!(MachOCodeSignature::find_lc_code_signature(&stripped).is_none());

    // 2. Universal Fat (`0xCAFEBABE`) 2-slice (`x86_64` + `arm64`) 16 KiB slice alignment
    let arm_thin = make_unsigned_macho64(CPU_TYPE_ARM64_CS, CPU_SUBTYPE_ARM64_ALL);
    let mut fat = vec![0u8; 0x8000 + arm_thin.len()];
    fat[0..4].copy_from_slice(&FAT_MAGIC_BE.to_be_bytes());
    fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    fat[8..12].copy_from_slice(&CPU_TYPE_X86_64_CS.to_be_bytes());
    fat[12..16].copy_from_slice(&CPU_SUBTYPE_X86_64_ALL.to_be_bytes());
    fat[16..20].copy_from_slice(&0x4000u32.to_be_bytes());
    fat[20..24].copy_from_slice(&(thin.len() as u32).to_be_bytes());
    fat[24..28].copy_from_slice(&14u32.to_be_bytes());
    fat[0x4000..0x4000 + thin.len()].copy_from_slice(&thin);
    fat[28..32].copy_from_slice(&CPU_TYPE_ARM64_CS.to_be_bytes());
    fat[32..36].copy_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_be_bytes());
    fat[36..40].copy_from_slice(&0x8000u32.to_be_bytes());
    fat[40..44].copy_from_slice(&(arm_thin.len() as u32).to_be_bytes());
    fat[44..48].copy_from_slice(&14u32.to_be_bytes());
    fat[0x8000..0x8000 + arm_thin.len()].copy_from_slice(&arm_thin);

    let specs = [
        CodesignArchAllocSpec {
            cputype: CPU_TYPE_X86_64_CS,
            cpusubtype: Some(CPU_SUBTYPE_X86_64_ALL),
            alloc_size: 1024,
        },
        CodesignArchAllocSpec {
            cputype: CPU_TYPE_ARM64_CS,
            cpusubtype: Some(CPU_SUBTYPE_ARM64_ALL),
            alloc_size: 2048,
        },
    ];
    let fat_alloc = transform_macho_codesign_space(&fat, false, &specs).expect("fat alloc");
    let s0_off = u32::from_be_bytes(fat_alloc[16..20].try_into().unwrap()) as usize;
    let s0_sz = u32::from_be_bytes(fat_alloc[20..24].try_into().unwrap()) as usize;
    let s1_off = u32::from_be_bytes(fat_alloc[36..40].try_into().unwrap()) as usize;
    let s1_sz = u32::from_be_bytes(fat_alloc[40..44].try_into().unwrap()) as usize;
    assert_eq!(s0_off & 0x3FFF, 0);
    assert_eq!(s1_off & 0x3FFF, 0);
    assert_eq!(
        MachOCodeSignature::find_lc_code_signature(&fat_alloc[s0_off..s0_off + s0_sz])
            .unwrap()
            .1,
        1024
    );
    assert_eq!(
        MachOCodeSignature::find_lc_code_signature(&fat_alloc[s1_off..s1_off + s1_sz])
            .unwrap()
            .1,
        2048
    );

    let fat_removed = transform_macho_codesign_space(&fat_alloc, true, &[]).expect("fat remove");
    let r0_off = u32::from_be_bytes(fat_removed[16..20].try_into().unwrap()) as usize;
    let r0_sz = u32::from_be_bytes(fat_removed[20..24].try_into().unwrap()) as usize;
    assert!(MachOCodeSignature::find_lc_code_signature(&fat_removed[r0_off..r0_off + r0_sz]).is_none());
    let _ = LC_CODE_SIGNATURE;
}

#[test]
fn test_m46_static_exit0_stub_and_adhoc_signing_from_unsigned() {
    let vfs = RamFs::new(false);
    let stub = build_adhoc_signed_static_exit0_macho("com.apple.rxnu.bootstub")
        .expect("build signed exit0 Mach-O");
    vfs.insert_file_with_mode("/usr/sbin/BootCacheControl", 0o100755, stub)
        .expect("insert BootCacheControl");
    let (sig, pages) =
        verify_and_cache_macho_path(&vfs, "/usr/sbin/BootCacheControl").expect("verify stub");
    assert!(pages >= 2);
    assert_eq!(sig.identity, "com.apple.rxnu.bootstub");
    assert!(is_cdhash_in_trust_cache(&sig.cdhash));

    let unsigned = make_unsigned_macho64(CPU_TYPE_X86_64_CS, CPU_SUBTYPE_X86_64_ALL);
    let alloc_sig = provision_adhoc_signed_macho_bytes(
        &vfs,
        "/usr/bin/codesign_allocate",
        &unsigned,
        "com.apple.codesign_allocate",
    )
    .expect("sign unsigned Mach-O");
    assert_eq!(alloc_sig.identity, "com.apple.codesign_allocate");
    assert!(is_cdhash_in_trust_cache(&alloc_sig.cdhash));
}

#[test]
fn test_m46_fstatx_gettimeofday_mach_semwait_bootargs_and_ctrl_c_sigint() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    let shell = BsdProcess::spawn_new_with_ppid(10, 1, 0, Arc::clone(&vfs), false);
    let ping = BsdProcess::spawn_new_with_ppid(25, 10, 0, Arc::clone(&vfs), false);
    ping.pgid
        .store(25, core::sync::atomic::Ordering::Release);
    vfs.console_pty.set_foreground_pgid(25);

    assert!(vfs.ingest_console_serial_byte(0x03));
    assert!(ping.signals.lock().has_deliverable_signal());
    assert!(!shell.signals.lock().has_deliverable_signal());
    let disp = ping.signals.lock().take_next_disposition();
    assert!(matches!(
        disp,
        Some(rxnu_bsd::signal::SignalDisposition::TerminateDefault { sig: SIGINT })
    ));

    let fd = shell
        .fds
        .lock()
        .open("/tmp/fstatx.txt", O_CREAT | O_RDWR)
        .expect("open fstatx.txt");
    let scratch = shell
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            0x2000,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .expect("alloc scratch");
    let stat_va = scratch;
    let xsec_va = scratch + 0x200;
    let xsec_sz_va = scratch + 0x400;
    shell
        .task
        .vm
        .lock()
        .write_user_bytes(xsec_sz_va, &520u64.to_le_bytes())
        .unwrap();

    let mut stats = SyscallStats::default();
    let fstatx_frame =
        make_syscall_frame(SYS_FSTAT64_EXTENDED, fd as u64, stat_va, xsec_va, xsec_sz_va, 0, 0);
    assert!(matches!(
        router.dispatch(&shell, &fstatx_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let out_sz = u64::from_le_bytes(
        shell
            .task
            .vm
            .lock()
            .read_user_bytes(xsec_sz_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(out_sz, 0, "fstatx_np must zero *xsecurity_size when no ACL exists");

    let tv_va = scratch + 0x500;
    let mach_va = scratch + 0x520;
    let gtod_frame = make_syscall_frame(SYS_GETTIMEOFDAY, tv_va, 0, mach_va, 0, 0, 0);
    assert!(matches!(
        router.dispatch(&shell, &gtod_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let mach_abs = u64::from_le_bytes(
        shell
            .task
            .vm
            .lock()
            .read_user_bytes(mach_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!(mach_abs > 0, "___gettimeofday_with_mach must write nonzero mach_absolute_time");

    let semwait_frame = make_syscall_frame(SYS_SEMWAIT_SIGNAL, 0, 0, 1, 1, 0, 0);
    assert!(matches!(
        router.dispatch(&shell, &semwait_frame, &mut stats),
        SyscallAction::ReturnBsdError(code) if code == Errno::Etimedout.code()
    ));

    let mib_va = scratch + 0x600;
    let bootargs_va = scratch + 0x620;
    let len_va = scratch + 0x700;
    shell
        .task
        .vm
        .lock()
        .write_user_bytes(mib_va, &[1i32.to_le_bytes(), 102i32.to_le_bytes()].concat())
        .unwrap();
    shell
        .task
        .vm
        .lock()
        .write_user_bytes(len_va, &128u64.to_le_bytes())
        .unwrap();
    let sysctl_frame = make_syscall_frame(SYS_SYSCTL, mib_va, 2, bootargs_va, len_va, 0, 0);
    assert!(matches!(
        router.dispatch(&shell, &sysctl_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let bootargs = shell
        .task
        .vm
        .lock()
        .read_user_cstring(bootargs_va, 128)
        .unwrap();
    assert!(
        !bootargs.contains("-v"),
        "default multi-user kern.bootargs must omit -v, got: {}",
        bootargs
    );
}
