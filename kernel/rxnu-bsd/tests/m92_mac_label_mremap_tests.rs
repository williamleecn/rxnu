//! Stage M92 (`v17.2.0`) — Host Integration Tests for Darwin MACF User Label Syscalls
//! (`#383 __mac_set_file`, `#386 __mac_get_proc`, `#387 __mac_set_proc`, `#388 __mac_get_fd`,
//! `#390 __mac_get_pid`), `#489 mremap_encrypted` FairPlay/XOR Page Decryption & Remap Engine,
//! and `sysctl` `[1, 173]` summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_OPEN, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_MAC_SET_FILE: u32 = 383;
const SYS_MAC_GET_PROC: u32 = 386;
const SYS_MAC_SET_PROC: u32 = 387;
const SYS_MAC_GET_FD: u32 = 388;
const SYS_MAC_GET_PID: u32 = 390;
const SYS_MREMAP_ENCRYPTED: u32 = 489;

const USER64_MAC_WIRE_LEN: usize = 16;
const MAC_LABEL_BUF_CAP: usize = 128;

const MREMAP_TARGET_VA: u64 = 0x1_4800_0000;
const MREMAP_PAGE_LEN: u64 = 4096;
const MREMAP_CRYPTID_XOR: u64 = 1;
const CPU_TYPE_X86_64: u64 = 0x0100_0007;
const CPU_SUBTYPE_X86_64_ALL: u64 = 3;
const MREMAP_XOR_KEY: u8 = 0xA5;
const KERN_MAC_LABEL_MREMAP_SUMMARY_OID: i32 = 173;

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

fn encode_user64_mac_wire(m_buflen: u64, m_string: u64) -> [u8; USER64_MAC_WIRE_LEN] {
    let mut out = [0u8; USER64_MAC_WIRE_LEN];
    out[0..8].copy_from_slice(&m_buflen.to_le_bytes());
    out[8..16].copy_from_slice(&m_string.to_le_bytes());
    out
}

fn write_mac_set_request(proc: &Arc<BsdProcess>, mac_va: u64, str_va: u64, label: &str) {
    let mut vm = proc.task.vm.lock();
    vm.write_user_bytes(str_va, &[0u8; MAC_LABEL_BUF_CAP]).unwrap();
    vm.write_user_bytes(str_va, label.as_bytes()).unwrap();
    let wire = encode_user64_mac_wire((label.len() + 1) as u64, str_va);
    vm.write_user_bytes(mac_va, &wire).unwrap();
}

fn prepare_mac_get_request(proc: &Arc<BsdProcess>, mac_va: u64, out_str_va: u64) {
    let mut vm = proc.task.vm.lock();
    vm.write_user_bytes(out_str_va, &[0u8; MAC_LABEL_BUF_CAP]).unwrap();
    let wire = encode_user64_mac_wire(MAC_LABEL_BUF_CAP as u64, out_str_va);
    vm.write_user_bytes(mac_va, &wire).unwrap();
}

fn read_mac_cstr(proc: &Arc<BsdProcess>, str_va: u64) -> String {
    let raw = proc.task.vm.lock().read_user_bytes(str_va, MAC_LABEL_BUF_CAP).unwrap();
    let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..nul_pos]).unwrap().to_owned()
}

#[test]
fn test_m92_mac_label_proc_pid_file_fd_mremap_encrypted_and_sysctl_summary() {
    assert_eq!(
        (SYS_OPEN, SYS_MAC_SET_FILE, SYS_MAC_GET_PROC, SYS_MAC_SET_PROC, SYS_MAC_GET_FD, SYS_MAC_GET_PID, SYS_MREMAP_ENCRYPTED),
        (5, 383, 386, 387, 388, 390, 489)
    );
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    let root_proc = BsdProcess::spawn_new(9201, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(9202, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4200_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let proc_label = "seatbelt/com.apple.sandboxd";
    let file_label = "quarantine/0083;safari";

    // 1. Non-root (`euid = 501`) `#387` (`__mac_set_proc`) returns `EPERM (1)`.
    write_mac_set_request(&user_proc, user_va, user_va + 0x40, proc_label);
    assert!(matches!(
        router.dispatch(&user_proc, &bsd_frame(SYS_MAC_SET_PROC, user_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // 2. Root `#387` sets `"seatbelt/com.apple.sandboxd"`, read back via `#386` and `#390`.
    let (mac_set_va, set_str_va) = (root_va, root_va + 0x40);
    let (mac_get_va, get_str_va) = (root_va + 0x100, root_va + 0x140);

    write_mac_set_request(&root_proc, mac_set_va, set_str_va, proc_label);
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_MAC_SET_PROC, mac_set_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    prepare_mac_get_request(&root_proc, mac_get_va, get_str_va);
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_MAC_GET_PROC, mac_get_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(read_mac_cstr(&root_proc, get_str_va), proc_label);

    prepare_mac_get_request(&root_proc, mac_get_va, get_str_va);
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_MAC_GET_PID, root_proc.pid as u64, mac_get_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(read_mac_cstr(&root_proc, get_str_va), proc_label);

    // 3. Create `/tmp/m92_target.bin`, set `"quarantine/0083;safari"` via `#383` (`__mac_set_file`),
    //    open FD via `SYS_OPEN (5)`, and read back via `#388` (`__mac_get_fd`).
    vfs.insert_file("/tmp/m92_target.bin", b"rxnu_m92_target".to_vec()).unwrap();
    let path_va = root_va + 0x200;
    root_proc.task.vm.lock().write_user_bytes(path_va, b"/tmp/m92_target.bin\0").unwrap();

    write_mac_set_request(&root_proc, mac_set_va, set_str_va, file_label);
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_MAC_SET_FILE, path_va, mac_set_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let fd = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_OPEN, path_va, 0, 0o644, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("SYS_OPEN /tmp/m92_target.bin failed: {:?}", other),
    };

    prepare_mac_get_request(&root_proc, mac_get_va, get_str_va);
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_MAC_GET_FD, fd, mac_get_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(read_mac_cstr(&root_proc, get_str_va), file_label);

    // 4. Map 4 KiB RW page at `0x1_4800_0000`, write XOR-encrypted `"RXNU"`, dispatch `#489`
    //    (`SYS_MREMAP_ENCRYPTED`), and verify in-place decryption to `b"RXNU"`.
    let mapped_enc_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(MREMAP_TARGET_VA, false, true, MREMAP_PAGE_LEN as usize, 0, VmProt::RW)
        .unwrap();
    assert_eq!(mapped_enc_va, MREMAP_TARGET_VA);

    let cipher = [
        b'R' ^ MREMAP_XOR_KEY,
        b'X' ^ MREMAP_XOR_KEY,
        b'N' ^ MREMAP_XOR_KEY,
        b'U' ^ MREMAP_XOR_KEY,
    ];
    root_proc.task.vm.lock().write_user_bytes(MREMAP_TARGET_VA, &cipher).unwrap();

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_MREMAP_ENCRYPTED,
                MREMAP_TARGET_VA,
                MREMAP_PAGE_LEN,
                MREMAP_CRYPTID_XOR,
                CPU_TYPE_X86_64,
                CPU_SUBTYPE_X86_64_ALL,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(
        root_proc.task.vm.lock().read_user_bytes(MREMAP_TARGET_VA, 4).unwrap().as_slice(),
        b"RXNU"
    );

    // 5. Query `sysctl [1, 173]` asserting exact Stage M92 telemetry counters.
    let (mib_va, len_va, sum_va) = (root_va + 0x400, root_va + 0x410, root_va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        let mib = [1i32.to_le_bytes(), KERN_MAC_LABEL_MREMAP_SUMMARY_OID.to_le_bytes()].concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let slen = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = root_proc.task.vm.lock().read_user_bytes(sum_va, slen.saturating_sub(1)).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "label_sets=2",
        "policy_denials=1",
        "mremap_calls=1",
        "decrypted_pages=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
