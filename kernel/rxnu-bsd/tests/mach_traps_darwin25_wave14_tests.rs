#![forbid(unsafe_code)]

//! Wave 14 Track 3 Integration Tests:
//! Darwin 25 (`xnu-12377.121.6`) Mach Traps `-48` (`macx_swapon`), `-49` (`macx_swapoff`),
//! `-52` (`macx_backing_store_suspend`), `-53` (`macx_backing_store_recovery`),
//! `-88` (`_exclaves_ctl_trap`), and `-96` (`debug_control_port_for_pid`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_MACH};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;

const USER_RSP: u64 = 0x7FFF_5FBF_E000;

fn mach_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: 0,
        user_rip: 0x1000_0200,
        user_rsp: USER_RSP,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn new_env(
    pid: u32,
    uid: u32,
) -> (
    Arc<RamFs>,
    Arc<IokitMigServer>,
    Arc<XnuSyscallRouter>,
    Arc<BsdProcess>,
    u64,
) {
    let vfs = RamFs::new(false);
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
    mig.register_task(&proc.task);
    let base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    let _ = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(USER_RSP - 0x1000, false, true, 0x2000, 0, VmProt::RW)
        .unwrap();
    (vfs, mig, router, proc, base)
}

fn call_mach(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: &SyscallFrame) -> i64 {
    let mut st = SyscallStats::default();
    match router.dispatch(proc, f, &mut st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn test_wave14_debug_control_port_for_pid_trap_96() {
    let (vfs, mig, router, root_proc, root_base) = new_env(9601, 0);
    let peer_proc = BsdProcess::spawn_new(9602, 501, Arc::clone(&vfs), false);
    mig.register_task(&peer_proc.task);
    let peer_base = peer_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3900_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();

    let out_va = root_base + 0x100;
    let peer_out_va = peer_base + 0x100;

    // 1. Bad args: pid <= 0 or null output VA -> InvalidArgument
    assert_eq!(
        call_mach(
            &router,
            &root_proc,
            &mach_frame(96, root_proc.task_self_port.raw() as u64, 0, out_va, 0, 0)
        ),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        call_mach(
            &router,
            &root_proc,
            &mach_frame(96, root_proc.task_self_port.raw() as u64, 9601, 0, 0, 0)
        ),
        KernReturn::InvalidArgument.code() as i64
    );

    // 2. Null or invalid target_tport -> Failure
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(96, 0, 9601, out_va, 0, 0)),
        KernReturn::Failure.code() as i64
    );
    assert_eq!(
        call_mach(
            &router,
            &root_proc,
            &mach_frame(96, 0xDEAD_BEEF, 9601, out_va, 0, 0)
        ),
        KernReturn::Failure.code() as i64
    );

    // 3. Unprivileged caller targeting another PID -> Failure
    assert_eq!(
        call_mach(
            &router,
            &peer_proc,
            &mach_frame(
                96,
                peer_proc.task_self_port.raw() as u64,
                9601,
                peer_out_va,
                0,
                0
            )
        ),
        KernReturn::Failure.code() as i64
    );

    // 4. Unprivileged caller targeting self -> Success + valid Task port
    assert_eq!(
        call_mach(
            &router,
            &peer_proc,
            &mach_frame(
                96,
                peer_proc.task_self_port.raw() as u64,
                9602,
                peer_out_va,
                0,
                0
            )
        ),
        KernReturn::Success.code() as i64
    );
    let self_dbg_port = PortName(u32::from_le_bytes(
        peer_proc
            .task
            .vm
            .lock()
            .read_user_bytes(peer_out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    assert_ne!(self_dbg_port, PortName::NULL);
    let p_obj = peer_proc
        .task
        .ipc
        .lock()
        .lookup_receive_or_send(self_dbg_port)
        .unwrap();
    assert!(matches!(
        *p_obj.kobject(),
        KernelObject::Task { pid: 9602, uid: 501 }
    ));

    // 5. Root caller targeting nonexistent PID -> Failure
    assert_eq!(
        call_mach(
            &router,
            &root_proc,
            &mach_frame(
                96,
                root_proc.task_self_port.raw() as u64,
                99999,
                out_va,
                0,
                0
            )
        ),
        KernReturn::Failure.code() as i64
    );

    // 6. Root caller targeting live peer PID -> Success + Task port
    assert_eq!(
        call_mach(
            &router,
            &root_proc,
            &mach_frame(
                96,
                root_proc.task_self_port.raw() as u64,
                9602,
                out_va,
                0,
                0
            )
        ),
        KernReturn::Success.code() as i64
    );
    let peer_dbg_port = PortName(u32::from_le_bytes(
        root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    assert_ne!(peer_dbg_port, PortName::NULL);
    let peer_obj = root_proc
        .task
        .ipc
        .lock()
        .lookup_receive_or_send(peer_dbg_port)
        .unwrap();
    assert!(matches!(
        *peer_obj.kobject(),
        KernelObject::Task { pid: 9602, uid: 501 }
    ));

    // 7. Root caller with unmapped output VA -> InvalidAddress
    assert_eq!(
        call_mach(
            &router,
            &root_proc,
            &mach_frame(
                96,
                root_proc.task_self_port.raw() as u64,
                9602,
                0x1000_0000,
                0,
                0
            )
        ),
        KernReturn::InvalidAddress.code() as i64
    );
}

#[test]
fn test_wave14_macx_swap_and_backing_store_traps_48_49_52_53() {
    let (vfs, _mig, router, root_proc, root_base) = new_env(9610, 0);
    let user_proc = BsdProcess::spawn_new(9611, 501, Arc::clone(&vfs), false);
    let user_base = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3A00_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();

    vfs.mkdir("/var").ok();
    vfs.mkdir("/var/vm").ok();
    let swap_path = "/var/vm/swapfile_w14_t3";
    vfs.insert_file_with_mode(swap_path, 0o100600, vec![0u8; 4096])
        .unwrap();

    let path_va = root_base + 0x200;
    let missing_va = root_base + 0x300;
    let user_path_va = user_base + 0x200;
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(path_va, format!("{swap_path}\0").as_bytes())
        .unwrap();
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(missing_va, b"/var/vm/does_not_exist\0")
        .unwrap();
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_path_va, format!("{swap_path}\0").as_bytes())
        .unwrap();

    // Non-root rejected on all four traps
    assert_eq!(
        call_mach(&router, &user_proc, &mach_frame(48, user_path_va, 0, 4096, 1, 0)),
        KernReturn::NoAccess.code() as i64
    );
    assert_eq!(
        call_mach(&router, &user_proc, &mach_frame(49, user_path_va, 0, 0, 0, 0)),
        KernReturn::NoAccess.code() as i64
    );
    assert_eq!(
        call_mach(&router, &user_proc, &mach_frame(52, 1, 0, 0, 0, 0)),
        KernReturn::NoAccess.code() as i64
    );
    assert_eq!(
        call_mach(&router, &user_proc, &mach_frame(53, 9611, 0, 0, 0, 0)),
        KernReturn::NoAccess.code() as i64
    );

    // Invalid args & missing file on macx_swapon
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(48, 0, 0, 4096, 1, 0)),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(48, path_va, 0, (-1i32) as u32 as u64, 1, 0)),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(48, missing_va, 0, 4096, 1, 0)),
        KernReturn::Failure.code() as i64
    );

    // Live swapfile: swapon -> duplicate rejected -> swapoff -> second swapoff fails
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(48, path_va, 0, 4096, 1, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(48, path_va, 0, 4096, 1, 0)),
        KernReturn::NameExists.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(49, path_va, 0, 0, 0, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(49, path_va, 0, 0, 0, 0)),
        KernReturn::Failure.code() as i64
    );

    // Backing store suspend / resume & recovery
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(52, 1, 0, 0, 0, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(52, 0, 0, 0, 0, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(53, (-5i32) as u32 as u64, 0, 0, 0, 0)),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        call_mach(&router, &root_proc, &mach_frame(53, 9610, 0, 0, 0, 0)),
        KernReturn::Success.code() as i64
    );
}

#[test]
fn test_wave14_exclaves_ctl_trap_88() {
    let (_vfs, _mig, router, proc, _base) = new_env(9620, 0);

    // Per xnu-12377.121.6/osfmk/kern/exclaves.c:1303-1306 (#else CONFIG_EXCLAVES)
    // and existing mach_traps.rs:95, trap -88 returns KERN_NOT_SUPPORTED (46).
    assert_eq!(
        call_mach(&router, &proc, &mach_frame(88, 0, 0, 0, 0, 0)),
        KernReturn::NotSupported.code() as i64
    );
    assert_eq!(
        call_mach(
            &router,
            &proc,
            &mach_frame(88, proc.task_self_port.raw() as u64, 1, 0, 0, 0)
        ),
        KernReturn::NotSupported.code() as i64
    );
}
