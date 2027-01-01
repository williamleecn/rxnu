#![forbid(unsafe_code)]

//! Wave 4 Track 7 integration tests: `_kernelrpc_mach_port_get_attributes_trap` (`-40`)
//! across all 4 XNU `osfmk/mach/port.h` flavors (`1`, `2`, `3`, `7`) and non-destructive
//! `#78 mincore` / `#75 madvise(MADV_ZERO)`.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_madvise_mincore::{
    VmMadviseMincoreSubsystem, MADV_ZERO, MINCORE_ANONYMOUS, MINCORE_INCORE, MINCORE_MODIFIED, MINCORE_REFERENCED,
    SYS_MADVISE, SYS_MINCORE, VM_ADV_PAGE_SIZE,
};
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES,
    SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{KernReturn, TASK_KERNEL_PORT};
use rxnu_mig_iokit::IokitMigServer;

fn mach_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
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

fn new_test_env(pid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, RamFs::new(false), false);
    let base = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4 * VM_ADV_PAGE_SIZE as usize, VmProt::RW)
        .unwrap();
    (router, proc, base)
}

#[test]
fn test_wave4_mach_port_get_attributes_all_flavors_and_guards() {
    let (router, proc, base) = new_test_env(9101);
    let recv = proc.task.ipc.lock().allocate_receive_port();
    let info_va = base;
    let cnt_va = base + 0x100;
    let mut stats = SyscallStats::default();

    let mut call = |flavor: u64, in_cnt: u32, info: u64, cnt: u64, name: u32| -> i64 {
        if cnt != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(cnt, &in_cnt.to_le_bytes())
                .unwrap();
        }
        match router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES,
                TASK_KERNEL_PORT as u64,
                name as u64,
                flavor,
                info,
                cnt,
            ),
            &mut stats,
        ) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("unexpected syscall action: {other:?}"),
        }
    };

    // Guard checks
    assert_eq!(call(1, 1, info_va, cnt_va, 0), KernReturn::InvalidName.code() as i64);
    assert_eq!(call(1, 1, info_va, 0, recv.raw()), KernReturn::InvalidAddress.code() as i64);
    assert_eq!(call(1, 1, 0, cnt_va, recv.raw()), KernReturn::InvalidAddress.code() as i64);
    assert_eq!(call(4, 17, info_va, cnt_va, recv.raw()), KernReturn::InvalidArgument.code() as i64);
    assert_eq!(call(99, 17, info_va, cnt_va, recv.raw()), KernReturn::InvalidArgument.code() as i64);
    assert_eq!(call(2, 2, info_va, cnt_va, recv.raw()), KernReturn::Failure.code() as i64);

    // Valid flavors: 1 (1w), 2 (10w), 3 (1w), 7 (17w)
    for (flavor, expected_words) in [(1u64, 1u32), (2, 10), (3, 1), (7, 17)] {
        assert_eq!(
            call(flavor, expected_words, info_va, cnt_va, recv.raw()),
            KernReturn::Success.code() as i64
        );
        let out_cnt = {
            let mut vm = proc.task.vm.lock();
            u32::from_le_bytes(vm.read_user_bytes(cnt_va, 4).unwrap().try_into().unwrap())
        };
        assert_eq!(out_cnt, expected_words);
    }
}

#[test]
fn test_wave4_mincore_and_madv_zero_are_non_destructive_on_lazy_pages() {
    let sub = VmMadviseMincoreSubsystem::new();
    let proc = BsdProcess::spawn_new(9102, 0, RamFs::new(false), false);
    let (va, vec_va) = {
        let mut vm = proc.task.vm.lock();
        let va = vm
            .map_mmap_anonymous_lazy(0, false, 2 * VM_ADV_PAGE_SIZE as usize, VmProt::RW)
            .unwrap();
        let vec_va = vm
            .map_mmap_anonymous_lazy(0, false, VM_ADV_PAGE_SIZE as usize, VmProt::RW)
            .unwrap();
        (va, vec_va)
    };

    // Calling mincore on untouched lazy pages must report 0 and NOT fault them in
    let res_before = proc.task.vm.lock().resident_page_count();
    assert_eq!(
        sub.handle_sys_mincore(&proc, &bsd_frame(SYS_MINCORE, va, 2 * VM_ADV_PAGE_SIZE, vec_va)),
        Ok(0)
    );
    let vec0 = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(vec_va, 2).unwrap()
    };
    assert_eq!(vec0, vec![0, 0]);
    // Only vec_va (1 page) may have faulted during copyout; lazy va pages stay unfaulted
    let res_after_untouched = proc.task.vm.lock().resident_page_count();
    assert_eq!(res_after_untouched, res_before + 1);

    // Fault page 0 only, keep page 1 untouched
    proc.task.vm.lock().write_user_bytes(va, &[0xAB]).unwrap();
    assert_eq!(
        sub.handle_sys_mincore(&proc, &bsd_frame(SYS_MINCORE, va, 2 * VM_ADV_PAGE_SIZE, vec_va)),
        Ok(0)
    );
    let vec1 = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(vec_va, 2).unwrap()
    };
    assert_eq!(vec1[0], MINCORE_INCORE | MINCORE_REFERENCED | MINCORE_MODIFIED | MINCORE_ANONYMOUS);
    assert_eq!(vec1[1], 0);
    let res_after_p0 = proc.task.vm.lock().resident_page_count();

    // MADV_ZERO zeroes resident page 0 without allocating untouched page 1
    assert_eq!(
        sub.handle_sys_madvise(
            &proc,
            &bsd_frame(SYS_MADVISE, va, 2 * VM_ADV_PAGE_SIZE, MADV_ZERO as u64)
        ),
        Ok(0)
    );
    assert_eq!(proc.task.vm.lock().resident_page_count(), res_after_p0);
    let v0 = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va, 1).unwrap()
    };
    assert_eq!(v0, vec![0]);
}
