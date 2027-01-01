#![forbid(unsafe_code)]

//! Wave 4 Track 10 — Darwin 25 `sysctl` `hw.optional.*`, `hw.perflevel0.*`,
//! cache & VM telemetry parity tests.

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SYS_SYSCTLBYNAME, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn make_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn alloc_scratch(proc: &Arc<BsdProcess>, bytes: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, bytes, 0xFFF, VmProt::RW)
        .unwrap()
}

fn sysctlbyname_raw(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    sc: u64,
    name: &str,
    cap: usize,
) -> Vec<u8> {
    let name_addr = sc;
    let out_addr = sc + 0x1000;
    let len_addr = sc + 0x2000;
    let mut name_bytes = name.as_bytes().to_vec();
    name_bytes.push(0);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(name_addr, &name_bytes).unwrap();
        vm.write_user_bytes(len_addr, &(cap as u64).to_le_bytes()).unwrap();
    }
    let frame = SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_SYSCTLBYNAME),
        arg0_rdi: name_addr,
        arg1_rsi: name.len() as u64,
        arg2_rdx: out_addr,
        arg3_r10: len_addr,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x0000_0001_0000_1200,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    let mut stats = SyscallStats::default();
    let action = router.dispatch(proc, &frame, &mut stats);
    match action {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, 0, "sysctl {name} failed"),
        other => panic!("unexpected action for {name}: {other:?}"),
    }
    let mut vm = proc.task.vm.lock();
    let len_bytes = vm.read_user_bytes(len_addr, 8).unwrap();
    let len = u64::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    vm.read_user_bytes(out_addr, len).unwrap()
}

fn make_proc() -> (Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(41001, 0, Arc::clone(&vfs), false);
    let sc = alloc_scratch(&proc, 0x4000);
    (proc, sc)
}

#[test]
fn wave4_hw_optional_x86_64h_and_unsupported_flags() {
    let router = make_router();
    let (proc, sc) = make_proc();

    for key in [
        "hw.optional.sse",
        "hw.optional.sse2",
        "hw.optional.sse3",
        "hw.optional.supplementalsse3",
        "hw.optional.sse4_1",
        "hw.optional.sse4_2",
        "hw.optional.popcnt",
        "hw.optional.pclmulqdq",
        "hw.optional.aes",
        "hw.optional.rdrand",
        "hw.optional.x86_64",
        "hw.optional.floatingpoint",
        "hw.optional.mmx",
    ] {
        let bytes = sysctlbyname_raw(&router, &proc, sc, key, 4);
        assert_eq!(bytes.len(), 4, "{key} length");
        assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 1, "{key} value");
    }

    for key in [
        "hw.optional.avx512f",
        "hw.optional.avx512cd",
        "hw.optional.avx512bw",
        "hw.optional.avx512dq",
        "hw.optional.avx512vl",
        "hw.optional.arm64",
        "hw.optional.amx_bf16",
        "hw.optional.amx_tile",
        "hw.optional.amx_int8",
    ] {
        let bytes = sysctlbyname_raw(&router, &proc, sc, key, 4);
        assert_eq!(bytes.len(), 4, "{key} length");
        assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 0, "{key} value");
    }
}

#[test]
fn wave4_hw_perflevel0_cache_and_vm_telemetry() {
    let router = make_router();
    let (proc, sc) = make_proc();

    for key in [
        "hw.perflevel0.physicalcpu",
        "hw.perflevel0.physicalcpu_max",
        "hw.perflevel0.logicalcpu",
        "hw.perflevel0.logicalcpu_max",
    ] {
        let bytes = sysctlbyname_raw(&router, &proc, sc, key, 4);
        assert!(i32::from_le_bytes(bytes.try_into().unwrap()) >= 1, "{key}");
    }

    for key in ["hw.perflevel0.l1icachesize", "hw.perflevel0.l1dcachesize"] {
        let bytes = sysctlbyname_raw(&router, &proc, sc, key, 8);
        assert_eq!(u64::from_le_bytes(bytes.try_into().unwrap()), 32_768, "{key}");
    }

    assert_eq!(
        u64::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "hw.perflevel0.l2cachesize", 8).try_into().unwrap()),
        262_144
    );
    assert_eq!(
        i32::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "hw.perflevel0.cpusperl2", 4).try_into().unwrap()),
        1
    );
    assert_eq!(
        sysctlbyname_raw(&router, &proc, sc, "hw.perflevel0.name", 64),
        b"Performance\0"
    );
    assert_eq!(
        i32::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "hw.nperflevels", 4).try_into().unwrap()),
        1
    );
    assert_eq!(
        u32::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "hw.cputhreadtype", 4).try_into().unwrap()),
        1
    );
    assert_eq!(
        u64::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "hw.cacheconfig", 8).try_into().unwrap()),
        1
    );
    assert_eq!(
        u64::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "hw.cachesize", 8).try_into().unwrap()),
        262_144
    );
    assert_eq!(
        sysctlbyname_raw(&router, &proc, sc, "vm.page_free_count", 4).len(),
        4
    );
    assert_eq!(
        sysctlbyname_raw(&router, &proc, sc, "vm.page_pageable_internal_count", 4).len(),
        4
    );
    assert_eq!(
        i32::from_le_bytes(sysctlbyname_raw(&router, &proc, sc, "vm.compressor_mode", 4).try_into().unwrap()),
        4
    );
}
