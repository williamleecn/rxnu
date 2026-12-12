#![forbid(unsafe_code)]

//! Stage M60 (`v11.0.0` GA) — External Integration Tests for Darwin `dyld` Shared Region
//! Multi-Mapping Slide v2/v3 Engine (`#294 shared_region_check_np`, `#536 shared_region_map_and_slide_2_np`,
//! `dyld_v1  x86_64h` header validation, `VM_PROT_ZF`, `VM_PROT_COW`) & Darwin System V Shared Memory
//! (`#262 shmat`, `#263 shmctl`, `#264 shmdt`, `#265 shmget`, 76-byte `#pragma pack(4)` `shmid_ds`,
//! `fork()` attachment inheritance, `execve`/`exit` detach, and `sysctl kern.shared_region_shm_summary`).

extern crate alloc;

use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::shared_region::{
    apply_slide_info_v2, apply_slide_info_v3, inspect_dyld_cache_header,
    DYLD_CACHE_SLIDE_PAGE_ATTR_END, DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA,
    DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE,
    SHARED_REGION_BASE_X86_64, SLIDE_V3_AUTH_BIT, VM_PROT_COW, VM_PROT_NOAUTH, VM_PROT_SLIDE,
    VM_PROT_ZF,
};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_SHARED_REGION_CHECK_NP,
    SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP, SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SYS_SHMGET,
    SYS_SYSCTLBYNAME,
};
use rxnu_bsd::sysv_shm::{
    DarwinShmidDs, DARWIN_SHMID_DS_SIZE, IPC_CREAT, IPC_EXCL, IPC_PRIVATE, IPC_RMID, IPC_SET,
    IPC_STAT, SHM_RDONLY, SHM_RND,
};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn make_bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0040,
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

fn new_router() -> Arc<XnuSyscallRouter> {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let mig = IokitMigServer::new(reg, exec);
    XnuSyscallRouter::new(mig)
}

fn assert_ok_zero(act: SyscallAction) {
    match act {
        SyscallAction::ReturnToUser(0) => {}
        other => panic!("expected ReturnToUser(0), got {:?}", other),
    }
}

fn assert_bsd_err(act: SyscallAction, err: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) if code == err.code() => {}
        other => panic!("expected ReturnBsdError({:?}), got {:?}", err, other),
    }
}

#[test]
fn test_slide_v2_extra_chains_and_slide_v3_auth_and_51bit_pointers() {
    let slide: u32 = 0x0080_0000;
    let mut seg_v2 = vec![0u8; 8192];

    let chain_a0: u64 = (2u64 << 48) | (SHARED_REGION_BASE_X86_64 + 0x2000);
    let chain_a1: u64 = 0;
    let chain_b0: u64 = SHARED_REGION_BASE_X86_64 + 0x3450;
    seg_v2[0x000..0x008].copy_from_slice(&chain_a0.to_le_bytes());
    seg_v2[0x008..0x010].copy_from_slice(&chain_a1.to_le_bytes());
    seg_v2[0x100..0x108].copy_from_slice(&chain_b0.to_le_bytes());
    seg_v2[0x1000..0x1008].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());

    let mut s_v2 = vec![0u8; 48];
    s_v2[0..4].copy_from_slice(&2u32.to_le_bytes());
    s_v2[4..8].copy_from_slice(&4096u32.to_le_bytes());
    s_v2[8..12].copy_from_slice(&40u32.to_le_bytes());
    s_v2[12..16].copy_from_slice(&2u32.to_le_bytes());
    s_v2[16..20].copy_from_slice(&44u32.to_le_bytes());
    s_v2[20..24].copy_from_slice(&2u32.to_le_bytes());
    s_v2[24..32].copy_from_slice(&0x00FF_0000_0000_0000u64.to_le_bytes());
    s_v2[40..42].copy_from_slice(&DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA.to_le_bytes());
    s_v2[42..44].copy_from_slice(&DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE.to_le_bytes());
    s_v2[44..46].copy_from_slice(&0u16.to_le_bytes());
    s_v2[46..48].copy_from_slice(&(DYLD_CACHE_SLIDE_PAGE_ATTR_END | (0x100 >> 2)).to_le_bytes());

    let n_v2 = apply_slide_info_v2(&mut seg_v2, &s_v2, slide).expect("slide v2");
    assert_eq!(n_v2, 3);
    assert_eq!(
        u64::from_le_bytes(seg_v2[0x000..0x008].try_into().unwrap()),
        SHARED_REGION_BASE_X86_64 + 0x2000 + (slide as u64)
    );
    assert_eq!(
        u64::from_le_bytes(seg_v2[0x008..0x010].try_into().unwrap()),
        0
    );
    assert_eq!(
        u64::from_le_bytes(seg_v2[0x100..0x108].try_into().unwrap()),
        SHARED_REGION_BASE_X86_64 + 0x3450 + (slide as u64)
    );
    assert_eq!(
        u64::from_le_bytes(seg_v2[0x1000..0x1008].try_into().unwrap()),
        0xDEAD_BEEF_CAFE_BABE
    );

    let mut seg_v3 = vec![0u8; 8192];
    let p_v3_0: u64 = SLIDE_V3_AUTH_BIT | (2u64 << 51) | 0x0001_2340;
    let p_v3_1: u64 = (0xABu64 << 43) | 0x0002_3450;
    seg_v3[0x1010..0x1018].copy_from_slice(&p_v3_0.to_le_bytes());
    seg_v3[0x1020..0x1028].copy_from_slice(&p_v3_1.to_le_bytes());

    let mut s_v3 = vec![0u8; 28];
    s_v3[0..4].copy_from_slice(&3u32.to_le_bytes());
    s_v3[4..8].copy_from_slice(&4096u32.to_le_bytes());
    s_v3[8..12].copy_from_slice(&2u32.to_le_bytes());
    s_v3[16..24].copy_from_slice(&SHARED_REGION_BASE_X86_64.to_le_bytes());
    s_v3[24..26].copy_from_slice(&DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE.to_le_bytes());
    s_v3[26..28].copy_from_slice(&0x0010u16.to_le_bytes());

    let n_v3 = apply_slide_info_v3(&mut seg_v3, &s_v3, slide).expect("slide v3");
    assert_eq!(n_v3, 2);
    assert_eq!(
        u64::from_le_bytes(seg_v3[0x1010..0x1018].try_into().unwrap()),
        SHARED_REGION_BASE_X86_64 + 0x0001_2340 + (slide as u64)
    );
    let expected_top = ((0xABu64 << 56) | 0x0002_3450)
        .wrapping_add(SHARED_REGION_BASE_X86_64)
        .wrapping_add(slide as u64);
    assert_eq!(
        u64::from_le_bytes(seg_v3[0x1020..0x1028].try_into().unwrap()),
        expected_top
    );
}

#[test]
fn test_dyld_cache_header_validation_and_native_shared_region_syscalls() {
    let mut bad_hdr = vec![0u8; 96];
    bad_hdr[0..16].copy_from_slice(b"dyld_v1   arm64e");
    assert_eq!(inspect_dyld_cache_header(&bad_hdr), Err(Errno::Einval));

    let vfs = RamFs::new(false);
    let router = new_router();
    let mut stats = SyscallStats::default();

    let proc = BsdProcess::spawn_new(600, 0, vfs.clone(), false);
    proc.task.set_single_user_null_bootstrap(true);
    let scratch_va = 0x2000_0000u64;
    proc.task
        .vm
        .lock()
        .map_fixed_range(scratch_va, 0x4000, &[0u8; 0x4000], VmProt::RW)
        .unwrap();

    assert_bsd_err(
        router.dispatch(
            &proc,
            &make_bsd_frame(SYS_SHARED_REGION_CHECK_NP, scratch_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Einval,
    );

    let mut cache_img = vec![0u8; 12288];
    cache_img[0..16].copy_from_slice(b"dyld_v1  x86_64h");
    cache_img[16..20].copy_from_slice(&96u32.to_le_bytes());
    cache_img[20..24].copy_from_slice(&4u32.to_le_bytes());
    cache_img[80..96].copy_from_slice(&[0x60; 16]);
    cache_img[0x1000..0x1008]
        .copy_from_slice(&(SHARED_REGION_BASE_X86_64 + 0x1800).to_le_bytes());
    cache_img[0x2000..0x2008]
        .copy_from_slice(&(SLIDE_V3_AUTH_BIT | 0x2400).to_le_bytes());

    let fd = proc
        .fds
        .lock()
        .open("/tmp/test_m60.cache", O_CREAT | O_RDWR)
        .unwrap();
    proc.fds.lock().write(fd, &cache_img).unwrap();
    let _ = proc.fds.lock().close(fd);
    let rfd = proc
        .fds
        .lock()
        .open("/tmp/test_m60.cache", O_RDONLY)
        .unwrap();

    let mut slide_v2 = [0u8; 42];
    slide_v2[0..4].copy_from_slice(&2u32.to_le_bytes());
    slide_v2[4..8].copy_from_slice(&4096u32.to_le_bytes());
    slide_v2[8..12].copy_from_slice(&40u32.to_le_bytes());
    slide_v2[12..16].copy_from_slice(&1u32.to_le_bytes());
    slide_v2[24..32].copy_from_slice(&0x00FF_0000_0000_0000u64.to_le_bytes());

    let mut slide_v3 = [0u8; 26];
    slide_v3[0..4].copy_from_slice(&3u32.to_le_bytes());
    slide_v3[4..8].copy_from_slice(&4096u32.to_le_bytes());
    slide_v3[8..12].copy_from_slice(&1u32.to_le_bytes());
    slide_v3[16..24].copy_from_slice(&SHARED_REGION_BASE_X86_64.to_le_bytes());

    let v2_va = scratch_va + 0x200;
    let v3_va = scratch_va + 0x300;
    let sf_va = scratch_va + 0x400;
    let maps_va = scratch_va + 0x500;
    let slide: u32 = 0x0060_0000;

    let mut sf_wire = [0u8; 12];
    sf_wire[0..4].copy_from_slice(&rfd.to_le_bytes());
    sf_wire[4..8].copy_from_slice(&4u32.to_le_bytes());
    sf_wire[8..12].copy_from_slice(&slide.to_le_bytes());

    let encode_map =
        |addr: u64, sz: u64, foff: u64, ssz: u64, sstart: u64, maxp: i32, initp: i32| {
            let mut m = [0u8; 48];
            m[0..8].copy_from_slice(&addr.to_le_bytes());
            m[8..16].copy_from_slice(&sz.to_le_bytes());
            m[16..24].copy_from_slice(&foff.to_le_bytes());
            m[24..32].copy_from_slice(&ssz.to_le_bytes());
            m[32..40].copy_from_slice(&sstart.to_le_bytes());
            m[40..44].copy_from_slice(&maxp.to_le_bytes());
            m[44..48].copy_from_slice(&initp.to_le_bytes());
            m
        };
    let mut maps_wire = Vec::new();
    maps_wire.extend_from_slice(&encode_map(
        SHARED_REGION_BASE_X86_64,
        4096,
        0,
        0,
        0,
        0x05,
        0x05,
    ));
    maps_wire.extend_from_slice(&encode_map(
        SHARED_REGION_BASE_X86_64 + 0x1000,
        4096,
        0x1000,
        slide_v2.len() as u64,
        v2_va,
        0x03 | VM_PROT_COW | VM_PROT_SLIDE,
        0x03,
    ));
    maps_wire.extend_from_slice(&encode_map(
        SHARED_REGION_BASE_X86_64 + 0x2000,
        4096,
        0x2000,
        slide_v3.len() as u64,
        v3_va,
        0x03 | VM_PROT_COW | VM_PROT_SLIDE | VM_PROT_NOAUTH,
        0x01,
    ));
    maps_wire.extend_from_slice(&encode_map(
        SHARED_REGION_BASE_X86_64 + 0x3000,
        4096,
        0,
        0,
        0,
        0x03 | VM_PROT_COW | VM_PROT_ZF,
        0x03,
    ));

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(v2_va, &slide_v2).unwrap();
        vm.write_user_bytes(v3_va, &slide_v3).unwrap();
        vm.write_user_bytes(sf_va, &sf_wire).unwrap();
        vm.write_user_bytes(maps_va, &maps_wire).unwrap();
    }

    assert_ok_zero(router.dispatch(
        &proc,
        &make_bsd_frame(
            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP,
            1,
            sf_va,
            4,
            maps_va,
            0,
            0,
        ),
        &mut stats,
    ));

    assert_ok_zero(router.dispatch(
        &proc,
        &make_bsd_frame(SYS_SHARED_REGION_CHECK_NP, scratch_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    let check_base = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let expected_base = SHARED_REGION_BASE_X86_64 + (slide as u64);
    assert_eq!(check_base, expected_base);

    let other_native = BsdProcess::spawn_new(601, 0, vfs.clone(), false);
    other_native.task.set_single_user_null_bootstrap(true);
    assert_bsd_err(
        router.dispatch(
            &other_native,
            &make_bsd_frame(SYS_SHARED_REGION_CHECK_NP, scratch_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Einval,
    );
}

#[test]
fn test_sysv_shm_syscalls_fork_inheritance_rmid_and_sysctl_summary() {
    let vfs = RamFs::new(false);
    let router = new_router();
    let mut stats = SyscallStats::default();

    let parent = BsdProcess::spawn_new(700, 0, vfs.clone(), false);
    parent.task.set_single_user_null_bootstrap(true);
    let ubuf_va = 0x3000_0000u64;
    parent
        .task
        .vm
        .lock()
        .map_fixed_range(ubuf_va, 0x2000, &[0u8; 0x2000], VmProt::RW)
        .unwrap();

    let key = 0x1100_0060i32;
    let SyscallAction::ReturnToUser(shmid_i64) = router.dispatch(
        &parent,
        &make_bsd_frame(
            SYS_SHMGET,
            key as u64,
            8192,
            (IPC_CREAT | IPC_EXCL | 0o640) as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ) else {
        panic!("shmget failed");
    };
    let shmid = shmid_i64 as i32;
    assert!(shmid > 0);

    assert_bsd_err(
        router.dispatch(
            &parent,
            &make_bsd_frame(
                SYS_SHMGET,
                key as u64,
                8192,
                (IPC_CREAT | IPC_EXCL | 0o640) as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        Errno::Eexist,
    );

    let SyscallAction::ReturnToUser(shm_va_i64) = router.dispatch(
        &parent,
        &make_bsd_frame(
            SYS_SHMAT,
            shmid as u64,
            0x4500_0123,
            SHM_RND as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ) else {
        panic!("shmat failed");
    };
    let shm_va = shm_va_i64 as u64;
    assert_eq!(shm_va, 0x4500_0000);

    parent
        .task
        .vm
        .lock()
        .write_user_bytes(shm_va, b"RXNU_SYSV_SHM_PARENT")
        .unwrap();

    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_STAT as u64, ubuf_va, 0, 0, 0),
        &mut stats,
    ));
    let raw_ds = parent
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf_va, DARWIN_SHMID_DS_SIZE)
        .unwrap();
    let mut ds = DarwinShmidDs::decode(&raw_ds).unwrap();
    assert_eq!(ds.shm_segsz, 8192);
    assert_eq!(ds.shm_cpid, 700);
    assert_eq!(ds.shm_lpid, 700);
    assert_eq!(ds.shm_nattch, 1);
    ds.mode = 0o660;
    parent
        .task
        .vm
        .lock()
        .write_user_bytes(ubuf_va, &ds.encode())
        .unwrap();
    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_SET as u64, ubuf_va, 0, 0, 0),
        &mut stats,
    ));

    let peer = BsdProcess::spawn_new(701, 0, vfs.clone(), false);
    let SyscallAction::ReturnToUser(peer_va_i64) = router.dispatch(
        &peer,
        &make_bsd_frame(SYS_SHMAT, shmid as u64, 0, SHM_RDONLY as u64, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("peer shmat failed");
    };
    let peer_va = peer_va_i64 as u64;
    let peer_seen = peer.task.vm.lock().read_user_bytes(peer_va, 20).unwrap();
    assert_eq!(&peer_seen, b"RXNU_SYSV_SHM_PARENT");

    // Second RW process attaches and mutates page 1 while child PID 702 inherits via fork()
    let writer = BsdProcess::spawn_new(703, 0, vfs.clone(), false);
    let SyscallAction::ReturnToUser(writer_va_i64) = router.dispatch(
        &writer,
        &make_bsd_frame(SYS_SHMAT, shmid as u64, 0, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("writer shmat failed");
    };
    let writer_va = writer_va_i64 as u64;
    writer
        .task
        .vm
        .lock()
        .write_user_bytes(writer_va + 4096, b"CHILD_PAGE1_SHARED!")
        .unwrap();
    assert_eq!(
        &parent
            .task
            .vm
            .lock()
            .read_user_bytes(shm_va + 4096, 19)
            .unwrap(),
        b"CHILD_PAGE1_SHARED!"
    );
    vfs.sysv_shm.inherit_on_fork(parent.pid, 702);

    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_STAT as u64, ubuf_va, 0, 0, 0),
        &mut stats,
    ));
    let ds4 = DarwinShmidDs::decode(
        &parent
            .task
            .vm
            .lock()
            .read_user_bytes(ubuf_va, DARWIN_SHMID_DS_SIZE)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ds4.shm_nattch, 4);

    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_RMID as u64, 0, 0, 0, 0),
        &mut stats,
    ));

    let SyscallAction::ReturnToUser(priv_id) = router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMGET, IPC_PRIVATE as u64, 4096, 0o600, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("IPC_PRIVATE shmget failed");
    };
    assert_ne!(priv_id as i32, shmid);
    let _ = router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, priv_id as u64, IPC_RMID as u64, 0, 0, 0, 0),
        &mut stats,
    );

    vfs.record_child_exit_for_proc(702, 700, 700, 0, 0);
    vfs.record_child_exit_for_proc(703, 700, 700, 0, 0);
    assert_ok_zero(router.dispatch(
        &peer,
        &make_bsd_frame(SYS_SHMDT, peer_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMDT, shm_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_bsd_err(
        router.dispatch(
            &parent,
            &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_STAT as u64, ubuf_va, 0, 0, 0),
            &mut stats,
        ),
        Errno::Einval,
    );

    let name = b"kern.shared_region_shm_summary\0";
    let name_va = ubuf_va + 0x200;
    let out_va = ubuf_va + 0x300;
    let len_va = ubuf_va + 0x700;
    {
        let mut vm = parent.task.vm.lock();
        vm.write_user_bytes(name_va, name).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(
            SYS_SYSCTLBYNAME,
            name_va,
            (name.len() - 1) as u64,
            out_va,
            len_va,
            0,
            0,
        ),
        &mut stats,
    ));
    let summary = parent
        .task
        .vm
        .lock()
        .read_user_cstring(out_va, 512)
        .unwrap();
    assert!(summary.contains("shm_active=0"), "summary={}", summary);
    assert!(summary.contains("shm_reclaimed=2"), "summary={}", summary);
}
