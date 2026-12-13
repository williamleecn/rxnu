//! Stage M131 (`v25.1.0`, Phase XXVII) — External Host Integration Tests for Darwin Mach
//! 64-bit Exception State Delivery (`MIG 3413..3416`, `MIG 3432..3435`, `mach_exc 2405..2409`,
//! `X86ThreadState64Wire` 168B), `EXC_CORPSE_NOTIFY` Apple KCData (`0x59A2_5803`..`0xF191_58ED`)
//! Forensic Snapshot Engine, PID 1 `/sbin/launchd` Protection, `MAX_ACTIVE_CORPSES == 8` Cap,
//! `/dev/corpse` `ioctl` Bridge (`CorpseExcPortWire` 16B, `CorpseGenWire` 16B, `CorpseReadWire`
//! 16B), Process-Exit Lifecycle, and `sysctl [1, 212]` Summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_corpse_kcdata::*;
use rxnu_bsd::proc::{BsdProcess, DEFAULT_PIE_SLIDE};
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;
use rxnu_mach::KernReturn;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m131_01_mach_corpse_kcdata_constants_and_mig_bounds() {
    assert_eq!(DEV_CORPSE_PATH, "/dev/corpse");
    assert_eq!((KERN_MACH_CORPSE_KCDATA_SUMMARY_OID, CTL_KERN_MACH_CORPSE_KCDATA_SUMMARY), (212, 212));
    assert_eq!(
        (MIG_TASK_SET_EXCEPTION_PORTS, MIG_TASK_GET_EXCEPTION_PORTS, MIG_TASK_SWAP_EXCEPTION_PORTS, MIG_TASK_EXCEPTION_BLOCK_END),
        (3413, 3414, 3415, 3416)
    );
    assert_eq!(
        (MIG_TASK_GENERATE_CORPSE, MIG_TASK_MAP_CORPSE_INFO, MIG_TASK_REGISTER_DYLD_IMAGE_INFOS, MIG_TASK_MAP_CORPSE_INFO_64),
        (3432, 3433, 3434, 3435)
    );
    assert_eq!(
        (MIG_MACH_EXCEPTION_RAISE, MIG_MACH_EXCEPTION_RAISE_STATE, MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY),
        (2405, 2406, 2407)
    );
    assert_eq!(
        (MIG_MACH_EXCEPTION_RAISE_IDENTITY_PROTECTED, MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED),
        (2408, 2409)
    );

    for id in (3413..=3416).chain(3432..=3435) {
        assert!(MachCorpseKcdataSubsystem::is_task_corpse_or_exc_mig(id));
    }
    for out_id in [3412, 3417, 3431, 3436] {
        assert!(!MachCorpseKcdataSubsystem::is_task_corpse_or_exc_mig(out_id));
    }
    for id in 2405..=2409 {
        assert!(MachCorpseKcdataSubsystem::is_mach_exc_upcall_mig(id));
    }
    assert!(!MachCorpseKcdataSubsystem::is_mach_exc_upcall_mig(2404));
    assert!(!MachCorpseKcdataSubsystem::is_mach_exc_upcall_mig(2410));

    assert_eq!((EXC_BAD_ACCESS, EXC_CRASH, EXC_GUARD, EXC_CORPSE_NOTIFY), (1, 10, 12, 13));
    assert_eq!((EXC_MASK_CRASH, EXC_MASK_CORPSE_NOTIFY, EXC_MASK_VALID_ALL), (1 << 10, 1 << 13, 0x3FFE));
    assert_eq!(
        (EXCEPTION_DEFAULT, EXCEPTION_STATE, EXCEPTION_STATE_IDENTITY, MACH_EXCEPTION_CODES),
        (1, 2, 3, 0x8000_0000)
    );
    assert_eq!((X86_THREAD_STATE64_FLAVOR, X86_THREAD_STATE64_COUNT, X86_THREAD_STATE64_WIRE_LEN), (4, 42, 168));
    assert_eq!((X86_THREAD_STATE64_GPR_COUNT, X86_THREAD_STATE64_RSP_INDEX), (16, 7));
    assert_eq!((X86_THREAD_STATE64_USER_CS, X86_THREAD_STATE64_USER_RFLAGS), (0x2B, 0x202));

    assert_eq!((KCDATA_BUFFER_BEGIN_CORPSE, KCDATA_TYPE_BUFFER_END), (0x59A2_5803, 0xF191_58ED));
    assert_eq!(
        (KCDATA_TYPE_PID, KCDATA_TYPE_PROCNAME, KCDATA_TYPE_CRASH_SIG, KCDATA_TYPE_THREAD_STATE64),
        (0x0000_07D1, 0x0000_07D4, 0x0000_07E4, 0x0000_07E5)
    );
    assert_eq!((KCDATA_ITEM_HEADER_LEN, KCDATA_PROCNAME_LEN, MAX_ACTIVE_CORPSES, LAUNCHD_PID), (16, 16, 8, 1));
    assert_eq!(
        (CORPSE_IOC_SET_EXC_PORT, CORPSE_IOC_GEN_CORPSE, CORPSE_IOC_READ_KCDATA, CORPSE_IOC_REAP),
        (0x8010_4301, 0xC010_4302, 0xC010_4303, 0x8004_4304)
    );
    assert_eq!(
        (CORPSE_EXC_PORT_WIRE_LEN, CORPSE_GEN_WIRE_LEN, CORPSE_READ_WIRE_LEN, CORPSE_REAP_WIRE_LEN),
        (16, 16, 16, 4)
    );
}

#[test]
fn test_m131_02_x86_thread_state64_168b_and_corpse_16b_wire_codecs() {
    assert_eq!((X86ThreadState64Wire::SIZE, core::mem::size_of::<X86ThreadState64Wire>()), (168, 168));
    assert_eq!((CorpseExcPortWire::SIZE, core::mem::size_of::<CorpseExcPortWire>()), (16, 16));
    assert_eq!((CorpseGenWire::SIZE, core::mem::size_of::<CorpseGenWire>()), (16, 16));
    assert_eq!((CorpseReadWire::SIZE, core::mem::size_of::<CorpseReadWire>()), (16, 16));

    let mut ts = X86ThreadState64Wire::from_crash_rip_rsp(0x0001_0000_4321, 0x0000_7FFF_5FC0_0000);
    for i in 0..X86_THREAD_STATE64_GPR_COUNT {
        if i != X86_THREAD_STATE64_RSP_INDEX {
            ts.gprs[i] = 0xA000_0000_0000_0000 | (i as u64);
        }
    }
    ts.fs = 0x1111_2222;
    ts.gs = 0x3333_4444;
    let ts_raw = ts.encode();
    assert_eq!((ts_raw.len(), X86ThreadState64Wire::decode(&ts_raw)), (168, Some(ts)));
    assert_eq!(X86ThreadState64Wire::decode(&X86ThreadState64Wire::zeroed().encode()), Some(X86ThreadState64Wire::default()));
    assert_eq!((X86ThreadState64Wire::decode(&ts_raw[..167]), X86ThreadState64Wire::decode(&[])), (None, None));

    let exc_w = CorpseExcPortWire::new(
        EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY,
        0x4401,
        EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES,
        X86_THREAD_STATE64_FLAVOR,
    );
    let exc_raw = exc_w.encode();
    assert_eq!((exc_raw.len(), CorpseExcPortWire::decode(&exc_raw)), (16, Some(exc_w)));
    assert_eq!(CorpseExcPortWire::decode(&CorpseExcPortWire::zeroed().encode()), Some(CorpseExcPortWire::default()));
    assert_eq!((CorpseExcPortWire::decode(&exc_raw[..15]), CorpseExcPortWire::decode(&[])), (None, None));

    let mut gen_w = CorpseGenWire::new_req(13120, 11);
    gen_w.out_corpse_id = 3;
    gen_w.out_kcdata_bytes = 288;
    let gen_raw = gen_w.encode();
    assert_eq!((gen_raw.len(), CorpseGenWire::decode(&gen_raw)), (16, Some(gen_w)));
    assert_eq!(CorpseGenWire::decode(&CorpseGenWire::zeroed().encode()), Some(CorpseGenWire::default()));
    assert_eq!((CorpseGenWire::decode(&gen_raw[..15]), CorpseGenWire::decode(&[])), (None, None));

    let read_w = CorpseReadWire::new(3, 512, 0x0000_4C00_2000);
    let read_raw = read_w.encode();
    assert_eq!((read_raw.len(), CorpseReadWire::decode(&read_raw)), (16, Some(read_w)));
    assert_eq!(CorpseReadWire::decode(&CorpseReadWire::zeroed().encode()), Some(CorpseReadWire::default()));
    assert_eq!((CorpseReadWire::decode(&read_raw[..15]), CorpseReadWire::decode(&[])), (None, None));

    let hdr = encode_kcdata_item_header(KCDATA_TYPE_THREAD_STATE64, 168, 4);
    assert_eq!(decode_kcdata_item_header(&hdr), Some((KCDATA_TYPE_THREAD_STATE64, 168, 4)));
    assert_eq!(decode_kcdata_item_header(&hdr[..15]), None);
}

#[test]
fn test_m131_03_set_exception_ports_raw_and_lookup_exception_port_for_type() {
    let sub = MachCorpseKcdataSubsystem::new();
    let pid = 13130u32;

    for bad_mask in [0, 1, 1 << 14, EXC_MASK_VALID_ALL | 1] {
        assert_eq!(sub.set_exception_ports_raw(pid, bad_mask, 0x101, EXCEPTION_DEFAULT, 0), Err(KernReturn::InvalidArgument));
    }
    for bad_beh in [0, 4, MACH_EXCEPTION_CODES, MACH_EXCEPTION_CODES | 4] {
        assert_eq!(sub.set_exception_ports_raw(pid, EXC_MASK_CRASH, 0x101, bad_beh, 0), Err(KernReturn::InvalidArgument));
    }
    for bad_flavor in [-1, 1, 5] {
        assert_eq!(sub.set_exception_ports_raw(pid, EXC_MASK_CRASH, 0x101, EXCEPTION_STATE, bad_flavor), Err(KernReturn::InvalidArgument));
    }
    assert_eq!(sub.exc_port_sets_count(), 0);

    let beh64 = EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES;
    assert_eq!(
        sub.set_exception_ports_raw(pid, EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY, 0x5501, beh64, X86_THREAD_STATE64_FLAVOR),
        Ok(())
    );
    assert_eq!(sub.exc_port_sets_count(), 1);
    assert_eq!((sub.lookup_exception_port_for_type(pid, 0), sub.lookup_exception_port_for_type(pid, 14)), (None, None));
    assert_eq!(sub.lookup_exception_port_for_type(pid, EXC_BAD_ACCESS), None);
    assert_eq!(sub.exc_deliveries_count(), 0);

    assert_eq!(sub.lookup_exception_port_for_type(pid, EXC_CRASH), Some((0x5501, beh64, X86_THREAD_STATE64_FLAVOR)));
    assert_eq!(sub.lookup_exception_port_for_type(pid, EXC_CORPSE_NOTIFY), Some((0x5501, beh64, X86_THREAD_STATE64_FLAVOR)));
    assert_eq!(sub.exc_deliveries_count(), 2);

    assert_eq!(sub.set_exception_ports_raw(pid, EXC_MASK_CRASH, 0x5502, EXCEPTION_DEFAULT, 0), Ok(()));
    assert_eq!(sub.lookup_exception_port_for_type(pid, EXC_CRASH), Some((0x5502, EXCEPTION_DEFAULT, 0)));
    assert_eq!(sub.lookup_exception_port_for_type(pid, EXC_CORPSE_NOTIFY), Some((0x5501, beh64, X86_THREAD_STATE64_FLAVOR)));
}

#[test]
fn test_m131_04_generate_corpse_kcdata_raw_pid1_launchd_eperm_protection() {
    let sub = MachCorpseKcdataSubsystem::new();
    assert_eq!(sub.generate_corpse_kcdata_raw(0, "kernel_task", 11, 0x1000, 0x2000), Err(Errno::Eperm));
    assert_eq!(sub.generate_corpse_kcdata_raw(LAUNCHD_PID, "/sbin/launchd", 11, 0x1000, 0x2000), Err(Errno::Eperm));
    assert_eq!((sub.active_corpses_count(), sub.corpses_generated_count(), sub.kcdata_bytes_total()), (0, 0, 0));
}

#[test]
fn test_m131_05_generate_corpse_kcdata_authentic_stream_walk() {
    let sub = MachCorpseKcdataSubsystem::new();
    let (pid, sig, rip, rsp) = (13150u32, 11u32, 0x0001_0004_5678u64, 0x0000_7FFF_5FBF_E000u64);
    let (cid, blob) = sub.generate_corpse_kcdata_raw(pid, "SafariWebContentProcess", sig, rip, rsp).unwrap();
    assert_eq!((cid, blob.len()), (1, 288));

    let mut off = 0usize;
    let next_item = |buf: &[u8], cursor: &mut usize| -> (u32, u64, Vec<u8>) {
        let (tag, size, flags) = decode_kcdata_item_header(&buf[*cursor..]).unwrap();
        *cursor += KCDATA_ITEM_HEADER_LEN;
        let payload = buf[*cursor..*cursor + (size as usize)].to_vec();
        *cursor += size as usize;
        (tag, flags, payload)
    };

    let (t0, f0, p0) = next_item(&blob, &mut off);
    assert_eq!((t0, f0, p0.len()), (KCDATA_BUFFER_BEGIN_CORPSE, 0, 0));

    let (t1, f1, p1) = next_item(&blob, &mut off);
    assert_eq!((t1, f1, u32::from_le_bytes([p1[0], p1[1], p1[2], p1[3]])), (KCDATA_TYPE_PID, 0, pid));

    let (t2, f2, p2) = next_item(&blob, &mut off);
    assert_eq!((t2, f2, p2.len(), &p2[..15], p2[15]), (KCDATA_TYPE_PROCNAME, 0, KCDATA_PROCNAME_LEN, b"SafariWebConten" as &[u8], 0));

    let (t3, f3, p3) = next_item(&blob, &mut off);
    assert_eq!((t3, f3, p3.len()), (KCDATA_TYPE_THREAD_STATE64, X86_THREAD_STATE64_FLAVOR as u64, 168));
    let state64 = X86ThreadState64Wire::decode(&p3).unwrap();
    assert_eq!((state64.rip, state64.gprs[X86_THREAD_STATE64_RSP_INDEX]), (rip, rsp));
    assert_eq!((state64.cs, state64.rflags), (X86_THREAD_STATE64_USER_CS, X86_THREAD_STATE64_USER_RFLAGS));

    let (t4, f4, p4) = next_item(&blob, &mut off);
    assert_eq!((t4, f4, u32::from_le_bytes([p4[0], p4[1], p4[2], p4[3]])), (KCDATA_TYPE_CRASH_SIG, 0, sig));

    let (t5, f5, p5) = next_item(&blob, &mut off);
    assert_eq!((t5, f5, p5.len(), off), (KCDATA_TYPE_BUFFER_END, 0, 0, blob.len()));
}

#[test]
fn test_m131_06_max_active_corpses_8_enomem_cap_read_and_reap_lifecycle() {
    let sub = MachCorpseKcdataSubsystem::new();
    let mut cids = Vec::with_capacity(MAX_ACTIVE_CORPSES);

    for idx in 0..MAX_ACTIVE_CORPSES {
        let (cid, blob) = sub
            .generate_corpse_kcdata_raw(13160 + (idx as u32), "crash_worker", 6, 0x1_0000, 0x7FFF_0000)
            .unwrap();
        assert_eq!(sub.read_corpse_kcdata_raw(cid).unwrap(), blob);
        cids.push(cid);
    }
    assert_eq!(sub.active_corpses_count(), MAX_ACTIVE_CORPSES);
    assert_eq!(sub.generate_corpse_kcdata_raw(13199, "overflow_worker", 11, 0x1_0000, 0x7FFF_0000), Err(Errno::Enomem));
    assert_eq!((sub.read_corpse_kcdata_raw(9999), sub.reap_corpse_raw(9999)), (Err(Errno::Enoent), Err(Errno::Enoent)));

    assert_eq!(sub.reap_corpse_raw(cids[0]), Ok(()));
    assert_eq!((sub.reap_corpse_raw(cids[0]), sub.read_corpse_kcdata_raw(cids[0])), (Err(Errno::Enoent), Err(Errno::Enoent)));
    assert_eq!(sub.active_corpses_count(), MAX_ACTIVE_CORPSES - 1);

    let (new_cid, _) = sub.generate_corpse_kcdata_raw(13199, "overflow_worker", 11, 0x1_0000, 0x7FFF_0000).unwrap();
    assert!(new_cid > cids[MAX_ACTIVE_CORPSES - 1]);
    assert_eq!(sub.active_corpses_count(), MAX_ACTIVE_CORPSES);
    assert_eq!((sub.corpses_generated_count(), sub.corpses_reaped_count()), (9, 1));
}

#[test]
fn test_m131_07_ioctl_dev_corpse_set_exc_gen_read_kcdata_and_reap() {
    let sub = MachCorpseKcdataSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(13170, 501, Arc::clone(&vfs), false);
    *proc.comm.lock() = String::from("corpsectl");
    let va = map_user_rw(&proc, 0x4C00_0000, 4096);

    for cmd in [CORPSE_IOC_SET_EXC_PORT, CORPSE_IOC_GEN_CORPSE, CORPSE_IOC_READ_KCDATA, CORPSE_IOC_REAP] {
        assert_eq!(sub.ioctl_dev_corpse(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_corpse(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_GEN_CORPSE, 0xDEAD_0000, &proc), Err(Errno::Efault));

    let exc_w = CorpseExcPortWire::new(
        EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY,
        0x7701,
        EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES,
        X86_THREAD_STATE64_FLAVOR,
    );
    proc.task.vm.lock().write_user_bytes(va, &exc_w.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_SET_EXC_PORT, va, &proc), Ok(0));

    let gen_va = va + 0x40;
    proc.task.vm.lock().write_user_bytes(gen_va, &CorpseGenWire::new_req(0, 6).encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_GEN_CORPSE, gen_va, &proc), Ok(0));
    let gen_out = CorpseGenWire::decode(&read_user_vec(&proc, gen_va, CORPSE_GEN_WIRE_LEN)).unwrap();
    assert_eq!((gen_out.out_corpse_id, gen_out.out_kcdata_bytes, sub.exc_deliveries_count()), (1, 288, 1));

    let (read_va, kcbuf_va) = (va + 0x80, va + 0x200);
    proc.task.vm.lock().write_user_bytes(read_va, &CorpseReadWire::new(1, 288, 0).encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_READ_KCDATA, read_va, &proc), Err(Errno::Efault));

    proc.task.vm.lock().write_user_bytes(read_va, &CorpseReadWire::new(1, 0, kcbuf_va).encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_READ_KCDATA, read_va, &proc), Err(Errno::Einval));

    proc.task.vm.lock().write_user_bytes(read_va, &CorpseReadWire::new(1, 512, kcbuf_va).encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_READ_KCDATA, read_va, &proc), Ok(0));
    let kc = read_user_vec(&proc, kcbuf_va, 288);
    assert_eq!(decode_kcdata_item_header(&kc[0..16]), Some((KCDATA_BUFFER_BEGIN_CORPSE, 0, 0)));
    assert_eq!(decode_kcdata_item_header(&kc[272..288]), Some((KCDATA_TYPE_BUFFER_END, 0, 0)));
    assert_eq!(X86ThreadState64Wire::decode(&kc[84..252]).unwrap().rip, DEFAULT_PIE_SLIDE);

    let reap_va = va + 0xC0;
    proc.task.vm.lock().write_user_bytes(reap_va, &1u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_REAP, reap_va, &proc), Ok(0));
    assert_eq!(sub.active_corpses_count(), 0);
}

#[test]
fn test_m131_08_ioctl_dev_corpse_pid1_protection_and_cross_pid_fallback() {
    let sub = MachCorpseKcdataSubsystem::new();
    let vfs = RamFs::new(false);
    let monitor = BsdProcess::spawn_new(13180, 0, Arc::clone(&vfs), false);
    let _victim = BsdProcess::spawn_new(13181, 501, Arc::clone(&vfs), false);
    let va = map_user_rw(&monitor, 0x4C10_0000, 4096);

    monitor.task.vm.lock().write_user_bytes(va, &CorpseGenWire::new_req(LAUNCHD_PID, 9).encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_GEN_CORPSE, va, &monitor), Err(Errno::Eperm));

    sub.set_exception_ports_raw(
        monitor.pid,
        EXC_MASK_CORPSE_NOTIFY,
        0x8801,
        EXCEPTION_STATE | MACH_EXCEPTION_CODES,
        X86_THREAD_STATE64_FLAVOR,
    )
    .unwrap();
    monitor.task.vm.lock().write_user_bytes(va, &CorpseGenWire::new_req(13181, 10).encode()).unwrap();
    assert_eq!(sub.ioctl_dev_corpse(CORPSE_IOC_GEN_CORPSE, va, &monitor), Ok(0));
    let out = CorpseGenWire::decode(&read_user_vec(&monitor, va, CORPSE_GEN_WIRE_LEN)).unwrap();
    assert_eq!((out.out_corpse_id, out.out_kcdata_bytes, sub.exc_deliveries_count()), (1, 288, 1));
}

#[test]
fn test_m131_09_on_process_exit_preserves_postmortem_corpses_and_format_summary() {
    let sub = MachCorpseKcdataSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_corpses=0 exc_port_sets=0 exc_deliveries=0 corpses_gen=0 corpses_reaped=0 kcdata_bytes=0"
    );

    let (pid_exit, pid_keep) = (13190u32, 13191u32);
    sub.set_exception_ports_raw(pid_exit, EXC_MASK_CRASH, 0x9001, EXCEPTION_DEFAULT, 0).unwrap();
    sub.set_exception_ports_raw(
        pid_keep,
        EXC_MASK_CORPSE_NOTIFY,
        0x9002,
        EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES,
        X86_THREAD_STATE64_FLAVOR,
    )
    .unwrap();
    assert!(sub.lookup_exception_port_for_type(pid_exit, EXC_CRASH).is_some());

    let (c_exit, _) = sub.generate_corpse_kcdata_raw(pid_exit, "exiting_app", 11, 0x1_1000, 0x7FFF_1000).unwrap();
    let (c_keep, _) = sub.generate_corpse_kcdata_raw(pid_keep, "transient_app", 6, 0x1_2000, 0x7FFF_2000).unwrap();
    sub.reap_corpse_raw(c_keep).unwrap();

    sub.on_process_exit(pid_exit);

    assert_eq!(sub.lookup_exception_port_for_type(pid_exit, EXC_CRASH), None);
    assert!(sub.lookup_exception_port_for_type(pid_keep, EXC_CORPSE_NOTIFY).is_some());
    assert_eq!(sub.read_corpse_kcdata_raw(c_exit).unwrap().len(), 288);

    let expected =
        "active_corpses=1 exc_port_sets=2 exc_deliveries=2 corpses_gen=2 corpses_reaped=1 kcdata_bytes=576";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
