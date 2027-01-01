#![forbid(unsafe_code)]

//! Wave 5 Track 4: 16-Shard 64B-Aligned `IrqRwLock` `sdk_mmap` Registry Tests.
//!
//! Verifies concurrent `MAP_SHARED` & `MAP_PRIVATE` regular-file `mmap` across
//! 16+ distinct files, write/msync coherence, partial `munmap` splitting, and
//! process teardown drop semantics via `XnuSyscallRouter`.

use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::macos_cli_clang_git::drop_shared_file_mmaps_for_pid;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SYS_CLOSE, SYS_MMAP, SYS_MSYNC, SYS_MUNMAP, SYS_OPEN, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::{O_CREAT, O_RDWR, RamFs};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const MAP_SHARED: u64 = 0x0001;
const MAP_PRIVATE: u64 = 0x0002;
const PROT_READ_WRITE: u64 = 0x3;
const PROT_READ: u64 = 0x1;
const PAGE_BYTES: usize = 4096;
const FILE_COUNT: usize = 20;

fn make_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0000_1200,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn expect_ok(action: SyscallAction) -> i64 {
    match action {
        SyscallAction::ReturnToUser(v) if v >= 0 => v,
        other => panic!("expected syscall Ok, got {:?}", other),
    }
}

fn alloc_scratch(proc: &Arc<BsdProcess>, bytes: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, bytes, VmProt::RW)
        .expect("alloc scratch")
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut buf = s.as_bytes().to_vec();
    buf.push(0);
    proc.task.vm.lock().write_user_bytes(va, &buf).expect("write cstr");
}

#[test]
fn sharded_mmap_20_files_shared_private_coherence_and_munmap() {
    let router = make_router();
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp");

    // Create 20 distinct regular files (covering all 16 shm shards with collisions).
    let mut paths = Vec::with_capacity(FILE_COUNT);
    for i in 0..FILE_COUNT {
        let p = format!("/tmp/wave5_mmap_{i:02}.bin");
        let mut init = vec![0u8; PAGE_BYTES * 2];
        let hdr = format!("INIT_{i:02}_PAYLOAD");
        init[..hdr.len()].copy_from_slice(hdr.as_bytes());
        vfs.insert_file(&p, init).unwrap();
        paths.push(p);
    }

    let proc_writer = BsdProcess::spawn_new(4100, 0, Arc::clone(&vfs), false);
    let proc_reader = BsdProcess::spawn_new(4101, 0, Arc::clone(&vfs), false);
    let sc_w = alloc_scratch(&proc_writer, PAGE_BYTES);
    let sc_r = alloc_scratch(&proc_reader, PAGE_BYTES);
    let mut st_w = SyscallStats::default();
    let mut st_r = SyscallStats::default();

    let mut shared_vas = Vec::with_capacity(FILE_COUNT);
    let mut priv_vas = Vec::with_capacity(FILE_COUNT);

    for (i, path) in paths.iter().enumerate() {
        write_cstr(&proc_writer, sc_w, path);
        let fd_w = expect_ok(router.dispatch(
            &proc_writer,
            &bsd_frame(SYS_OPEN, sc_w, (O_RDWR | O_CREAT) as u64, 0o644, 0, 0, 0),
            &mut st_w,
        ));
        // Map 2 pages MAP_SHARED RW so we can test partial munmap split as well.
        let va_s = expect_ok(router.dispatch(
            &proc_writer,
            &bsd_frame(SYS_MMAP, 0, (PAGE_BYTES * 2) as u64, PROT_READ_WRITE, MAP_SHARED, fd_w as u64, 0),
            &mut st_w,
        )) as u64;
        let updated = format!("SYNC_{i:02}_UPDATED");
        proc_writer.task.vm.lock().write_user_bytes(va_s, updated.as_bytes()).unwrap();
        // Write to page 1 as well.
        let page1_tag = format!("PG1_{i:02}");
        proc_writer
            .task
            .vm
            .lock()
            .write_user_bytes(va_s + PAGE_BYTES as u64, page1_tag.as_bytes())
            .unwrap();
        assert_eq!(
            expect_ok(router.dispatch(
                &proc_writer,
                &bsd_frame(SYS_MSYNC, va_s, (PAGE_BYTES * 2) as u64, 0, 0, 0, 0),
                &mut st_w,
            )),
            0
        );
        let raw = vfs.read_file_bytes(path).unwrap();
        assert_eq!(&raw[..updated.len()], updated.as_bytes());
        assert_eq!(&raw[PAGE_BYTES..PAGE_BYTES + page1_tag.len()], page1_tag.as_bytes());

        // MAP_PRIVATE from a second process must observe the latest MAP_SHARED writes.
        write_cstr(&proc_reader, sc_r, path);
        let fd_r = expect_ok(router.dispatch(
            &proc_reader,
            &bsd_frame(SYS_OPEN, sc_r, O_RDWR as u64, 0, 0, 0, 0),
            &mut st_r,
        ));
        let va_p = expect_ok(router.dispatch(
            &proc_reader,
            &bsd_frame(SYS_MMAP, 0, PAGE_BYTES as u64, PROT_READ, MAP_PRIVATE, fd_r as u64, 0),
            &mut st_r,
        )) as u64;
        let obs = proc_reader.task.vm.lock().read_user_bytes(va_p, updated.len()).unwrap();
        assert_eq!(&obs[..], updated.as_bytes());

        assert_eq!(
            expect_ok(router.dispatch(&proc_writer, &bsd_frame(SYS_CLOSE, fd_w as u64, 0, 0, 0, 0, 0), &mut st_w)),
            0
        );
        assert_eq!(
            expect_ok(router.dispatch(&proc_reader, &bsd_frame(SYS_CLOSE, fd_r as u64, 0, 0, 0, 0, 0), &mut st_r)),
            0
        );
        shared_vas.push(va_s);
        priv_vas.push(va_p);
    }

    // Partial munmap of page 0 flushes dirty bytes; page 1 stays registered and flushes on exit/munmap.
    for (i, (&va_s, path)) in shared_vas.iter().zip(paths.iter()).enumerate() {
        let p0_final = format!("FINAL_{i:02}_PG0");
        proc_writer.task.vm.lock().write_user_bytes(va_s, p0_final.as_bytes()).unwrap();
        assert_eq!(
            expect_ok(router.dispatch(
                &proc_writer,
                &bsd_frame(SYS_MUNMAP, va_s, PAGE_BYTES as u64, 0, 0, 0, 0),
                &mut st_w,
            )),
            0
        );
        let p1_final = format!("FIN1_{i:02}");
        proc_writer
            .task
            .vm
            .lock()
            .write_user_bytes(va_s + PAGE_BYTES as u64, p1_final.as_bytes())
            .unwrap();
        assert_eq!(
            expect_ok(router.dispatch(
                &proc_writer,
                &bsd_frame(SYS_MUNMAP, va_s + PAGE_BYTES as u64, PAGE_BYTES as u64, 0, 0, 0, 0),
                &mut st_w,
            )),
            0
        );
        let raw = vfs.read_file_bytes(path).unwrap();
        assert_eq!(&raw[..p0_final.len()], p0_final.as_bytes());
        assert_eq!(&raw[PAGE_BYTES..PAGE_BYTES + p1_final.len()], p1_final.as_bytes());
    }

    for &va_p in &priv_vas {
        assert_eq!(
            expect_ok(router.dispatch(
                &proc_reader,
                &bsd_frame(SYS_MUNMAP, va_p, PAGE_BYTES as u64, 0, 0, 0, 0),
                &mut st_r,
            )),
            0
        );
    }
    drop_shared_file_mmaps_for_pid(proc_writer.pid);
    drop_shared_file_mmaps_for_pid(proc_reader.pid);
}

#[test]
fn sharded_mmap_concurrent_16_processes_distinct_files() {
    let router = make_router();
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp");

    let mut handles = Vec::new();
    for tid in 0..16u32 {
        let path = format!("/tmp/wave5_conc_{tid:02}.bin");
        vfs.insert_file(&path, vec![0xAAu8; PAGE_BYTES]).unwrap();
        let router_t = Arc::clone(&router);
        let vfs_t = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            let pid = 5200 + tid;
            let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs_t), false);
            let sc = alloc_scratch(&proc, PAGE_BYTES);
            let mut st = SyscallStats::default();
            write_cstr(&proc, sc, &path);
            let fd = expect_ok(router_t.dispatch(
                &proc,
                &bsd_frame(SYS_OPEN, sc, O_RDWR as u64, 0, 0, 0, 0),
                &mut st,
            ));
            let va_s = expect_ok(router_t.dispatch(
                &proc,
                &bsd_frame(SYS_MMAP, 0, PAGE_BYTES as u64, PROT_READ_WRITE, MAP_SHARED, fd as u64, 0),
                &mut st,
            )) as u64;
            let payload = format!("THREAD_{tid:02}_OK");
            proc.task.vm.lock().write_user_bytes(va_s, payload.as_bytes()).unwrap();
            assert_eq!(
                expect_ok(router_t.dispatch(
                    &proc,
                    &bsd_frame(SYS_MSYNC, va_s, PAGE_BYTES as u64, 0, 0, 0, 0),
                    &mut st,
                )),
                0
            );
            let va_p = expect_ok(router_t.dispatch(
                &proc,
                &bsd_frame(SYS_MMAP, 0, PAGE_BYTES as u64, PROT_READ, MAP_PRIVATE, fd as u64, 0),
                &mut st,
            )) as u64;
            let seen = proc.task.vm.lock().read_user_bytes(va_p, payload.len()).unwrap();
            assert_eq!(&seen[..], payload.as_bytes());
            assert_eq!(
                expect_ok(router_t.dispatch(
                    &proc,
                    &bsd_frame(SYS_MUNMAP, va_s, PAGE_BYTES as u64, 0, 0, 0, 0),
                    &mut st,
                )),
                0
            );
            assert_eq!(
                expect_ok(router_t.dispatch(
                    &proc,
                    &bsd_frame(SYS_MUNMAP, va_p, PAGE_BYTES as u64, 0, 0, 0, 0),
                    &mut st,
                )),
                0
            );
            assert_eq!(
                expect_ok(router_t.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0), &mut st)),
                0
            );
            drop_shared_file_mmaps_for_pid(pid);
            let on_disk = vfs_t.read_file_bytes(&path).unwrap();
            assert_eq!(&on_disk[..payload.len()], payload.as_bytes());
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
}
