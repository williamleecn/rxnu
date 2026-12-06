//! `BsdProcess` & XNU-compliant `execve` image activator supporting per-process
//! isolated `CR3` (`UserPmap`), `LC_LOAD_DYLIB` (`MH_DYLIB`) loading, `LC_DYLD_EXPORTS_TRIE`
//! resolution, and `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64`) dynamic binding/rebasing.

use crate::errno::{BsdResult, Errno};
use crate::macho::{
    apply_chained_fixups_in_vm, map_macho64_into_vm, parse_macho64, LoadedDylibExports,
};
use crate::shared_region::SharedRegionState;
use crate::signal::SignalTable;
use crate::vfs::{FdTable, RamFs};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::{MachTaskContext, TaskVmSpace, VmProt};
use rxnu_mach::{IpcPort, KernelObject, PortName};

pub const USER_STACK_TOP_X86_64: u64 = 0x0000_7FFF_5FC0_0000;
pub const USER_STACK_SIZE_BYTES: usize = 64 * 1024;
pub const DEFAULT_PIE_SLIDE: u64 = 0x0001_0000;
pub const DEFAULT_DYLIB_BASE_X86_64: u64 = 0x0000_0001_2000_0000;

#[derive(Debug, Clone, Copy)]
pub struct ExecLaunchState {
    pub mh_execute_header_vaddr: u64,
    pub entry_rip: u64,
    pub initial_user_rsp: u64,
    pub dyld_header_vaddr: Option<u64>,
    pub loaded_dylib_count: usize,
    pub chained_binds: usize,
    pub chained_rebases: usize,
}

pub struct BsdProcess {
    pub pid: u32,
    pub uid: u32,
    pub slot: u64,
    pub task: Arc<MachTaskContext>,
    pub vfs: Arc<RamFs>,
    pub fds: IrqSpinLock<FdTable>,
    pub cwd: IrqSpinLock<String>,
    pub comm: Arc<IrqSpinLock<String>>,
    pub shared_region: IrqSpinLock<SharedRegionState>,
    pub pgid: Arc<AtomicU32>,
    pub sid: AtomicU32,
    pub cthread_tls_base: IrqSpinLock<u64>,
    pub signals: Arc<IrqSpinLock<SignalTable>>,
    next_tid: AtomicU64,
    pub host_self_port: PortName,
    pub task_self_port: PortName,
    pub thread_self_port: PortName,
}

impl BsdProcess {
    fn from_task(
        pid: u32,
        uid: u32,
        slot: u64,
        vfs: Arc<RamFs>,
        task: Arc<MachTaskContext>,
    ) -> Arc<Self> {
        let (host_self_port, task_self_port, thread_self_port) = {
            let mut ipc = task.ipc.lock();
            let hp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap();
            let tp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid, uid }))
                .unwrap();
            let thp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((pid as u64) << 8) | 1,
                    pid,
                }))
                .unwrap();
            (hp, tp, thp)
        };

        let pgid = Arc::new(AtomicU32::new(pid));
        let comm = Arc::new(IrqSpinLock::new(format!("proc-{}", pid)));
        let signals = Arc::new(IrqSpinLock::new(SignalTable::new()));
        vfs.register_process_signals(pid, uid, Arc::clone(&pgid), Arc::clone(&comm), &signals);
        Arc::new(Self {
            pid,
            uid,
            slot,
            task,
            fds: IrqSpinLock::new(FdTable::new_with_stdio(Arc::clone(&vfs))),
            cwd: IrqSpinLock::new(String::from("/")),
            comm,
            vfs,
            shared_region: IrqSpinLock::new(SharedRegionState::default()),
            pgid,
            sid: AtomicU32::new(pid),
            cthread_tls_base: IrqSpinLock::new(0),
            signals,
            next_tid: AtomicU64::new(((pid as u64) << 16) | 2),
            host_self_port,
            task_self_port,
            thread_self_port,
        })
    }

    pub fn spawn_new(
        pid: u32,
        uid: u32,
        vfs: Arc<RamFs>,
        use_hardware_pmap: bool,
    ) -> Arc<Self> {
        let slot = vfs.alloc_proc_slot();
        if use_hardware_pmap {
            vfs.shared_region_vm.lock().set_use_hardware_pmap(true);
        }
        let task = MachTaskContext::new_with_slot(pid, uid, use_hardware_pmap, slot);
        Self::from_task(pid, uid, slot, vfs, task)
    }

    /// Spawns a process with its own dedicated hardware `CR3` 4-level page table (`UserPmap`).
    pub fn spawn_isolated_cr3(pid: u32, uid: u32, vfs: Arc<RamFs>) -> BsdResult<Arc<Self>> {
        vfs.shared_region_vm.lock().set_use_hardware_pmap(true);
        let task = MachTaskContext::new_isolated_cr3(pid, uid).map_err(Errno::from_kern_return)?;
        Ok(Self::from_task(pid, uid, 0, vfs, task))
    }


    /// Clones this `BsdProcess` via hardware Copy-on-Write (`fork` `#2`), sharing all writable
    /// pages as read-only `SharedCowFrame`s across parent & child isolated `CR3` page tables!
    pub fn fork_cow_child(&self, child_pid: u32) -> BsdResult<Arc<Self>> {
        let child_task = self
            .task
            .fork_cow_from(child_pid)
            .map_err(Errno::from_kern_return)?;
        let (hp, tp, thp) = {
            let mut ipc = child_task.ipc.lock();
            let h = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap();
            let t = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                    pid: child_pid,
                    uid: self.uid,
                }))
                .unwrap();
            let th = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((child_pid as u64) << 8) | 1,
                    pid: child_pid,
                }))
                .unwrap();
            (h, t, th)
        };
        let cloned_fds = self.fds.lock().clone_for_fork();
        let cloned_cwd = self.cwd.lock().clone();
        let cloned_sr = self.shared_region.lock().clone();
        let cloned_tls = *self.cthread_tls_base.lock();
        let cloned_sigs = Arc::new(IrqSpinLock::new(self.signals.lock().clone()));
        let child_pgid = Arc::new(AtomicU32::new(self.pgid.load(Ordering::Acquire)));
        let child_comm = Arc::new(IrqSpinLock::new(self.comm.lock().clone()));
        let child_sid = self.sid.load(Ordering::Acquire);
        self.vfs.register_process_signals(
            child_pid,
            self.uid,
            Arc::clone(&child_pgid),
            Arc::clone(&child_comm),
            &cloned_sigs,
        );

        Ok(Arc::new(Self {
            pid: child_pid,
            uid: self.uid,
            slot: self.slot,
            task: child_task,
            vfs: Arc::clone(&self.vfs),
            fds: IrqSpinLock::new(cloned_fds),
            cwd: IrqSpinLock::new(cloned_cwd),
            comm: child_comm,
            shared_region: IrqSpinLock::new(cloned_sr),
            pgid: child_pgid,
            sid: AtomicU32::new(child_sid),
            cthread_tls_base: IrqSpinLock::new(cloned_tls),
            signals: cloned_sigs,
            next_tid: AtomicU64::new(((child_pid as u64) << 16) | 2),
            host_self_port: hp,
            task_self_port: tp,
            thread_self_port: thp,
        }))
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.task.vm.lock().cr3_phys()
    }

    pub fn alloc_tid(&self) -> u64 {
        self.next_tid.fetch_add(1, Ordering::Relaxed)
    }


    /// Replaces the calling process's user VM address space in place (`execve` `#59`)
    /// while preserving PID, open file descriptors, and current working directory!
    pub fn execve_replace_image(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let _ = self.vfs.read_file_bytes(exec_path)?; // Verify target exists BEFORE wiping old VM!
        self.task.vm.lock().reset_for_execve();
        *self.cthread_tls_base.lock() = 0;
        self.execve_from_vfs(exec_path, argv, envp)
    }

    pub fn execve_from_vfs(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let exe_bytes = self.vfs.read_file_bytes(exec_path)?;
        let parsed_exe = parse_macho64(&exe_bytes)?;
        *self.comm.lock() = String::from(argv.first().copied().unwrap_or(exec_path));

        let exe_slide = DEFAULT_PIE_SLIDE + self.slot * 0x0010_0000;
        let dyld_slide = self.slot * 0x0010_0000;
        let stack_top = USER_STACK_TOP_X86_64 - self.slot * 0x0002_0000;

        let mut vm = self.task.vm.lock();
        let loaded_exe = map_macho64_into_vm(&exe_bytes, &parsed_exe, &mut vm, exe_slide)?;

        // Load all dependent `MH_DYLIB` images (`LC_LOAD_DYLIB`) and apply `LC_DYLD_CHAINED_FIXUPS`!
        let mut dylib_blobs: Vec<(u64, Arc<Vec<u8>>, usize, usize)> =
            Vec::with_capacity(parsed_exe.loaded_dylibs.len());
        for (idx, dylib_path) in parsed_exe.loaded_dylibs.iter().enumerate() {
            let dylib_bytes = self.vfs.read_file_bytes(dylib_path)?;
            let parsed_dylib = parse_macho64(&dylib_bytes)?;
            let dylib_slide = DEFAULT_DYLIB_BASE_X86_64
                + self.slot * 0x0100_0000
                + (idx as u64) * 0x0020_0000;
            let mapped_dylib =
                map_macho64_into_vm(&dylib_bytes, &parsed_dylib, &mut vm, dylib_slide)?;
            let (trie_off, trie_end) = if let Some(r) = parsed_dylib.exports_trie {
                let s = r.dataoff as usize;
                let e = s
                    .checked_add(r.datasize as usize)
                    .ok_or(Errno::Enoexec)?;
                if e > dylib_bytes.len() {
                    return Err(Errno::Enoexec);
                }
                (s, e)
            } else {
                (0, 0)
            };
            dylib_blobs.push((mapped_dylib.mh_header_vaddr, dylib_bytes, trie_off, trie_end));
        }

        let dylib_refs: Vec<LoadedDylibExports<'_>> = dylib_blobs
            .iter()
            .map(|(hdr_va, bytes, s, e)| LoadedDylibExports {
                mh_header_vaddr: *hdr_va,
                exports_trie: &bytes[*s..*e],
            })
            .collect();

        let (chained_binds, chained_rebases) = apply_chained_fixups_in_vm(
            &exe_bytes,
            &parsed_exe,
            loaded_exe.mh_header_vaddr,
            loaded_exe.slide,
            &dylib_refs,
            &mut vm,
        )?;

        let (entry_rip, dyld_header_vaddr) = if let Some(ref dyld_path) = loaded_exe.dylinker_path {
            let dyld_bytes = self.vfs.read_file_bytes(dyld_path)?;
            let parsed_dyld = parse_macho64(&dyld_bytes)?;
            let loaded_dyld = map_macho64_into_vm(&dyld_bytes, &parsed_dyld, &mut vm, dyld_slide)?;
            let rip = loaded_dyld.direct_entry_rip.ok_or(Errno::Enoexec)?;
            (rip, Some(loaded_dyld.mh_header_vaddr))
        } else {
            let rip = loaded_exe.direct_entry_rip.ok_or(Errno::Enoexec)?;
            (rip, None)
        };

        let apple_entry = format!("executable_path={}", exec_path);
        let apple_slice = [apple_entry.as_str()];
        let initial_user_rsp = build_xnu_execve_stack_at(
            &mut vm,
            stack_top,
            loaded_exe.mh_header_vaddr,
            argv,
            envp,
            &apple_slice,
        )?;

        Ok(ExecLaunchState {
            mh_execute_header_vaddr: loaded_exe.mh_header_vaddr,
            entry_rip,
            initial_user_rsp,
            dyld_header_vaddr,
            loaded_dylib_count: dylib_blobs.len(),
            chained_binds,
            chained_rebases,
        })
    }
}

pub fn build_xnu_execve_stack(
    vm: &mut TaskVmSpace,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    build_xnu_execve_stack_at(
        vm,
        USER_STACK_TOP_X86_64,
        mh_execute_header_va,
        argv,
        envp,
        apple,
    )
}

pub fn build_xnu_execve_stack_at(
    vm: &mut TaskVmSpace,
    stack_top: u64,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    let stack_base = stack_top - (USER_STACK_SIZE_BYTES as u64);
    let mut stack_buf = vec![0u8; USER_STACK_SIZE_BYTES];
    let mut str_cursor = USER_STACK_SIZE_BYTES - PAGE_SIZE / 2;

    let mut push_cstr = |s: &str| -> BsdResult<u64> {
        let needed = s.len() + 1;
        if str_cursor < PAGE_SIZE * 2 + needed {
            return Err(Errno::Enomem);
        }
        str_cursor -= needed;
        stack_buf[str_cursor..str_cursor + s.len()].copy_from_slice(s.as_bytes());
        stack_buf[str_cursor + s.len()] = 0;
        Ok(stack_base + (str_cursor as u64))
    };

    let mut apple_ptrs = Vec::with_capacity(apple.len());
    for &a in apple.iter().rev() {
        apple_ptrs.push(push_cstr(a)?);
    }
    apple_ptrs.reverse();

    let mut env_ptrs = Vec::with_capacity(envp.len());
    for &e in envp.iter().rev() {
        env_ptrs.push(push_cstr(e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for &a in argv.iter().rev() {
        arg_ptrs.push(push_cstr(a)?);
    }
    arg_ptrs.reverse();

    let mut words =
        Vec::with_capacity(2 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + apple_ptrs.len() + 1);
    words.push(mh_execute_header_va);
    words.push(argv.len() as u64);
    words.extend_from_slice(&arg_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    words.extend_from_slice(&apple_ptrs);
    words.push(0);

    let frame_bytes = words.len() * 8;
    let raw_sp_off = (str_cursor - frame_bytes) & !0xFusize;
    if raw_sp_off < PAGE_SIZE {
        return Err(Errno::Enomem);
    }
    for (i, &w) in words.iter().enumerate() {
        let off = raw_sp_off + i * 8;
        stack_buf[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }

    vm.map_fixed_range(stack_base, USER_STACK_SIZE_BYTES, &stack_buf, VmProt::RW)
        .map_err(Errno::from_kern_return)?;

    Ok(stack_base + (raw_sp_off as u64))
}
