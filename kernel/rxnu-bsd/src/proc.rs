//! `BsdProcess` & XNU-compliant `execve` image activator supporting multi-process VA slot isolation.

use crate::errno::{BsdResult, Errno};
use crate::macho::{map_macho64_into_vm, parse_macho64};
use crate::shared_region::SharedRegionState;
use crate::vfs::{FdTable, RamFs};
use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::{MachTaskContext, TaskVmSpace, VmProt};
use rxnu_mach::{IpcPort, KernelObject, PortName};

pub const USER_STACK_TOP_X86_64: u64 = 0x0000_7FFF_5FC0_0000;
pub const USER_STACK_SIZE_BYTES: usize = 64 * 1024;
pub const DEFAULT_PIE_SLIDE: u64 = 0x0001_0000;

#[derive(Debug, Clone, Copy)]
pub struct ExecLaunchState {
    pub mh_execute_header_vaddr: u64,
    pub entry_rip: u64,
    pub initial_user_rsp: u64,
    pub dyld_header_vaddr: Option<u64>,
}

pub struct BsdProcess {
    pub pid: u32,
    pub uid: u32,
    pub slot: u64,
    pub task: Arc<MachTaskContext>,
    pub vfs: Arc<RamFs>,
    pub fds: IrqSpinLock<FdTable>,
    pub shared_region: IrqSpinLock<SharedRegionState>,
    pub cthread_tls_base: IrqSpinLock<u64>,
    pub host_self_port: PortName,
    pub task_self_port: PortName,
    pub thread_self_port: PortName,
}

impl BsdProcess {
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

        Arc::new(Self {
            pid,
            uid,
            slot,
            task,
            fds: IrqSpinLock::new(FdTable::new_with_stdio(Arc::clone(&vfs))),
            vfs,
            shared_region: IrqSpinLock::new(SharedRegionState::default()),
            cthread_tls_base: IrqSpinLock::new(0),
            host_self_port,
            task_self_port,
            thread_self_port,
        })
    }

    pub fn execve_from_vfs(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let exe_bytes = self.vfs.read_file_bytes(exec_path)?;
        let parsed_exe = parse_macho64(&exe_bytes)?;

        let exe_slide = DEFAULT_PIE_SLIDE + self.slot * 0x0010_0000;
        let dyld_slide = self.slot * 0x0010_0000;
        let stack_top = USER_STACK_TOP_X86_64 - self.slot * 0x0002_0000;

        let mut vm = self.task.vm.lock();
        let loaded_exe = map_macho64_into_vm(&exe_bytes, &parsed_exe, &mut vm, exe_slide)?;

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
        let bytes = s.as_bytes();
        let needed = bytes.len() + 1;
        if str_cursor < needed + 4096 {
            return Err(Errno::Enomem);
        }
        str_cursor -= needed;
        stack_buf[str_cursor..str_cursor + bytes.len()].copy_from_slice(bytes);
        stack_buf[str_cursor + bytes.len()] = 0;
        Ok(stack_base + (str_cursor as u64))
    };

    let mut argv_ptrs = Vec::with_capacity(argv.len());
    for &a in argv {
        argv_ptrs.push(push_cstr(a)?);
    }
    let mut envp_ptrs = Vec::with_capacity(envp.len());
    for &e in envp {
        envp_ptrs.push(push_cstr(e)?);
    }
    let mut apple_ptrs = Vec::with_capacity(apple.len());
    for &ap in apple {
        apple_ptrs.push(push_cstr(ap)?);
    }

    let mut qwords = Vec::new();
    qwords.push(mh_execute_header_va);
    qwords.push(argv_ptrs.len() as u64);
    qwords.extend_from_slice(&argv_ptrs);
    qwords.push(0);
    qwords.extend_from_slice(&envp_ptrs);
    qwords.push(0);
    qwords.extend_from_slice(&apple_ptrs);
    qwords.push(0);

    let frame_bytes = qwords.len() * 8;
    let rsp_off = (str_cursor.saturating_sub(frame_bytes + 64)) & !0xFusize;
    if rsp_off < PAGE_SIZE {
        return Err(Errno::Enomem);
    }

    for (i, &val) in qwords.iter().enumerate() {
        let off = rsp_off + i * 8;
        stack_buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    vm.map_fixed_range(stack_base, USER_STACK_SIZE_BYTES, &stack_buf, VmProt::RW)
        .map_err(Errno::from_kern_return)?;

    Ok(stack_base + (rsp_off as u64))
}
