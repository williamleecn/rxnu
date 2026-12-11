//! Stage M34 (`v5.4.0`) — Apple `/sbin/launchd` (`PID 1`) & `libxpc` Darwin BSD Syscall Surface:
//! - `#55`: `reboot(int howto)` (root-privileged system halt/reboot)
//! - `#351/#353/#354/#357/#358/#428/#429/#430`: BSM Audit (`auditon`, `audit_session_self`/`join`/`port`)
//! - `#380/#381`: MAC Framework (`__mac_execve`, `__mac_syscall` for `Sandbox` / `AMFI` / `Quarantine`)
//! - `#433/#434`: `fileport_makeport` / `fileport_makefd` (`libxpc` FD-over-Mach-port transfer)
//! - `#435`: `proc_pid_rusage` (`rusage_info_v0..v6`)
//! - `#440/#453/#534`: Jetsam / `memorystatus_control`, `memorystatus_get_level`, `memorystatus_available_memory`
//! - `#454`: `system_override`
//! - `#458/#459/#532`: `coalition` (`create`/`terminate`/`reap`), `coalition_info`, `coalition_ledger`
//! - `#483`: `csrctl` (`csr_check` / `csr_get_active_config` permissive BaseSystem configuration)
//! - `#494`: `persona` (`kpersona_alloc`/`info`/`find`/`get` for root & system daemon personas)

use super::*;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_COALITION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_AUDIT_SESSION_ID: AtomicU64 = AtomicU64::new(100_000);

/// Custom `KObjectOps` wrapping a duplicated VFS `OpenFileDesc` inside a Mach `fileport` (`#433`/`#434`)!
pub(crate) struct FileportKObject {
    pub(crate) desc: crate::vfs::OpenFileDesc,
}

impl rxnu_mach::KObjectOps for FileportKObject {
    fn type_name(&self) -> &'static str {
        "BSDFileport"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_launchd_bsd_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            // `reboot(int howto)` (`#55`, `bsd/kern/kern_xxx.c`): root-only clean system halt/reboot!
            SYS_REBOOT => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                rxnu_hal::console::halt_or_qemu_exit(rxnu_hal::console::QemuExitCode::Success);
            }

            // `unmount` (`#159`), `mount` (`#167`), `fmount` (`#526`) (`bsd/kern/vfs_syscalls.c`)
            159 | 167 | 526 => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                Ok(0)
            }

            // `pid_suspend` (`#433`), `pid_resume` (`#434`), `pid_hibernate` (`#435`), `pid_shutdown_sockets` (`#436`)
            433 => {
                let target_pid = frame.arg0_rdi as u32;
                if let Some(t) = self.mig_server.lookup_task_by_pid(target_pid) {
                    t.set_suspended(true);
                }
                Ok(0)
            }
            434 => {
                let target_pid = frame.arg0_rdi as u32;
                if let Some(t) = self.mig_server.lookup_task_by_pid(target_pid) {
                    t.set_suspended(false);
                }
                Ok(0)
            }
            435 | 436 => Ok(0),

            // Legacy direct rusage fallback (canonical Darwin path is `proc_info(9, ...)` `#336`)
            999_435 => {
                let flavor = frame.arg1_rsi as i32;
                let buf_va = frame.arg2_rdx;
                let sz: usize = match flavor {
                    0 => 72,  // RUSAGE_INFO_V0
                    1 => 104, // RUSAGE_INFO_V1
                    2 => 232, // RUSAGE_INFO_V2
                    3 => 264, // RUSAGE_INFO_V3
                    4 => 296, // RUSAGE_INFO_V4
                    5 => 304, // RUSAGE_INFO_V5
                    6 => 416, // RUSAGE_INFO_V6
                    _ => return Err(Errno::Einval),
                };
                if buf_va != 0 {
                    let mut ri = vec![0u8; sz];
                    ri[0..4].copy_from_slice(&0x554E_5852u32.to_le_bytes());
                    ri[16..24].copy_from_slice(&1_000_000u64.to_le_bytes());
                    ri[24..32].copy_from_slice(&500_000u64.to_le_bytes());
                    let res_bytes = (proc.task.vm.lock().resident_page_count() as u64) * 4096;
                    if sz >= 64 {
                        ri[56..64].copy_from_slice(&res_bytes.max(65536).to_le_bytes());
                    }
                    if sz >= 80 {
                        ri[72..80].copy_from_slice(&res_bytes.max(65536).to_le_bytes());
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &ri)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            // `fileport_makeport(int fd, mach_port_name_t *portnamep)` (`#430`, `xnu/bsd/kern/syscalls.master`)
            430 => {
                let fd = frame.arg0_rdi as i32;
                let out_port_va = frame.arg1_rsi;
                let desc = proc.fds.lock().clone_fd_entry(fd)?;
                let fp_port = IpcPort::new_kobject(KernelObject::IoService(Arc::new(
                    FileportKObject { desc },
                )));
                let pname = proc
                    .task
                    .ipc
                    .lock()
                    .insert_send_right(fp_port)
                    .map_err(Errno::from_kern_return)?;
                if out_port_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(out_port_va, &pname.raw().to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            // `fileport_makefd(mach_port_name_t port)` (`#431`, `xnu/bsd/kern/syscalls.master`)
            431 => {
                let pname = PortName(frame.arg0_rdi as u32);
                let port = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(pname)
                    .map_err(|_| Errno::Einval)?;
                let KernelObject::IoService(ref kobj) = *port.kobject() else {
                    return Err(Errno::Einval);
                };
                let fp = kobj
                    .as_any()
                    .downcast_ref::<FileportKObject>()
                    .ok_or(Errno::Einval)?;
                let new_fd = proc.fds.lock().install_any_free_fd(fp.desc.clone())?;
                Ok(new_fd as i64)
            }

            // `coalition(uint32_t operation, uint64_t *cid, uint32_t flags)` (`#458`, `osfmk/kern/coalition.c`)
            SYS_COALITION => {
                let op = frame.arg0_rdi as u32;
                let cid_va = frame.arg1_rsi;
                match op {
                    1 => {
                        // COALITION_OP_CREATE
                        let cid = NEXT_COALITION_ID.fetch_add(1, Ordering::Relaxed);
                        if cid_va != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(cid_va, &cid.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    2 | 3 => Ok(0), // COALITION_OP_TERMINATE / COALITION_OP_REAP
                    _ => Ok(0),
                }
            }

            // `coalition_info(uint32_t flavor, uint64_t *cid, void *buffer, size_t *bufsize)` (`#459`, `bsd/kern/kern_coalition.c`)
            // Only `COALITION_INFO_RESOURCE_USAGE (1)` writes output to `buffer`;
            // `COALITION_INFO_SET_NAME (2)` and `COALITION_INFO_SET_EFFICIENCY (3)` pass `const void *buffer`!
            SYS_COALITION_INFO => {
                let flavor = frame.arg0_rdi as u32;
                if flavor == 1 {
                    let buf_va = frame.arg2_rdx;
                    let bufsz_va = frame.arg3_r10;
                    if bufsz_va != 0 {
                        let b = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(bufsz_va, 8)
                            .map_err(Errno::from_kern_return)?;
                        let cap = (u64::from_le_bytes(b.try_into().unwrap()) as usize).min(312);
                        if buf_va != 0 && cap > 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(buf_va, &vec![0u8; cap])
                                .map_err(Errno::from_kern_return)?;
                        }
                    }
                }
                Ok(0)
            }
            // `coalition_ledger` (`#532` in XNU `syscalls.master`)
            532 => Ok(0),

            // `persona(uint32_t operation, uint32_t flags, struct kpersona_info *info, uid_t *id, size_t *idlen, char *path)` (`#494`)
            // In XNU (`bsd/sys/persona.h`, `bsd/kern/kern_persona.c`), `PERSONA_INVALID == 0` and the
            // system/root persona (`PERSONA_SYSTEM`) carries non-zero `persona_id = 1000`.
            SYS_PERSONA => {
                let op = frame.arg0_rdi as u32;
                let info_va = frame.arg2_rdx;
                let id_va = frame.arg3_r10;
                let idlen_va = frame.arg4_r8;
                let uid = proc.euid.load(Ordering::Acquire);
                let persona_id: u32 = if uid == 0 { 1000 } else { uid };
                match op {
                    1 | 6 => {
                        // PERSONA_OP_ALLOC / PERSONA_OP_ALLOC_BY_LOGIN
                        if id_va != 0 {
                            let _ = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(id_va, &persona_id.to_le_bytes());
                        }
                        Ok(0)
                    }
                    2 | 5 => Ok(0), // RECLAIM / DEALLOC
                    3 | 4 | 7 => {
                        // INFO / GET / FIND
                        if id_va != 0 {
                            let _ = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(id_va, &persona_id.to_le_bytes());
                        }
                        if idlen_va != 0 {
                            let _ = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(idlen_va, &1u64.to_le_bytes());
                        }
                        if info_va != 0 {
                            let mut kp = vec![0u8; 568];
                            kp[0..4].copy_from_slice(&1u32.to_le_bytes()); // persona_info_version = 1
                            kp[4..8].copy_from_slice(&persona_id.to_le_bytes()); // persona_id
                            kp[8..12].copy_from_slice(&3u32.to_le_bytes()); // PERSONA_SYSTEM
                            kp[12..16].copy_from_slice(&uid.to_le_bytes()); // persona_gid
                            let _ = proc.task.vm.lock().write_user_bytes(info_va, &kp);
                        }
                        Ok(0)
                    }
                    _ => Err(Errno::Esrch),
                }
            }

            // `csrctl(uint32_t op, void *useraddr, size_t usersize)` (`#483`, `bsd/sys/csr.h`)
            SYS_CSRCTL => {
                let op = frame.arg0_rdi as u32;
                let uaddr = frame.arg1_rsi;
                let usz = frame.arg2_rdx as usize;
                if op == 1 && uaddr != 0 && usz >= 4 {
                    // CSR_SYSCALL_GET_ACTIVE_CONFIG -> permissive BaseSystem config (0x67f)
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(uaddr, &0x0000_067Fu32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            // MAC policy hooks (`__mac_execve` `#380`, `__mac_syscall` `#381`, `__mac_get_proc` `#386`, etc.)
            SYS_MAC_SYSCALL => crate::amfi::evaluate_mac_syscall(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as i32,
                frame.arg2_rdx,
            ),
            380 | 382..=393 | 408 | 409 | 426 => Ok(0),

            // BSM Audit (`audit` `#350`, `auditon` `#351`, `getauid` `#353`, `setauid` `#354`,
            // `getaudit_addr` `#357`, `setaudit_addr` `#358`, `audit_session_self` `#428`,
            // `audit_session_join` `#429`, `audit_session_port` `#430`)
            350 | SYS_AUDITON | 353 | 354 | 357 | 358 => {
                let addr_va = if num == SYS_AUDITON {
                    frame.arg1_rsi
                } else {
                    frame.arg0_rdi
                };
                let len = if num == SYS_AUDITON {
                    (frame.arg2_rdx as usize).min(256)
                } else {
                    (frame.arg1_rsi as usize).min(256)
                };
                let is_audit_get = if num == SYS_AUDITON {
                    matches!(frame.arg0_rdi as i32, 2 | 4 | 6 | 8 | 9 | 10 | 11 | 20 | 22 | 24 | 26 | 28 | 29 | 32 | 36 | 38)
                } else {
                    num == 353 || num == 357
                };
                if is_audit_get && addr_va != 0 && len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(addr_va, &vec![0u8; len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_AUDIT_SESSION_SELF => {
                let p = proc
                    .task
                    .ipc
                    .lock()
                    .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                    .map_err(Errno::from_kern_return)?;
                Ok(p.raw() as i64)
            }
            429 => {
                let asid = NEXT_AUDIT_SESSION_ID.fetch_add(1, Ordering::Relaxed) as i64;
                Ok(asid)
            }
            // `audit_session_port(au_asid_t asid, mach_port_name_t *portnamep)` (`#432`)
            432 => {
                if frame.arg1_rsi != 0 {
                    let p = proc
                        .task
                        .ipc
                        .lock()
                        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                        .map_err(Errno::from_kern_return)?;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &p.raw().to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            // `memorystatus_control` (`#440`), `memorystatus_get_level` (`#453`), `system_override` (`#454`),
            // `memorystatus_available_memory` (`#534`)
            SYS_MEMORYSTATUS_CONTROL => {
                let cmd = frame.arg0_rdi as u32;
                let target_pid = frame.arg1_rsi as i32;
                let buf_va = frame.arg3_r10;
                let buf_sz = frame.arg4_r8 as usize;
                // `MEMORYSTATUS_CMD_GET_PRIORITY_LIST` (`1`, `sizeof(memorystatus_priority_entry_t) == 24`)
                if cmd == 1 {
                    if buf_va == 0 {
                        return Ok(24);
                    }
                    if buf_sz < 24 {
                        return Err(Errno::Einval);
                    }
                    let mut ent = [0u8; 24];
                    let eff_pid = if target_pid > 0 { target_pid } else { proc.pid as i32 };
                    ent[0..4].copy_from_slice(&eff_pid.to_le_bytes());
                    ent[4..8].copy_from_slice(&10i32.to_le_bytes()); // JETSAM_PRIORITY_FOREGROUND
                    ent[20..24].copy_from_slice(&1u32.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &ent)
                        .map_err(Errno::from_kern_return)?;
                    return Ok(24);
                }
                // `MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES` (`8`, `16` bytes)
                if cmd == 8 && buf_va != 0 && buf_sz >= 16 {
                    let mut lim = [0u8; 16];
                    lim[0..4].copy_from_slice(&(-1i32).to_le_bytes());
                    lim[8..12].copy_from_slice(&(-1i32).to_le_bytes());
                    let _ = proc.task.vm.lock().write_user_bytes(buf_va, &lim);
                }
                Ok(0)
            }
            SYS_MEMORYSTATUS_GET_LEVEL => {
                if frame.arg0_rdi != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg0_rdi, &80u32.to_le_bytes());
                }
                Ok(0)
            }
            454 => Ok(0),
            SYS_MEMORYSTATUS_AVAILABLE_MEMORY => Ok(1024 * 1024 * 1024),

            _ => {
                handled = false;
                Ok(0)
            }
        })();
        if handled {
            Some(res)
        } else {
            None
        }
    }
}
