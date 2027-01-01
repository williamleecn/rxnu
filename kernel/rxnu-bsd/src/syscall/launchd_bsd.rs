#![forbid(unsafe_code)]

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
use core::sync::atomic::Ordering;

#[path = "launchd_bsd_p62.rs"]
mod launchd_bsd_p62;

/// Unified Stage M116 Mach `IKOT_FILEPORT` kernel object (`#430`/`#431`, `posix_spawn`, `proc_info`)!
pub(crate) type FileportKObject = crate::fileport_mknod::TrackedFileportKObject;

impl XnuSyscallRouter {
    pub(super) fn try_handle_launchd_bsd_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut delegated: Option<Option<BsdResult<i64>>> = None;
        let res: BsdResult<i64> = (|| match num {
            // `reboot(int howto)` (`#55`, `bsd/kern/kern_xxx.c`): root-only clean system halt/reboot!
            SYS_PTRACE => proc.vfs.mach_exc.handle_ptrace(
                &proc.vfs,
                proc,
                frame.arg0_rdi as i32,
                frame.arg1_rsi as i32,
                frame.arg2_rdx,
                frame.arg3_r10 as i32,
            ),

            SYS_REBOOT => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let howto = frame.arg0_rdi as i32;
                let poweroff = (howto & RB_HALT) != 0;
                let quick = (howto & RB_QUICK) != 0;
                let comm_s = proc.comm.lock().clone();
                let leaf = comm_s.rsplit('/').next().unwrap_or(comm_s.as_str());
                let base_comm = leaf.split_whitespace().next().unwrap_or(leaf);
                let explicit_reboot_cli = matches!(base_comm, "reboot" | "halt" | "shutdown");
                let launchd_quiesced =
                    proc.pid == 1 && proc.vfs.os_reason.is_launchd_fast_logout();
                if crate::rootfs_overlay::is_gui_overlay_active()
                    && !quick
                    && !explicit_reboot_cli
                    && !launchd_quiesced
                {
                    rxnu_hal::kprintln!(
                        "[pid {}: {}] fenced unsolicited GUI SYS_REBOOT(howto=0x{:x})",
                        proc.pid,
                        comm_s,
                        howto as u32
                    );
                    return if proc.pid == 1 {
                        Err(Errno::Ebusy)
                    } else {
                        Err(Errno::Eperm)
                    };
                }
                let _ = proc.vfs.flush_mounted_volumes();
                rxnu_hal::kprintln!(
                    "[pid {}: {}] SYS_REBOOT(howto=0x{:x}) -> {}",
                    proc.pid,
                    comm_s,
                    howto as u32,
                    if poweroff {
                        "ACPI S5 poweroff"
                    } else {
                        "hardware reset (FADT/0xCF9)"
                    }
                );
                // Preserve QEMU `isa-debug-exit` RC=33 for headless CI `/sbin/reboot -q`, while
                // falling straight through to real hardware reset/poweroff in interactive GUI/metal.
                if quick || (!poweroff && !crate::rootfs_overlay::is_gui_overlay_active()) {
                    rxnu_hal::console::try_qemu_debug_exit(rxnu_hal::console::QemuExitCode::Success);
                }
                #[cfg(all(target_arch = "x86_64", target_os = "none"))]
                rxnu_hal::time::acpi_system_reset_or_poweroff(0, poweroff);
                #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
                Ok(0)
            }

            // Stage M115 (`v22.0.0` GA): `mount` (`#167`), `fmount` (`#526`), `unmount` (`#159`), `funmount` (`#164`)
            SYS_MOUNT => match proc.vfs.phase23.mount_privexec.handle_sys_mount(proc, frame) {
                Ok(v) => Ok(v),
                Err(Errno::Ebusy | Errno::Enoent) if is_native && proc.pid == 1 => Ok(0),
                Err(e) => Err(e),
            },
            SYS_FMOUNT => match proc.vfs.phase23.mount_privexec.handle_sys_fmount(proc, frame) {
                Ok(v) => Ok(v),
                Err(Errno::Ebusy | Errno::Enoent) if is_native && proc.pid == 1 => Ok(0),
                Err(e) => Err(e),
            },
            SYS_UNMOUNT => proc.vfs.phase23.mount_privexec.handle_sys_unmount(proc, frame),
            SYS_FUNMOUNT => proc.vfs.phase23.mount_privexec.handle_sys_funmount(proc, frame),

            // Stage M105 (`v20.0.0` Major GA): `pid_suspend` (`#433`), `pid_resume` (`#434`), `pid_hibernate` (`#435`), `pid_shutdown_sockets` (`#436`)
            SYS_PID_SUSPEND => {
                let rc = proc.vfs.phase21.pid_freeze_uexc.handle_sys_pid_suspend(proc, frame)?;
                if let Some(t) = self.mig_server.lookup_task_by_pid(frame.arg0_rdi as u32) {
                    t.set_suspended(true);
                }
                Ok(rc)
            }
            SYS_PID_RESUME => {
                let rc = proc.vfs.phase21.pid_freeze_uexc.handle_sys_pid_resume(proc, frame)?;
                let (_, depth) =
                    proc.vfs.phase21.pid_freeze_uexc.query_pid_state(frame.arg0_rdi as u32);
                if depth == 0 {
                    if let Some(t) = self.mig_server.lookup_task_by_pid(frame.arg0_rdi as u32) {
                        t.set_suspended(false);
                    }
                }
                Ok(rc)
            }
            SYS_PID_HIBERNATE => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                proc.vfs.phase21.pid_freeze_uexc.handle_sys_pid_hibernate(proc, frame)
            }
            SYS_PID_SHUTDOWN_SOCKETS => {
                proc.vfs
                    .phase21
                    .pid_freeze_uexc
                    .handle_sys_pid_shutdown_sockets(proc, frame)
            }

            // Legacy direct rusage fallback (canonical Darwin path is `proc_info(9, ...)` `#336`)
            999_435 => {
                let flavor = frame.arg1_rsi as i32;
                let buf_va = frame.arg2_rdx;
                let sz: usize = match flavor {
                    0 => 96,  // RUSAGE_INFO_V0
                    1 => 144, // RUSAGE_INFO_V1
                    2 => 160, // RUSAGE_INFO_V2
                    3 => 232, // RUSAGE_INFO_V3
                    4 => 296, // RUSAGE_INFO_V4
                    5 => 304, // RUSAGE_INFO_V5
                    6 => 464, // RUSAGE_INFO_V6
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

            SYS_FILEPORT_MAKEPORT => {
                proc.vfs.phase24.fileport_mknod.handle_sys_fileport_makeport(proc, frame)
            }
            SYS_FILEPORT_MAKEFD => {
                proc.vfs.phase24.fileport_mknod.handle_sys_fileport_makefd(proc, frame)
            }

            SYS_COALITION => proc.vfs.coalition_persona.handle_coalition(proc, frame),
            SYS_COALITION_INFO => proc.vfs.coalition_persona.handle_coalition_info(proc, frame),
            SYS_COALITION_LEDGER => proc.vfs.coalition_persona.handle_coalition_ledger(proc, frame),
            SYS_PERSONA => proc.vfs.coalition_persona.handle_persona(proc, frame),

            // Phase XVIII (`M86..M90`, `v16.1.0..v17.0.0` GA):
            SYS_MACH_EVENTLINK_SIGNAL => {
                proc.vfs.eventlink.handle_sys_mach_eventlink_signal(proc, frame)
            }
            SYS_MACH_EVENTLINK_WAIT_UNTIL => {
                proc.vfs.eventlink.handle_sys_mach_eventlink_wait_until(proc, frame)
            }
            SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL => {
                proc.vfs
                    .eventlink
                    .handle_sys_mach_eventlink_signal_wait_until(proc, frame)
            }
            SYS_RECVMSG_X => proc.vfs.sock_batch.handle_sys_recvmsg_x(proc, frame),
            SYS_SENDMSG_X => proc.vfs.sock_batch.handle_sys_sendmsg_x(proc, frame),
            SYS_NETAGENT_TRIGGER => {
                proc.vfs.sock_batch.handle_sys_netagent_trigger(proc, frame)
            }
            SYS_STACK_SNAPSHOT_WITH_CONFIG => {
                proc.vfs
                    .stackshot
                    .handle_sys_stack_snapshot_with_config(proc, frame)
            }
            SYS_MICROSTACKSHOT => proc.vfs.stackshot.handle_sys_microstackshot(proc, frame),
            SYS_CSRCTL => proc.vfs.csr_maplink.handle_sys_csrctl(proc, frame),
            SYS_MAP_WITH_LINKING_NP => {
                proc.vfs.csr_maplink.handle_sys_map_with_linking_np(proc, frame)
            }
            SYS_COALITION_POLICY_SET => {
                proc.vfs.csr_maplink.handle_sys_coalition_policy_set(proc, frame)
            }
            SYS_COALITION_POLICY_GET => {
                proc.vfs.csr_maplink.handle_sys_coalition_policy_get(proc, frame)
            }

            // MAC policy hooks (`__mac_execve` `#380`, `__mac_syscall` `#381`, `__mac_get_proc` `#386`, etc.)
            SYS_MAC_SYSCALL => crate::amfi::evaluate_mac_syscall(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as i32,
                frame.arg2_rdx,
            ),
            // Unused MAC slots (`391..=393`) and `fsync_nocancel` (`408`).
            // Note: `#409` is `SYS_CONNECT_NOCANCEL` — MUST reach `net_kq::SYS_CONNECT_NOCANCEL`!
            391..=393 => Ok(0),
            SYS_FSYNC_NOCANCEL => super::fs_link_flock_pipe_p69::handle_sys_fsync_p69(proc, frame),

            // Stage M71 (`v13.1.0`): Darwin `necp` (`#460`, `#501`, `#502`, `#522`, `#523`)
            // Enabled for both native macOS 26 binaries (`libnetwork.dylib` / `mDNSResponder` /
            // `SCNetworkReachability` / `App Store`) and internal tests using XNU-exact TLV results.
            SYS_NECP_MATCH_POLICY => {
                proc.vfs.necp.handle_match_policy(proc, frame)
            }
            SYS_NECP_OPEN => {
                let hid = proc.vfs.necp.open_client_handle(proc.pid, frame.arg0_rdi as i32)?;
                let fd = proc.fds.lock().alloc_necp_fd(hid)?;
                proc.vfs.necp.bind_pid_fd(proc.pid, fd, hid);
                Ok(fd as i64)
            }
            SYS_NECP_CLIENT_ACTION => {
                let fd = frame.arg0_rdi as i32;
                let hid = proc.fds.lock().get_necp_handle(fd)?;
                proc.vfs.necp.handle_client_action(proc, hid, frame)
            }
            SYS_NECP_SESSION_OPEN => {
                let hid = proc.vfs.necp.open_session_handle(
                    proc.pid,
                    proc.euid.load(Ordering::Acquire),
                    frame.arg0_rdi as i32,
                )?;
                let fd = proc.fds.lock().alloc_necp_fd(hid)?;
                proc.vfs.necp.bind_pid_fd(proc.pid, fd, hid);
                Ok(fd as i64)
            }
            SYS_NECP_SESSION_ACTION => {
                let fd = frame.arg0_rdi as i32;
                let hid = proc.fds.lock().get_necp_handle(fd)?;
                proc.vfs.necp.handle_session_action(proc, hid, frame)
            }

            // Stage M72 (`v13.2.0`): Darwin Skywalk `nexus` & `os_channel` (`#503..=#514`)
            crate::skywalk_consts::SYS_NEXUS_OPEN => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                let hid = proc.vfs.skywalk.open_nexus_ctl_handle(proc, frame)?;
                let fd = proc.fds.lock().alloc_skywalk_ctl_fd(hid)?;
                Ok(fd as i64)
            }
            crate::skywalk_consts::SYS_CHANNEL_OPEN => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                let hid = proc.vfs.skywalk.open_channel_handle(proc, frame)?;
                let fd = proc.fds.lock().alloc_skywalk_channel_fd(hid)?;
                Ok(fd as i64)
            }
            504..=509 | 511..=514 => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                let fd = frame.arg0_rdi as i32;
                let hid = proc.fds.lock().get_skywalk_handle(fd)?;
                proc.vfs.skywalk.dispatch_nexus_or_channel_syscall(proc, num, Some(hid), frame)
            }

            // Stage M70 (`v13.0.0` GA): OpenBSM Audit (`#350..#359`, `#428`, `#429`, `#432`)
            SYS_AUDIT | SYS_AUDITON | 353..=359 | SYS_AUDIT_SESSION_SELF | SYS_AUDIT_SESSION_JOIN | SYS_AUDIT_SESSION_PORT => {
                proc.vfs.bsm_audit.handle_audit_syscall(proc, num, frame)
            }

            // `memorystatus_control` (`#440`), `memorystatus_get_level` (`#453`)
            SYS_MEMORYSTATUS_CONTROL => crate::rlimit_ledger::evaluate_sys_memorystatus_control(
                proc,
                frame.arg0_rdi as u32,
                frame.arg1_rsi as i32,
                frame.arg2_rdx as u32,
                frame.arg3_r10,
                frame.arg4_r8 as usize,
            ),
            SYS_MEMORYSTATUS_GET_LEVEL => {
                crate::rlimit_ledger::evaluate_sys_memorystatus_get_level(proc, frame.arg0_rdi)
            }
            _ => {
                delegated = Some(self.try_handle_launchd_bsd_p62_syscall(proc, num, frame, is_native));
                Ok(0)
            }
        })();
        delegated.unwrap_or(Some(res))
    }
}
