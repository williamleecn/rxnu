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
        let mut handled = true;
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

            SYS_FILEPORT_MAKEPORT => {
                proc.vfs.phase24.fileport_mknod.handle_sys_fileport_makeport(proc, frame)
            }
            SYS_FILEPORT_MAKEFD => {
                proc.vfs.phase24.fileport_mknod.handle_sys_fileport_makefd(proc, frame)
            }

            SYS_COALITION => proc.vfs.coalition_persona.handle_coalition(proc, frame),
            SYS_COALITION_INFO => proc.vfs.coalition_persona.handle_coalition_info(proc, frame),
            532 => proc.vfs.coalition_persona.handle_coalition_ledger(proc, frame),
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
            391..=393 | 408 | 409 => Ok(0),

            // Stage M71 (`v13.1.0`): Darwin `necp` (`#460`, `#501`, `#502`, `#522`, `#523`)
            SYS_NECP_MATCH_POLICY => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                proc.vfs.necp.handle_match_policy(proc, frame)
            }
            SYS_NECP_OPEN => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                let hid = proc.vfs.necp.open_client_handle(proc.pid, frame.arg0_rdi as i32)?;
                let fd = proc.fds.lock().alloc_necp_fd(hid)?;
                proc.vfs.necp.bind_pid_fd(proc.pid, fd, hid);
                Ok(fd as i64)
            }
            SYS_NECP_CLIENT_ACTION => {
                if is_native {
                    return Err(Errno::Enosys);
                }
                let fd = frame.arg0_rdi as i32;
                let hid = proc.fds.lock().get_necp_handle(fd)?;
                proc.vfs.necp.handle_client_action(proc, hid, frame)
            }
            SYS_NECP_SESSION_OPEN => {
                if is_native {
                    return Err(Errno::Enosys);
                }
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
                if is_native {
                    return Err(Errno::Enosys);
                }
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
            350 | SYS_AUDITON | 353..=359 | SYS_AUDIT_SESSION_SELF | 429 | 432 => {
                proc.vfs.bsm_audit.handle_audit_syscall(proc, num, frame)
            }

            // `memorystatus_control` (`#440`), `memorystatus_get_level` (`#453`), `system_override` (`#454`),
            // `memorystatus_available_memory` (`#534`)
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
            // Phase XIX (`M91..M95`, `v17.1.0..v18.0.0` GA):
            SYS_MACH_BRIDGE_REMOTE_TIME => {
                proc.vfs
                    .mach_bridge_time
                    .handle_sys_mach_bridge_remote_time(proc, frame)
            }
            SYS_NTP_ADJTIME => {
                proc.vfs.mach_bridge_time.handle_sys_ntp_adjtime(proc, frame)
            }
            SYS_THREAD_SELFUSAGE => {
                proc.vfs
                    .mach_bridge_time
                    .handle_sys_thread_selfusage(proc, frame)
            }
            SYS_MAC_GET_FILE
            | SYS_MAC_SET_FILE
            | SYS_MAC_GET_LINK
            | SYS_MAC_SET_LINK
            | SYS_MAC_GET_PROC
            | SYS_MAC_SET_PROC
            | SYS_MAC_GET_FD
            | SYS_MAC_SET_FD
            | SYS_MAC_GET_PID => proc.vfs.mac_label.handle_mac_syscall(proc, num, frame),
            SYS_MREMAP_ENCRYPTED => {
                proc.vfs.mac_label.handle_sys_mremap_encrypted(proc, frame)
            }
            SYS_SYSTEM_OVERRIDE => {
                proc.vfs.sys_override.handle_sys_system_override(proc, frame)
            }
            SYS_VFS_PURGE => proc.vfs.sys_override.handle_sys_vfs_purge(proc, frame),
            SYS_SOCKET_DELEGATE => {
                proc.vfs.sys_override.handle_sys_socket_delegate(proc, frame)
            }
            SYS_GRAFTDMG => proc.vfs.graft_pgo.handle_sys_graftdmg(proc, frame),
            SYS_UNGRAFTDMG => proc.vfs.graft_pgo.handle_sys_ungraftdmg(proc, frame),
            SYS_MKFIFOAT => proc.vfs.graft_pgo.handle_sys_mkfifoat(proc, frame),
            SYS_MKNODAT => proc.vfs.graft_pgo.handle_sys_mknodat(proc, frame),
            SYS_GRAB_PGO_DATA => proc.vfs.graft_pgo.handle_sys_grab_pgo_data(proc, frame),
            // Centennial Phase XX (`M96..M100`, `v18.1.0..v19.0.0` GA):
            SYS_AIO_FSYNC
            | SYS_AIO_RETURN
            | SYS_AIO_SUSPEND
            | SYS_AIO_CANCEL
            | SYS_AIO_ERROR
            | SYS_AIO_READ
            | SYS_AIO_WRITE
            | SYS_LIO_LISTIO
            | SYS_AIO_SUSPEND_NOCANCEL => {
                proc.vfs.phase20.posix_aio.handle_aio_syscall(proc, num, frame)
            }
            SYS_MSGCTL
            | SYS_MSGGET
            | SYS_MSGSND
            | SYS_MSGRCV
            | SYS_MSGSND_NOCANCEL
            | SYS_MSGRCV_NOCANCEL => {
                proc.vfs
                    .phase20
                    .sysv_msg_sendfile
                    .handle_sysv_msg_syscall(proc, num, frame)
            }
            SYS_SENDFILE => {
                proc.vfs.phase20.sysv_msg_sendfile.handle_sys_sendfile(proc, frame)
            }
            SYS_CLONEFILEAT => {
                proc.vfs.phase20.vfs_clone_usrctl.handle_sys_clonefileat(proc, frame)
            }
            SYS_FCLONEFILEAT => {
                proc.vfs.phase20.vfs_clone_usrctl.handle_sys_fclonefileat(proc, frame)
            }
            SYS_OPENBYID_NP => {
                proc.vfs.phase20.vfs_clone_usrctl.handle_sys_openbyid_np(proc, frame)
            }
            SYS_IDENTITYSVC => {
                proc.vfs.phase20.vfs_clone_usrctl.handle_sys_identitysvc(proc, frame)
            }
            SYS_USRCTL => {
                proc.vfs.phase20.vfs_clone_usrctl.handle_sys_usrctl(proc, frame)
            }
            SYS_BSDTHREAD_CREATE => {
                proc.vfs.phase20.centennial.handle_sys_bsdthread_create(proc, frame)
            }
            SYS_BSDTHREAD_TERMINATE => {
                proc.vfs.phase20.centennial.handle_sys_bsdthread_terminate(proc, frame)
            }
            SYS_PIVOT_ROOT => {
                proc.vfs.phase20.centennial.handle_sys_pivot_root(proc, frame)
            }
            // Post-Centennial Phase XXI (`M101..M105`, `v19.1.0..v20.0.0` Major GA):
            SYS_SEMSYS => proc
                .vfs
                .phase21
                .sysv_sem
                .handle_sys_semsys(proc, frame)
                .map(|v| v as i64),
            SYS_SEMCTL => proc
                .vfs
                .phase21
                .sysv_sem
                .handle_sys_semctl(proc, frame)
                .map(|v| v as i64),
            SYS_SEMGET => proc
                .vfs
                .phase21
                .sysv_sem
                .handle_sys_semget(proc, frame)
                .map(|v| v as i64),
            SYS_SEMOP => proc
                .vfs
                .phase21
                .sysv_sem
                .handle_sys_semop(proc, frame)
                .map(|v| v as i64),
            SYS_CHMOD_EXTENDED => {
                proc.vfs.phase21.kauth_acl_ext.handle_sys_chmod_extended(proc, frame)
            }
            SYS_FCHMOD_EXTENDED => {
                proc.vfs.phase21.kauth_acl_ext.handle_sys_fchmod_extended(proc, frame)
            }
            SYS_ACCESS_EXTENDED => {
                proc.vfs.phase21.kauth_acl_ext.handle_sys_access_extended(proc, frame)
            }
            SYS_MKFIFO_EXTENDED => {
                proc.vfs.phase21.kauth_acl_ext.handle_sys_mkfifo_extended(proc, frame)
            }
            SYS_MKDIR_EXTENDED => {
                proc.vfs.phase21.kauth_acl_ext.handle_sys_mkdir_extended(proc, frame)
            }
            SYS_MINHERIT => {
                proc.vfs.phase21.vm_pressure_inherit.handle_sys_minherit(proc, frame)
            }
            SYS_VM_PRESSURE_MONITOR => {
                proc.vfs
                    .phase21
                    .vm_pressure_inherit
                    .handle_sys_vm_pressure_monitor(proc, frame)
            }
            SYS_MLOCKALL => {
                proc.vfs.phase21.vm_pressure_inherit.handle_sys_mlockall(proc, frame)
            }
            SYS_MUNLOCKALL => {
                proc.vfs.phase21.vm_pressure_inherit.handle_sys_munlockall(proc, frame)
            }
            SYS_PANIC_WITH_DATA => proc
                .vfs
                .phase21
                .pvpanic
                .handle_sys_panic_with_data(proc, frame)
                .map(|v| v as i64),
            // Phase XXII (`M106..M110`, `v20.1.0..v21.0.0` GA):
            SYS_ACCT => proc.vfs.phase22.acct_coproc.handle_sys_acct(proc, frame),
            SYS_OSLOG_COPROC_REG => {
                proc.vfs.phase22.acct_coproc.handle_sys_oslog_coproc_reg(proc, frame)
            }
            SYS_OSLOG_COPROC => {
                proc.vfs.phase22.acct_coproc.handle_sys_oslog_coproc(proc, frame)
            }
            SYS_FS_SNAPSHOT => {
                proc.vfs.phase22.vfs_snapshot.handle_sys_fs_snapshot(proc, frame)
            }
            SYS_EXCHANGEDATA => {
                proc.vfs.phase22.vfs_snapshot.handle_sys_exchangedata(proc, frame)
            }
            SYS_SEARCHFS => {
                proc.vfs.phase22.vfs_snapshot.handle_sys_searchfs(proc, frame)
            }
            SYS_COPYFILE => {
                proc.vfs.phase22.vfs_snapshot.handle_sys_copyfile(proc, frame)
            }
            SYS_GETFH => proc.vfs.phase22.fh_mac_mount.handle_sys_getfh(proc, frame),
            SYS_FHOPEN => proc.vfs.phase22.fh_mac_mount.handle_sys_fhopen(proc, frame),
            SYS_MAC_MOUNT => {
                proc.vfs.phase22.fh_mac_mount.handle_sys_mac_mount(proc, frame)
            }
            SYS_MAC_GET_MOUNT => {
                proc.vfs.phase22.fh_mac_mount.handle_sys_mac_get_mount(proc, frame)
            }
            SYS_MAC_GETFSSTAT => {
                proc.vfs.phase22.fh_mac_mount.handle_sys_mac_getfsstat(proc, frame)
            }
            // Phase XXIII (`M111..M115`, `v21.1.0..v22.0.0` GA):
            SYS_SIGSUSPEND => {
                proc.vfs.phase23.adjtime_sigsuspend.handle_sys_sigsuspend(proc, frame)
            }
            SYS_SIGSUSPEND_NOCANCEL => {
                proc.vfs.phase23.adjtime_sigsuspend.handle_sys_sigsuspend_nocancel(proc, frame)
            }
            SYS_SETTIMEOFDAY => {
                proc.vfs.phase23.adjtime_sigsuspend.handle_sys_settimeofday(proc, frame)
            }
            SYS_ADJTIME => {
                proc.vfs.phase23.adjtime_sigsuspend.handle_sys_adjtime(proc, frame)
            }
            SYS_QUOTACTL => proc.vfs.phase23.vfs_quota.handle_sys_quotactl(proc, frame),
            SYS_GETDIRENTRIES => {
                proc.vfs.phase23.vfs_quota.handle_sys_getdirentries(proc, frame)
            }
            SYS_GETDIRENTRIESATTR => {
                proc.vfs.phase23.vfs_quota.handle_sys_getdirentriesattr(proc, frame)
            }
            SYS_DELETE => proc.vfs.phase23.vfs_quota.handle_sys_delete(proc, frame),
            SYS_UNDELETE => proc.vfs.phase23.vfs_quota.handle_sys_undelete(proc, frame),
            SYS_SETPRIVEXEC => {
                proc.vfs.phase23.mount_privexec.handle_sys_setprivexec(proc, frame)
            }
            SYS_MSGSYS => proc.vfs.phase23.mount_privexec.handle_sys_msgsys(proc, frame),
            SYS_SHMSYS => proc.vfs.phase23.mount_privexec.handle_sys_shmsys(proc, frame),
            // Phase XXIV (`M116..M120`, `v22.1.0..v23.0.0` GA — `455/455` XNU Non-`nosys` BSD Syscalls):
            SYS_MKNOD => proc.vfs.phase24.fileport_mknod.handle_sys_mknod(proc, frame),
            SYS_MKFIFO => proc.vfs.phase24.fileport_mknod.handle_sys_mkfifo(proc, frame),
            SYS_MAC_EXECVE => {
                match proc.vfs.phase24.mac_exec_v23.handle_sys_mac_execve(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval | Errno::Efault) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_CROSSARCH_TRAP => {
                proc.vfs.phase24.mac_exec_v23.handle_sys_crossarch_trap(proc, frame)
            }
            SYS_SWAPON => proc.vfs.phase24.mac_exec_v23.handle_sys_swapon(proc, frame),
            SYS_NFSSVC => proc.vfs.phase24.mac_exec_v23.handle_sys_nfssvc(proc, frame),
            SYS_MEMORYSTATUS_AVAILABLE_MEMORY => {
                let base = crate::rlimit_ledger::available_physical_memory_bytes();
                let balloon = proc.vfs.vballoon.current_inflated_bytes();
                Ok(base.saturating_sub(balloon) as i64)
            }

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
