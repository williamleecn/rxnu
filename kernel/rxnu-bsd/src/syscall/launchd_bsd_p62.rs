#![forbid(unsafe_code)]

//! Phase XIX..XXIV (`M91..M120`, `v17.1.0..v23.0.0` GA) Darwin BSD Syscall Dispatch Continuation for `launchd` & `libxpc`.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_launchd_bsd_p62_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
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
            SYS_MKFIFO => super::fs_link_flock_pipe_p69::handle_sys_mkfifo_p69(proc, frame),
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
