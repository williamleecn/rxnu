#![forbid(unsafe_code)]

//! Phase LVI (`M277`, `v55.0.0` GA) Integration Tests:
//! Darwin 25 `/usr/libexec/configd -b` (`pid=40`) `allBundles == NULL` `SIGTERM` Guard,
//! Persistent Aqua Daemon `reboot-pivot-root` Teardown Protection, and GUI `SYS_REBOOT` Fencing.

use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rootfs_overlay::{
    fnv1a64, is_gui_overlay_active, mount_gpt_rootfs_overlay, RXNU_OVERLAY_MAGIC,
    RXNU_OVERLAY_VERSION_V1,
};
use rxnu_bsd::signal::{sig_bit, SIGHUP, SIGINT, SIGKILL, SIGTERM};
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_DIRTYCONTROL_TRACK, PROC_DIRTY_TRACK, PROC_INFO_CALL_DIRTYCONTROL,
    PROC_INFO_CALL_TERMINATE,
};
use rxnu_bsd::os_reason_consts::OS_REASON_LIBXPC;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, RB_HALT, SYS_PROC_INFO, SYS_REBOOT, SYS_TERMINATE_WITH_PAYLOAD,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{
    build_multi_partition_gpt_disk, BlockDevice, GptPartitionBuildSpec, RamBlockDevice,
    RXNU_OVERLAY_PART_TYPE_GUID, SECTOR_SIZE,
};

static GUI_MODE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn build_empty_rxnuovl1_gpt_disk() -> Arc<dyn BlockDevice> {
    let mut ovl = vec![0u8; 2 * SECTOR_SIZE];
    ovl[0..8].copy_from_slice(RXNU_OVERLAY_MAGIC);
    ovl[8..12].copy_from_slice(&RXNU_OVERLAY_VERSION_V1.to_le_bytes());
    ovl[12..16].copy_from_slice(&0u32.to_le_bytes());
    ovl[16..20].copy_from_slice(&1u32.to_le_bytes());
    ovl[20..24].copy_from_slice(&0u32.to_le_bytes());
    ovl[24..32].copy_from_slice(&fnv1a64(&[]).to_le_bytes());
    ovl[32..40].copy_from_slice(&2u64.to_le_bytes());

    let gpt_bytes = build_multi_partition_gpt_disk(&[GptPartitionBuildSpec {
        name: "RXNU_OVERLAY",
        type_guid: RXNU_OVERLAY_PART_TYPE_GUID,
        payload: &ovl,
        extra_blocks_4k: 0,
    }]);
    RamBlockDevice::from_bytes(gpt_bytes)
}

struct GuiOverlayModeGuard {
    prev_gui: bool,
    disk: Arc<dyn BlockDevice>,
    scratch_vfs: Arc<RamFs>,
}

impl GuiOverlayModeGuard {
    fn enter(gui_mode: bool) -> Self {
        let prev_gui = is_gui_overlay_active();
        let disk = build_empty_rxnuovl1_gpt_disk();
        let scratch_vfs = RamFs::new(false);
        mount_gpt_rootfs_overlay(&scratch_vfs, &disk, gui_mode)
            .expect("set GUI overlay mode via empty RXNUOVL1 GPT");
        assert_eq!(is_gui_overlay_active(), gui_mode);
        Self {
            prev_gui,
            disk,
            scratch_vfs,
        }
    }
}

impl Drop for GuiOverlayModeGuard {
    fn drop(&mut self) {
        let _ = mount_gpt_rootfs_overlay(&self.scratch_vfs, &self.disk, self.prev_gui);
    }
}

fn make_bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: 0x0200_0000 | (num as u64),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000,
        user_rsp: 0x7000_0000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

#[test]
fn test_gui_mode_protects_configd_and_aqua_daemons_while_allowing_update_assistant_sigterm() {
    let _serial = GUI_MODE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _gui_guard = GuiOverlayModeGuard::enter(true);

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    *launchd.comm.lock() = String::from("/sbin/launchd");

    let configd = BsdProcess::spawn_new(40, 0, Arc::clone(&vfs), false);
    *configd.comm.lock() = String::from("/usr/libexec/configd");

    let update_assistant = BsdProcess::spawn_new(84, 0, Arc::clone(&vfs), false);
    *update_assistant.comm.lock() = String::from(
        "/System/Installation/CDIS/macOS Update Assistant.app/Contents/MacOS/macOS Update Assistant",
    );

    // 1. Direct signal_pid & signal_process_group (`SIGTERM`, `SIGINT`, `SIGHUP`, `SIGKILL`) on configd are suppressed in GUI mode.
    for sig in [SIGTERM, SIGINT, SIGHUP, SIGKILL] {
        vfs.signal_pid(40, sig).expect("signal_pid on protected configd returns Ok");
        assert_eq!(configd.signals.lock().pending_mask, 0);
    }
    assert_eq!(vfs.signal_process_group(40, SIGTERM).unwrap(), 1);
    assert_eq!(configd.signals.lock().pending_mask, 0);

    // 2. `PROC_INFO_CALL_TERMINATE` from launchd (`SIGTERM` path AND dirty-tracked clean `SIGKILL` path) delivers 0 signals to configd.
    let r_term = router.dispatch(
        &launchd,
        &make_bsd_frame(SYS_PROC_INFO, PROC_INFO_CALL_TERMINATE as u64, 40, 0, 0),
        &mut stats,
    );
    assert!(matches!(r_term, SyscallAction::ReturnToUser(v) if v == SIGTERM as i64));
    assert_eq!(configd.signals.lock().pending_mask, 0);

    let r_track = router.dispatch(
        &launchd,
        &make_bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_DIRTYCONTROL as u64,
            40,
            PROC_DIRTYCONTROL_TRACK as u64,
            PROC_DIRTY_TRACK as u64,
        ),
        &mut stats,
    );
    assert!(matches!(r_track, SyscallAction::ReturnToUser(0)));
    let r_kill = router.dispatch(
        &launchd,
        &make_bsd_frame(SYS_PROC_INFO, PROC_INFO_CALL_TERMINATE as u64, 40, 0, 0),
        &mut stats,
    );
    assert!(matches!(r_kill, SyscallAction::ReturnToUser(v) if v == SIGKILL as i64));
    assert_eq!(configd.signals.lock().pending_mask, 0);

    // 3. Normal GUI utility apps (`macOS Update Assistant.app`) still receive `SIGTERM` normally!
    let r_ua = router.dispatch(
        &launchd,
        &make_bsd_frame(SYS_PROC_INFO, PROC_INFO_CALL_TERMINATE as u64, 84, 0, 0),
        &mut stats,
    );
    assert!(matches!(r_ua, SyscallAction::ReturnToUser(v) if v == SIGTERM as i64));
    assert_eq!(
        update_assistant.signals.lock().pending_mask & sig_bit(SIGTERM),
        sig_bit(SIGTERM)
    );
}

#[test]
fn test_headless_configd_sigterm_maps_to_sigkill_and_gui_sys_reboot_is_fenced() {
    let _serial = GUI_MODE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Part A: With GUI overlay inactive, `SIGTERM` / `SIGINT` on `/usr/libexec/configd` translates to `SIGKILL`.
    {
        let _cli_guard = GuiOverlayModeGuard::enter(false);
        let vfs = RamFs::new(false);
        let configd = BsdProcess::spawn_new(40, 0, Arc::clone(&vfs), false);
        *configd.comm.lock() = String::from("/usr/libexec/configd");

        vfs.signal_pid(40, SIGTERM).expect("headless configd SIGTERM");
        let mask = configd.signals.lock().pending_mask;
        assert_eq!(mask & sig_bit(SIGKILL), sig_bit(SIGKILL));
        assert_eq!(mask & sig_bit(SIGTERM), 0);
    }

    // Part B: With GUI overlay active, unsolicited `SYS_REBOOT(howto = 0)` fences `/sbin/launchd` (`Ebusy`)
    // and root `macOS Update Assistant` (`Eperm`), while allowing explicit root `/sbin/reboot` (`Ok(0)`).
    {
        let _gui_guard = GuiOverlayModeGuard::enter(true);
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let mut stats = SyscallStats::default();

        let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
        *launchd.comm.lock() = String::from("/sbin/launchd");
        let ua = BsdProcess::spawn_new(84, 0, Arc::clone(&vfs), false);
        *ua.comm.lock() = String::from("macOS Update Assistant");
        let reboot_cli = BsdProcess::spawn_new(152, 0, Arc::clone(&vfs), false);
        *reboot_cli.comm.lock() = String::from("/sbin/reboot");

        let r_pid1 = router.dispatch(&launchd, &make_bsd_frame(SYS_REBOOT, 0, 0, 0, 0), &mut stats);
        assert!(matches!(r_pid1, SyscallAction::ReturnBsdError(e) if e == Errno::Ebusy as u32));

        let r_ua = router.dispatch(&ua, &make_bsd_frame(SYS_REBOOT, 0, 0, 0, 0), &mut stats);
        assert!(matches!(r_ua, SyscallAction::ReturnBsdError(e) if e == Errno::Eperm as u32));

        let r_reboot =
            router.dispatch(&reboot_cli, &make_bsd_frame(SYS_REBOOT, 0, 0, 0, 0), &mut stats);
        assert!(matches!(r_reboot, SyscallAction::ReturnToUser(0)));

        // Part C: Once PID 1 `/sbin/launchd` commits to an intentional `"Fast logout"` teardown
        // (`SYS_TERMINATE_WITH_PAYLOAD(ns = OS_REASON_LIBXPC, code = 7)`), GUI `SYS_REBOOT`
        // (both Restart `0` and Shut Down `RB_HALT`) must proceed cleanly instead of deadlocking!
        let r_fast_logout = router.dispatch(
            &launchd,
            &make_bsd_frame(
                SYS_TERMINATE_WITH_PAYLOAD,
                84,
                OS_REASON_LIBXPC as u64,
                7,
                0,
            ),
            &mut stats,
        );
        assert!(matches!(r_fast_logout, SyscallAction::ReturnToUser(0)));
        let r_pid1_restart =
            router.dispatch(&launchd, &make_bsd_frame(SYS_REBOOT, 0, 0, 0, 0), &mut stats);
        assert!(matches!(r_pid1_restart, SyscallAction::ReturnToUser(0)));
        let r_pid1_halt = router.dispatch(
            &launchd,
            &make_bsd_frame(SYS_REBOOT, RB_HALT as u64, 0, 0, 0),
            &mut stats,
        );
        assert!(matches!(r_pid1_halt, SyscallAction::ReturnToUser(0)));
    }
}
