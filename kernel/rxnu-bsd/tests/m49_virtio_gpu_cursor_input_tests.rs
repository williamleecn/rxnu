//! Stage M49 (`v8.4.0`) — Integration Tests for `/dev/hid0` `EV_ABS` Tablet + `EV_KEY` Keyboard
//! Pipeline, Hardware Cursor Movement Hook, `kern.hid_input_summary` / `kern.virtio_gpu_summary`
//! `sysctlbyname`, and Positive `statfs64` Inode Accounting on `/System/Volumes/Data`.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};
use drv_hid_input::{ABS_X, ABS_Y, BTN_LEFT, HID_EV_ABS, HID_EV_KEY, HID_EV_SYN};
use rio_kit::IoRegistry;
use rxnu_apfs::{ApfsVolume, APFS_VOL_ROLE_DATA};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_OPEN, SYS_READ, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{register_hw_hid_and_display_hooks, RamFs, O_RDONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{BlockDevice, RamBlockDevice};
use std::sync::Arc;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

#[test]
fn test_m49_dev_hid0_tablet_ev_abs_cursor_hook_sysctls_and_data_statfs_inodes() {
    let vfs = RamFs::new(false);
    let blk = RamBlockDevice::new_zeroed(512);
    let vol = ApfsVolume::format_on_block_device(
        blk.as_ref(),
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
    )
    .unwrap();
    vfs.mount_rw_apfs_data_volume(vol, Some(blk as Arc<dyn BlockDevice>), "disk1s1")
        .unwrap();
    vfs.insert_file("/Users/m49.txt", b"ok".to_vec()).unwrap();

    // Verify `/System/Volumes/Data` `statfs` has `files > ffree` (`iused = files - ffree >= 1`)!
    let st_data = vfs.statfs_for_path("/System/Volumes/Data");
    assert!(
        st_data.files > st_data.ffree,
        "Data volume f_files ({}) must exceed f_ffree ({}) for positive df iused",
        st_data.files,
        st_data.ffree
    );

    let cursor_x = Arc::new(AtomicU32::new(0));
    let cursor_y = Arc::new(AtomicU32::new(0));
    let cx = Arc::clone(&cursor_x);
    let cy = Arc::clone(&cursor_y);
    vfs.default_hid.configure_screen_bounds(1280, 800);
    vfs.default_hid.configure_tablet_abs_max(32767, 32767);
    vfs.default_hid.set_cursor_move_hook(move |x, y| {
        cx.store(x, Ordering::Release);
        cy.store(y, Ordering::Release);
    });

    vfs.default_hid.push_event(HID_EV_ABS, ABS_X, 24576);
    vfs.default_hid.push_event(HID_EV_ABS, ABS_Y, 16384);
    vfs.default_hid.push_event(HID_EV_KEY, BTN_LEFT, 1);
    vfs.default_hid.push_event(HID_EV_SYN, 0, 0);
    assert_eq!(
        (
            cursor_x.load(Ordering::Acquire),
            cursor_y.load(Ordering::Acquire)
        ),
        (959, 400)
    );

    register_hw_hid_and_display_hooks(None, None, None);

    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(4901, 0, Arc::clone(&vfs), false);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    let mut stats = SyscallStats::default();

    // Open & read `/dev/hid0` from Ring-3 BSD syscall router:
    let path_va = scratch + 0x100;
    let buf_va = scratch + 0x200;
    proc.task
        .vm
        .lock()
        .write_user_bytes(path_va, b"/dev/hid0\0")
        .unwrap();
    let SyscallAction::ReturnToUser(fd) = router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("open /dev/hid0 failed");
    };
    let act_rd = router.dispatch(
        &proc,
        &bsd_frame(SYS_READ, fd as u64, buf_va, 64, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_rd, SyscallAction::ReturnToUser(64)));

    // Query `kern.hid_input_summary` & `kern.virtio_gpu_summary` via `SYS_SYSCTLBYNAME` (`#274`):
    let name_va = scratch + 0x400;
    let out_va = scratch + 0x500;
    let len_va = scratch + 0x700;
    proc.task
        .vm
        .lock()
        .write_user_bytes(name_va, b"kern.hid_input_summary\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &128u64.to_le_bytes())
        .unwrap();
    let act_hid = router.dispatch(
        &proc,
        &bsd_frame(SYS_SYSCTLBYNAME, name_va, 22, out_va, len_va, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_hid, SyscallAction::ReturnToUser(0)));
    let len_out = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let raw_str = proc.task.vm.lock().read_user_bytes(out_va, len_out - 1).unwrap();
    let summary = core::str::from_utf8(&raw_str).unwrap();
    assert!(
        summary.contains("events=4") && summary.contains("pointer=959,400"),
        "unexpected hid summary: {}",
        summary
    );

    proc.task
        .vm
        .lock()
        .write_user_bytes(name_va, b"kern.virtio_gpu_summary\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &128u64.to_le_bytes())
        .unwrap();
    let act_gpu = router.dispatch(
        &proc,
        &bsd_frame(SYS_SYSCTLBYNAME, name_va, 23, out_va, len_va, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_gpu, SyscallAction::ReturnToUser(0)));
}
