//! Stage M53 (`v9.3.0`) Host Integration & Syscall Tests:
//! - `/dev/dsp` & `/dev/audio` PCM character devices (`VfsEntry::AudioDsp`):
//!   `SNDCTL_DSP_GETFMTS`, `SNDCTL_DSP_SETFMT`, `SNDCTL_DSP_CHANNELS`, `SNDCTL_DSP_STEREO`,
//!   `SNDCTL_DSP_SPEED` (snapping & exact HDA rates), `SNDCTL_DSP_GETBLKSIZE`,
//!   `SNDCTL_DSP_GETOSPACE`, `SNDCTL_DSP_GETOPTR`, `SNDCTL_DSP_RESET`, `SNDCTL_DSP_SYNC`,
//!   PCM write byte/block accounting, duplex silence read, and `sysctl kern.hda_audio_summary` (`[1, 134]`).

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_READ, SYS_SYSCTLBYNAME,
    SYS_WRITE,
};
use rxnu_bsd::vfs::audio_dsp_consts::{
    AFMT_S16_LE, AFMT_S24_LE, AFMT_SUPPORTED_MASK, DSP_FRAGMENT_BYTES, DSP_FRAGMENT_COUNT,
    DSP_RING_TOTAL_BYTES, SNDCTL_DSP_CHANNELS, SNDCTL_DSP_GETBLKSIZE_RO, SNDCTL_DSP_GETFMTS_BSD,
    SNDCTL_DSP_GETOPTR_BSD, SNDCTL_DSP_GETOSPACE_BSD, SNDCTL_DSP_RESET_BSD, SNDCTL_DSP_SETFMT,
    SNDCTL_DSP_SPEED, SNDCTL_DSP_STEREO, SNDCTL_DSP_SYNC_BSD,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0400,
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

fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn new_test_router_and_proc() -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(53, 0, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x8000)
        .expect("alloc scratch");
    (router, proc, scratch)
}

#[test]
fn dev_dsp_ioctls_pcm_write_duplex_read_and_sysctl_summary() {
    let (router, proc, base) = new_test_router_and_proc();
    let mut stats = SyscallStats::default();

    let path_uptr = base;
    let arg_uptr = base + 0x100;
    let pcm_uptr = base + 0x400;
    let sysctl_name_uptr = base + 0x2800;
    let sysctl_out_uptr = base + 0x2900;
    let sysctl_len_uptr = base + 0x2D00;

    proc.task
        .vm
        .lock()
        .write_user_bytes(path_uptr, b"/dev/dsp\0")
        .unwrap();
    let dsp_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_uptr, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("open /dev/dsp failed: {:?}", other),
    };
    assert!(dsp_fd >= 3);

    // 1. Query supported formats & block size
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_GETFMTS_BSD, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let fmts_raw = proc.task.vm.lock().read_user_bytes(arg_uptr, 4).unwrap();
    assert_eq!(
        u32::from_le_bytes(fmts_raw.try_into().unwrap()),
        AFMT_SUPPORTED_MASK
    );

    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_GETBLKSIZE_RO, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let blk_raw = proc.task.vm.lock().read_user_bytes(arg_uptr, 4).unwrap();
    assert_eq!(
        i32::from_le_bytes(blk_raw.try_into().unwrap()),
        DSP_FRAGMENT_BYTES
    );

    // 2. Negotiate AFMT_S24_LE, stereo -> mono -> 2ch, and 44100 Hz speed
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_uptr, &(AFMT_S24_LE as i32).to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_SETFMT, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    assert_eq!(proc.vfs.audio_dsp.oss_format(), AFMT_S24_LE);

    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_STEREO, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    assert_eq!(proc.vfs.audio_dsp.channels(), 1);

    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_uptr, &2i32.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_CHANNELS, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    assert_eq!(proc.vfs.audio_dsp.channels(), 2);

    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_uptr, &44_050i32.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_SPEED, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let snapped_raw = proc.task.vm.lock().read_user_bytes(arg_uptr, 4).unwrap();
    assert_eq!(i32::from_le_bytes(snapped_raw.try_into().unwrap()), 44_100);

    // Reset restores 48 kHz 16-bit stereo
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_RESET_BSD, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    assert_eq!(proc.vfs.audio_dsp.sample_rate_hz(), 48_000);
    assert_eq!(proc.vfs.audio_dsp.oss_format(), AFMT_S16_LE);
    assert_eq!(proc.vfs.audio_dsp.channels(), 2);

    // 3. Query GETOSPACE, write 8192 bytes PCM, read 64 bytes duplex silence, query GETOPTR
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_GETOSPACE_BSD, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let ospace = proc.task.vm.lock().read_user_bytes(arg_uptr, 16).unwrap();
    assert_eq!(i32::from_le_bytes(ospace[0..4].try_into().unwrap()), DSP_FRAGMENT_COUNT);
    assert_eq!(i32::from_le_bytes(ospace[8..12].try_into().unwrap()), DSP_FRAGMENT_BYTES);
    assert_eq!(i32::from_le_bytes(ospace[12..16].try_into().unwrap()), DSP_RING_TOTAL_BYTES);

    let pcm_payload = vec![0x5Au8; 8192];
    proc.task
        .vm
        .lock()
        .write_user_bytes(pcm_uptr, &pcm_payload)
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WRITE, dsp_fd as u64, pcm_uptr, 8192, 0, 0, 0),
            &mut stats,
        ),
        8192,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_READ, dsp_fd as u64, pcm_uptr, 64, 0, 0, 0),
            &mut stats,
        ),
        64,
    );
    let silence = proc.task.vm.lock().read_user_bytes(pcm_uptr, 64).unwrap();
    assert!(silence.iter().all(|&b| b == 0));

    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_SYNC_BSD, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, dsp_fd as u64, SNDCTL_DSP_GETOPTR_BSD, arg_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let optr = proc.task.vm.lock().read_user_bytes(arg_uptr, 12).unwrap();
    assert_eq!(i32::from_le_bytes(optr[0..4].try_into().unwrap()), 8192);
    assert_eq!(i32::from_le_bytes(optr[4..8].try_into().unwrap()), 2);
    assert_eq!(i32::from_le_bytes(optr[8..12].try_into().unwrap()), 8192);

    // 4. Query sysctl kern.hda_audio_summary ([1, 134])
    proc.task
        .vm
        .lock()
        .write_user_bytes(sysctl_name_uptr, b"kern.hda_audio_summary\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(sysctl_len_uptr, &256u64.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_SYSCTLBYNAME,
                sysctl_name_uptr,
                22,
                sysctl_out_uptr,
                sysctl_len_uptr,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let out_len = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(sysctl_len_uptr, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let summary_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sysctl_out_uptr, out_len)
        .unwrap();
    let summary_str = core::str::from_utf8(&summary_raw[..out_len.saturating_sub(1)]).unwrap();
    assert!(summary_str.contains("dsp_writes=1"));
    assert!(summary_str.contains("dsp_bytes=8192"));

    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_CLOSE, dsp_fd as u64, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
}
