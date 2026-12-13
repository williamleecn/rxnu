//! Stage M94 (`v17.4.0`) — Host Integration Tests for BSD `/dev/vcrypto0` VirtIO-Crypto
//! (`VCRYPTO_IOC_GET_INFO`, `VCRYPTO_IOC_CREATE_SESSION`, `VCRYPTO_IOC_DESTROY_SESSION`,
//! `VCRYPTO_IOC_EXEC_OP` `SHA-256` & `AES-256-CTR` round-trip) and `sysctl` `[1, 175]` telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const DEV_VCRYPTO0_PATH: &[u8] = b"/dev/vcrypto0\0";

const VCRYPTO_IOC_GET_INFO: u64 = 0x4018_4B01;
const VCRYPTO_IOC_CREATE_SESSION: u64 = 0xC030_4B02;
const VCRYPTO_IOC_DESTROY_SESSION: u64 = 0x8008_4B03;
const VCRYPTO_IOC_EXEC_OP: u64 = 0xC248_4B04;

const VCRYPTO_INFO_WIRE_LEN: usize = 24;
const VCRYPTO_SESSION_WIRE_LEN: usize = 48;
const VCRYPTO_DESTROY_WIRE_LEN: usize = 8;
const VCRYPTO_EXEC_OP_WIRE_LEN: usize = 584;

const VCRYPTO_VTD_DOMAIN: u32 = 19;
const VCRYPTO_OP_ENCRYPT: u32 = 0;
const VCRYPTO_OP_DECRYPT: u32 = 1;
const VCRYPTO_OP_DIGEST: u32 = 2;
const VCRYPTO_ALGO_SHA256: u32 = 4;
const VCRYPTO_ALGO_AES_256_CTR: u32 = 9;
const VCRYPTO_ALGO_HMAC_SHA256: u32 = 51;

const CTL_KERN: i32 = 1;
const KERN_VIRTIO_CRYPTO_SUMMARY_OID: i32 = 175;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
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

fn build_create_session_wire(algo: u32, key: &[u8; 32]) -> [u8; VCRYPTO_SESSION_WIRE_LEN] {
    let mut buf = [0u8; VCRYPTO_SESSION_WIRE_LEN];
    buf[0..4].copy_from_slice(&algo.to_le_bytes());
    buf[4..8].copy_from_slice(&(key.len() as u32).to_le_bytes());
    buf[8..40].copy_from_slice(key);
    buf
}

fn build_exec_op_wire(
    session_id: u64,
    op: u32,
    algo: u32,
    iv: Option<&[u8; 16]>,
    payload: &[u8],
) -> [u8; VCRYPTO_EXEC_OP_WIRE_LEN] {
    let mut buf = [0u8; VCRYPTO_EXEC_OP_WIRE_LEN];
    buf[0..8].copy_from_slice(&session_id.to_le_bytes());
    buf[8..12].copy_from_slice(&op.to_le_bytes());
    buf[12..16].copy_from_slice(&algo.to_le_bytes());
    buf[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    if let Some(iv_bytes) = iv {
        buf[24..40].copy_from_slice(iv_bytes);
    }
    buf[72..72 + payload.len()].copy_from_slice(payload);
    buf
}

fn exec_vcrypto_op(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    fd: u64,
    op_va: u64,
    req: &[u8; VCRYPTO_EXEC_OP_WIRE_LEN],
    stats: &mut SyscallStats,
) -> [u8; VCRYPTO_EXEC_OP_WIRE_LEN] {
    proc.task.vm.lock().write_user_bytes(op_va, req).unwrap();
    let frame = bsd_frame(SYS_IOCTL, fd, VCRYPTO_IOC_EXEC_OP, op_va, 0, 0, 0);
    assert!(matches!(
        router.dispatch(proc, &frame, stats),
        SyscallAction::ReturnToUser(0)
    ));
    proc.task
        .vm
        .lock()
        .read_user_bytes(op_va, VCRYPTO_EXEC_OP_WIRE_LEN)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn test_m94_dev_vcrypto0_info_sha256_aes256_ctr_session_roundtrip_and_sysctl() {
    assert_eq!(VCRYPTO_IOC_GET_INFO, 0x4018_4B01);
    assert_eq!(VCRYPTO_IOC_CREATE_SESSION, 0xC030_4B02);
    assert_eq!(VCRYPTO_IOC_DESTROY_SESSION, 0x8008_4B03);
    assert_eq!(VCRYPTO_IOC_EXEC_OP, 0xC248_4B04);
    assert_eq!(VCRYPTO_INFO_WIRE_LEN, 24);
    assert_eq!(VCRYPTO_SESSION_WIRE_LEN, 48);
    assert_eq!(VCRYPTO_DESTROY_WIRE_LEN, 8);
    assert_eq!(VCRYPTO_EXEC_OP_WIRE_LEN, 584);
    assert_eq!(VCRYPTO_ALGO_HMAC_SHA256, 51);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(9401, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4200_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let (path_va, info_va, sess_va, destroy_va, op_va) =
        (va, va + 0x40, va + 0x80, va + 0xC0, va + 0x100);
    proc.task.vm.lock().write_user_bytes(path_va, DEV_VCRYPTO0_PATH).unwrap();

    // 1. Open `"/dev/vcrypto0"` (`O_RDWR`).
    let open_frame = bsd_frame(SYS_OPEN, path_va, O_RDWR as u64, 0, 0, 0, 0);
    let vcrypto_fd = match router.dispatch(&proc, &open_frame, &mut stats) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/vcrypto0, O_RDWR) failed: {:?}", other),
    };

    // 2. Query `VCRYPTO_IOC_GET_INFO` (24 bytes) asserting `vtd_domain == 19`.
    let info_frame = bsd_frame(SYS_IOCTL, vcrypto_fd, VCRYPTO_IOC_GET_INFO, info_va, 0, 0, 0);
    assert!(matches!(
        router.dispatch(&proc, &info_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let info_raw = proc.task.vm.lock().read_user_bytes(info_va, VCRYPTO_INFO_WIRE_LEN).unwrap();
    let _hw_online = u32::from_le_bytes(info_raw[0..4].try_into().unwrap());
    let vtd_domain = u32::from_le_bytes(info_raw[4..8].try_into().unwrap());
    let services_mask = u32::from_le_bytes(info_raw[8..12].try_into().unwrap());
    let max_dataqueues = u32::from_le_bytes(info_raw[12..16].try_into().unwrap());
    let active_sessions = u64::from_le_bytes(info_raw[16..24].try_into().unwrap());
    assert_eq!(vtd_domain, VCRYPTO_VTD_DOMAIN);
    assert_ne!(services_mask, 0);
    assert!(max_dataqueues >= 1);
    assert_eq!(active_sessions, 0);

    // 3a. `SHA-256` (`op=2, algo=4, data_len=3, input=b"abc"`) ->
    //     `out_len == 32` and `digest[0..4] == [0xba, 0x78, 0x16, 0xbf]`.
    let sha_req = build_exec_op_wire(0, VCRYPTO_OP_DIGEST, VCRYPTO_ALGO_SHA256, None, b"abc");
    let sha_resp = exec_vcrypto_op(&router, &proc, vcrypto_fd, op_va, &sha_req, &mut stats);
    assert_eq!(u32::from_le_bytes(sha_resp[20..24].try_into().unwrap()), 32);
    assert_eq!(&sha_resp[40..44], &[0xba, 0x78, 0x16, 0xbf]);

    // 3b. Create `AES-256-CTR` session via `VCRYPTO_IOC_CREATE_SESSION` (48 bytes).
    let mut aes_key = [0u8; 32];
    for (idx, b) in aes_key.iter_mut().enumerate() {
        *b = (0xA5u8).wrapping_add((idx as u8).wrapping_mul(7));
    }
    let sess_req = build_create_session_wire(VCRYPTO_ALGO_AES_256_CTR, &aes_key);
    proc.task.vm.lock().write_user_bytes(sess_va, &sess_req).unwrap();
    let create_frame = bsd_frame(
        SYS_IOCTL,
        vcrypto_fd,
        VCRYPTO_IOC_CREATE_SESSION,
        sess_va,
        0,
        0,
        0,
    );
    assert!(matches!(
        router.dispatch(&proc, &create_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let sess_resp = proc.task.vm.lock().read_user_bytes(sess_va, VCRYPTO_SESSION_WIRE_LEN).unwrap();
    let session_id = u64::from_le_bytes(sess_resp[40..48].try_into().unwrap());
    assert!(session_id > 0, "expected session_id > 0, got {}", session_id);

    // 3c. Encrypt 32-byte payload (`op=0, algo=9`), decrypt (`op=1, algo=9`), then destroy session.
    let original_plaintext: [u8; 32] = *b"RXNU-M94-VIRTIO-CRYPTO-CTR-TEST!";
    let iv: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let enc_req = build_exec_op_wire(
        session_id,
        VCRYPTO_OP_ENCRYPT,
        VCRYPTO_ALGO_AES_256_CTR,
        Some(&iv),
        &original_plaintext,
    );
    let enc_resp = exec_vcrypto_op(&router, &proc, vcrypto_fd, op_va, &enc_req, &mut stats);
    assert_eq!(u32::from_le_bytes(enc_resp[20..24].try_into().unwrap()), 32);
    let ciphertext: [u8; 32] = enc_resp[328..360].try_into().unwrap();
    assert_ne!(&ciphertext[..], &original_plaintext[..]);

    let dec_req = build_exec_op_wire(
        session_id,
        VCRYPTO_OP_DECRYPT,
        VCRYPTO_ALGO_AES_256_CTR,
        Some(&iv),
        &ciphertext,
    );
    let dec_resp = exec_vcrypto_op(&router, &proc, vcrypto_fd, op_va, &dec_req, &mut stats);
    assert_eq!(u32::from_le_bytes(dec_resp[20..24].try_into().unwrap()), 32);
    assert_eq!(&dec_resp[328..360], &original_plaintext[..]);

    let destroy_wire: [u8; VCRYPTO_DESTROY_WIRE_LEN] = session_id.to_le_bytes();
    proc.task.vm.lock().write_user_bytes(destroy_va, &destroy_wire).unwrap();
    let destroy_frame = bsd_frame(
        SYS_IOCTL,
        vcrypto_fd,
        VCRYPTO_IOC_DESTROY_SESSION,
        destroy_va,
        0,
        0,
        0,
    );
    assert!(matches!(
        router.dispatch(&proc, &destroy_frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 4. Query `sysctl [1, 175]` asserting `vtd_domain=19`, `active_sessions=0`,
    //    `cipher_ops=2`, `hash_ops=1`.
    let (mib_va, len_va, sum_va) = (va + 0x500, va + 0x510, va + 0x540);
    {
        let mut vm = proc.task.vm.lock();
        let mib = [
            CTL_KERN.to_le_bytes(),
            KERN_VIRTIO_CRYPTO_SUMMARY_OID.to_le_bytes(),
        ]
        .concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen_raw = proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap();
    let slen = u64::from_le_bytes(slen_raw.try_into().unwrap()) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "vtd_domain=19",
        "active_sessions=0",
        "cipher_ops=2",
        "hash_ops=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, vcrypto_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
