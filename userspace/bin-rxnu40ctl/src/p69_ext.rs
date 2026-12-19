//! Extracted `/dev/txmguard` `TXM_IOC_BIND_RETYPE` & `TXM_IOC_AUDIT_INVARIANT` probe sequence
//! from `bin-rxnu40ctl/src/main.rs`.

use crate::sys::{
    bsd_syscall6, write_all, TxmCrossDomainAuditWire, TxmFrameTypeBindWire, ERRNO_EPERM,
    SYS_CLOSE, SYS_IOCTL, TXM_IOC_AUDIT_INVARIANT, TXM_IOC_BIND_RETYPE,
};

const TXM_OP_BIND_FRAME: u32 = 1;
const TXM_OP_RETYPE_FRAME: u32 = 2;
const TXM_OP_UNPIN_DMA: u32 = 3;

const TXM_TYPE_FREE_UNTYPED: u8 = 0;
const TXM_TYPE_USER_EXEC_CODE: u8 = 1;
const TXM_TYPE_IOMMU_DMA_PINNED: u8 = 3;

const PROBE_FRAME_ID: u32 = 205;
const PROBE_VTD_DOMAIN: u16 = 41;
const PROBE_PHYS_ADDR: u64 = 0x5200_0000;

pub(crate) const EXPECTED_MILESTONES: u32 = 205;
pub(crate) const EXPECTED_VTD_DOMAINS: u32 = 41;
const EXPECTED_BSD_SYSCALLS: u32 = 455;
const AUDIT_NONCE_V40: u64 = 0x5258_4E55_0040_0205;

pub(crate) unsafe fn run_txmguard_probes(fd: u64) -> i32 {
    // 3. `BIND_FRAME` (`op=1, frame_id=205, target_type=3, pin_count=1, vtd_domain=41,
    //    phys_addr=0x5200_0000`) -> save `tok = out_ownership_token64` (`!= 0`).
    let mut bind_req = TxmFrameTypeBindWire {
        op: TXM_OP_BIND_FRAME,
        frame_id: PROBE_FRAME_ID,
        target_type: TXM_TYPE_IOMMU_DMA_PINNED,
        pin_count: 1,
        vtd_domain: PROBE_VTD_DOMAIN,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: 0,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let bind_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut bind_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        bind_req.op,
        bind_req.frame_id,
        bind_req.target_type,
        bind_req.pin_count,
        bind_req.vtd_domain,
        bind_req.flags,
        bind_req.phys_addr,
        bind_req.in_ownership_token64,
        bind_req.out_active_frames,
        bind_req.out_retype_traps,
    );
    let tok = bind_req.out_ownership_token64;
    if bind_res != Ok(0) || tok == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: BIND_FRAME TXM_IOC_BIND_RETYPE failed\n");
        return 5;
    }

    // 4. Illegal direct DMA-to-Code cross-domain retype while pinned -> MUST fail with `EPERM`.
    let mut illegal_retype_req = TxmFrameTypeBindWire {
        op: TXM_OP_RETYPE_FRAME,
        frame_id: PROBE_FRAME_ID,
        target_type: TXM_TYPE_USER_EXEC_CODE,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let illegal_retype_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut illegal_retype_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if illegal_retype_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu40ctl: pinned DMA-to-Code retype did not fail with EPERM\n",
        );
        return 6;
    }

    // 5. `UNPIN_DMA` with forged token -> MUST fail with `EPERM`.
    let mut forged_unpin_req = TxmFrameTypeBindWire {
        op: TXM_OP_UNPIN_DMA,
        frame_id: PROBE_FRAME_ID,
        target_type: 0,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok ^ 0xFF,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let forged_unpin_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut forged_unpin_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if forged_unpin_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu40ctl: forged-token UNPIN_DMA did not fail with EPERM\n",
        );
        return 7;
    }

    // 6.1 Legitimate `UNPIN_DMA` -> `ioctl == 0`.
    let mut unpin_req = TxmFrameTypeBindWire {
        op: TXM_OP_UNPIN_DMA,
        frame_id: PROBE_FRAME_ID,
        target_type: 0,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let unpin_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut unpin_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if unpin_res != Ok(0) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: legitimate UNPIN_DMA failed\n");
        return 8;
    }

    // 6.2 Clean retype to `FREE_UNTYPED` -> `ioctl == 0`.
    let mut free_retype_req = TxmFrameTypeBindWire {
        op: TXM_OP_RETYPE_FRAME,
        frame_id: PROBE_FRAME_ID,
        target_type: TXM_TYPE_FREE_UNTYPED,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let free_retype_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut free_retype_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if free_retype_res != Ok(0) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: clean retype to FREE_UNTYPED failed\n");
        return 9;
    }

    // 7. `TXM_IOC_AUDIT_INVARIANT` -> verify `ioctl == 0` and `out_attest_digest64 != 0`.
    let mut audit_req = TxmCrossDomainAuditWire {
        expected_milestones: EXPECTED_MILESTONES,
        expected_vtd_domains: EXPECTED_VTD_DOMAINS,
        expected_bsd_syscalls: EXPECTED_BSD_SYSCALLS,
        probe_frame_id: 0,
        audit_nonce: AUDIT_NONCE_V40,
        out_attest_digest64: 0,
        out_verified_invariants: 0,
        out_retype_traps: 0,
    };
    let audit_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_AUDIT_INVARIANT,
        (&mut audit_req as *mut TxmCrossDomainAuditWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        audit_req.expected_milestones,
        audit_req.expected_vtd_domains,
        audit_req.expected_bsd_syscalls,
        audit_req.probe_frame_id,
        audit_req.audit_nonce,
        audit_req.out_verified_invariants,
        audit_req.out_retype_traps,
    );
    if audit_res != Ok(0) || audit_req.out_attest_digest64 == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: TXM_IOC_AUDIT_INVARIANT failed\n");
        return 10;
    }
    0
}
