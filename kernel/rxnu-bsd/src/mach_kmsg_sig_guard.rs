#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — Darwin 24.2 Mach
//! `ipc_kmsg_ikm_signature` `SipHash-2-4` In-Queue Header/Port/OOL Descriptor
//! Tamper Guard & `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter
//! (`/dev/machkmsgsig`, `sysctl [1, 277]` `kern.mach_kmsg_sig_guard_summary`).

#[path = "mach_kmsg_sig_guard_p63.rs"]
mod mach_kmsg_sig_guard_p63;

pub use crate::mach_kmsg_sig_guard_consts::*;

use alloc::collections::BTreeMap;

use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/machkmsgsig` Darwin 24.2 Mach `ipc_kmsg_ikm_signature`
/// `SipHash-2-4` In-Queue Tamper Guard & `MACH_MSG_PRIORITY_RELPRI` QoS Arbiter.
pub static GLOBAL_MACH_KMSG_SIG_GUARD: MachKmsgSigGuardSubsystem =
    MachKmsgSigGuardSubsystem::new();

/// Read-only diagnostic snapshot of an active in-queue signed Mach `ipc_kmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuedMachKmsgSnapshot {
    pub kmsg_handle: u64,
    pub owner_pid: u32,
    pub port_name: u32,
    pub msg_id: u32,
    pub body_bytes: u32,
    pub ool_desc_count: u32,
    pub sender_base_qos: u32,
    pub relpri_delta: i32,
    pub effective_qos: u32,
    pub body_digest: u64,
    pub ikm_signature: u64,
    pub verify_peeks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueuedMachKmsgRecord {
    kmsg_handle: u64,
    owner_pid: u32,
    port_name: u32,
    msg_id: u32,
    body_bytes: u32,
    ool_desc_count: u32,
    sender_base_qos: u32,
    relpri_delta: i32,
    effective_qos: u32,
    body_digest: u64,
    ikm_signature: u64,
    verify_peeks: u64,
}

impl QueuedMachKmsgRecord {
    #[inline]
    const fn to_snapshot(self) -> QueuedMachKmsgSnapshot {
        QueuedMachKmsgSnapshot {
            kmsg_handle: self.kmsg_handle,
            owner_pid: self.owner_pid,
            port_name: self.port_name,
            msg_id: self.msg_id,
            body_bytes: self.body_bytes,
            ool_desc_count: self.ool_desc_count,
            sender_base_qos: self.sender_base_qos,
            relpri_delta: self.relpri_delta,
            effective_qos: self.effective_qos,
            body_digest: self.body_digest,
            ikm_signature: self.ikm_signature,
            verify_peeks: self.verify_peeks,
        }
    }
}

struct MachKmsgSigGuardState {
    boot_k0: u64,
    boot_k1: u64,
    next_seq: u32,
    queued: BTreeMap<u64, QueuedMachKmsgRecord>,
    kmsgs_signed: u64,
    kmsgs_verified_dequeued: u64,
    ikm_sig_traps: u64,
    perm_denials: u64,
}

impl MachKmsgSigGuardState {
    const fn new() -> Self {
        Self {
            boot_k0: MKMSG_DEFAULT_BOOT_K0,
            boot_k1: MKMSG_DEFAULT_BOOT_K1,
            next_seq: 0,
            queued: BTreeMap::new(),
            kmsgs_signed: 0,
            kmsgs_verified_dequeued: 0,
            ikm_sig_traps: 0,
            perm_denials: 0,
        }
    }

    fn alloc_kmsg_handle(&mut self) -> u64 {
        loop {
            self.next_seq = self.next_seq.wrapping_add(1);
            if self.next_seq == 0 {
                self.next_seq = 1;
            }
            let handle = synthesize_kmsg_handle(self.next_seq);
            if !self.queued.contains_key(&handle) {
                return handle;
            }
        }
    }
}

/// Kernel-wide Stage M196 (`v38.1.0`) Darwin 24.2 Mach `ipc_kmsg_ikm_signature`
/// `SipHash-2-4` In-Queue Header/Port/OOL Descriptor Tamper Guard &
/// `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter (`/dev/machkmsgsig`).

struct ActiveTrackedLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active_pid_items
            .store((self.count_fn)(&self.guard), Ordering::Release);
    }
}

impl<T> ActiveTrackedLock<T> {
    #[inline]
    const fn new(inner: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: self.inner.write(),
            active_pid_items: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

#[inline]
fn count_active_pid_items(st: &MachKmsgSigGuardState) -> usize {
    st.queued.len()
}

pub struct MachKmsgSigGuardSubsystem {
    state: ActiveTrackedLock<MachKmsgSigGuardState>,
}

impl Default for MachKmsgSigGuardSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachKmsgSigGuardSubsystem {
    /// Const-constructible `MachKmsgSigGuardSubsystem` initialized with per-boot
    /// `SipHash-2-4` keys, an empty `ipc_kmsg` queue, and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: ActiveTrackedLock::new(MachKmsgSigGuardState::new(), count_active_pid_items),
        }
    }

    /// Executes `/dev/machkmsgsig` buffer-slice `ioctl` commands:
    /// - `MKMSG_IOC_ENQUEUE_SIGN` (`0xC030_4D01`, `48` bytes)
    /// - `MKMSG_IOC_VERIFY_DEQUEUE` (`0xC028_4D02`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MKMSG_IOC_ENQUEUE_SIGN => {
                self.handle_ioc_enqueue_sign(caller_pid, caller_euid, arg_buf)
            }
            MKMSG_IOC_VERIFY_DEQUEUE => {
                self.handle_ioc_verify_dequeue(caller_pid, caller_euid, arg_buf)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_enqueue_sign(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachKmsgEnqueueSignWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if caller_pid == 0
            || req.port_name == 0
            || !is_valid_mkmsg_body_bytes(req.body_bytes)
            || !is_valid_mkmsg_ool_descs(req.ool_desc_count)
            || !is_valid_mkmsg_qos(req.sender_base_qos)
            || !is_valid_mkmsg_relpri_delta(req.relpri_delta)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if req.relpri_delta > 0 && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }
        if st.queued.len() >= MKMSG_MAX_QUEUED {
            return Err(Errno::Enomem);
        }

        let effective_qos = compute_effective_qos(req.sender_base_qos, req.relpri_delta);
        let kmsg_handle = st.alloc_kmsg_handle();
        let ikm_signature = siphash24_ikm_signature(
            st.boot_k0,
            st.boot_k1,
            caller_pid,
            kmsg_handle,
            req.port_name,
            req.msg_id,
            req.body_bytes,
            req.ool_desc_count,
            effective_qos,
            req.body_digest,
        );

        st.queued.insert(
            kmsg_handle,
            QueuedMachKmsgRecord {
                kmsg_handle,
                owner_pid: caller_pid,
                port_name: req.port_name,
                msg_id: req.msg_id,
                body_bytes: req.body_bytes,
                ool_desc_count: req.ool_desc_count,
                sender_base_qos: req.sender_base_qos,
                relpri_delta: req.relpri_delta,
                effective_qos,
                body_digest: req.body_digest,
                ikm_signature,
                verify_peeks: 0,
            },
        );
        st.kmsgs_signed = st.kmsgs_signed.saturating_add(1);
        drop(st);

        req.out_kmsg_handle = kmsg_handle;
        req.out_ikm_signature = ikm_signature;
        req.encode_into(arg_buf);
        Ok(MACH_KMSG_SIGN_WIRE_LEN)
    }

    fn handle_ioc_verify_dequeue(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachKmsgVerifyDequeueWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if !is_valid_mkmsg_consume_flag(req.consume_flag) {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let Some(&rec) = st.queued.get(&req.kmsg_handle) else {
            st.ikm_sig_traps = st.ikm_sig_traps.saturating_add(1);
            req.out_effective_qos = 0;
            req.out_sig_traps = st.ikm_sig_traps as u32;
            drop(st);
            req.encode_into(arg_buf);
            return Err(Errno::Eperm);
        };

        let owner_ok = rec.owner_pid == caller_pid || caller_euid == 0;
        let recomputed_sig = siphash24_ikm_signature(
            st.boot_k0,
            st.boot_k1,
            rec.owner_pid,
            rec.kmsg_handle,
            rec.port_name,
            rec.msg_id,
            rec.body_bytes,
            rec.ool_desc_count,
            rec.effective_qos,
            rec.body_digest,
        );
        let sig_ok =
            constant_time_ikm_sig_match(rec.ikm_signature, req.expected_sig, recomputed_sig);
        let digest_ok = constant_time_u64_eq(req.verify_body_digest, rec.body_digest);
        let msgid_ok = constant_time_u32_eq(req.expected_msg_id, rec.msg_id);

        if !owner_ok || !(sig_ok & digest_ok & msgid_ok) {
            st.ikm_sig_traps = st.ikm_sig_traps.saturating_add(1);
            req.out_effective_qos = 0;
            req.out_sig_traps = st.ikm_sig_traps as u32;
            drop(st);
            req.encode_into(arg_buf);
            return Err(Errno::Eperm);
        }

        let effective_qos = rec.effective_qos;
        if req.consume_flag == MKMSG_CONSUME_DEQUEUE {
            st.queued.remove(&req.kmsg_handle);
            st.kmsgs_verified_dequeued = st.kmsgs_verified_dequeued.saturating_add(1);
        } else if let Some(slot) = st.queued.get_mut(&req.kmsg_handle) {
            slot.verify_peeks = slot.verify_peeks.saturating_add(1);
        }
        let current_traps = st.ikm_sig_traps as u32;
        drop(st);

        req.out_effective_qos = effective_qos;
        req.out_sig_traps = current_traps;
        req.encode_into(arg_buf);
        Ok(MACH_KMSG_VERIFY_WIRE_LEN)
    }

    /// Simulates an in-queue `ipc_kmsg` port/OOL-descriptor header mutation for
    /// deterministic `SipHash-2-4` tamper auditing; returns `true` if `kmsg_handle` existed.
    pub fn corrupt_in_queue_header_for_audit(
        &self,
        kmsg_handle: u64,
        tampered_port_name: u32,
        tampered_ool_desc_count: u32,
    ) -> bool {
        let mut st = self.state.write();
        if let Some(rec) = st.queued.get_mut(&kmsg_handle) {
            rec.port_name = tampered_port_name;
            rec.ool_desc_count = tampered_ool_desc_count;
            true
        } else {
            false
        }
    }

    /// Simulates an in-queue `ikm_signature` overwrite on a queued `ipc_kmsg` for
    /// deterministic MAC tamper auditing; returns `true` if `kmsg_handle` existed.
    pub fn corrupt_live_ikm_signature_for_audit(
        &self,
        kmsg_handle: u64,
        forged_sig: u64,
    ) -> bool {
        let mut st = self.state.write();
        if let Some(rec) = st.queued.get_mut(&kmsg_handle) {
            rec.ikm_signature = forged_sig;
            true
        } else {
            false
        }
    }
}
