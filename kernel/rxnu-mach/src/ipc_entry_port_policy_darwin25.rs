#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `ipc_entry`, `ipc_port` guard state, and `ipc_policy`
//! constants, bitfield helpers, and pure policy validators.
//!
//! Primary headers verified directly from `xnu-12377.121.6/osfmk/`:
//! - `ipc/ipc_entry.h`
//! - `ipc/ipc_port.h`
//! - `ipc/ipc_policy.h`
//! - `ipc/ipc_types.h` (`IPC_SPACE_POLICY_*`)
//! - `mach/port.h` (`MACH_PORT_*`, `kGUARD_EXC_*`, `MPG_*`)

use crate::types::{KERN_INVALID_RIGHT, KERN_UREFS_OVERFLOW};

// ============================================================================
// osfmk/ipc/ipc_entry.h — ie_bits layout (Darwin 25 xnu-12377.121.6)
// ============================================================================

pub const IPC_ENTRY_DIST_BITS: u32 = 12;
pub const IPC_ENTRY_DIST_MAX: u32 = (1 << IPC_ENTRY_DIST_BITS) - 1;
pub const IPC_ENTRY_TABLE_MIN: usize = 32;
pub const IPC_ENTRY_TABLE_PERIOD: usize = 16;
pub const IE_REQ_NONE: u32 = 0;

pub const IE_BITS_UREFS_MASK: u32 = 0x0000_FFFF;
pub const IE_BITS_TYPE_MASK: u32 = 0x001F_0000;
pub const IE_BITS_EXTYPE_MASK: u32 = 0x00E0_0000;
pub const IE_BITS_EX_RECEIVE: u32 = 0x0020_0000;
pub const IE_BITS_PINNED_SEND: u32 = 0x0040_0000;
pub const IE_BITS_IMMOVABLE_SEND: u32 = 0x0080_0000;
pub const IE_BITS_RIGHT_MASK: u32 = 0x00FF_FFFF;

pub const IE_BITS_ROLL_MASK: u32 = 0x0300_0000;
pub const IE_BITS_GEN_MASK: u32 = 0xFC00_0000;
pub const IE_BITS_GEN_ONE: u32 = 0x0400_0000;
pub const IE_BITS_ROLL_BITS: u32 = 2;
pub const IE_BITS_GEN_INIT: u32 = IE_BITS_GEN_MASK;

// ============================================================================
// osfmk/mach/port.h — 32-bit mach_port_name_t decomposition
// ============================================================================

#[inline]
pub const fn mach_port_index(name: u32) -> u32 {
    name >> 8
}

#[inline]
pub const fn mach_port_gen(name: u32) -> u32 {
    (name & 0xFF) << 24
}

#[inline]
pub const fn mach_port_make(index: u32, gen: u32) -> u32 {
    (index << 8) | (gen >> 24)
}

#[inline]
pub const fn ie_bits_urefs(bits: u32) -> u32 {
    bits & IE_BITS_UREFS_MASK
}

#[inline]
pub const fn ie_bits_type(bits: u32) -> u32 {
    bits & IE_BITS_TYPE_MASK
}

#[inline]
pub const fn ie_bits_gen(bits: u32) -> u32 {
    (bits & IE_BITS_GEN_MASK) | IE_BITS_ROLL_MASK
}

/// Advances the 6-bit generation field inside `ie_bits` by `IE_BITS_GEN_ONE`,
/// preserving `IE_BITS_ROLL_MASK` and clearing lower right bits.
#[inline]
pub const fn ie_bits_next_gen(bits: u32) -> u32 {
    let next = (bits & IE_BITS_GEN_MASK).wrapping_add(IE_BITS_GEN_ONE) & IE_BITS_GEN_MASK;
    next | IE_BITS_ROLL_MASK
}

/// Overflow-checked user-reference increment for `ie_bits`.
#[inline]
pub const fn ie_bits_urefs_inc(bits: u32, delta: u32) -> Result<u32, i32> {
    let urefs = ie_bits_urefs(bits);
    match urefs.checked_add(delta) {
        Some(next) if next <= IE_BITS_UREFS_MASK => Ok((bits & !IE_BITS_UREFS_MASK) | next),
        _ => Err(KERN_UREFS_OVERFLOW),
    }
}

/// Underflow-checked user-reference decrement for `ie_bits`.
#[inline]
pub const fn ie_bits_urefs_dec(bits: u32, delta: u32) -> Result<u32, i32> {
    let urefs = ie_bits_urefs(bits);
    if delta > urefs {
        return Err(KERN_INVALID_RIGHT);
    }
    Ok((bits & !IE_BITS_UREFS_MASK) | (urefs - delta))
}

/// Saturating user-reference increment capped at `IE_BITS_UREFS_MASK`.
#[inline]
pub const fn ie_bits_urefs_inc_saturating(bits: u32, delta: u32) -> u32 {
    let urefs = ie_bits_urefs(bits);
    let next = urefs.saturating_add(delta);
    let capped = if next > IE_BITS_UREFS_MASK {
        IE_BITS_UREFS_MASK
    } else {
        next
    };
    (bits & !IE_BITS_UREFS_MASK) | capped
}

// ============================================================================
// osfmk/ipc/ipc_port.h — Port status flags (RXNU bitfield mirror)
// ============================================================================

pub const IP_BIT_ACTIVE: u32 = 1 << 0;
pub const IP_BIT_RECEIVER: u32 = 1 << 1;
pub const IP_BIT_LOCKED: u32 = 1 << 2;
pub const IP_BIT_DEAD: u32 = 1 << 3;
pub const IP_BIT_GUARDED: u32 = 1 << 4;
pub const IP_BIT_STRICT_GUARD: u32 = 1 << 5;
pub const IP_BIT_IMMOVABLE_RECEIVE: u32 = 1 << 6;
pub const IP_BIT_IMMOVABLE_SEND: u32 = 1 << 7;
pub const IP_BIT_TEMPOWNER: u32 = 1 << 8;
pub const IP_BIT_KOLABEL: u32 = 1 << 9;
pub const IP_BIT_REPLY_PORT: u32 = 1 << 10;
pub const IP_BIT_SPECIAL_REPLY_PORT: u32 = 1 << 11;
pub const IP_BIT_ENFORCE_REPLY_SEMANTICS: u32 = 1 << 12;

// ============================================================================
// osfmk/mach/port.h — Guard flags & exception flavors
// ============================================================================

pub const GUARD_TYPE_MACH_PORT: u32 = 0x1;

pub const MPG_NONE: u64 = 0x00;
pub const MPG_STRICT: u64 = 0x01;
pub const MPG_IMMOVABLE_RECEIVE: u64 = 0x02;

pub const MPG_FLAGS_NONE: u64 = 0x00;
pub const MPG_FLAGS_MOD_REFS_PINNED_DEALLOC: u64 = 0x01;
pub const MPG_FLAGS_MOD_REFS_PINNED_DESTROY: u64 = 0x02;
pub const MPG_FLAGS_MOD_REFS_PINNED_COPYIN: u64 = 0x03;
pub const MPG_FLAGS_STRICT_REPLY_INVALID_VOUCHER: u64 = 0x04;
pub const MPG_FLAGS_STRICT_REPLY_MISMATCHED_PERSONA: u64 = 0x10;

/// Darwin 25 `mach_port_guard_exception_codes` (`osfmk/mach/port.h`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachPortGuardExceptionFlavor {
    None = 0,
    Destroy = 1,
    ModRefs = 2,
    InvalidOptions = 3,
    SetContext = 4,
    Unguarded = 8,
    KobjectReplyPortSemantics = 9,
    RequireReplyPortSemantics = 10,
    IncorrectGuard = 16,
    Immovable = 32,
    StrictReply = 64,
    MsgFiltered = 128,
    InvalidRight = 256,
    InvalidName = 512,
    InvalidValue = 1 << 10,
    SendInvalidReply = 1 << 16,
    SendInvalidVoucher = 1 << 17,
}

impl MachPortGuardExceptionFlavor {
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn is_fatal(self) -> bool {
        (self as u32) > 0 && (self as u32) <= (Self::MsgFiltered as u32)
    }
}

/// Pure state machine modeling Mach port guard & immovable receive enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcPortGuardState {
    pub guarded: bool,
    pub strict: bool,
    pub immovable_receive: bool,
    pub guard_value: u64,
    pub context: u64,
}

impl IpcPortGuardState {
    #[inline]
    pub const fn unguarded(context: u64) -> Self {
        Self {
            guarded: false,
            strict: false,
            immovable_receive: false,
            guard_value: 0,
            context,
        }
    }

    /// Applies `mach_port_guard_with_flags` semantics.
    pub fn guard(
        &mut self,
        guard_value: u64,
        flags: u64,
    ) -> Result<(), (MachPortGuardExceptionFlavor, u64)> {
        if self.guarded {
            return Err((MachPortGuardExceptionFlavor::IncorrectGuard, self.guard_value));
        }
        let valid_mask = MPG_STRICT | MPG_IMMOVABLE_RECEIVE;
        if (flags & !valid_mask) != 0 {
            return Err((MachPortGuardExceptionFlavor::InvalidValue, flags));
        }
        self.guarded = true;
        self.strict = (flags & MPG_STRICT) != 0;
        self.immovable_receive = (flags & MPG_IMMOVABLE_RECEIVE) != 0;
        self.guard_value = guard_value;
        self.context = guard_value;
        Ok(())
    }

    /// Applies `mach_port_unguard` semantics.
    pub fn unguard(&mut self, guard_value: u64) -> Result<(), (MachPortGuardExceptionFlavor, u64)> {
        if !self.guarded {
            return Err((MachPortGuardExceptionFlavor::Unguarded, 0));
        }
        if self.guard_value != guard_value {
            return Err((MachPortGuardExceptionFlavor::IncorrectGuard, guard_value));
        }
        self.guarded = false;
        self.strict = false;
        self.immovable_receive = false;
        self.guard_value = 0;
        Ok(())
    }

    /// Validates destroying the guarded receive right.
    pub fn validate_destroy(
        &self,
        guard_value: Option<u64>,
    ) -> Result<(), (MachPortGuardExceptionFlavor, u64)> {
        if !self.guarded {
            return Ok(());
        }
        match guard_value {
            None => Err((MachPortGuardExceptionFlavor::Destroy, self.guard_value)),
            Some(g) if g != self.guard_value => {
                Err((MachPortGuardExceptionFlavor::IncorrectGuard, g))
            }
            Some(_) => Ok(()),
        }
    }

    /// Validates moving the receive right out of the task's IPC space.
    pub fn validate_move_receive(&self) -> Result<(), (MachPortGuardExceptionFlavor, u64)> {
        if self.immovable_receive {
            return Err((MachPortGuardExceptionFlavor::Immovable, self.guard_value));
        }
        Ok(())
    }

    /// Updates `ip_context`, rejecting direct writes on strictly guarded ports.
    pub fn set_context(
        &mut self,
        new_context: u64,
    ) -> Result<(), (MachPortGuardExceptionFlavor, u64)> {
        if self.guarded && self.strict {
            return Err((MachPortGuardExceptionFlavor::SetContext, self.guard_value));
        }
        self.context = new_context;
        Ok(())
    }
}

// ============================================================================
// osfmk/ipc/ipc_policy.h & ipc_types.h — Security policies
// ============================================================================

pub const IPC_KOBJECT_DESC_MAX: u32 = 3;
pub const IPC_KOBJECT_RDESC_MAX: u32 = 32;
pub const IPC_KMSG_MAX_AUX_DATA_SPACE: u32 = 1024;
pub const IPC_KMSG_MAX_OOL_PORT_COUNT: u32 = 16383;
pub const IPC_KMSG_INLINE_PORT_DESCRIPTOR_SOFT_LIMIT: u32 = 128;
pub const IPC_MACH_VOUCHER_RECIPE_SIZE_SOFT_LIMIT: u32 = 64;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcSpacePolicyFlags(pub u32);

impl IpcSpacePolicyFlags {
    pub const INVALID: Self = Self(0x0000);
    pub const DEFAULT: Self = Self(0x0001);
    pub const ENHANCED: Self = Self(0x0002);
    pub const PLATFORM: Self = Self(0x0004);
    pub const CONTAINED: Self = Self(0x0008);
    pub const KERNEL: Self = Self(0x0010);
    pub const SIMULATED: Self = Self(0x0020);
    pub const TRANSLATED: Self = Self(0x0040);
    pub const OPTED_OUT: Self = Self(0x0080);

    pub const ENHANCED_V0: Self = Self(0x0100);
    pub const ENHANCED_V1: Self = Self(0x0200);
    pub const ENHANCED_V2: Self = Self(0x0300);
    pub const ENHANCED_V3: Self = Self(0x0400);
    pub const ENHANCED_VERSION_MASK: u32 = 0x0700;

    #[inline]
    pub const fn is_enhanced(self) -> bool {
        (self.0 & Self::ENHANCED.0) != 0 || (self.0 & Self::PLATFORM.0) != 0
    }

    #[inline]
    pub const fn is_relaxed_compat(self) -> bool {
        (self.0 & (Self::SIMULATED.0 | Self::TRANSLATED.0 | Self::OPTED_OUT.0)) != 0
    }
}

/// Validates Mach IPC reply-port disposition semantics under `policy`.
///
/// `MAKE_SEND_ONCE` (`21`) is always allowed for reply ports; `MOVE_SEND_ONCE` (`18`)
/// is permitted when not strictly requiring single-use creation. Any send/copy/receive
/// disposition on a reply port under an enhanced/platform policy raises
/// `MachPortGuardExceptionFlavor::RequireReplyPortSemantics`.
#[inline]
pub const fn validate_reply_port_semantics(
    policy: IpcSpacePolicyFlags,
    disposition: u32,
    is_kobject_call: bool,
) -> Result<(), MachPortGuardExceptionFlavor> {
    const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18;
    const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;

    if disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE {
        return Ok(());
    }
    if is_kobject_call {
        return Err(MachPortGuardExceptionFlavor::KobjectReplyPortSemantics);
    }
    if disposition == MACH_MSG_TYPE_MOVE_SEND_ONCE && !policy.is_enhanced() {
        return Ok(());
    }
    if policy.is_enhanced() && !policy.is_relaxed_compat() {
        return Err(MachPortGuardExceptionFlavor::RequireReplyPortSemantics);
    }
    Ok(())
}

/// Validates whether a kobject send right disposition is permitted when `immovable_send` is set.
#[inline]
pub const fn validate_kobject_send_disposition(
    immovable_send: bool,
    disposition: u32,
) -> Result<(), MachPortGuardExceptionFlavor> {
    const MACH_MSG_TYPE_MOVE_SEND: u32 = 17;
    if immovable_send && disposition == MACH_MSG_TYPE_MOVE_SEND {
        return Err(MachPortGuardExceptionFlavor::Immovable);
    }
    Ok(())
}
