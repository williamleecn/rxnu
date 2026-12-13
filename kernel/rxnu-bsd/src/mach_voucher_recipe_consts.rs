#![forbid(unsafe_code)]

//! Stage M181 (`v35.1.0`, Phase XXXVII) — Darwin 24.2 Mach `ipc_voucher_attr_control`
//! Multi-Recipe Attribute Manager & `Trap #70/#72` Content-Addressed Deduplication Cache
//! (`/dev/machvoucher`, `sysctl [1, 262]` `kern.mach_voucher_recipe_summary`) Constants,
//! Attribute Key Bitmasks, Validation Helpers, and Fixed-Size `48B` / `40B` Little-Endian
//! `ioctl` Wire Codecs.

/// VFS character device path for Darwin 24.2 Mach `ipc_voucher` recipe manager (`/dev/machvoucher`).
pub const DEV_MACHVOUCHER_PATH: &str = "/dev/machvoucher";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_voucher_recipe_summary` (`[1, 262]`).
pub const KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID: i32 = 262;

/// Alias for `KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID` (`262`).
pub const CTL_KERN_MACH_VOUCHER_RECIPE_SUMMARY: i32 = KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID;

/// Canonical `sysctl` name for `sysctl [1, 262]` (`kern.mach_voucher_recipe_summary`).
pub const KERN_MACH_VOUCHER_RECIPE_SUMMARY_NAME: &str = "kern.mach_voucher_recipe_summary";

/// Compatibility alias for `KERN_MACH_VOUCHER_RECIPE_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_VOUCHER_RECIPE_SUMMARY_NAME: &str =
    KERN_MACH_VOUCHER_RECIPE_SUMMARY_NAME;

/// Mach voucher attribute key bit: `MACH_VOUCHER_ATTR_KEY_IMPORTANCE` (`1 << 0`).
pub const MVCH_KEY_BIT_IMPORTANCE: u32 = 1 << 0;

/// Mach voucher attribute key bit: `MACH_VOUCHER_ATTR_KEY_ATM` (`1 << 1`).
pub const MVCH_KEY_BIT_ATM: u32 = 1 << 1;

/// Mach voucher attribute key bit: `MACH_VOUCHER_ATTR_KEY_BANK` (`1 << 2`).
pub const MVCH_KEY_BIT_BANK: u32 = 1 << 2;

/// Mach voucher attribute key bit: `MACH_VOUCHER_ATTR_KEY_PTHPRIORITY` (`1 << 3`).
pub const MVCH_KEY_BIT_PTHPRIORITY: u32 = 1 << 3;

/// Mach voucher attribute key bit: `MACH_VOUCHER_ATTR_KEY_USER_DATA` (`1 << 4`).
pub const MVCH_KEY_BIT_USER_DATA: u32 = 1 << 4;

/// Union mask of all supported Darwin 24.2 Mach voucher attribute key bits (`0x1F`).
pub const MVCH_KEY_MASK_ALL: u32 = 0x1F;

/// `MVCH_IOC_EXTRACT_ATTR` selector: redeem full voucher attribute snapshot (`0`).
pub const MVCH_ATTR_REDEEM_ALL: u32 = 0;

/// `MVCH_IOC_EXTRACT_ATTR` selector: `IMPORTANCE` attribute (`1`, bit `1 << 0`).
pub const MVCH_ATTR_IMPORTANCE: u32 = 1;

/// `MVCH_IOC_EXTRACT_ATTR` selector: `ATM` activity trace ID attribute (`2`, bit `1 << 1`).
pub const MVCH_ATTR_ATM: u32 = 2;

/// `MVCH_IOC_EXTRACT_ATTR` selector: `BANK` persona / effective PID attribute (`3`, bit `1 << 2`).
pub const MVCH_ATTR_BANK: u32 = 3;

/// `MVCH_IOC_EXTRACT_ATTR` selector: `PTHPRIORITY` thread QoS attribute (`4`, bit `1 << 3`).
pub const MVCH_ATTR_PTHPRIORITY: u32 = 4;

/// `MVCH_IOC_EXTRACT_ATTR` selector: `USER_DATA` 64-bit tag attribute (`5`, bit `1 << 4`).
pub const MVCH_ATTR_USER_DATA: u32 = 5;

/// Maximum concurrent active deduplicated Mach vouchers managed by `/dev/machvoucher` (`64`).
pub const MVCH_MAX_VOUCHERS: usize = 64;

/// Null Mach voucher sentinel (`MACH_VOUCHER_NULL = 0`).
pub const MVCH_VOUCHER_NULL: u32 = 0;

/// Minimum allocated active Mach voucher identifier (`1`).
pub const MVCH_VOUCHER_ID_MIN: u32 = 1;

/// Maximum valid Mach `PTHPRIORITY` / effective thread QoS priority (`63`).
pub const MVCH_QOS_MAX: u32 = 63;

/// `MachVoucherRecipeCreateWire::op` selector to compose/deduplicate a Mach voucher (`1`, Trap `#70`).
pub const MVCH_OP_COMPOSE: u32 = 1;

/// `MachVoucherRecipeCreateWire::op` selector to decrement a voucher reference (`2`).
pub const MVCH_OP_RELEASE: u32 = 2;

/// Fixed wire payload byte length (`48` bytes) for `MVCH_IOC_CREATE_RECIPE`.
pub const MACH_VOUCHER_CREATE_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `MVCH_IOC_EXTRACT_ATTR`.
pub const MACH_VOUCHER_EXTRACT_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('V', 1, MachVoucherRecipeCreateWire)` (`48` bytes): Trap `#70`
/// `host_create_mach_voucher_trap` multi-recipe composition, content-addressed deduplication,
/// and reference-counted voucher release.
pub const MVCH_IOC_CREATE_RECIPE: u64 = 0xC030_5601;

/// Darwin `ioctl` `_IOWR('V', 2, MachVoucherExtractAttrWire)` (`40` bytes): Trap `#72`
/// `mach_voucher_extract_attr_recipe_trap` per-attribute or full-voucher redemption.
pub const MVCH_IOC_EXTRACT_ATTR: u64 = 0xC028_5602;

/// Returns `true` when `key_mask` selects at least one valid Mach voucher attribute bit (`1..=0x1F`).
#[inline]
pub const fn is_valid_voucher_key_mask(key_mask: u32) -> bool {
    key_mask != 0 && (key_mask & !MVCH_KEY_MASK_ALL) == 0
}

/// Returns `true` when `pth_qos` lies within valid Darwin Mach thread QoS bounds (`0..=63`).
#[inline]
pub const fn is_valid_voucher_qos(pth_qos: u32) -> bool {
    pth_qos <= MVCH_QOS_MAX
}

/// Returns `true` when `attr_key` is a valid `MVCH_IOC_EXTRACT_ATTR` selector (`0..=5`).
#[inline]
pub const fn is_valid_extract_attr_key(attr_key: u32) -> bool {
    attr_key <= MVCH_ATTR_USER_DATA
}

/// Maps a non-zero `attr_key` (`1..=5`) to its `MVCH_KEY_BIT_*` flag (`1 << (attr_key - 1)`),
/// or `0` for `MVCH_ATTR_REDEEM_ALL` (`0`) / out-of-range selectors.
#[inline]
pub const fn attr_key_to_bit(attr_key: u32) -> u32 {
    if attr_key >= MVCH_ATTR_IMPORTANCE && attr_key <= MVCH_ATTR_USER_DATA {
        1u32 << (attr_key - 1)
    } else {
        0
    }
}

/// 48-byte little-endian wire payload for `MVCH_IOC_CREATE_RECIPE` (`0xC030_5601`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32` (`MVCH_OP_COMPOSE = 1`, `MVCH_OP_RELEASE = 2`)
/// - `[4..8]`   `key_mask: u32`
/// - `[8..12]`  `importance_boost: u32`
/// - `[12..16]` `e_pid: u32`
/// - `[16..20]` `pth_qos: u32`
/// - `[20..24]` `voucher_id_in: u32`
/// - `[24..32]` `atm_aid: u64`
/// - `[32..40]` `user_data_tag: u64`
/// - `[40..44]` `out_voucher_id: u32`
/// - `[44..48]` `out_dedup_hit: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachVoucherRecipeCreateWire {
    pub op: u32,
    pub key_mask: u32,
    pub importance_boost: u32,
    pub e_pid: u32,
    pub pth_qos: u32,
    pub voucher_id_in: u32,
    pub atm_aid: u64,
    pub user_data_tag: u64,
    pub out_voucher_id: u32,
    pub out_dedup_hit: u32,
}

impl MachVoucherRecipeCreateWire {
    pub const SIZE: usize = MACH_VOUCHER_CREATE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            key_mask: 0,
            importance_boost: 0,
            e_pid: 0,
            pth_qos: 0,
            voucher_id_in: 0,
            atm_aid: 0,
            user_data_tag: 0,
            out_voucher_id: 0,
            out_dedup_hit: 0,
        }
    }

    #[inline]
    pub const fn new_compose(
        key_mask: u32,
        importance_boost: u32,
        e_pid: u32,
        pth_qos: u32,
        voucher_id_in: u32,
        atm_aid: u64,
        user_data_tag: u64,
    ) -> Self {
        Self {
            op: MVCH_OP_COMPOSE,
            key_mask,
            importance_boost,
            e_pid,
            pth_qos,
            voucher_id_in,
            atm_aid,
            user_data_tag,
            out_voucher_id: 0,
            out_dedup_hit: 0,
        }
    }

    #[inline]
    pub const fn new_release(voucher_id_in: u32) -> Self {
        Self {
            op: MVCH_OP_RELEASE,
            voucher_id_in,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_VOUCHER_CREATE_WIRE_LEN] {
        let mut out = [0u8; MACH_VOUCHER_CREATE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.key_mask.to_le_bytes());
        out[8..12].copy_from_slice(&self.importance_boost.to_le_bytes());
        out[12..16].copy_from_slice(&self.e_pid.to_le_bytes());
        out[16..20].copy_from_slice(&self.pth_qos.to_le_bytes());
        out[20..24].copy_from_slice(&self.voucher_id_in.to_le_bytes());
        out[24..32].copy_from_slice(&self.atm_aid.to_le_bytes());
        out[32..40].copy_from_slice(&self.user_data_tag.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_voucher_id.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_dedup_hit.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_VOUCHER_CREATE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            key_mask: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            importance_boost: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            e_pid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            pth_qos: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            voucher_id_in: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            atm_aid: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            user_data_tag: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_voucher_id: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_dedup_hit: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte little-endian wire payload for `MVCH_IOC_EXTRACT_ATTR` (`0xC028_5602`).
///
/// Exact byte layout:
/// - `[0..4]`   `voucher_id: u32`
/// - `[4..8]`   `attr_key: u32` (`0..=5`)
/// - `[8..12]`  `out_origin_pid: u32`
/// - `[12..16]` `out_effective_pid: u32`
/// - `[16..20]` `out_effective_qos: u32`
/// - `[20..24]` `out_ref_count: u32`
/// - `[24..32]` `out_atm_aid: u64`
/// - `[32..40]` `out_user_data_tag: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachVoucherExtractAttrWire {
    pub voucher_id: u32,
    pub attr_key: u32,
    pub out_origin_pid: u32,
    pub out_effective_pid: u32,
    pub out_effective_qos: u32,
    pub out_ref_count: u32,
    pub out_atm_aid: u64,
    pub out_user_data_tag: u64,
}

impl MachVoucherExtractAttrWire {
    pub const SIZE: usize = MACH_VOUCHER_EXTRACT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            voucher_id: 0,
            attr_key: 0,
            out_origin_pid: 0,
            out_effective_pid: 0,
            out_effective_qos: 0,
            out_ref_count: 0,
            out_atm_aid: 0,
            out_user_data_tag: 0,
        }
    }

    #[inline]
    pub const fn new_extract(voucher_id: u32, attr_key: u32) -> Self {
        Self {
            voucher_id,
            attr_key,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_VOUCHER_EXTRACT_WIRE_LEN] {
        let mut out = [0u8; MACH_VOUCHER_EXTRACT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.voucher_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.attr_key.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_origin_pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_effective_pid.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_effective_qos.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_ref_count.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_atm_aid.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_user_data_tag.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_VOUCHER_EXTRACT_WIRE_LEN {
            return None;
        }
        Some(Self {
            voucher_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            attr_key: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_origin_pid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_effective_pid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_effective_qos: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_ref_count: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_atm_aid: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_user_data_tag: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}
