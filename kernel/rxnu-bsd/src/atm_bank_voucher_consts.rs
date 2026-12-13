#![forbid(unsafe_code)]

//! Stage M133 (`v25.3.0`, Phase XXVII) — Darwin `ATM` (`aid_t` Distributed Activity Trace) &
//! `Bank` Cross-Process Voucher Importance / Resource Charge Ledger (`MIG 5400..5403`,
//! `MACH_VOUCHER_ATTR_KEY_ATM` / `MACH_VOUCHER_ATTR_KEY_IMPORTANCE` / `MACH_VOUCHER_ATTR_KEY_BANK`,
//! `BANK_ORIGINATOR_PID` / `BANK_PROXIMATE_PID`, `MACH_SEND_IMPORTANCE` Adaptive Boost Donation)
//! + `sysctl kern.atm_bank_voucher_summary` (`[1, 214]`) ABI Constants & Wire Types.

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.atm_bank_voucher_summary` (`[1, 214]`).
pub const KERN_ATM_BANK_VOUCHER_SUMMARY_OID: i32 = 214;

/// Alias for `sysctl [1, 214]` (`CTL_KERN` leaf OID `214`).
pub const CTL_KERN_ATM_BANK_VOUCHER_SUMMARY: i32 = KERN_ATM_BANK_VOUCHER_SUMMARY_OID;

/// `osfmk/mach/mach_voucher_types.h`: null Mach voucher attribute key (`0`).
pub const MACH_VOUCHER_ATTR_KEY_NONE: u32 = 0;

/// `osfmk/mach/mach_voucher_types.h`: Activity Trace Manager (`ATM`) voucher attribute key (`1`).
pub const MACH_VOUCHER_ATTR_KEY_ATM: u32 = 1;

/// `osfmk/mach/mach_voucher_types.h`: IPC Importance (`IIP`) adaptive boost voucher attribute key (`2`).
pub const MACH_VOUCHER_ATTR_KEY_IMPORTANCE: u32 = 2;

/// `osfmk/mach/mach_voucher_types.h`: `Bank` cross-process resource ledger voucher attribute key (`3`).
pub const MACH_VOUCHER_ATTR_KEY_BANK: u32 = 3;

/// `osfmk/mach/mach_voucher_types.h`: pthread priority voucher attribute key (`4`).
pub const MACH_VOUCHER_ATTR_KEY_PTHPRIORITY: u32 = 4;

/// `osfmk/mach/mach_voucher_types.h`: user-data voucher attribute key (`7`).
pub const MACH_VOUCHER_ATTR_KEY_USER_DATA: u32 = 7;

/// `osfmk/mach/mach_voucher_types.h`: wildcard selector for all voucher attribute keys (`u32::MAX`).
pub const MACH_VOUCHER_ATTR_KEY_ALL: u32 = u32::MAX;

/// Mach `mach_voucher` subsystem (`osfmk/mach/mach_voucher.defs`) MIG base ID (`5400`).
pub const MIG_MACH_VOUCHER_SUBSYSTEM_BASE: u32 = 5400;

/// Mach `mach_voucher` MIG routine `5400` (`mach_voucher_extract_attr_content`).
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT: u32 = 5400;

/// Mach `mach_voucher` MIG routine `5401` (`mach_voucher_extract_attr_recipe`).
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: u32 = 5401;

/// Mach `mach_voucher` MIG routine `5402` (`mach_voucher_extract_all_attr_recipes`).
pub const MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES: u32 = 5402;

/// Mach `mach_voucher` MIG routine `5403` (`mach_voucher_attr_control`).
pub const MIG_MACH_VOUCHER_ATTR_CONTROL: u32 = 5403;

/// `osfmk/atm/atm_internal.h`: default no-op ATM voucher recipe action (`0`).
pub const ATM_ACTION_DEFAULT: u32 = 0;

/// `osfmk/atm/atm_internal.h`: register a new distributed `aid_t` activity trace (`1`).
pub const ATM_ACTION_REGISTER: u32 = 1;

/// `osfmk/atm/atm_internal.h`: trigger cross-process ATM trace buffer collection (`2`).
pub const ATM_ACTION_COLLECT: u32 = 2;

/// `osfmk/atm/atm_internal.h`: inspect an existing distributed `aid_t` descriptor (`3`).
pub const ATM_ACTION_INSPECT: u32 = 3;

/// `osfmk/atm/atm_internal.h`: clear ATM trace state on current voucher (`4`).
pub const ATM_ACTION_CLEAR: u32 = 4;

/// `osfmk/atm/atm_internal.h`: unregister caller task from `aid_t` notification set (`5`).
pub const ATM_ACTION_UNREGISTER: u32 = 5;

/// Minimum sub-activity ID count (`sub_aid_count`) allowed per `ATM` activity (`1`).
pub const ATM_SUBAID_MIN_COUNT: u32 = 1;

/// Maximum sub-activity ID count (`sub_aid_count`) allowed per `ATM` activity (`64`).
pub const ATM_SUBAID_MAX_COUNT: u32 = 64;

/// Initial monotonic 64-bit Darwin `aid_t` Activity Trace identifier (`0x1000`).
pub const ATM_INITIAL_AID: u64 = 0x1000;

/// `osfmk/bank/bank_types.h`: default customer `bank_task_t` ledger role (`0`).
pub const BANK_TASK_DEFAULT: u32 = 0;

/// `osfmk/bank/bank_types.h`: customer originator `bank_task_t` ledger role (`1`).
pub const BANK_TASK_CUSTOMER: u32 = 1;

/// `osfmk/bank/bank_types.h`: merchant XPC daemon `bank_task_t` ledger role (`2`).
pub const BANK_TASK_MERCHANT: u32 = 2;

/// `osfmk/bank/bank_types.h`: attribute selector for `BANK_ORIGINATOR_PID` (`1`).
pub const BANK_ORIGINATOR_PID: u32 = 1;

/// `osfmk/bank/bank_types.h`: attribute selector for `BANK_PROXIMATE_PID` (`2`).
pub const BANK_PROXIMATE_PID: u32 = 2;

/// `osfmk/bank/bank_types.h`: attribute selector for `BANK_PERSONA_ID` (`3`).
pub const BANK_PERSONA_ID: u32 = 3;

/// Initial monotonic 32-bit `Bank` merchant account voucher identifier (`1`).
pub const BANK_INITIAL_VOUCHER_ID: u32 = 1;

/// `osfmk/mach/message.h`: `MACH_SEND_IMPORTANCE` (`0x0008_0000`) adaptive boost donation flag.
pub const MACH_SEND_IMPORTANCE_FLAG: u32 = 0x0008_0000;

/// Canonical Mach message option alias for `MACH_SEND_IMPORTANCE_FLAG` (`0x0008_0000`).
pub const MACH_SEND_IMPORTANCE: u32 = MACH_SEND_IMPORTANCE_FLAG;

/// Exact byte size (`24` bytes = `6 * 4`) of `AtmBankCtlWire` submitted via `sysctl [1, 214]`.
pub const ATM_BANK_CTL_WIRE_LEN: usize = 24;

/// `AtmBankCtlWire::op` (`1`): allocate an `ATM` distributed activity (`aid_t >= 0x1000`)
/// (`arg0 = sub_aid_count` in `1..=64`).
pub const ATMBANK_OP_CREATE_ACTIVITY: u32 = 1;

/// `AtmBankCtlWire::op` (`2`): create a `Bank` merchant account voucher
/// (`target_id = proximate_pid`, `arg0 = persona_id`, `arg1 = aid_lo32`, `arg2 = aid_hi32`).
pub const ATMBANK_OP_CREATE_MERCHANT_VOUCHER: u32 = 2;

/// `AtmBankCtlWire::op` (`3`): donate `MACH_SEND_IMPORTANCE` adaptive boost to `daemon_pid`
/// and charge CPU nanoseconds to the voucher's `originator_pid` ledger
/// (`target_id = voucher_id`, `arg0 = daemon_pid`, `arg1 = cpu_delta_lo32`, `arg2 = cpu_delta_hi32`).
pub const ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE: u32 = 3;

/// `AtmBankCtlWire::op` (`4`): drop adaptive importance boost on `daemon_pid` and close `ATM`
/// activity `aid` (`target_id = daemon_pid`, `arg0 = aid_lo32`, `arg1 = aid_hi32`).
pub const ATMBANK_OP_DROP_BOOST_AND_CLOSE: u32 = 4;

/// 24-byte Ring-3 -> Ring-0 control wire submitted via `sysctl kern.atm_bank_voucher_summary`
/// (`[1, 214]`) `newp`/`newlen` by `/usr/bin/bankatmctl`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct AtmBankCtlWire {
    pub op: u32,
    pub target_id: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u32,
}

impl AtmBankCtlWire {
    /// Wire byte length (`24` bytes).
    pub const WIRE_LEN: usize = ATM_BANK_CTL_WIRE_LEN;

    /// Constructs an `AtmBankCtlWire` command packet.
    #[inline]
    pub const fn new(
        op: u32,
        target_id: u32,
        arg0: u32,
        arg1: u32,
        arg2: u32,
        arg3: u32,
    ) -> Self {
        Self {
            op,
            target_id,
            arg0,
            arg1,
            arg2,
            arg3,
        }
    }

    /// Encodes `self` into a 24-byte little-endian `[u8; 24]` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; ATM_BANK_CTL_WIRE_LEN] {
        let mut out = [0u8; ATM_BANK_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg0.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg1.to_le_bytes());
        out[16..20].copy_from_slice(&self.arg2.to_le_bytes());
        out[20..24].copy_from_slice(&self.arg3.to_le_bytes());
        out
    }

    /// Decodes a `>= 24`-byte little-endian slice into `AtmBankCtlWire`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ATM_BANK_CTL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            target_id: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            arg0: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            arg1: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            arg2: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            arg3: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }
}

/// Darwin `Bank` cross-process account attribution tuple (`bank_account_t`) tracking the customer
/// `originator_pid`, merchant `proximate_pid`, `persona_id`, and cumulative `billed_cpu_ns`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct BankAccountTuple {
    pub voucher_id: u32,
    pub originator_pid: u32,
    pub proximate_pid: u32,
    pub persona_id: u32,
    pub billed_cpu_ns: u64,
}

impl BankAccountTuple {
    /// Constructs a `BankAccountTuple` record.
    #[inline]
    pub const fn new(
        voucher_id: u32,
        originator_pid: u32,
        proximate_pid: u32,
        persona_id: u32,
        billed_cpu_ns: u64,
    ) -> Self {
        Self {
            voucher_id,
            originator_pid,
            proximate_pid,
            persona_id,
            billed_cpu_ns,
        }
    }
}
