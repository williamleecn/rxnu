#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `bank/{bank_types,bank_internal}.h`,
//! `atm/{atm_types,atm_internal}.h`, and `kern/arcade.h`.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

// 1. Bank Account & Ledger Billing (`osfmk/bank/{bank_types,bank_internal}.h`)
pub const MACH_VOUCHER_ATTR_BANK_NULL: u32 = 601;
pub const MACH_VOUCHER_ATTR_BANK_CREATE: u32 = 610;
pub const MACH_VOUCHER_ATTR_BANK_MODIFY_PERSONA: u32 = 611;
pub const MACH_VOUCHER_BANK_CONTENT_SIZE: usize = 500;

pub const BANK_ORIGINATOR_PID: u32 = 0x1;
pub const BANK_PERSONA_TOKEN: u32 = 0x2;
pub const BANK_PERSONA_ID: u32 = 0x3;
pub const BANK_PERSONA_ADOPT_ANY: u32 = 0x4;
pub const BANK_ORIGINATOR_PROXIMATE_PID: u32 = 0x5;

pub const PROC_PERSONA_INFO_FLAG_ADOPTION_ALLOWED: u32 = 0x1;

pub const BANK_TASK: u32 = 0;
pub const BANK_ACCOUNT: u32 = 1;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BankPersonaInfo {
    pub unique_pid: u64,
    pub pid: i32,
    pub flags: u32,
    pub pidversion: u32,
    pub persona_id: u32,
    pub uid: u32,
    pub gid: u32,
}

impl BankPersonaInfo {
    pub const fn adoption_allowed(&self) -> bool {
        (self.flags & PROC_PERSONA_INFO_FLAG_ADOPTION_ALLOWED) != 0
    }
}

/// Wire recipe for `MACH_VOUCHER_ATTR_BANK_*` commands (`12`-byte compact header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankVoucherRecipe {
    pub command: u32,
    pub action: u32,
    pub persona_id: u32,
    pub unique_pid: u64,
}

impl BankVoucherRecipe {
    pub const WIRE_LEN: usize = 20;

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0..4].copy_from_slice(&self.command.to_le_bytes());
        buf[4..8].copy_from_slice(&self.action.to_le_bytes());
        buf[8..12].copy_from_slice(&self.persona_id.to_le_bytes());
        buf[12..20].copy_from_slice(&self.unique_pid.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::WIRE_LEN {
            return None;
        }
        let command = u32::from_le_bytes(buf[0..4].try_into().ok()?);
        if command != MACH_VOUCHER_ATTR_BANK_NULL
            && command != MACH_VOUCHER_ATTR_BANK_CREATE
            && command != MACH_VOUCHER_ATTR_BANK_MODIFY_PERSONA
        {
            return None;
        }
        Some(Self {
            command,
            action: u32::from_le_bytes(buf[4..8].try_into().ok()?),
            persona_id: u32::from_le_bytes(buf[8..12].try_into().ok()?),
            unique_pid: u64::from_le_bytes(buf[12..20].try_into().ok()?),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BankBillingDelta {
    pub cpu_time_mach: u64,
    pub energy_nj: u64,
}

impl BankBillingDelta {
    pub fn add_assign(&mut self, other: Self) {
        self.cpu_time_mach = self.cpu_time_mach.saturating_add(other.cpu_time_mach);
        self.energy_nj = self.energy_nj.saturating_add(other.energy_nj);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankAccountEntry {
    pub holder_task_id: u64,
    pub merchant_task_id: u64,
    pub originator_task_id: u64,
    pub proximate_task_id: u64,
    pub persona: BankPersonaInfo,
    pub charged: BankBillingDelta,
    pub settled: BankBillingDelta,
}

impl BankAccountEntry {
    pub const fn new(
        holder_task_id: u64,
        merchant_task_id: u64,
        originator_task_id: u64,
        proximate_task_id: u64,
        persona: BankPersonaInfo,
    ) -> Self {
        Self {
            holder_task_id,
            merchant_task_id,
            originator_task_id,
            proximate_task_id,
            persona,
            charged: BankBillingDelta { cpu_time_mach: 0, energy_nj: 0 },
            settled: BankBillingDelta { cpu_time_mach: 0, energy_nj: 0 },
        }
    }

    pub const fn unsettled(&self) -> BankBillingDelta {
        BankBillingDelta {
            cpu_time_mach: self.charged.cpu_time_mach.saturating_sub(self.settled.cpu_time_mach),
            energy_nj: self.charged.energy_nj.saturating_sub(self.settled.energy_nj),
        }
    }
}

/// Tracks bank accounts and settles CPU-time & energy charges from merchant to originator/holder.
#[derive(Debug, Default)]
pub struct BankLedgerManager {
    next_id: u64,
    accounts: BTreeMap<u64, BankAccountEntry>,
    task_totals: BTreeMap<u64, BankBillingDelta>,
}

impl BankLedgerManager {
    pub fn new() -> Self {
        Self { next_id: 1, accounts: BTreeMap::new(), task_totals: BTreeMap::new() }
    }

    pub fn create_account(
        &mut self,
        holder: u64,
        merchant: u64,
        originator: u64,
        proximate: u64,
        persona: BankPersonaInfo,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.accounts.insert(id, BankAccountEntry::new(holder, merchant, originator, proximate, persona));
        id
    }

    pub fn charge(&mut self, account_id: u64, delta: BankBillingDelta) -> bool {
        let Some(acct) = self.accounts.get_mut(&account_id) else { return false; };
        acct.charged.add_assign(delta);
        true
    }

    /// Settles all pending charges on `account_id` onto the originator task ledger.
    pub fn settle(&mut self, account_id: u64) -> Option<BankBillingDelta> {
        let acct = self.accounts.get_mut(&account_id)?;
        let pending = acct.unsettled();
        acct.settled.add_assign(pending);
        self.task_totals.entry(acct.originator_task_id).or_default().add_assign(pending);
        Some(pending)
    }

    pub fn modify_persona(&mut self, account_id: u64, new_persona: BankPersonaInfo, entitled: bool) -> bool {
        if !entitled && !new_persona.adoption_allowed() {
            return false;
        }
        let Some(acct) = self.accounts.get_mut(&account_id) else { return false; };
        acct.persona = new_persona;
        true
    }

    pub fn account(&self, account_id: u64) -> Option<&BankAccountEntry> {
        self.accounts.get(&account_id)
    }

    pub fn task_billed_total(&self, task_id: u64) -> BankBillingDelta {
        self.task_totals.get(&task_id).copied().unwrap_or_default()
    }
}

// 2. Activity Trace Manager (`osfmk/atm/{atm_types,atm_internal}.h`)
pub const MACH_VOUCHER_ATTR_ATM_NULL: u32 = 501;
pub const MACH_VOUCHER_ATTR_ATM_CREATE: u32 = 510;
pub const MACH_VOUCHER_ATTR_ATM_REGISTER: u32 = 511;

pub const ATM_ACTION_DISCARD: u32 = 0x1;
pub const ATM_ACTION_COLLECT: u32 = 0x2;
pub const ATM_ACTION_LOGFAIL: u32 = 0x3;
pub const ATM_FIND_MIN_SUB_AID: u32 = 0x4;
pub const ATM_ACTION_UNREGISTER: u32 = 0x5;
pub const ATM_ACTION_REGISTER: u32 = 0x6;
pub const ATM_ACTION_GETSUBAID: u32 = 0x7;

pub const SUB_AID_MAX: u64 = u64::MAX;
pub const ATM_SUBAID32_MAX: u32 = u32::MAX;
pub const ATM_TRACE_DISABLE: u32 = 0x0100;
pub const ATM_TRACE_OFF: u32 = 0x0400;
pub const ATM_ENABLE_LEGACY_LOGGING: u32 = 0x2000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtmVoucherValue {
    pub aid: u64,
    pub subaid: u64,
    pub guard: u64,
    pub trace_mode: u32,
}

#[derive(Debug, Default)]
pub struct AtmManager {
    next_aid: u64,
    next_subaid: u64,
    mailboxes: BTreeMap<u64, u64>, // task_id -> mailbox_offset
    active_vouchers: BTreeMap<u64, AtmVoucherValue>,
    trace_mode: u32,
}

impl AtmManager {
    pub fn new() -> Self {
        Self {
            next_aid: 1,
            next_subaid: 1,
            mailboxes: BTreeMap::new(),
            active_vouchers: BTreeMap::new(),
            trace_mode: 0,
        }
    }

    pub fn set_trace_mode(&mut self, mode: u32) {
        self.trace_mode = mode;
    }

    pub const fn trace_disabled(&self) -> bool {
        (self.trace_mode & ATM_TRACE_DISABLE) != 0
    }

    pub fn register_mailbox(&mut self, task_id: u64, mailbox_offset: u64) -> u32 {
        self.mailboxes.insert(task_id, mailbox_offset);
        ATM_ACTION_REGISTER
    }

    pub fn unregister_mailbox(&mut self, task_id: u64) -> bool {
        self.mailboxes.remove(&task_id).is_some()
    }

    pub fn alloc_subaid(&mut self) -> u64 {
        let id = self.next_subaid;
        self.next_subaid = self.next_subaid.wrapping_add(1).max(1);
        id
    }

    pub fn min_active_subaid(&self) -> u64 {
        self.active_vouchers
            .values()
            .map(|v| v.subaid)
            .min()
            .unwrap_or(SUB_AID_MAX)
    }

    pub fn execute_voucher_cmd(&mut self, cmd: u32, guard: u64) -> Option<AtmVoucherValue> {
        match cmd {
            MACH_VOUCHER_ATTR_ATM_NULL => None,
            MACH_VOUCHER_ATTR_ATM_CREATE => {
                if self.trace_disabled() {
                    return None;
                }
                let aid = self.next_aid;
                self.next_aid = self.next_aid.wrapping_add(1).max(1);
                let subaid = self.alloc_subaid();
                let val = AtmVoucherValue { aid, subaid, guard, trace_mode: self.trace_mode };
                self.active_vouchers.insert(aid, val);
                Some(val)
            }
            MACH_VOUCHER_ATTR_ATM_REGISTER => self.active_vouchers.get(&guard).copied(),
            _ => None,
        }
    }

    pub fn discard_voucher(&mut self, aid: u64) -> bool {
        self.active_vouchers.remove(&aid).is_some()
    }
}

// 3. Arcade Fair-Play Subscription (`osfmk/kern/arcade.h`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcadeState {
    Active,
    Invalidated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcadeRegistration {
    pub reg_id: u64,
    pub task_id: u64,
    pub port_name: u32,
    pub binary_path: String,
    pub refcount: u32,
    pub state: ArcadeState,
    pub pending_upcalls: u32,
}

#[derive(Debug, Default)]
pub struct ArcadeRegistry {
    next_id: u64,
    regs: BTreeMap<u64, ArcadeRegistration>,
    port_to_reg: BTreeMap<u32, u64>,
}

impl ArcadeRegistry {
    pub fn new() -> Self {
        Self { next_id: 1, regs: BTreeMap::new(), port_to_reg: BTreeMap::new() }
    }

    pub fn register(&mut self, task_id: u64, port_name: u32, binary_path: &str) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.regs.insert(
            id,
            ArcadeRegistration {
                reg_id: id,
                task_id,
                port_name,
                binary_path: String::from(binary_path),
                refcount: 1,
                state: ArcadeState::Active,
                pending_upcalls: 0,
            },
        );
        self.port_to_reg.insert(port_name, id);
        id
    }

    pub fn retain(&mut self, reg_id: u64) -> Option<u32> {
        let reg = self.regs.get_mut(&reg_id)?;
        reg.refcount = reg.refcount.saturating_add(1);
        Some(reg.refcount)
    }

    pub fn release(&mut self, reg_id: u64) -> bool {
        let remove = if let Some(reg) = self.regs.get_mut(&reg_id) {
            reg.refcount = reg.refcount.saturating_sub(1);
            reg.refcount == 0
        } else {
            return false;
        };
        if remove {
            if let Some(removed) = self.regs.remove(&reg_id) {
                self.port_to_reg.remove(&removed.port_name);
            }
        }
        true
    }

    pub fn trigger_upcall(&mut self, reg_id: u64) -> bool {
        let Some(reg) = self.regs.get_mut(&reg_id) else { return false; };
        if reg.state != ArcadeState::Active {
            return false;
        }
        reg.pending_upcalls = reg.pending_upcalls.saturating_add(1);
        true
    }

    pub fn invalidate(&mut self, reg_id: u64) -> bool {
        let Some(reg) = self.regs.get_mut(&reg_id) else { return false; };
        reg.state = ArcadeState::Invalidated;
        true
    }

    pub fn from_port(&self, port_name: u32) -> Option<u64> {
        self.port_to_reg.get(&port_name).copied()
    }

    pub fn to_port(&self, reg_id: u64) -> Option<u32> {
        self.regs.get(&reg_id).map(|r| r.port_name)
    }

    pub fn get(&self, reg_id: u64) -> Option<&ArcadeRegistration> {
        self.regs.get(&reg_id)
    }

    pub fn active_ids(&self) -> Vec<u64> {
        self.regs
            .values()
            .filter(|r| r.state == ArcadeState::Active)
            .map(|r| r.reg_id)
            .collect()
    }
}
