#![forbid(unsafe_code)]

//! Wave 28 Track 4 (Phase 171) — VMware VMXNET3 (`0x15AD:0x07B0`) complete BAR1
//! `EVENT`/`CMD` opcodes and TX descriptor offload mode (`OM`) helpers.

/// Alias for BAR1 `+0x040` (`EVENT` / `ECR`).
pub const VMXNET3_REG_EVENT: usize = crate::VMXNET3_REG_ECR;

/// Base of the `SET` command range (`0xCAFE_0000`).
pub const VMXNET3_CMD_FIRST_SET: u32 = 0xCAFE_0000;
pub const VMXNET3_CMD_UPDATE_VLAN_FILTERS: u32 = 0xCAFE_0005;
pub const VMXNET3_CMD_UPDATE_RSSIDT: u32 = 0xCAFE_0006;
pub const VMXNET3_CMD_UPDATE_IML: u32 = 0xCAFE_0007;
pub const VMXNET3_CMD_UPDATE_PMCFG: u32 = 0xCAFE_0008;
pub const VMXNET3_CMD_UPDATE_FEATURE: u32 = 0xCAFE_0009;

/// Base of the `GET` command range (`0xF00D_0000`).
pub const VMXNET3_CMD_FIRST_GET: u32 = 0xF00D_0000;
pub const VMXNET3_CMD_GET_DID_LO: u32 = 0xF00D_0005;
pub const VMXNET3_CMD_GET_DID_HI: u32 = 0xF00D_0006;
pub const VMXNET3_CMD_GET_DEV_EXTRA_INFO: u32 = 0xF00D_0007;
pub const VMXNET3_CMD_GET_CONF_INTR: u32 = 0xF00D_0008;

/// `Vmxnet3TxDescWire.word3` Offload Mode (`OM`, bits `11:10`).
pub const VMXNET3_TXD_OM_SHIFT: u32 = 10;
pub const VMXNET3_TXD_OM_MASK: u32 = 0x3 << VMXNET3_TXD_OM_SHIFT;
pub const VMXNET3_TXD_OM_NONE: u32 = 0;
pub const VMXNET3_TXD_OM_CSUM: u32 = 2;
pub const VMXNET3_TXD_OM_TSO: u32 = 3;

/// Builds a `Vmxnet3TxDescWire` with `gen`, `eop`, `cq`, and offload mode (`om`).
#[inline]
pub const fn vmxnet3_tx_desc_with_offload(
    addr: u64,
    len: u16,
    gen: bool,
    eop: bool,
    cq: bool,
    om: u32,
) -> crate::Vmxnet3TxDescWire {
    let base = crate::Vmxnet3TxDescWire::new_frame(addr, len, gen, eop, cq);
    crate::Vmxnet3TxDescWire {
        addr: base.addr,
        word2: base.word2,
        word3: (base.word3 & !VMXNET3_TXD_OM_MASK) | ((om & 0x3) << VMXNET3_TXD_OM_SHIFT),
    }
}

/// Extracts the 2-bit offload mode (`OM`) field from `Vmxnet3TxDescWire::word3`.
#[inline]
pub const fn vmxnet3_tx_desc_om(desc: &crate::Vmxnet3TxDescWire) -> u32 {
    (desc.word3 & VMXNET3_TXD_OM_MASK) >> VMXNET3_TXD_OM_SHIFT
}

/// Returns `true` for commands in the VMXNET3 `SET` opcode range.
#[inline]
pub const fn vmxnet3_is_set_cmd(cmd: u32) -> bool {
    (cmd & 0xFFFF_0000) == VMXNET3_CMD_FIRST_SET
}

/// Returns `true` for commands in the VMXNET3 `GET` opcode range.
#[inline]
pub const fn vmxnet3_is_get_cmd(cmd: u32) -> bool {
    (cmd & 0xFFFF_0000) == VMXNET3_CMD_FIRST_GET
}
