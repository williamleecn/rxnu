#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `sim_bar0.rs`.

use super::*;

impl SimulatedI82559cBar0 {
    pub fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        if off >= self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.regs[off])
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        if off >= self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        match off {
            SCB_ACK => self.regs[SCB_ACK] &= !val,
            SCB_CMD => self.handle_scb_cmd(val),
            _ => self.regs[off] = val,
        }
        Ok(())
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(u16::from_le_bytes([self.regs[off], self.regs[off + 1]]))
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        match off {
            SCB_STATUS => {
                let cur = self.read_u16(SCB_STATUS)?;
                let next = (cur & !SCB_STAT_ACK_MASK) | ((cur & SCB_STAT_ACK_MASK) & !val);
                self.regs[0..2].copy_from_slice(&next.to_le_bytes());
            }
            SCB_CMD => {
                let b = val.to_le_bytes();
                self.regs[SCB_INT_MASK] = b[1];
                self.handle_scb_cmd(b[0]);
            }
            SCB_EEPROM_CTRL => self.step_eeprom_ctrl(val),
            _ => self.regs[off..off + 2].copy_from_slice(&val.to_le_bytes()),
        }
        Ok(())
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        match off {
            SCB_PORT => {
                self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
                match val & PORT_OPCODE_MASK {
                    PORT_SOFTWARE_RESET => self.reset_scb_regs(true),
                    PORT_SELECTIVE_RESET => self.reset_scb_regs(false),
                    PORT_SELFTEST => self.pending_selftest_iova = Some(val & PORT_ADDR_MASK),
                    _ => {}
                }
            }
            SCB_MDI_CTRL => {
                let phy = ((val >> MDI_PHY_SHIFT) & 0x1F) as u8;
                let reg = ((val >> MDI_REG_SHIFT) & 0x1F) as u8;
                let data = if (val & (0x3 << 26)) == MDI_OP_READ && phy == MDI_PHY_ADDR_DEFAULT {
                    match reg {
                        MII_REG_BMCR => MII_BMCR_QEMU_DEFAULT,
                        MII_REG_BMSR => self.phy_bmsr(),
                        2 => 0x02A8,
                        3 => 0x0154,
                        _ => 0,
                    }
                } else {
                    (val & MDI_DATA_MASK) as u16
                };
                self.regs[off..off + 4]
                    .copy_from_slice(&((val & !MDI_DATA_MASK) | MDI_READY | (data as u32)).to_le_bytes());
            }
            _ => self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes()),
        }
        Ok(())
    }
}
