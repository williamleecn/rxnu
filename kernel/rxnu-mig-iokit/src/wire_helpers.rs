//! Safe Alignment-Checked Mach MIG Wire Buffer Reader (`WireReader`).

use super::*;

pub(crate) struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub(crate) fn new(buf: &'a [u8], start: usize) -> Self {
        Self { buf, pos: start }
    }

    pub(crate) fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], KernReturn> {
        let s = self
            .buf
            .get(self.pos..self.pos.saturating_add(n))
            .ok_or(KernReturn::MigBadArguments)?;
        self.pos += n;
        Ok(s)
    }

    #[inline]
    pub(crate) fn align4(&mut self) {
        self.pos = (self.pos + 3) & !3;
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, KernReturn> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, KernReturn> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(crate) fn skip_ndr(&mut self) -> Result<(), KernReturn> {
        let _ = self.read_bytes(8)?;
        Ok(())
    }

    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}
