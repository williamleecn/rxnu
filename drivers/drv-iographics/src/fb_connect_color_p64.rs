#![forbid(unsafe_code)]

//! Gamma table, CLUT palette, hibernate gamma, and `IOFBDisplayModeDescription` detailed timing
//! preflight handlers for `IoFramebufferUserClient`.

use alloc::vec::Vec;

use rio_kit::MethodArgs;
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::fb_user_client::IoFramebufferUserClient;
use crate::wire::{IoColorEntry, IoDetailedTimingV2};

impl IoFramebufferUserClient {
    pub(crate) fn handle_set_gamma_table(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.scalars_in.len() < 3 {
            return Err(KernReturn::IoBadArgument);
        }
        let ch = args.scalars_in[0] as u32;
        let count = args.scalars_in[1] as u32;
        let width = args.scalars_in[2] as u32;
        // Apple `IOFBSetGammaTable(fb, 0, 0, 0, NULL)` resets gamma to identity linear.
        if ch == 0 && count == 0 && args.struct_in.is_empty() {
            self.core.state.write().gamma_table.clear();
            return Ok(());
        }
        if ch != K_IOFB_GAMMA_CHANNELS
            || !(1..=K_IOFB_MAX_GAMMA_ENTRIES).contains(&count)
            || !(1..=K_IOFB_MAX_GAMMA_WIDTH).contains(&width)
        {
            return Err(KernReturn::IoBadArgument);
        }
        let elem_bytes = if width <= 8 { 1usize } else { 2usize };
        let min_bytes = (ch as usize)
            .saturating_mul(count as usize)
            .saturating_mul(elem_bytes);
        if args.struct_in.len() < min_bytes {
            return Err(KernReturn::IoBadArgument);
        }
        self.core
            .backend
            .set_gamma_table(ch, count, width, args.struct_in)?;
        let mut st = self.core.state.write();
        st.gamma_params = (ch, count, width);
        st.gamma_table = args.struct_in.to_vec();
        Ok(())
    }

    pub(crate) fn handle_set_clut(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let start_index = args.scalars_in[0] as u32;
        let options = args.scalars_in[1] as u32;
        if args.struct_in.is_empty() || (args.struct_in.len() % IO_COLOR_ENTRY_SIZE) != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let count = args.struct_in.len() / IO_COLOR_ENTRY_SIZE;
        if (start_index as usize).saturating_add(count) > K_IOFB_CLUT_ENTRIES {
            return Err(KernReturn::IoBadArgument);
        }
        let mut entries = Vec::with_capacity(count);
        for chunk in args.struct_in.chunks_exact(IO_COLOR_ENTRY_SIZE) {
            entries.push(IoColorEntry::decode(chunk).ok_or(KernReturn::IoBadArgument)?);
        }
        self.core.backend.set_clut(start_index, options, &entries)?;
        let mut st = self.core.state.write();
        for (i, entry) in entries.iter().enumerate() {
            let slot = (start_index as usize) + i;
            if slot < st.clut.len() {
                st.clut[slot] = *entry;
            }
        }
        Ok(())
    }

    pub(crate) fn handle_validate_detailed_timing(
        &self,
        args: &mut MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        match args.struct_in.len() {
            IO_FB_DISPLAY_MODE_DESC_SIZE => {
                // CoreDisplay `IOFBDriverPreflight` passes full 204-byte (`0xcc`) `IOFBDisplayModeDescription`
                // (`36`-byte `IODisplayModeInformation` + `168`-byte `IOTimingInformation` at `[36..204]`).
                let mut out = [0u8; IO_FB_DISPLAY_MODE_DESC_SIZE];
                out.copy_from_slice(args.struct_in);
                let mut timing =
                    IoDetailedTimingV2::decode(&out[IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET..])
                        .ok_or(KernReturn::IoBadArgument)?;
                let nom_w = u32::from_le_bytes([out[0], out[1], out[2], out[3]]);
                let nom_h = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
                if timing.horizontal_active == 0 {
                    timing.horizontal_active = nom_w;
                }
                if timing.vertical_active == 0 {
                    timing.vertical_active = nom_h;
                }
                if timing.horizontal_active == 0 || timing.vertical_active == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                if timing.horizontal_blanking == 0 {
                    timing.horizontal_blanking = 160;
                }
                if timing.vertical_blanking == 0 {
                    timing.vertical_blanking = 45;
                }
                if timing.pixel_clock == 0 {
                    let pclk = (timing.horizontal_active as u64
                        + timing.horizontal_blanking as u64)
                        * (timing.vertical_active as u64 + timing.vertical_blanking as u64)
                        * 60;
                    timing.pixel_clock = pclk;
                    timing.min_pixel_clock = pclk;
                    timing.max_pixel_clock = pclk;
                }
                let cur_tflags = u32::from_le_bytes([out[40], out[41], out[42], out[43]]);
                out[40..44].copy_from_slice(&(cur_tflags | K_IO_TIMING_FLAG_VALID).to_le_bytes());
                out[IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET..].copy_from_slice(&timing.encode());
                args.struct_out.extend_from_slice(&out);
                Ok(())
            }
            168 => {
                // 168-byte `IOTimingInformation` (`8`-byte header + `160`-byte `IoDetailedTimingV2`).
                let mut out = [0u8; 168];
                out.copy_from_slice(args.struct_in);
                let mut timing =
                    IoDetailedTimingV2::decode(&out[8..]).ok_or(KernReturn::IoBadArgument)?;
                if timing.horizontal_active == 0 || timing.vertical_active == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                if timing.pixel_clock == 0 {
                    let pclk = (timing.horizontal_active as u64
                        + timing.horizontal_blanking.max(160) as u64)
                        * (timing.vertical_active as u64 + timing.vertical_blanking.max(45) as u64)
                        * 60;
                    timing.pixel_clock = pclk;
                    timing.min_pixel_clock = pclk;
                    timing.max_pixel_clock = pclk;
                }
                let cur_tflags = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
                out[4..8].copy_from_slice(&(cur_tflags | K_IO_TIMING_FLAG_VALID).to_le_bytes());
                out[8..].copy_from_slice(&timing.encode());
                args.struct_out.extend_from_slice(&out);
                Ok(())
            }
            IO_DETAILED_TIMING_V2_SIZE => {
                let timing = IoDetailedTimingV2::decode(args.struct_in)
                    .ok_or(KernReturn::IoBadArgument)?;
                if timing.horizontal_active == 0
                    || timing.vertical_active == 0
                    || timing.pixel_clock == 0
                {
                    return Err(KernReturn::IoBadArgument);
                }
                args.struct_out.extend_from_slice(&timing.encode());
                Ok(())
            }
            _ => Err(KernReturn::IoBadArgument),
        }
    }

    pub(crate) fn handle_set_hibernate_gamma(
        &self,
        args: &MethodArgs<'_>,
    ) -> Result<(), KernReturn> {
        if args.scalars_in.len() < 3 {
            return Err(KernReturn::IoBadArgument);
        }
        let ch = args.scalars_in[0] as u32;
        let count = args.scalars_in[1] as u32;
        let width = args.scalars_in[2] as u32;
        if ch != K_IOFB_GAMMA_CHANNELS
            || !(1..=K_IOFB_MAX_GAMMA_ENTRIES).contains(&count)
            || !(1..=K_IOFB_MAX_GAMMA_WIDTH).contains(&width)
            || args.struct_in.is_empty()
        {
            return Err(KernReturn::IoBadArgument);
        }
        let mut st = self.core.state.write();
        st.hibernate_gamma_params = (ch, count, width);
        st.hibernate_gamma_table = args.struct_in.to_vec();
        Ok(())
    }
}
