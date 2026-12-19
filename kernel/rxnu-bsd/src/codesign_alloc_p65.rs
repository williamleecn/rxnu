#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `codesign_alloc.rs`.

use super::*;
use crate::codesign_consts::CODESIGN_ALLOC_FAT_SLICE_ALIGN_POW2;
use crate::codesign_consts::FAT_MAGIC_BE;
use alloc::vec;

/// Removes `LC_CODE_SIGNATURE` and trims trailing signature bytes from `__LINKEDIT` (`codesign_allocate -r`).
pub fn remove_macho64_signature_space(slice_bytes: &[u8]) -> BsdResult<Vec<u8>> {
    let scan = scan_macho64_linkedit(slice_bytes)?;
    let mut out = slice_bytes.to_vec();
    let (Some(cs_cmd_pos), Some(sig_dataoff)) = (scan.cs_cmd_off, scan.cs_dataoff) else {
        return Ok(out);
    };
    let cmds_end = 32 + scan.sizeofcmds;
    if cs_cmd_pos + 16 < cmds_end {
        out.copy_within(cs_cmd_pos + 16..cmds_end, cs_cmd_pos);
    }
    out[cmds_end - 16..cmds_end].fill(0);
    out[16..20].copy_from_slice(&scan.ncmds.saturating_sub(1).to_le_bytes());
    out[20..24].copy_from_slice(&(scan.sizeofcmds.saturating_sub(16) as u32).to_le_bytes());

    if sig_dataoff > 0 && sig_dataoff <= out.len() && (sig_dataoff as u64) >= scan.linkedit_fileoff {
        out.truncate(sig_dataoff);
        let new_le_filesz = (sig_dataoff as u64).saturating_sub(scan.linkedit_fileoff);
        let new_le_vmsz = align_up_u64(new_le_filesz.max(1), CODESIGN_ALLOC_LINKEDIT_VM_ALIGN);
        let le_off = scan.linkedit_cmd_off;
        out[le_off + 32..le_off + 40].copy_from_slice(&new_le_vmsz.to_le_bytes());
        out[le_off + 48..le_off + 56].copy_from_slice(&new_le_filesz.to_le_bytes());
    }
    Ok(out)
}

fn find_matching_spec(
    specs: &[CodesignArchAllocSpec],
    cputype: u32,
    cpusubtype: u32,
) -> Option<CodesignArchAllocSpec> {
    let clean_sub = cpusubtype & 0x00FF_FFFF;
    if let Some(&exact) = specs
        .iter()
        .find(|s| s.cputype == cputype && s.cpusubtype == Some(clean_sub))
    {
        return Some(exact);
    }
    specs.iter().find(|s| s.cputype == cputype).copied()
}

/// Applies `CodesignAllocateArgs` (`-a`/`-A` or `-r`) to either a thin 64-bit Mach-O (`0xFEEDFACF`)
/// or a Universal Fat Mach-O (`0xCAFEBABE`, preserving 16 KiB slice alignment).
pub fn transform_macho_codesign_space(
    input_bytes: &[u8],
    remove_signature: bool,
    specs: &[CodesignArchAllocSpec],
) -> BsdResult<Vec<u8>> {
    if input_bytes.len() < 8 {
        return Err(Errno::Ebadexec);
    }
    let be_magic = u32::from_be_bytes(input_bytes[0..4].try_into().unwrap());
    if be_magic == FAT_MAGIC_BE {
        let nfat = u32::from_be_bytes(input_bytes[4..8].try_into().unwrap()) as usize;
        let hdr_end = 8usize.checked_add(nfat * 20).ok_or(Errno::Ebadexec)?;
        if nfat == 0 || nfat > 16 || hdr_end > input_bytes.len() {
            return Err(Errno::Ebadexec);
        }
        let mut transformed_slices: Vec<(u32, u32, u32, Vec<u8>)> = Vec::with_capacity(nfat);
        for idx in 0..nfat {
            let rec = &input_bytes[8 + idx * 20..8 + (idx + 1) * 20];
            let ct = u32::from_be_bytes(rec[0..4].try_into().unwrap());
            let cs = u32::from_be_bytes(rec[4..8].try_into().unwrap());
            let off = u32::from_be_bytes(rec[8..12].try_into().unwrap()) as usize;
            let sz = u32::from_be_bytes(rec[12..16].try_into().unwrap()) as usize;
            let align_pow = u32::from_be_bytes(rec[16..20].try_into().unwrap())
                .max(CODESIGN_ALLOC_FAT_SLICE_ALIGN_POW2)
                .min(20);
            let slice = input_bytes
                .get(off..off.saturating_add(sz))
                .ok_or(Errno::Ebadexec)?;

            let new_slice = if remove_signature {
                remove_macho64_signature_space(slice).unwrap_or_else(|_| slice.to_vec())
            } else if let Some(spec) = find_matching_spec(specs, ct, cs) {
                assure_macho64_signature_space(slice, spec.alloc_size)?
            } else {
                slice.to_vec()
            };
            transformed_slices.push((ct, cs, align_pow, new_slice));
        }

        let mut fat_out = vec![0u8; hdr_end];
        fat_out[0..4].copy_from_slice(&FAT_MAGIC_BE.to_be_bytes());
        fat_out[4..8].copy_from_slice(&(nfat as u32).to_be_bytes());

        for (idx, (ct, cs, align_pow, slice_data)) in transformed_slices.into_iter().enumerate() {
            let align_bytes = 1usize << (align_pow as usize);
            let aligned_off = align_up_usize(fat_out.len(), align_bytes);
            fat_out.resize(aligned_off, 0);
            let slice_len = slice_data.len();
            fat_out.extend_from_slice(&slice_data);

            let rec_off = 8 + idx * 20;
            fat_out[rec_off..rec_off + 4].copy_from_slice(&ct.to_be_bytes());
            fat_out[rec_off + 4..rec_off + 8].copy_from_slice(&cs.to_be_bytes());
            fat_out[rec_off + 8..rec_off + 12].copy_from_slice(&(aligned_off as u32).to_be_bytes());
            fat_out[rec_off + 12..rec_off + 16].copy_from_slice(&(slice_len as u32).to_be_bytes());
            fat_out[rec_off + 16..rec_off + 20].copy_from_slice(&align_pow.to_be_bytes());
        }
        return Ok(fat_out);
    }

    // Thin 64-bit Mach-O (`0xFEEDFACF`)
    let scan = scan_macho64_linkedit(input_bytes)?;
    if remove_signature {
        remove_macho64_signature_space(input_bytes)
    } else {
        let spec = find_matching_spec(specs, scan.cputype, scan.cpusubtype).ok_or(Errno::Einval)?;
        assure_macho64_signature_space(input_bytes, spec.alloc_size)
    }
}
