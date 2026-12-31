#![forbid(unsafe_code)]

//! Eager `Mach-O` VM segment mapper (`map_macho64_into_vm`) and synthetic
//! `MH_DYLINKER` / `MH_EXECUTE | MH_PIE` image builders.

use super::*;

pub fn map_macho64_into_vm(
    bytes: &[u8],
    parsed: &ParsedMachO64,
    vm: &mut TaskVmSpace,
    pie_slide: u64,
) -> BsdResult<LoadedMachImage> {
    if (pie_slide & 0xFFF) != 0 {
        return Err(Errno::Einval);
    }
    let slide = if (parsed.flags & MH_PIE) != 0
        || parsed.filetype == MH_DYLINKER
        || parsed.filetype == MH_DYLIB
    {
        pie_slide
    } else {
        0
    };

    let mut mh_header_vaddr = None;
    let mut mapped_ranges: Vec<(u64, u64)> = Vec::with_capacity(parsed.segments.len());

    for seg in &parsed.segments {
        if seg.segname == "__PAGEZERO" || seg.initprot == 0 || seg.vmsize == 0 {
            continue;
        }
        let f_off = seg.fileoff as usize;
        let f_sz = seg.filesize as usize;
        if f_off.checked_add(f_sz).map_or(true, |e| e > bytes.len()) || seg.filesize > seg.vmsize {
            return Err(Errno::Enoexec);
        }
        let target_va = seg.vmaddr.checked_add(slide).ok_or(Errno::Enoexec)?;
        let seg_end = target_va.checked_add(seg.vmsize).ok_or(Errno::Enoexec)?;
        if seg_end > 0x0000_8000_0000_0000
            || mapped_ranges.iter().any(|&(s, e)| target_va < e && seg_end > s)
        {
            return Err(Errno::Enoexec);
        }
        mapped_ranges.push((target_va, seg_end));
        let prot = VmProt::from_mach_prot(seg.initprot).map_err(Errno::from_kern_return)?;

        if seg.fileoff == 0 && seg.filesize >= 32 {
            mh_header_vaddr = Some(target_va);
        }

        vm.map_fixed_range(
            target_va,
            seg.vmsize as usize,
            &bytes[f_off..f_off + f_sz],
            prot,
        )
        .map_err(Errno::from_kern_return)?;
    }

    let header_va = mh_header_vaddr.ok_or(Errno::Enoexec)?;
    let direct_entry_rip = if let Some(ut_rip) = parsed.unixthread_rip {
        Some(ut_rip.wrapping_add(slide))
    } else if parsed.dylinker_path.is_none() {
        parsed.lc_main_entryoff.map(|off| header_va.wrapping_add(off))
    } else {
        None
    };

    Ok(LoadedMachImage {
        mh_header_vaddr: header_va,
        slide,
        direct_entry_rip,
        dylinker_path: parsed.dylinker_path.clone(),
    })
}

fn write_seg64_cmd(
    out: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
) {
    out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out.extend_from_slice(&72u32.to_le_bytes());
    let mut name_buf = [0u8; 16];
    let nb = name.as_bytes();
    let n = nb.len().min(16);
    name_buf[..n].copy_from_slice(&nb[..n]);
    out.extend_from_slice(&name_buf);
    out.extend_from_slice(&vmaddr.to_le_bytes());
    out.extend_from_slice(&vmsize.to_le_bytes());
    out.extend_from_slice(&fileoff.to_le_bytes());
    out.extend_from_slice(&filesize.to_le_bytes());
    out.extend_from_slice(&(maxprot as u32).to_le_bytes());
    out.extend_from_slice(&(initprot as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
}

pub fn build_macho64_dylinker(base_va: u64, text_code_at_0x200: &[u8], data_page: &[u8]) -> Vec<u8> {
    let mut cmds = Vec::new();
    write_seg64_cmd(&mut cmds, "__TEXT", base_va, 0x1000, 0, 0x1000, 5, 5);
    write_seg64_cmd(
        &mut cmds,
        "__DATA",
        base_va + 0x1000,
        0x1000,
        0x1000,
        0x1000,
        3,
        3,
    );

    cmds.extend_from_slice(&LC_UNIXTHREAD.to_le_bytes());
    cmds.extend_from_slice(&184u32.to_le_bytes());
    cmds.extend_from_slice(&X86_THREAD_STATE64_FLAVOR.to_le_bytes());
    cmds.extend_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
    for reg_idx in 0..21 {
        let val = if reg_idx == 16 { base_va + 0x200 } else { 0u64 };
        cmds.extend_from_slice(&val.to_le_bytes());
    }

    let mut image = vec![0u8; 0x2000];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_DYLINKER.to_le_bytes());
    image[16..20].copy_from_slice(&3u32.to_le_bytes());
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&0u32.to_le_bytes());
    image[32..32 + cmds.len()].copy_from_slice(&cmds);

    assert!(32 + cmds.len() <= 0x200);
    image[0x200..0x200 + text_code_at_0x200.len()].copy_from_slice(text_code_at_0x200);
    image[0x1000..0x1000 + data_page.len().min(0x1000)]
        .copy_from_slice(&data_page[..data_page.len().min(0x1000)]);
    image
}

pub fn build_macho64_pie_executable(
    dylinker: &str,
    text_code_at_0x200: &[u8],
    data_page: &[u8],
    uuid: [u8; 16],
) -> Vec<u8> {
    let base_va: u64 = 0x0000_0001_0000_0000;
    let mut cmds = Vec::new();
    write_seg64_cmd(&mut cmds, "__PAGEZERO", 0, base_va, 0, 0, 0, 0);
    write_seg64_cmd(&mut cmds, "__TEXT", base_va, 0x1000, 0, 0x1000, 5, 5);
    write_seg64_cmd(
        &mut cmds,
        "__DATA",
        base_va + 0x1000,
        0x2000,
        0x1000,
        0x1000,
        3,
        3,
    );

    let dl_bytes = dylinker.as_bytes();
    let dl_cmdsize = (12 + dl_bytes.len() + 1 + 7) & !7;
    let mut dl_cmd = vec![0u8; dl_cmdsize];
    dl_cmd[0..4].copy_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
    dl_cmd[4..8].copy_from_slice(&(dl_cmdsize as u32).to_le_bytes());
    dl_cmd[8..12].copy_from_slice(&12u32.to_le_bytes());
    dl_cmd[12..12 + dl_bytes.len()].copy_from_slice(dl_bytes);
    cmds.extend_from_slice(&dl_cmd);

    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid);

    cmds.extend_from_slice(&LC_MAIN.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&0x200u64.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());

    let mut image = vec![0u8; 0x2000];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    image[16..20].copy_from_slice(&6u32.to_le_bytes());
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&MH_PIE.to_le_bytes());
    assert!(32 + cmds.len() <= 0x200);
    image[32..32 + cmds.len()].copy_from_slice(&cmds);

    image[0x200..0x200 + text_code_at_0x200.len()].copy_from_slice(text_code_at_0x200);
    image[0x1000..0x1000 + data_page.len().min(0x1000)]
        .copy_from_slice(&data_page[..data_page.len().min(0x1000)]);
    image
}
