#![forbid(unsafe_code)]

//! Compatibility `MH_DYLIB` Stub Synthesizer (`SafeEjectGPU` + `RecapPerformanceTesting`)
//! & Re-exported `#381 __mac_syscall` Router / `AppleMobileFileIntegrity` IOKit Service.

#[path = "stub_mac_iokit_p63.rs"]
mod stub_mac_iokit_p63;
pub use self::stub_mac_iokit_p63::*;

use super::*;

#[inline]
fn uleb128_len(mut val: u64) -> usize {
    let mut n = 1usize;
    while val >= 0x80 {
        val >>= 7;
        n += 1;
    }
    n
}

#[inline]
fn push_uleb128(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

struct AbsZeroTrieNode<'a> {
    is_terminal: bool,
    edges: Vec<(&'a [u8], usize)>,
    offset: usize,
}

fn build_abs_zero_trie_node<'a>(
    syms: &[&'a str],
    start: usize,
    end: usize,
    depth: usize,
    nodes: &mut Vec<AbsZeroTrieNode<'a>>,
) -> usize {
    let idx = nodes.len();
    nodes.push(AbsZeroTrieNode { is_terminal: false, edges: Vec::new(), offset: 0 });
    if start >= end {
        return idx;
    }
    let is_term = syms[start].len() == depth;
    nodes[idx].is_terminal = is_term;
    let mut cur = if is_term { start + 1 } else { start };
    while cur < end {
        let first_b = syms[cur].as_bytes()[depth];
        let mut g_end = cur + 1;
        while g_end < end && syms[g_end].as_bytes()[depth] == first_b {
            g_end += 1;
        }
        let a = &syms[cur].as_bytes()[depth..];
        let b = &syms[g_end - 1].as_bytes()[depth..];
        let lcp = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
        let edge = &a[..lcp];
        let child_idx = build_abs_zero_trie_node(syms, cur, g_end, depth + lcp, nodes);
        nodes[idx].edges.push((edge, child_idx));
        cur = g_end;
    }
    idx
}

/// Encodes a compressed Patricia `LC_DYLD_EXPORTS_TRIE` mapping every sorted symbol in `sorted_syms`
/// to `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE (0x02)` = `0x0` (`nil`), with fixed-point ULEB128 child offsets.
fn build_abs_zero_exports_trie(sorted_syms: &[&str]) -> Vec<u8> {
    let mut nodes = Vec::new();
    build_abs_zero_trie_node(sorted_syms, 0, sorted_syms.len(), 0, &mut nodes);
    for _ in 0..16 {
        let mut cur_off = 0usize;
        let mut changed = false;
        for i in 0..nodes.len() {
            if nodes[i].offset != cur_off {
                nodes[i].offset = cur_off;
                changed = true;
            }
            cur_off += if nodes[i].is_terminal { 4 } else { 2 };
            for k in 0..nodes[i].edges.len() {
                let (edge, child_idx) = nodes[i].edges[k];
                cur_off += edge.len() + 1 + uleb128_len(nodes[child_idx].offset as u64);
            }
        }
        if !changed {
            break;
        }
    }
    let mut out = Vec::new();
    for node in &nodes {
        if node.is_terminal {
            out.extend_from_slice(&[0x02, 0x02, 0x00]);
        } else {
            out.push(0x00);
        }
        out.push(node.edges.len() as u8);
        for &(edge, child_idx) in &node.edges {
            out.extend_from_slice(edge);
            out.push(0x00);
            push_uleb128(&mut out, nodes[child_idx].offset as u64);
        }
    }
    let aligned = (out.len().max(1) + 7) & !7;
    out.resize(aligned, 0);
    out
}

/// Synthesizes and ad-hoc signs (`CS_CodeDirectory` SHA-256) a pure-Rust 64-bit `MH_DYLIB` for
/// `install_name` exporting every symbol in `abs_zero_symbols` as `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0` (`nil`),
/// with monotonic `__LINKEDIT` tables (`chained_fixups < exports_trie < symtab < strtab < code_signature`).
pub fn build_adhoc_signed_compat_stub_dylib(
    install_name: &str,
    code_sign_id: &str,
    current_version: u32,
    compat_version: u32,
    uuid_16: [u8; 16],
    abs_zero_symbols: &[&str],
) -> BsdResult<Vec<u8>> {
    const LIBSYS_PATH: &[u8] = b"/usr/lib/libSystem.B.dylib\0";
    const LINKEDIT_OFF: u32 = 0x1000;

    if install_name.is_empty() || install_name.as_bytes().contains(&0) || code_sign_id.is_empty() {
        return Err(Errno::Einval);
    }
    let mut syms: Vec<&str> = Vec::with_capacity(abs_zero_symbols.len());
    for &s in abs_zero_symbols {
        if s.is_empty() || s.as_bytes().contains(&0) {
            return Err(Errno::Einval);
        }
        syms.push(s);
    }
    syms.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    syms.dedup();

    let mut le = Vec::with_capacity(512);
    let cf_off = LINKEDIT_OFF;
    for &w in &[0u32, 32, 48, 48, 0, 1, 0, 0, 2, 0, 0, 0] {
        le.extend_from_slice(&w.to_le_bytes());
    }
    le.extend_from_slice(&[0u8; 8]);
    let cf_sz = (le.len() as u32) - (cf_off - LINKEDIT_OFF);

    let trie_off = LINKEDIT_OFF + (le.len() as u32);
    let trie_bytes = build_abs_zero_exports_trie(&syms);
    let trie_sz = trie_bytes.len() as u32;
    le.extend_from_slice(&trie_bytes);

    let mut strtab = Vec::from(&b" \0"[..]);
    let mut str_offsets = Vec::with_capacity(syms.len());
    for &sym in &syms {
        str_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(sym.as_bytes());
        strtab.push(0);
    }
    while (strtab.len() & 7) != 0 {
        strtab.push(0);
    }

    let symoff = LINKEDIT_OFF + (le.len() as u32);
    for &n_strx in &str_offsets {
        le.extend_from_slice(&n_strx.to_le_bytes());
        le.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]);
        le.extend_from_slice(&0u64.to_le_bytes());
    }

    let stroff = LINKEDIT_OFF + (le.len() as u32);
    let strsize = strtab.len() as u32;
    le.extend_from_slice(&strtab);

    let mut cmds = Vec::with_capacity(640);
    let pad16 = |s: &[u8]| -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..s.len()].copy_from_slice(s);
        b
    };
    cmds.extend_from_slice(&0x19u32.to_le_bytes());
    cmds.extend_from_slice(&152u32.to_le_bytes());
    cmds.extend_from_slice(&pad16(b"__TEXT"));
    for &q in &[0u64, 0x1000, 0, 0x1000] {
        cmds.extend_from_slice(&q.to_le_bytes());
    }
    for &w in &[5u32, 5, 1, 0] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    cmds.extend_from_slice(&pad16(b"__text"));
    cmds.extend_from_slice(&pad16(b"__TEXT"));
    cmds.extend_from_slice(&0x400u64.to_le_bytes());
    cmds.extend_from_slice(&4u64.to_le_bytes());
    for &w in &[0x400u32, 2, 0, 0, 0x8000_0400, 0, 0, 0] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    let le_vmsz = ((le.len() as u64).max(1) + 0x3FFF) & !0x3FFFu64;
    cmds.extend_from_slice(&0x19u32.to_le_bytes());
    cmds.extend_from_slice(&72u32.to_le_bytes());
    cmds.extend_from_slice(&pad16(b"__LINKEDIT"));
    for &q in &[0x1000u64, le_vmsz, 0x1000, le.len() as u64] {
        cmds.extend_from_slice(&q.to_le_bytes());
    }
    for &w in &[1u32, 1, 0, 0] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    let push_dylib = |c: &mut Vec<u8>, cmd: u32, ts: u32, path: &[u8], cur_v: u32, cmp_v: u32| {
        let sz = (24 + path.len() + 7) & !7;
        for &w in &[cmd, sz as u32, 24, ts, cur_v, cmp_v] {
            c.extend_from_slice(&w.to_le_bytes());
        }
        c.extend_from_slice(path);
        c.resize(c.len() + (sz - 24 - path.len()), 0);
    };
    let mut id_path = Vec::with_capacity(install_name.len() + 1);
    id_path.extend_from_slice(install_name.as_bytes());
    id_path.push(0);
    push_dylib(&mut cmds, 0x0D, 1, &id_path, current_version, compat_version);
    for &(cmd, off_v, sz_v) in &[
        (0x8000_0034u32, cf_off, cf_sz),
        (0x8000_0033u32, trie_off, trie_sz),
    ] {
        for &w in &[cmd, 16, off_v, sz_v] {
            cmds.extend_from_slice(&w.to_le_bytes());
        }
    }
    let nsyms = syms.len() as u32;
    for &w in &[0x02u32, 24, symoff, nsyms, stroff, strsize] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    for &w in &[0x0Bu32, 80, 0, 0, 0, nsyms, nsyms, 0] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    cmds.extend_from_slice(&[0u8; 48]);
    cmds.extend_from_slice(&0x1Bu32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid_16);
    for &w in &[0x32u32, 24, 1, 0x000F_0000, 0x000F_0200, 0] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    for &w in &[0x2Au32, 16, 0, 0] {
        cmds.extend_from_slice(&w.to_le_bytes());
    }
    push_dylib(&mut cmds, 0x0C, 2, LIBSYS_PATH, 0x0001_0000, 0x0001_0000);
    if 32 + cmds.len() > 0x400 {
        return Err(Errno::Einval);
    }

    let mut raw = vec![0u8; (LINKEDIT_OFF as usize) + le.len()];
    let hdr = [0xFEED_FACFu32, 0x0100_0007, 3, 6, 11, cmds.len() as u32, 0x0010_0085, 0];
    for (i, &w) in hdr.iter().enumerate() {
        raw[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    raw[32..32 + cmds.len()].copy_from_slice(&cmds);
    raw[0x400..0x404].copy_from_slice(&[0x31, 0xC0, 0xC3, 0x90]);
    raw[LINKEDIT_OFF as usize..].copy_from_slice(&le);
    sign_macho64_bytes_adhoc(&raw, code_sign_id)
}

/// Synthesizes and ad-hoc signs (`CS_CodeDirectory` SHA-256) a pure-Rust 64-bit `MH_DYLIB` for
/// `/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A/SafeEjectGPU`.
pub fn build_adhoc_signed_nil_safeejectgpu_dylib() -> BsdResult<Vec<u8>> {
    build_adhoc_signed_compat_stub_dylib(
        "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A/SafeEjectGPU",
        "com.apple.SafeEjectGPU",
        0x0001_0000,
        0x0001_0000,
        *b"RXNU_SEGPU_NIL26",
        &[
            "_OBJC_CLASS_$_SafeEjectGPU",
            "_OBJC_METACLASS_$_SafeEjectGPU",
        ],
    )
}

/// Synthesizes and ad-hoc signs (`CS_CodeDirectory` SHA-256) a pure-Rust 64-bit `MH_DYLIB` for
/// `/System/Library/PrivateFrameworks/RecapPerformanceTesting.framework/Versions/A/RecapPerformanceTesting`.
pub fn build_adhoc_signed_nil_recap_dylib() -> BsdResult<Vec<u8>> {
    build_adhoc_signed_compat_stub_dylib(
        "/System/Library/PrivateFrameworks/RecapPerformanceTesting.framework/Versions/A/RecapPerformanceTesting",
        "com.apple.RecapPerformanceTesting",
        0x0032_0000,
        0x0001_0000,
        *b"RXNU_RECAP_NIL26",
        &[
            "_OBJC_CLASS_$_RPTResizeTestParameters",
            "_OBJC_METACLASS_$_RPTResizeTestParameters",
            "_OBJC_CLASS_$_RPTScrollViewTestParameters",
            "_OBJC_METACLASS_$_RPTScrollViewTestParameters",
            "_OBJC_CLASS_$_RPTTestRunner",
            "_OBJC_METACLASS_$_RPTTestRunner",
        ],
    )
}
