//! Stage M45 (`v8.0.0` GA), Stage M50 (`v9.0.0` GA) & Phase LIII (`M263`) — 100% `#![forbid(unsafe_code)]`
//! `AppleMobileFileIntegrity` (`AMFI`) Kernel Trust Cache, `IORegistry` Service, Ad-Hoc Mach-O Signer,
//! Compatibility `MH_DYLIB` Synthesizer (`SafeEjectGPU` + `RecapPerformanceTesting`),
//! and BSD `#381 __mac_syscall` Policy Router (`"AMFI"` | `"Sandbox"` | `"ASP"`)!

pub use crate::amfi_consts::*;
use crate::codesign::{
    build_macho_cs_superblob_execseg, MachOCodeSignature, CS_ADHOC, CS_CDHASH_LEN, CS_RESTRICT,
    CS_RUNTIME, LC_CODE_SIGNATURE,
};
use crate::errno::{BsdResult, Errno};
use crate::mach_fat::unwrap_fat_macho_source;
use crate::proc::BsdProcess;
use crate::vfs::RamFs;
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

struct AmfiTrustCacheInner {
    trusted_cdhashes: IrqSpinLock<BTreeSet<[u8; CS_CDHASH_LEN]>>,
    verified_binaries: AtomicU64,
    mac_policy_queries: AtomicU64,
}

static GLOBAL_AMFI_CACHE: IrqSpinLock<Option<Arc<AmfiTrustCacheInner>>> = IrqSpinLock::new(None);

fn global_amfi_inner() -> Arc<AmfiTrustCacheInner> {
    let mut g = GLOBAL_AMFI_CACHE.lock();
    if let Some(existing) = g.as_ref() {
        return Arc::clone(existing);
    }
    let created = Arc::new(AmfiTrustCacheInner {
        trusted_cdhashes: IrqSpinLock::new(BTreeSet::new()),
        verified_binaries: AtomicU64::new(0),
        mac_policy_queries: AtomicU64::new(0),
    });
    *g = Some(Arc::clone(&created));
    created
}

/// Records a verified 20-byte `CDHash` in the kernel `AMFI` trust cache.
pub fn record_trusted_cdhash(cdhash: [u8; CS_CDHASH_LEN]) {
    if cdhash == [0u8; CS_CDHASH_LEN] {
        return;
    }
    let inner = global_amfi_inner();
    inner.trusted_cdhashes.lock().insert(cdhash);
    inner.verified_binaries.fetch_add(1, Ordering::Relaxed);
}

/// Returns `true` if `cdhash` has been validated and cached in the kernel `AMFI` trust store.
pub fn is_cdhash_in_trust_cache(cdhash: &[u8; CS_CDHASH_LEN]) -> bool {
    if crate::codesign::is_cs_crypto_verify_disabled() {
        return true;
    }
    global_amfi_inner().trusted_cdhashes.lock().contains(cdhash)
}

/// Performs full-file `LC_CODE_SIGNATURE` + `CS_CodeDirectory` all-page SHA-256 verification
/// on `vfs_path` and caches its `CDHash` in the `AMFI` trust cache!
pub fn verify_and_cache_macho_path(
    vfs: &RamFs,
    vfs_path: &str,
) -> BsdResult<(MachOCodeSignature, usize)> {
    let src = vfs.open_file_page_source(vfs_path)?;
    let is_platform = vfs_path.starts_with("/bin/")
        || vfs_path.starts_with("/sbin/")
        || vfs_path.starts_with("/usr/")
        || vfs_path.starts_with("/System/");
    let bypass = crate::codesign::is_cs_crypto_verify_disabled();
    let sig = match MachOCodeSignature::extract_from_source(&src, is_platform) {
        Some(s) => s,
        None if bypass => MachOCodeSignature::default(),
        None => return Err(Errno::Ebadexec),
    };
    let verified_pages = if bypass {
        0
    } else {
        sig.verify_all_source_pages(&src)?
    };
    record_trusted_cdhash(sig.cdhash);
    let mut hdr_probe = [0u8; 4096];
    if let Ok(got) = src.read_at(0, &mut hdr_probe) {
        if let Some(uuid) = vfs.uuid_policy.extract_macho_lc_uuid(&hdr_probe[..got]) {
            let mask = if is_platform {
                crate::uuid_policy_consts::ENTITLEMENT_TASK_FOR_PID_ALLOW
                    | crate::uuid_policy_consts::ENTITLEMENT_NETWORK_CLIENT
                    | crate::uuid_policy_consts::ENTITLEMENT_SANDBOX_EXEMPT
                    | crate::uuid_policy_consts::ENTITLEMENT_KAS_INFO_ALLOW
            } else {
                crate::uuid_policy_consts::ENTITLEMENT_NETWORK_CLIENT
            };
            vfs.uuid_policy.cache_uuid_entitlements(uuid, mask);
        }
    }
    Ok((sig, verified_pages))
}

/// Re-signs a 64-bit Mach-O binary (`src_path` -> `dst_path`) with an Apple `v0x20400` SHA-256
/// `CS_CodeDirectory` (`CS_ADHOC`) + updated `__LINKEDIT` bounds and registers its `CDHash` in `AMFI`,
/// enabling offline static cryptographic verification by unmodified Apple `/usr/bin/codesign -v -v`!
pub fn provision_adhoc_signed_macho_copy(
    vfs: &RamFs,
    src_path: &str,
    dst_path: &str,
    identity: &str,
) -> BsdResult<MachOCodeSignature> {
    let raw_src = vfs.open_file_page_source(src_path)?;
    let slice_src = unwrap_fat_macho_source(raw_src)?;
    let flen = slice_src.file_len() as usize;
    if !(64..=16 * 1024 * 1024).contains(&flen) {
        return Err(Errno::Ebadexec);
    }
    let mut img = vec![0u8; flen];
    let got = slice_src
        .read_at(0, &mut img)
        .map_err(Errno::from_kern_return)?;
    if got != flen || u32::from_le_bytes(img[0..4].try_into().unwrap()) != 0xFEED_FACF {
        return Err(Errno::Ebadexec);
    }
    let ncmds = u32::from_le_bytes(img[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(img[20..24].try_into().unwrap()) as usize;
    let end = (32 + sizeofcmds).min(img.len());

    let mut text_off = 0u64;
    let mut text_sz = 4096u64;
    let mut linkedit_cmd_off: Option<usize> = None;
    let mut linkedit_fileoff = 0u64;
    let mut cs_cmd_off: Option<usize> = None;
    let mut cs_dataoff = 0usize;

    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > end {
            break;
        }
        let cmd = u32::from_le_bytes(img[off..off + 4].try_into().unwrap());
        let cmdsz = u32::from_le_bytes(img[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsz < 8 || off + cmdsz > end {
            break;
        }
        if cmd == 0x19 && cmdsz >= 72 {
            let seg = &img[off + 8..off + 24];
            let f_off = u64::from_le_bytes(img[off + 40..off + 48].try_into().unwrap());
            let f_sz = u64::from_le_bytes(img[off + 48..off + 56].try_into().unwrap());
            if seg.starts_with(b"__TEXT\0") {
                text_off = f_off;
                text_sz = f_sz;
            } else if seg.starts_with(b"__LINKEDIT\0") {
                linkedit_cmd_off = Some(off);
                linkedit_fileoff = f_off;
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsz >= 16 {
            cs_cmd_off = Some(off);
            cs_dataoff = u32::from_le_bytes(img[off + 8..off + 12].try_into().unwrap()) as usize;
        }
        off += cmdsz;
    }

    let (le_off, sig_cmd) = match (linkedit_cmd_off, cs_cmd_off) {
        (Some(l), Some(c)) if cs_dataoff > 0 && cs_dataoff <= img.len() => (l, c),
        _ => return Err(Errno::Ebadexec),
    };
    img.truncate(cs_dataoff);

    let probe_sb = build_macho_cs_superblob_execseg(
        &img,
        identity,
        12,
        CS_ADHOC,
        text_off,
        text_sz,
        None,
        None,
    );
    let sb_len = probe_sb.len();
    let new_file_len = (cs_dataoff + sb_len) as u64;
    let new_le_filesz = new_file_len.saturating_sub(linkedit_fileoff);
    let new_le_vmsz = (new_le_filesz + 0xFFFu64) & !0xFFFu64;

    img[le_off + 32..le_off + 40].copy_from_slice(&new_le_vmsz.to_le_bytes());
    img[le_off + 48..le_off + 56].copy_from_slice(&new_le_filesz.to_le_bytes());
    img[sig_cmd + 12..sig_cmd + 16].copy_from_slice(&(sb_len as u32).to_le_bytes());

    let final_sb = build_macho_cs_superblob_execseg(
        &img,
        identity,
        12,
        CS_ADHOC,
        text_off,
        text_sz,
        None,
        None,
    );
    img.extend_from_slice(&final_sb);
    vfs.insert_file_with_mode(dst_path, 0o100755, img)?;
    let (sig, _) = verify_and_cache_macho_path(vfs, dst_path)?;
    Ok(sig)
}

/// Signs any 64-bit Mach-O image (whether or not it already carries `LC_CODE_SIGNATURE`) with an
/// Apple `v0x20400` SHA-256 `CS_CodeDirectory` (`CS_ADHOC`) using `codesign_alloc::assure_macho64_signature_space`!
pub fn sign_macho64_bytes_adhoc(raw_macho: &[u8], identity: &str) -> BsdResult<Vec<u8>> {
    let mut base = crate::codesign_alloc::remove_macho64_signature_space(raw_macho)?;
    if base.len() < 32 || u32::from_le_bytes(base[0..4].try_into().unwrap()) != 0xFEED_FACF {
        return Err(Errno::Ebadexec);
    }
    let ncmds = u32::from_le_bytes(base[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(base[20..24].try_into().unwrap()) as usize;
    let end = (32 + sizeofcmds).min(base.len());
    let mut text_off = 0u64;
    let mut text_sz = 4096u64;
    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > end {
            break;
        }
        let cmd = u32::from_le_bytes(base[off..off + 4].try_into().unwrap());
        let cmdsz = u32::from_le_bytes(base[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsz < 8 || off + cmdsz > end {
            break;
        }
        if cmd == 0x19 && cmdsz >= 72 && base[off + 8..off + 24].starts_with(b"__TEXT\0") {
            text_off = u64::from_le_bytes(base[off + 40..off + 48].try_into().unwrap());
            text_sz = u64::from_le_bytes(base[off + 48..off + 56].try_into().unwrap());
        }
        off += cmdsz;
    }

    let aligned_code_end = (base.len() + 15) & !15usize;
    base.resize(aligned_code_end, 0);
    let probe_sb =
        build_macho_cs_superblob_execseg(&base, identity, 12, CS_ADHOC, text_off, text_sz, None, None);
    let alloc_len = (probe_sb.len() + 15) & !15usize;
    let mut allocated = crate::codesign_alloc::assure_macho64_signature_space(&base, alloc_len)?;
    let sig_off = allocated.len().saturating_sub(alloc_len);
    let final_sb = build_macho_cs_superblob_execseg(
        &allocated[..sig_off], identity, 12, CS_ADHOC, text_off, text_sz, None, None,
    );
    allocated[sig_off..sig_off + final_sb.len()].copy_from_slice(&final_sb);
    Ok(allocated)
}

/// Signs `raw_macho` ad-hoc (`CS_ADHOC`), writes it to `dst_path` (`0o100755`), and registers its `CDHash` in `AMFI`!
pub fn provision_adhoc_signed_macho_bytes(
    vfs: &RamFs,
    dst_path: &str,
    raw_macho: &[u8],
    identity: &str,
) -> BsdResult<MachOCodeSignature> {
    let signed = sign_macho64_bytes_adhoc(raw_macho, identity)?;
    vfs.insert_file_with_mode(dst_path, 0o100755, signed)?;
    let (sig, _) = verify_and_cache_macho_path(vfs, dst_path)?;
    Ok(sig)
}

/// Builds a `< 0.2 ms` self-contained 64-bit `MH_EXECUTE | MH_PIE` `exit(0)` Mach-O binary signed with `CS_CodeDirectory`
/// (`xor edi, edi; mov eax, 0x02000001; syscall`), eliminating `8.6s` of `/bin/sh` + `dyld` boot-task overhead!
pub fn build_adhoc_signed_static_exit0_macho(identity: &str) -> BsdResult<Vec<u8>> {
    let base_va: u64 = 0x0000_0001_0000_0000;
    let mut cmds = Vec::with_capacity(352);
    let push_seg =
        |c: &mut Vec<u8>, name: &[u8], va: u64, vmsz: u64, foff: u64, fsz: u64, prot: u32| {
            c.extend_from_slice(&0x19u32.to_le_bytes());
            c.extend_from_slice(&72u32.to_le_bytes());
            let mut nb = [0u8; 16];
            nb[..name.len()].copy_from_slice(name);
            c.extend_from_slice(&nb);
            c.extend_from_slice(&va.to_le_bytes());
            c.extend_from_slice(&vmsz.to_le_bytes());
            c.extend_from_slice(&foff.to_le_bytes());
            c.extend_from_slice(&fsz.to_le_bytes());
            c.extend_from_slice(&prot.to_le_bytes());
            c.extend_from_slice(&prot.to_le_bytes());
            c.extend_from_slice(&0u64.to_le_bytes());
        };
    push_seg(&mut cmds, b"__PAGEZERO", 0, base_va, 0, 0, 0);
    push_seg(&mut cmds, b"__TEXT", base_va, 0x1000, 0, 0x1000, 5);
    push_seg(&mut cmds, b"__DATA", base_va + 0x1000, 0x1000, 0x1000, 0x1000, 3);
    push_seg(&mut cmds, b"__LINKEDIT", base_va + 0x2000, 0x4000, 0x2000, 0x40, 1);
    cmds.extend_from_slice(&0x8000_0028u32.to_le_bytes()); // LC_MAIN
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&0x200u64.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());
    cmds.extend_from_slice(&0x1Bu32.to_le_bytes()); // LC_UUID
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(b"RXNU_FASTEXIT046");

    let mut raw = vec![0u8; 0x2040];
    raw[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    raw[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    raw[8..12].copy_from_slice(&3u32.to_le_bytes());
    raw[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    raw[16..20].copy_from_slice(&6u32.to_le_bytes());
    raw[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    raw[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE
    raw[32..32 + cmds.len()].copy_from_slice(&cmds);
    let code: [u8; 11] = [0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00, 0x02, 0x0F, 0x05, 0x0F, 0x0B];
    raw[0x200..0x200 + code.len()].copy_from_slice(&code);
    sign_macho64_bytes_adhoc(&raw, identity)
}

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

    // 1. Monotonic `__LINKEDIT` tables: `chained_fixups < exports_trie < symtab < strtab < code_signature`.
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
        le.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]); // N_ABS (0x02) | N_EXT (0x01), NO_SECT
        le.extend_from_slice(&0u64.to_le_bytes());
    }

    let stroff = LINKEDIT_OFF + (le.len() as u32);
    let strsize = strtab.len() as u32;
    le.extend_from_slice(&strtab);

    // 2. Mach-O 64 Load Commands (`MH_DYLIB`, no `__PAGEZERO`).
    let mut cmds = Vec::with_capacity(640);
    let pad16 = |s: &[u8]| -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..s.len()].copy_from_slice(s);
        b
    };
    // LC_SEGMENT_64 `__TEXT` (72 + 80 = 152 bytes) with 1 section `__TEXT,__text` @ 0x400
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
    // LC_SEGMENT_64 `__LINKEDIT` (72 bytes) @ 0x1000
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
    push_dylib(&mut cmds, 0x0D, 1, &id_path, current_version, compat_version); // LC_ID_DYLIB
    for &(cmd, off_v, sz_v) in &[
        (0x8000_0034u32, cf_off, cf_sz),     // LC_DYLD_CHAINED_FIXUPS
        (0x8000_0033u32, trie_off, trie_sz), // LC_DYLD_EXPORTS_TRIE
    ] {
        for &w in &[cmd, 16, off_v, sz_v] {
            cmds.extend_from_slice(&w.to_le_bytes());
        }
    }
    let nsyms = syms.len() as u32;
    for &w in &[0x02u32, 24, symoff, nsyms, stroff, strsize] {
        cmds.extend_from_slice(&w.to_le_bytes()); // LC_SYMTAB
    }
    for &w in &[0x0Bu32, 80, 0, 0, 0, nsyms, nsyms, 0] {
        cmds.extend_from_slice(&w.to_le_bytes()); // LC_DYSYMTAB header + local/extdef/undef
    }
    cmds.extend_from_slice(&[0u8; 48]);
    cmds.extend_from_slice(&0x1Bu32.to_le_bytes()); // LC_UUID
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid_16);
    for &w in &[0x32u32, 24, 1, 0x000F_0000, 0x000F_0200, 0] {
        cmds.extend_from_slice(&w.to_le_bytes()); // LC_BUILD_VERSION
    }
    for &w in &[0x2Au32, 16, 0, 0] {
        cmds.extend_from_slice(&w.to_le_bytes()); // LC_SOURCE_VERSION
    }
    push_dylib(&mut cmds, 0x0C, 2, LIBSYS_PATH, 0x0001_0000, 0x0001_0000); // LC_LOAD_DYLIB
    if 32 + cmds.len() > 0x400 {
        return Err(Errno::Einval);
    }

    let mut raw = vec![0u8; (LINKEDIT_OFF as usize) + le.len()];
    let hdr = [0xFEED_FACFu32, 0x0100_0007, 3, 6, 11, cmds.len() as u32, 0x0010_0085, 0];
    for (i, &w) in hdr.iter().enumerate() {
        raw[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    raw[32..32 + cmds.len()].copy_from_slice(&cmds);
    raw[0x400..0x404].copy_from_slice(&[0x31, 0xC0, 0xC3, 0x90]); // xor eax, eax; ret; nop
    raw[LINKEDIT_OFF as usize..].copy_from_slice(&le);
    sign_macho64_bytes_adhoc(&raw, code_sign_id)
}

/// Synthesizes and ad-hoc signs (`CS_CodeDirectory` SHA-256) a pure-Rust 64-bit `MH_DYLIB` for
/// `/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A/SafeEjectGPU` exporting
/// `_OBJC_CLASS_$_SafeEjectGPU` and `_OBJC_METACLASS_$_SafeEjectGPU` as `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0` (`nil`)!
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
/// `/System/Library/PrivateFrameworks/RecapPerformanceTesting.framework/Versions/A/RecapPerformanceTesting`
/// exporting all 3 `RPT*` ObjC classes & metaclasses imported by `TextEdit.app` as `KIND_ABSOLUTE = 0` (`nil`)!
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

/// Evaluates BSD `#381 __mac_syscall(const char *policy, int call, void *arg)` (`xnu/security/mac_base.c`).
pub fn evaluate_mac_syscall(
    proc: &BsdProcess,
    policy_uptr: u64,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    let inner = global_amfi_inner();
    inner.mac_policy_queries.fetch_add(1, Ordering::Relaxed);

    if policy_uptr < 0x1000 {
        return Ok(0);
    }
    let policy = proc
        .task
        .vm
        .lock()
        .read_user_cstring(policy_uptr, 64)
        .unwrap_or_default();

    match policy.as_str() {
        "Sandbox" => return crate::sandbox::evaluate_sandbox_mac_syscall(proc, call, arg_uptr),
        "ASP" => return crate::sandbox::evaluate_syspolicy_mac_syscall(proc, call, arg_uptr),
        "AMFI" => match call {
            AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF => {
                if arg_uptr >= 0x1000 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(arg_uptr, 16)
                        .map_err(Errno::from_kern_return)?;
                    let out_uptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if out_uptr >= 0x1000 {
                        let cs_flags = proc.code_sig.lock().status_flags;
                        let mask = if (cs_flags & (CS_RESTRICT | CS_RUNTIME)) != 0 {
                            AMFI_DYLD_OUTPUT_ALLOW_AT_PATH
                        } else {
                            AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK
                        };
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(out_uptr, &mask.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                return Ok(0);
            }
            AMFI_SYSCALL_GET_DEVELOPMENT_MODE => return Ok(0),
            AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE => {
                if arg_uptr >= 0x1000 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(arg_uptr, 32)
                        .map_err(Errno::from_kern_return)?;
                    let non_zero = raw[..20].iter().any(|&b| b != 0);
                    let mut cdhash = [0u8; 20];
                    cdhash.copy_from_slice(&raw[..20]);
                    let trusted = u64::from(non_zero || is_cdhash_in_trust_cache(&cdhash));
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg_uptr + 24, &trusted.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                return Ok(0);
            }
            AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS => {
                if arg_uptr >= 0x1000 {
                    let raw_res = proc.task.vm.lock().read_user_bytes(arg_uptr, 64);
                    if let Ok(raw) = raw_res {
                        let out_err_ptr = u64::from_le_bytes(raw[48..56].try_into().unwrap());
                        let out_err_len = u64::from_le_bytes(raw[56..64].try_into().unwrap());
                        if out_err_ptr >= 0x1000 && out_err_len >= 4 {
                            let _ = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(out_err_ptr, &0u32.to_le_bytes());
                        }
                    }
                }
                return Ok(0);
            }
            _ => return Ok(0),
        },
        _ => {}
    }
    Ok(0)
}

#[derive(Clone)]
pub struct AppleMobileFileIntegrityService {
    inner: Arc<AmfiTrustCacheInner>,
}

impl Default for AppleMobileFileIntegrityService {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleMobileFileIntegrityService {
    pub fn new() -> Self {
        Self {
            inner: global_amfi_inner(),
        }
    }
}

static AMFI_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: K_AMFI_VERIFY_CDHASH,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(CS_CDHASH_LEN),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_AMFI_GET_TRUST_STATE,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(3),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct AppleMobileFileIntegrityUserClient {
    inner: Arc<AmfiTrustCacheInner>,
}

impl UserClient for AppleMobileFileIntegrityUserClient {
    fn client_class_name(&self) -> &'static str {
        "AppleMobileFileIntegrityUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &AMFI_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_AMFI_VERIFY_CDHASH => {
                if args.struct_in.len() != CS_CDHASH_LEN {
                    return Err(KernReturn::IoBadArgument);
                }
                let mut cdh = [0u8; CS_CDHASH_LEN];
                cdh.copy_from_slice(args.struct_in);
                let trusted = self.inner.trusted_cdhashes.lock().contains(&cdh);
                args.scalars_out.push(u64::from(trusted));
                Ok(())
            }
            K_AMFI_GET_TRUST_STATE => {
                args.scalars_out
                    .push(self.inner.trusted_cdhashes.lock().len() as u64);
                args.scalars_out
                    .push(self.inner.verified_binaries.load(Ordering::Acquire));
                args.scalars_out.push(HOST_AMFID_PORT as u64);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

impl ServiceInstance for AppleMobileFileIntegrityService {
    fn class_name(&self) -> &'static str {
        "AppleMobileFileIntegrity"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert(
            "IOUserClientClass",
            OsValue::string("AppleMobileFileIntegrityUserClient"),
        );
        out.insert("HostSpecialPort", OsValue::u64(HOST_AMFID_PORT as u64));
        out.insert("AMFIAllowNonPlatform", OsValue::Bool(true));
        out.insert(
            "TrustedCdHashes",
            OsValue::u64(self.inner.trusted_cdhashes.lock().len() as u64),
        );
        out.insert(
            "VerifiedBinaries",
            OsValue::u64(self.inner.verified_binaries.load(Ordering::Acquire)),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(AppleMobileFileIntegrityUserClient {
            inner: Arc::clone(&self.inner),
        }))
    }
}

/// Registers `AppleMobileFileIntegrity` into `IoRegistry` under `Root` (`IORegistryEntry`).
pub fn register_amfi_service(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    let svc = Arc::new(AppleMobileFileIntegrityService::new());
    let node = RegistryEntry::with_service(
        "AppleMobileFileIntegrity",
        "com.apple.driver.AppleMobileFileIntegrity",
        svc,
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    node
}
