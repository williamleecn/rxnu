#![forbid(unsafe_code)]

//! Mach-O `LC_DYLD_EXPORTS_TRIE` (`0x8000_0033`) ULEB128 prefix-DAG resolver/encoder
//! and `LC_FUNCTION_STARTS` (`0x26`) delta-encoded function address table codec.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const LC_DYLD_EXPORTS_TRIE_CMD: u32 = 0x8000_0033;
pub const LC_FUNCTION_STARTS_CMD: u32 = 0x26;

pub const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
pub const EXPORT_SYMBOL_FLAGS_KIND_REGULAR: u64 = 0x00;
pub const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
pub const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
pub const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;
pub const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
pub const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;

pub const MAX_TRIE_DEPTH: usize = 64;
pub const MAX_TRIE_VISITS: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrieError {
    TruncatedUleb128,
    Uleb128Overflow,
    OffsetOutOfBounds,
    CycleDetected,
    DepthExceeded,
    VisitLimitExceeded,
    InvalidCString,
    InvalidUtf8,
    UnsortedFunctionStarts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSymbolKind {
    Regular,
    ThreadLocal,
    Absolute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSymbolInfo {
    pub flags: u64,
    pub kind: ExportSymbolKind,
    pub weak_def: bool,
    pub address: u64,
    pub reexport_ordinal: u64,
    pub reexport_name: String,
    pub stub_offset: u64,
    pub resolver_offset: u64,
}

impl ExportSymbolInfo {
    pub fn regular(address: u64, weak_def: bool) -> Self {
        let mut flags = EXPORT_SYMBOL_FLAGS_KIND_REGULAR;
        if weak_def {
            flags |= EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;
        }
        Self {
            flags,
            kind: ExportSymbolKind::Regular,
            weak_def,
            address,
            reexport_ordinal: 0,
            reexport_name: String::new(),
            stub_offset: 0,
            resolver_offset: 0,
        }
    }

    pub fn reexport(ordinal: u64, import_name: &str) -> Self {
        Self {
            flags: EXPORT_SYMBOL_FLAGS_REEXPORT,
            kind: ExportSymbolKind::Regular,
            weak_def: false,
            address: 0,
            reexport_ordinal: ordinal,
            reexport_name: String::from(import_name),
            stub_offset: 0,
            resolver_offset: 0,
        }
    }

    pub fn stub_and_resolver(stub_offset: u64, resolver_offset: u64) -> Self {
        Self {
            flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR | EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER,
            kind: ExportSymbolKind::Regular,
            weak_def: false,
            address: stub_offset,
            reexport_ordinal: 0,
            reexport_name: String::new(),
            stub_offset,
            resolver_offset,
        }
    }
}

pub fn read_uleb128(data: &[u8], pos: &mut usize) -> Result<u64, TrieError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos).ok_or(TrieError::TruncatedUleb128)?;
        *pos += 1;
        let low = (byte & 0x7F) as u64;
        if shift >= 64 || (shift == 63 && low > 1) {
            return Err(TrieError::Uleb128Overflow);
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

pub fn write_uleb128(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn read_cstr<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a str, TrieError> {
    let tail = data.get(*pos..).ok_or(TrieError::OffsetOutOfBounds)?;
    let nul = tail.iter().position(|&b| b == 0).ok_or(TrieError::InvalidCString)?;
    let s = core::str::from_utf8(&tail[..nul]).map_err(|_| TrieError::InvalidUtf8)?;
    *pos += nul + 1;
    Ok(s)
}

fn parse_terminal(trie: &[u8], pos: &mut usize) -> Result<ExportSymbolInfo, TrieError> {
    let flags = read_uleb128(trie, pos)?;
    let kind = match flags & EXPORT_SYMBOL_FLAGS_KIND_MASK {
        EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL => ExportSymbolKind::ThreadLocal,
        EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE => ExportSymbolKind::Absolute,
        _ => ExportSymbolKind::Regular,
    };
    let weak_def = (flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION) != 0;
    if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0 {
        let ordinal = read_uleb128(trie, pos)?;
        let name = read_cstr(trie, pos)?;
        Ok(ExportSymbolInfo {
            flags,
            kind,
            weak_def,
            address: 0,
            reexport_ordinal: ordinal,
            reexport_name: String::from(name),
            stub_offset: 0,
            resolver_offset: 0,
        })
    } else if (flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0 {
        let stub = read_uleb128(trie, pos)?;
        let resolver = read_uleb128(trie, pos)?;
        Ok(ExportSymbolInfo {
            flags,
            kind,
            weak_def,
            address: stub,
            reexport_ordinal: 0,
            reexport_name: String::new(),
            stub_offset: stub,
            resolver_offset: resolver,
        })
    } else {
        let addr = read_uleb128(trie, pos)?;
        Ok(ExportSymbolInfo {
            flags,
            kind,
            weak_def,
            address: addr,
            reexport_ordinal: 0,
            reexport_name: String::new(),
            stub_offset: 0,
            resolver_offset: 0,
        })
    }
}

/// Resolves a single exported symbol in `O(|symbol|)` without expanding the full trie.
pub fn resolve_export_symbol(trie: &[u8], symbol: &str) -> Result<Option<ExportSymbolInfo>, TrieError> {
    if trie.is_empty() {
        return Ok(None);
    }
    let target = symbol.as_bytes();
    let mut node_off = 0usize;
    let mut matched = 0usize;
    let mut active = Vec::new();

    for _depth in 0..=MAX_TRIE_DEPTH {
        if node_off >= trie.len() {
            return Err(TrieError::OffsetOutOfBounds);
        }
        if active.contains(&node_off) {
            return Err(TrieError::CycleDetected);
        }
        active.push(node_off);

        let mut pos = node_off;
        let term_size = read_uleb128(trie, &mut pos)? as usize;
        let after_term = pos.checked_add(term_size).ok_or(TrieError::OffsetOutOfBounds)?;
        if after_term > trie.len() {
            return Err(TrieError::OffsetOutOfBounds);
        }
        if matched == target.len() {
            if term_size == 0 {
                return Ok(None);
            }
            let mut tpos = pos;
            return Ok(Some(parse_terminal(&trie[..after_term], &mut tpos)?));
        }

        pos = after_term;
        let child_count = *trie.get(pos).ok_or(TrieError::OffsetOutOfBounds)?;
        pos += 1;
        let mut found_next = None;
        for _ in 0..child_count {
            let edge = read_cstr(trie, &mut pos)?;
            let next_off_u64 = read_uleb128(trie, &mut pos)?;
            let next_off = usize::try_from(next_off_u64).map_err(|_| TrieError::OffsetOutOfBounds)?;
            let edge_bytes = edge.as_bytes();
            if target[matched..].starts_with(edge_bytes) && !edge_bytes.is_empty() {
                found_next = Some((next_off, matched + edge_bytes.len()));
                break;
            }
        }
        match found_next {
            Some((next_off, next_matched)) => {
                node_off = next_off;
                matched = next_matched;
            }
            None => return Ok(None),
        }
    }
    Err(TrieError::DepthExceeded)
}

/// Enumerates all exported symbols via cycle/depth-guarded DFS.
pub fn enumerate_export_symbols(trie: &[u8]) -> Result<Vec<(String, ExportSymbolInfo)>, TrieError> {
    if trie.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    let mut active = Vec::new();
    let mut visits = 0usize;
    dfs_enumerate(trie, 0, 0, &mut prefix, &mut active, &mut visits, &mut out)?;
    Ok(out)
}

fn dfs_enumerate(
    trie: &[u8],
    node_off: usize,
    depth: usize,
    prefix: &mut Vec<u8>,
    active: &mut Vec<usize>,
    visits: &mut usize,
    out: &mut Vec<(String, ExportSymbolInfo)>,
) -> Result<(), TrieError> {
    if depth > MAX_TRIE_DEPTH {
        return Err(TrieError::DepthExceeded);
    }
    *visits += 1;
    if *visits > MAX_TRIE_VISITS {
        return Err(TrieError::VisitLimitExceeded);
    }
    if node_off >= trie.len() {
        return Err(TrieError::OffsetOutOfBounds);
    }
    if active.contains(&node_off) {
        return Err(TrieError::CycleDetected);
    }
    active.push(node_off);

    let mut pos = node_off;
    let term_size = read_uleb128(trie, &mut pos)? as usize;
    let after_term = pos.checked_add(term_size).ok_or(TrieError::OffsetOutOfBounds)?;
    if after_term > trie.len() {
        return Err(TrieError::OffsetOutOfBounds);
    }
    if term_size > 0 {
        let mut tpos = pos;
        let info = parse_terminal(&trie[..after_term], &mut tpos)?;
        let name = String::from_utf8(prefix.clone()).map_err(|_| TrieError::InvalidUtf8)?;
        out.push((name, info));
    }

    pos = after_term;
    let child_count = *trie.get(pos).ok_or(TrieError::OffsetOutOfBounds)?;
    pos += 1;
    for _ in 0..child_count {
        let edge = read_cstr(trie, &mut pos)?;
        let next_off = usize::try_from(read_uleb128(trie, &mut pos)?)
            .map_err(|_| TrieError::OffsetOutOfBounds)?;
        let saved_len = prefix.len();
        prefix.extend_from_slice(edge.as_bytes());
        dfs_enumerate(trie, next_off, depth + 1, prefix, active, visits, out)?;
        prefix.truncate(saved_len);
    }
    active.pop();
    Ok(())
}

#[derive(Default)]
struct TrieBuildNode {
    terminal: Option<Vec<u8>>,
    children: BTreeMap<u8, TrieBuildNode>,
}

fn encode_terminal(info: &ExportSymbolInfo) -> Vec<u8> {
    let mut t = Vec::new();
    write_uleb128(info.flags, &mut t);
    if (info.flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0 {
        write_uleb128(info.reexport_ordinal, &mut t);
        t.extend_from_slice(info.reexport_name.as_bytes());
        t.push(0);
    } else if (info.flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0 {
        write_uleb128(info.stub_offset, &mut t);
        write_uleb128(info.resolver_offset, &mut t);
    } else {
        write_uleb128(info.address, &mut t);
    }
    t
}

/// Deterministic prefix-trie binary encoder for `LC_DYLD_EXPORTS_TRIE` roundtrips.
pub fn encode_exports_trie(symbols: &[(String, ExportSymbolInfo)]) -> Vec<u8> {
    let mut root = TrieBuildNode::default();
    for (name, info) in symbols {
        let mut cur = &mut root;
        for &b in name.as_bytes() {
            cur = cur.children.entry(b).or_default();
        }
        cur.terminal = Some(encode_terminal(info));
    }
    // Serialize bottom-up with a fixed-point offset pass so child offsets are exact.
    let mut node_list: Vec<&TrieBuildNode> = Vec::new();
    let mut child_ids: Vec<Vec<(u8, usize)>> = Vec::new();
    fn flatten_node<'a>(
        node: &'a TrieBuildNode,
        list: &mut Vec<&'a TrieBuildNode>,
        cids: &mut Vec<Vec<(u8, usize)>>,
    ) -> usize {
        let id = list.len();
        list.push(node);
        cids.push(Vec::new());
        let mut edges = Vec::new();
        for (&b, child) in &node.children {
            let cid = flatten_node(child, list, cids);
            edges.push((b, cid));
        }
        cids[id] = edges;
        id
    }
    flatten_node(&root, &mut node_list, &mut child_ids);

    let mut offsets = alloc::vec![0usize; node_list.len()];
    let mut out = Vec::new();
    for _ in 0..8 {
        out.clear();
        let mut changed = false;
        for i in 0..node_list.len() {
            if offsets[i] != out.len() {
                offsets[i] = out.len();
                changed = true;
            }
            if let Some(ref term) = node_list[i].terminal {
                write_uleb128(term.len() as u64, &mut out);
                out.extend_from_slice(term);
            } else {
                out.push(0);
            }
            out.push(child_ids[i].len() as u8);
            for &(b, cid) in &child_ids[i] {
                out.push(b);
                out.push(0);
                write_uleb128(offsets[cid] as u64, &mut out);
            }
        }
        if !changed {
            break;
        }
    }
    out
}

/// Decodes a Mach-O `LC_FUNCTION_STARTS` (`0x26`) ULEB128 delta stream.
pub fn decode_function_starts(base_addr: u64, data: &[u8]) -> Result<Vec<u64>, TrieError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut cur = base_addr;
    while pos < data.len() {
        let delta = read_uleb128(data, &mut pos)?;
        if delta == 0 {
            break;
        }
        cur = cur.checked_add(delta).ok_or(TrieError::Uleb128Overflow)?;
        out.push(cur);
    }
    Ok(out)
}

/// Encodes sorted function addresses into a Mach-O `LC_FUNCTION_STARTS` ULEB128 delta stream.
pub fn encode_function_starts(base_addr: u64, addrs: &[u64]) -> Result<Vec<u8>, TrieError> {
    let mut out = Vec::new();
    let mut prev = base_addr;
    for &addr in addrs {
        if addr <= prev {
            return Err(TrieError::UnsortedFunctionStarts);
        }
        write_uleb128(addr - prev, &mut out);
        prev = addr;
    }
    out.push(0);
    Ok(out)
}

/// Binary-searches sorted function start addresses to find the function containing `addr`.
pub fn lookup_containing_function(addrs: &[u64], addr: u64) -> Option<(usize, u64)> {
    if addrs.is_empty() || addr < addrs[0] {
        return None;
    }
    let idx = match addrs.binary_search(&addr) {
        Ok(i) => i,
        Err(ins) => ins - 1,
    };
    Some((idx, addrs[idx]))
}
