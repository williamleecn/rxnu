#![forbid(unsafe_code)]

//! Wave 37 Track 6 (Phase 254): Mach-O `LC_DYLD_EXPORTS_TRIE` & `LC_FUNCTION_STARTS` tests.

use rxnu_rkext_loader::dyld_exports_trie_funcstarts::*;

#[test]
fn exports_trie_roundtrip_regular_weak_reexport_and_stub_resolver() {
    let syms = vec![
        ("_alpha".into(), ExportSymbolInfo::regular(0x1000, false)),
        ("_alpha_weak".into(), ExportSymbolInfo::regular(0x2000, true)),
        ("_reexp".into(), ExportSymbolInfo::reexport(2, "_orig_sym")),
        ("_resolver".into(), ExportSymbolInfo::stub_and_resolver(0x3000, 0x3100)),
    ];
    let trie = encode_exports_trie(&syms);

    assert_eq!(
        resolve_export_symbol(&trie, "_alpha").unwrap(),
        Some(ExportSymbolInfo::regular(0x1000, false))
    );
    let weak = resolve_export_symbol(&trie, "_alpha_weak").unwrap().unwrap();
    assert!(weak.weak_def);
    assert_eq!(weak.address, 0x2000);

    let re = resolve_export_symbol(&trie, "_reexp").unwrap().unwrap();
    assert_eq!(re.reexport_ordinal, 2);
    assert_eq!(re.reexport_name, "_orig_sym");

    let sr = resolve_export_symbol(&trie, "_resolver").unwrap().unwrap();
    assert_eq!(sr.stub_offset, 0x3000);
    assert_eq!(sr.resolver_offset, 0x3100);

    assert_eq!(resolve_export_symbol(&trie, "_missing").unwrap(), None);

    let enumerated = enumerate_export_symbols(&trie).unwrap();
    assert_eq!(enumerated.len(), 4);
}

#[test]
fn exports_trie_rejects_self_cycle_and_truncated_uleb128() {
    // Node at offset 0: term_size=0, 1 child edge "a\0" -> offset 0 (self-cycle).
    let cyclic = [0x00, 0x01, b'a', 0x00, 0x00];
    assert_eq!(
        resolve_export_symbol(&cyclic, "a"),
        Err(TrieError::CycleDetected)
    );
    assert_eq!(
        enumerate_export_symbols(&cyclic),
        Err(TrieError::CycleDetected)
    );

    // Truncated ULEB128 (high continuation bit set at EOF).
    let truncated = [0x80];
    assert_eq!(
        resolve_export_symbol(&truncated, "x"),
        Err(TrieError::TruncatedUleb128)
    );
}

#[test]
fn exports_trie_rejects_offset_out_of_bounds() {
    let oob = [0x00, 0x01, b'z', 0x00, 0x7F];
    assert_eq!(
        resolve_export_symbol(&oob, "z"),
        Err(TrieError::OffsetOutOfBounds)
    );
}

#[test]
fn function_starts_delta_roundtrip_and_binary_search() {
    let base = 0xFFFF_FF80_0020_0000u64;
    let fns = [
        base + 0x100,
        base + 0x250,
        base + 0x1000,
        base + 0x1200,
    ];
    let encoded = encode_function_starts(base, &fns).unwrap();
    let decoded = decode_function_starts(base, &encoded).unwrap();
    assert_eq!(decoded, fns);

    assert_eq!(lookup_containing_function(&decoded, base + 0x50), None);
    assert_eq!(
        lookup_containing_function(&decoded, base + 0x100),
        Some((0, base + 0x100))
    );
    assert_eq!(
        lookup_containing_function(&decoded, base + 0x3FF),
        Some((1, base + 0x250))
    );
    assert_eq!(
        lookup_containing_function(&decoded, base + 0x5000),
        Some((3, base + 0x1200))
    );
}

#[test]
fn function_starts_rejects_unsorted_input() {
    assert_eq!(
        encode_function_starts(0x1000, &[0x1200, 0x1100]),
        Err(TrieError::UnsortedFunctionStarts)
    );
}
