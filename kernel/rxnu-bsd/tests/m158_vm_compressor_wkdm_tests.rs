//! Stage M158 (`v30.3.0`, Phase XXXII) — External Host Integration Tests for Pure-RAM Mach
//! `VM Compressor` (`/dev/vmcomp`, `VmCompressorWkdmSubsystem`), `WkdmCompressWire` (`32B`) &
//! `WkdmDecompressWire` (`16B`) Codecs, `O(1)` Zero-Byte `C_SLOT_TAG_ZERO_PAGE` Short-Circuit,
//! 16-Word Dictionary `WKdm` Lossless 4 KiB Compression (`< 4096B`), High-Entropy Raw Fallback
//! (`C_SLOT_TAG_RAW_FALLBACK`), Bit-Exact FNV-1a Verified Decompression & Slot Reclamation,
//! Crash-Safe `on_process_exit`, `/dev/vmcomp` `ioctl`s, and `sysctl [1, 239]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_compressor_wkdm::*;
use rxnu_mach::vm::VmProt;

fn build_high_entropy_page_4k() -> [u8; WKDM_PAGE_BYTES] {
    let mut page = [0u8; WKDM_PAGE_BYTES];
    for w in 0..WKDM_PAGE_WORDS {
        // Strictly distinct non-zero high-22-bit prefixes force 1024 literal misses (> 4095B).
        let high22 = ((w as u32) + 1) << WKDM_LOW_BITS;
        let low10 = ((w as u32).wrapping_mul(7).wrapping_add(3)) & WKDM_LOW_MASK;
        let off = w * 4;
        page[off..off + 4].copy_from_slice(&(high22 | low10).to_le_bytes());
    }
    page
}

#[test]
fn test_m158_01_vm_compressor_wkdm_constants() {
    assert_eq!(DEV_VMCOMP_PATH, "/dev/vmcomp");
    assert_eq!(KERN_VM_COMPRESSOR_WKDM_SUMMARY_OID, 239);
    assert_eq!(CTL_KERN_VM_COMPRESSOR_WKDM_SUMMARY, 239);
    assert_eq!((WKDM_PAGE_BYTES, WKDM_PAGE_WORDS, WKDM_DICT_WORDS, WKDM_TAG_HEADER_BYTES), (4096, 1024, 16, 256));
    assert_eq!((WKDM_LOW_BITS, WKDM_LOW_MASK, WKDM_HIGH_MASK), (10, 0x0000_03FF, 0xFFFF_FC00));
    assert_eq!(
        (WKDM_WORD_TAG_ZERO, WKDM_WORD_TAG_EXACT, WKDM_WORD_TAG_PARTIAL, WKDM_WORD_TAG_LITERAL),
        (0, 1, 2, 3)
    );
    assert_eq!((C_SLOT_TAG_ZERO_PAGE, C_SLOT_TAG_WKDM_DICT, C_SLOT_TAG_RAW_FALLBACK), (1, 2, 3));
    assert_eq!((VMCOMP_SYNTH_ZERO, VMCOMP_SYNTH_DICT_PATTERN), (1, 2));
    assert_eq!((WKDM_COMPRESS_WIRE_LEN, WKDM_DECOMPRESS_WIRE_LEN), (32, 16));
    assert_eq!((VMCOMP_IOC_COMPRESS_PAGE, VMCOMP_IOC_DECOMPRESS_VERIFY), (0xC020_5701, 0xC010_5702));
}

#[test]
fn test_m158_02_wkdm_compress_32b_and_decompress_16b_wire_codecs() {
    assert_eq!((WkdmCompressWire::SIZE, WKDM_COMPRESS_WIRE_LEN), (32, 32));
    assert_eq!((WkdmDecompressWire::SIZE, WKDM_DECOMPRESS_WIRE_LEN), (16, 16));

    let mut comp_w = WkdmCompressWire::new(0x5A00_1000, 0x574B_444D, VMCOMP_SYNTH_DICT_PATTERN);
    comp_w.out_slot_id = 3;
    comp_w.out_compressed_bytes = 1280;
    comp_w.out_tag = u32::from(C_SLOT_TAG_WKDM_DICT);
    comp_w.out_checksum32 = 0xDEAD_BEEF;
    let comp_b = comp_w.encode();
    assert_eq!((comp_b.len(), WkdmCompressWire::decode(&comp_b)), (32, Some(comp_w)));
    assert_eq!(
        WkdmCompressWire::decode(&WkdmCompressWire::zeroed().encode()),
        Some(WkdmCompressWire::default())
    );
    assert_eq!((WkdmCompressWire::decode(&comp_b[..31]), WkdmCompressWire::decode(&[])), (None, None));

    let mut dec_w = WkdmDecompressWire::new(3, 1);
    dec_w.out_restored_bytes = 4096;
    dec_w.out_checksum32 = 0xDEAD_BEEF;
    let dec_b = dec_w.encode();
    assert_eq!((dec_b.len(), WkdmDecompressWire::decode(&dec_b)), (16, Some(dec_w)));
    assert_eq!(
        WkdmDecompressWire::decode(&WkdmDecompressWire::zeroed().encode()),
        Some(WkdmDecompressWire::default())
    );
    assert_eq!((WkdmDecompressWire::decode(&dec_b[..15]), WkdmDecompressWire::decode(&[])), (None, None));
}

#[test]
fn test_m158_03_zero_page_o1_shortcircuit_and_lossless_restore() {
    let sub = VmCompressorWkdmSubsystem::new();
    let zero_page = [0u8; WKDM_PAGE_BYTES];
    assert!(is_zero_page_4k(&zero_page));

    assert_eq!(sub.compress_page_wkdm_raw(0, &zero_page), Err(Errno::Einval));
    assert_eq!(sub.decompress_page_wkdm_raw(0, false), Err(Errno::Enoent));
    assert_eq!(sub.decompress_page_wkdm_raw(99, false), Err(Errno::Enoent));

    let expected_csum = fnv1a_page_checksum32(&zero_page);
    let (slot_id, tag, stored_bytes, csum) = sub.compress_page_wkdm_raw(15801, &zero_page).unwrap();
    assert_eq!((slot_id, tag, stored_bytes, csum), (1, C_SLOT_TAG_ZERO_PAGE, 0, expected_csum));
    assert_eq!(
        (
            sub.active_cslots_count(),
            sub.compressed_pool_bytes_count(),
            sub.pages_compressed_count(),
            sub.zero_pages_shortcircuited_count(),
        ),
        (1, 0, 1, 1)
    );

    let (restored, ver_csum) = sub.decompress_page_wkdm_raw(slot_id, true).unwrap();
    assert_eq!((restored, ver_csum), (zero_page, expected_csum));
    assert_eq!((sub.active_cslots_count(), sub.pages_decompressed_count()), (0, 1));
    assert_eq!(sub.decompress_page_wkdm_raw(slot_id, false), Err(Errno::Enoent));
}

#[test]
fn test_m158_04_wkdm_dictionary_compression_and_bit_exact_decompression() {
    let sub = VmCompressorWkdmSubsystem::new();
    let dict_page = synthesize_wkdm_dict_page(0x1580_BEEF);
    assert!(!is_zero_page_4k(&dict_page));

    let stream = wkdm_encode_page_4k(&dict_page).expect("structured page must WKdm-compress");
    assert!(stream.len() >= WKDM_TAG_HEADER_BYTES && stream.len() < WKDM_PAGE_BYTES);
    assert_eq!(wkdm_decode_page_4k(&stream), Some(dict_page));
    assert_eq!((wkdm_decode_page_4k(&[0u8; 32]), wkdm_decode_page_4k(&[0u8; WKDM_PAGE_BYTES])), (None, None));

    let expected_csum = fnv1a_page_checksum32(&dict_page);
    let (slot_id, tag, stored_bytes, csum) = sub.compress_page_wkdm_raw(15802, &dict_page).unwrap();
    assert_eq!(tag, C_SLOT_TAG_WKDM_DICT);
    assert!(stored_bytes > 0 && stored_bytes < WKDM_PAGE_BYTES);
    assert_eq!((stored_bytes, csum), (stream.len(), expected_csum));
    assert_eq!((sub.compressed_pool_bytes_count(), sub.zero_pages_shortcircuited_count()), (stored_bytes, 0));

    // Non-releasing read preserves the slot in `c_seg`.
    let (peek_page, peek_csum) = sub.decompress_page_wkdm_raw(slot_id, false).unwrap();
    assert_eq!((peek_page, peek_csum), (dict_page, expected_csum));
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (1, stored_bytes));

    // Releasing read verifies bit-exact `[u8; 4096]` restoration and reclaims pool bytes.
    let (rel_page, rel_csum) = sub.decompress_page_wkdm_raw(slot_id, true).unwrap();
    assert_eq!((rel_page, rel_csum), (dict_page, expected_csum));
    assert_eq!(
        (sub.active_cslots_count(), sub.compressed_pool_bytes_count(), sub.pages_decompressed_count()),
        (0, 0, 2)
    );
}

#[test]
fn test_m158_05_high_entropy_raw_fallback_lossless_roundtrip() {
    let sub = VmCompressorWkdmSubsystem::new();
    let entropy_page = build_high_entropy_page_4k();
    assert_eq!(wkdm_encode_page_4k(&entropy_page), None);

    let expected_csum = fnv1a_page_checksum32(&entropy_page);
    let (slot_id, tag, stored_bytes, csum) = sub.compress_page_wkdm_raw(15803, &entropy_page).unwrap();
    assert_eq!(
        (slot_id, tag, stored_bytes, csum),
        (1, C_SLOT_TAG_RAW_FALLBACK, WKDM_PAGE_BYTES, expected_csum)
    );
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (1, WKDM_PAGE_BYTES));

    let (restored, ver_csum) = sub.decompress_page_wkdm_raw(slot_id, true).unwrap();
    assert_eq!((restored, ver_csum), (entropy_page, expected_csum));
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (0, 0));
}

#[test]
fn test_m158_06_multi_slot_pool_accounting_and_selective_release() {
    let sub = VmCompressorWkdmSubsystem::new();
    let zero_p = [0u8; WKDM_PAGE_BYTES];
    let dict_p = synthesize_wkdm_dict_page(0);
    let raw_p = build_high_entropy_page_4k();

    let (s1, t1, b1, _) = sub.compress_page_wkdm_raw(15810, &zero_p).unwrap();
    let (s2, t2, b2, _) = sub.compress_page_wkdm_raw(15810, &dict_p).unwrap();
    let (s3, t3, b3, _) = sub.compress_page_wkdm_raw(15811, &raw_p).unwrap();
    assert_eq!((s1, s2, s3), (1, 2, 3));
    assert_eq!((t1, t2, t3), (C_SLOT_TAG_ZERO_PAGE, C_SLOT_TAG_WKDM_DICT, C_SLOT_TAG_RAW_FALLBACK));
    assert_eq!((b1, b3), (0, WKDM_PAGE_BYTES));
    assert_eq!(sub.compressed_pool_bytes_count(), b2 + WKDM_PAGE_BYTES);

    let (dec_dict, _) = sub.decompress_page_wkdm_raw(s2, true).unwrap();
    assert_eq!(dec_dict, dict_p);
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (2, WKDM_PAGE_BYTES));
}

#[test]
fn test_m158_07_on_process_exit_reclaims_owned_cslots_and_pool_bytes() {
    let sub = VmCompressorWkdmSubsystem::new();
    let (pid_exit, pid_keep) = (15840u32, 15841u32);
    let dict_a = synthesize_wkdm_dict_page(0xAAAA_1111);
    let dict_b = synthesize_wkdm_dict_page(0xBBBB_2222);
    let raw_c = build_high_entropy_page_4k();

    let (slot_a, _, bytes_a, _) = sub.compress_page_wkdm_raw(pid_exit, &dict_a).unwrap();
    let (slot_b, _, bytes_b, _) = sub.compress_page_wkdm_raw(pid_keep, &dict_b).unwrap();
    let (slot_c, _, bytes_c, _) = sub.compress_page_wkdm_raw(pid_exit, &raw_c).unwrap();
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (3, bytes_a + bytes_b + bytes_c));

    sub.on_process_exit(0);
    assert_eq!(sub.active_cslots_count(), 3);

    sub.on_process_exit(pid_exit);
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (1, bytes_b));
    assert_eq!(sub.decompress_page_wkdm_raw(slot_a, false), Err(Errno::Enoent));
    assert_eq!(sub.decompress_page_wkdm_raw(slot_c, false), Err(Errno::Enoent));

    let (kept_page, _) = sub.decompress_page_wkdm_raw(slot_b, true).unwrap();
    assert_eq!(kept_page, dict_b);
    assert_eq!((sub.active_cslots_count(), sub.compressed_pool_bytes_count()), (0, 0));
}

#[test]
fn test_m158_08_ioctl_dev_vmcomp_user_va_and_synthesized_modes() {
    let sub = VmCompressorWkdmSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(15850, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5A00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let page_va = va + 4096;

    for cmd in [VMCOMP_IOC_COMPRESS_PAGE, VMCOMP_IOC_DECOMPRESS_VERIFY] {
        assert_eq!(sub.ioctl_dev_vmcomp(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_vmcomp(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let bad_synth = WkdmCompressWire::new(0, 0, 99);
    proc.task.vm.lock().write_user_bytes(va, &bad_synth.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmcomp(VMCOMP_IOC_COMPRESS_PAGE, va, &proc), Err(Errno::Einval));

    // Synthesized zero-page compression via `ioctl`.
    let zero_req = WkdmCompressWire::new(0, 0, VMCOMP_SYNTH_ZERO);
    proc.task.vm.lock().write_user_bytes(va, &zero_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmcomp(VMCOMP_IOC_COMPRESS_PAGE, va, &proc), Ok(0));
    let zero_out = WkdmCompressWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, WKDM_COMPRESS_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (zero_out.out_slot_id, zero_out.out_compressed_bytes, zero_out.out_tag),
        (1, 0, u32::from(C_SLOT_TAG_ZERO_PAGE))
    );

    // Live 4 KiB user-space page compression & decompress-verify release via `ioctl`.
    let user_page = synthesize_wkdm_dict_page(0xCAFE_1588);
    let expected_csum = fnv1a_page_checksum32(&user_page);
    proc.task.vm.lock().write_user_bytes(page_va, &user_page).unwrap();

    let comp_req = WkdmCompressWire::new(page_va, 0, 0);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &comp_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmcomp(VMCOMP_IOC_COMPRESS_PAGE, va + 0x40, &proc), Ok(0));
    let comp_out = WkdmCompressWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x40, WKDM_COMPRESS_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((comp_out.out_slot_id, comp_out.out_tag), (2, u32::from(C_SLOT_TAG_WKDM_DICT)));
    assert!(comp_out.out_compressed_bytes > 0 && comp_out.out_compressed_bytes < 4096);
    assert_eq!(comp_out.out_checksum32, expected_csum);

    let dec_req = WkdmDecompressWire::new(comp_out.out_slot_id, 1);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &dec_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmcomp(VMCOMP_IOC_DECOMPRESS_VERIFY, va + 0x80, &proc), Ok(0));
    let dec_out = WkdmDecompressWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, WKDM_DECOMPRESS_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((dec_out.out_restored_bytes, dec_out.out_checksum32), (4096, expected_csum));
    assert_eq!(sub.active_cslots_count(), 1);
}

#[test]
fn test_m158_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = VmCompressorWkdmSubsystem::default();
    assert_eq!(
        sub.format_summary(),
        "active_cslots=0 pool_bytes=0 compressed=0 decompressed=0 zero_shortcircuits=0"
    );

    let zero_page = [0u8; WKDM_PAGE_BYTES];
    let dict_page = synthesize_wkdm_dict_page(0x1589_0001);
    let (z_slot, _, _, _) = sub.compress_page_wkdm_raw(15890, &zero_page).unwrap();
    let (_, _, dict_bytes, _) = sub.compress_page_wkdm_raw(15890, &dict_page).unwrap();
    sub.decompress_page_wkdm_raw(z_slot, true).unwrap();

    let expected = format!(
        "active_cslots=1 pool_bytes={dict_bytes} compressed=2 decompressed=1 zero_shortcircuits=1"
    );
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut snap_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}
