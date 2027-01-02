#![forbid(unsafe_code)]

use rxnu_rkext_loader::kern_machhdr_ptrauth_migerr_darwin25::*;

fn build_synthetic_kernel_macho() -> Vec<u8> {
    // Header(32) + 4 segments(4*72=288) + 2 sections(2*80=160) = 480 bytes
    let mut buf = vec![0u8; 480];
    let sizeofcmds = (4 * 72 + 2 * 80) as u32;
    buf[0..4].copy_from_slice(&MH_MAGIC_KERNEL.to_le_bytes());
    buf[16..20].copy_from_slice(&4u32.to_le_bytes());
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    buf[24..28].copy_from_slice(&MH_DYLIB_IN_CACHE.to_le_bytes());

    let write_seg = |b: &mut [u8], off: usize, name: &str, vm: u64, vmsz: u64, fo: u64, fsz: u64, nsects: u32| {
        let cmdsize = 72u32 + nsects * 80;
        b[off..off + 4].copy_from_slice(&LC_SEGMENT_KERNEL.to_le_bytes());
        b[off + 4..off + 8].copy_from_slice(&cmdsize.to_le_bytes());
        let nb = name.as_bytes();
        b[off + 8..off + 8 + nb.len()].copy_from_slice(nb);
        b[off + 24..off + 32].copy_from_slice(&vm.to_le_bytes());
        b[off + 32..off + 40].copy_from_slice(&vmsz.to_le_bytes());
        b[off + 40..off + 48].copy_from_slice(&fo.to_le_bytes());
        b[off + 48..off + 56].copy_from_slice(&fsz.to_le_bytes());
        b[off + 64..off + 68].copy_from_slice(&nsects.to_le_bytes());
    };
    let write_sect = |b: &mut [u8], off: usize, sname: &str, segn: &str, addr: u64, size: u64, foff: u32| {
        let sn = sname.as_bytes();
        let sg = segn.as_bytes();
        b[off..off + sn.len()].copy_from_slice(sn);
        b[off + 16..off + 16 + sg.len()].copy_from_slice(sg);
        b[off + 32..off + 40].copy_from_slice(&addr.to_le_bytes());
        b[off + 40..off + 48].copy_from_slice(&size.to_le_bytes());
        b[off + 48..off + 52].copy_from_slice(&foff.to_le_bytes());
    };

    let base = 0xffff_ff00_0000_0000u64;
    let mut off = 32;
    write_seg(&mut buf, off, KERNEL_SEG_TEXT, base, 0x4000, 0, 480, 1);
    write_sect(&mut buf, off + 72, "__text", KERNEL_SEG_TEXT, base + 0x100, 0x80, 0x100);
    off += 72 + 80;
    write_seg(&mut buf, off, KERNEL_SEG_DATA_CONST, base + 0x4000, 0x2000, 0, 480, 1);
    write_sect(&mut buf, off + 72, SECT_MODINITFUNC, KERNEL_SEG_DATA_CONST, base + 0x4000, 0x10, 0x100);
    off += 72 + 80;
    write_seg(&mut buf, off, KERNEL_SEG_KLD, base + 0x6000, 0x1000, 0, 0, 0);
    off += 72;
    write_seg(&mut buf, off, KERNEL_SEG_HIB, base + 0x7000, 0x1000, 0, 0, 0);
    buf
}

#[test]
fn kernel_mach_header_lookup_and_bounds() {
    let raw = build_synthetic_kernel_macho();
    let view = KernelMachOView::parse(&raw).expect("valid kernel Mach-O");
    assert!(view.header().is_in_fileset());
    assert_eq!(view.firstsegfromheader().unwrap().seg_name_str(), KERNEL_SEG_TEXT);
    assert!(view.getsegbynamefromheader(KERNEL_SEG_DATA_CONST).is_some());
    assert!(view.getsegbynamefromheader(KERNEL_SEG_KLD).is_some());
    assert!(view.getsegbynamefromheader(KERNEL_SEG_HIB).is_some());
    assert_eq!(view.getsectoffsetfromheader(KERNEL_SEG_TEXT, "__text"), Some(0x100));
    assert!(view.getsectbynamefromheader(KERNEL_SEG_DATA_CONST, SECT_MODINITFUNC).is_some());
    assert_eq!(view.getlastaddr(), 0xffff_ff00_0000_8000);
    assert!(view.kernel_text_contains(0xffff_ff00_0000_0150));
    assert!(!view.kernel_text_contains(0xffff_ff00_0000_5000));
}

#[test]
fn kernel_mach_header_rejects_out_of_segment_section() {
    let mut raw = build_synthetic_kernel_macho();
    // Corrupt __text section addr outside __TEXT vmaddr range.
    let bad_addr = 0xffff_ff00_0009_0000u64;
    raw[32 + 72 + 32..32 + 72 + 40].copy_from_slice(&bad_addr.to_le_bytes());
    assert_eq!(KernelMachOView::parse(&raw).err(), Some(KernelMachOError::SectionOutOfSegment));
}

#[test]
fn ptrauth_utils_strip_sign_auth_and_sentinel() {
    let kaddr = 0xffff_ff00_0123_4568u64;
    let tagged = (kaddr & ARM64_VA_LOW_MASK) | 0x00ab_0000_0000_0000;
    assert_eq!(strip_pac_canonical(tagged, true), kaddr);
    assert!(!is_pac_auth_failure_sentinel(kaddr, true));
    let poisoned = kaddr ^ 0x2000_0000_0000_0000;
    assert!(is_pac_auth_failure_sentinel(poisoned, true));

    let disc = ptrauth_string_discriminator("vnode_ops.lookup");
    let blended = ptrauth_blend_diversifier(kaddr, disc);
    assert_eq!((blended >> 48) as u16, disc);

    let blob = b"darwin25-pac-generic-payload";
    let flags = PTRAUTH_ADDR_DIVERSIFY | PTRAUTH_NON_NULL;
    let sig = ptrauth_utils_sign_blob_generic(blob, kaddr, blended, flags).unwrap();
    assert_eq!(sig & 0xFFFF_FFFF, 0);
    assert!(ptrauth_utils_auth_blob_generic(blob, kaddr, blended, flags, sig).is_ok());
    assert_eq!(
        ptrauth_utils_auth_blob_generic(blob, kaddr + 8, blended, flags, sig),
        Err(PtrauthError::SignatureMismatch)
    );
    assert_eq!(
        ptrauth_utils_sign_blob_generic(blob, 0, blended, PTRAUTH_NON_NULL),
        Err(PtrauthError::NullPointer)
    );
}

#[test]
fn rb_tree_arena_insert_find_and_audit() {
    let mut tree: RbTreeArena<u32> = RbTreeArena::new();
    let keys = [42u32, 17, 68, 9, 25, 53, 81, 3, 12, 30, 60, 99, 1, 5, 75];
    for (i, &k) in keys.iter().enumerate() {
        assert_eq!(tree.insert(k, (i as u64) + 100), None);
        let _bh = tree.audit_invariants().expect("RB invariants hold after insert");
    }
    assert_eq!(tree.insert(42, 999), Some(100));
    assert_eq!(tree.find(53), Some(105));
    assert_eq!(tree.find(777), None);

    // Corrupt root color -> must fail RootNotBlack audit.
    let root = tree.root();
    tree.set_node_color(root, RB_RED).unwrap();
    assert_eq!(tree.audit_invariants(), Err(RbAuditError::RootNotBlack));
}

#[test]
fn mig_error_codes_wire_codec_and_voucher() {
    for raw in -309i32..=-300 {
        let code = MigErrorCode::from_raw(raw).expect("valid MIG error");
        assert_eq!(code.as_raw(), raw);
    }
    assert_eq!(MigErrorCode::from_raw(-299), None);
    assert_eq!(MigErrorCode::from_raw(-310), None);

    let (disp, vport) = MigReplyError::carry_voucher_from_request(0x0013_0000, 0x0503);
    assert_eq!(disp, 0x0013_0000);
    assert_eq!(vport, 0x0503);

    let err_rep = MigReplyError {
        msgh_bits: disp | 0x12,
        msgh_size: MIG_REPLY_ERROR_WIRE_SIZE as u32,
        msgh_remote_port: 0x0207,
        msgh_local_port: 0,
        msgh_voucher_port: vport,
        msgh_id: 1001,
        ndr: [0, 0, 0, 0, NDR_INT_LITTLE_ENDIAN, 0, 0, 0],
        ret_code: MIG_BAD_ARGUMENTS,
    };
    let wire = err_rep.encode_le();
    assert_eq!(wire.len(), 36);
    let dec = MigReplyError::decode_le(&wire).expect("decode mig_reply_error_t");
    assert_eq!(dec, err_rep);

    // Big-endian NDR RetCode conversion path.
    let mut be_wire = wire;
    be_wire[28] = NDR_INT_BIG_ENDIAN;
    be_wire[32..36].copy_from_slice(&MIG_TRAILER_ERROR.to_be_bytes());
    let be_dec = MigReplyError::decode_le(&be_wire).unwrap();
    assert_eq!(be_dec.ret_code, MIG_TRAILER_ERROR);
}
