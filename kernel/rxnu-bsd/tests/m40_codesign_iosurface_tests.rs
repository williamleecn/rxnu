//! Stage M40 (`v7.0.0` GA) — Integration Tests for Mach-O `LC_CODE_SIGNATURE` (`0x1D`)
//! `CS_SuperBlob` (`0xFADE0CC0`) + `CS_CodeDirectory` SHA-256 Demand-Paged Page-Hash Verifier
//! (`EBADEXEC` on tampered code page!), XML/DER Entitlements Extraction, and `#169 csops`
//! (`CS_OPS_STATUS`, `CS_OPS_CDHASH`, `CS_OPS_IDENTITY`, `CS_OPS_ENTITLEMENTS_BLOB`, `CS_OPS_DER_ENTITLEMENTS_BLOB`).

use rio_kit::IoRegistry;
use rxnu_bsd::codesign::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_crypto::Sha256;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT) | (num as u64),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_2000,
        user_rflags: 0x202,
        user_rsp: 0x7fff_5fbf_f000,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

/// Builds a minimal valid 64-bit `MH_EXECUTE` Mach-O with an embedded `LC_CODE_SIGNATURE` SuperBlob!
fn build_signed_minimal_macho(identity: &str, xml_ent: &[u8], der_ent: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 8192];
    // Mach-O 64 header (`32` bytes): 3 load commands (`__TEXT`, `LC_MAIN`, `LC_CODE_SIGNATURE`)
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    img[8..12].copy_from_slice(&3u32.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    img[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
    img[20..24].copy_from_slice(&(72u32 + 24 + 16).to_le_bytes()); // sizeofcmds = 112

    // Command 0 (`off 32..104`): `LC_SEGMENT_64` (`0x19`, `72`B) mapping `0x100000000`, `8192`B
    img[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    img[36..40].copy_from_slice(&72u32.to_le_bytes());
    img[40..46].copy_from_slice(b"__TEXT");
    img[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    img[64..72].copy_from_slice(&8192u64.to_le_bytes());
    img[72..80].copy_from_slice(&0u64.to_le_bytes());
    img[80..88].copy_from_slice(&8192u64.to_le_bytes());
    img[88..92].copy_from_slice(&5u32.to_le_bytes()); // maxprot R|X
    img[92..96].copy_from_slice(&5u32.to_le_bytes()); // initprot R|X

    // Command 1 (`off 104..128`): `LC_MAIN` (`0x80000028`, `24`B), entryoff = `0x1000`
    img[104..108].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    img[108..112].copy_from_slice(&24u32.to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());

    // Put sample `ret` (`0xC3`) machine code at `0x1000`
    img[0x1000] = 0xC3;

    // Command 2 (`off 128..144`): `LC_CODE_SIGNATURE` (`0x1D`, `16`B) pointing to `dataoff = 8192`
    let sig_placeholder_off = 8192u32;
    img[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[132..136].copy_from_slice(&16u32.to_le_bytes());
    img[136..140].copy_from_slice(&sig_placeholder_off.to_le_bytes());
    // Compute provisional superblob length first so header bytes `140..144` (`datasize`) are finalized BEFORE hashing!
    let prov = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    img[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());

    let final_sb = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    assert_eq!(final_sb.len(), prov.len());
    img.extend_from_slice(&final_sb);
    img
}

#[test]
fn test_m40_lc_code_signature_sha256_page_hashes_tamper_rejection_and_csops_entitlements() {
    let xml_ent = br#"<?xml version="1.0"?><plist><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>"#;
    let der_ent = b"\x30\x0c\x0c\x0aallow-jit1";
    let signed_bin = build_signed_minimal_macho("org.rxnu.m40.signed", xml_ent, der_ent);

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/bin/m40_signed", 0o100755, signed_bin.clone())
        .unwrap();
    let src = vfs.open_file_page_source("/bin/m40_signed").unwrap();
    let cs = MachOCodeSignature::extract_from_source(&src, true).expect("parse SuperBlob");
    assert_eq!(cs.identity, "org.rxnu.m40.signed");
    assert_eq!(cs.page_sha256_hashes.len(), 2);
    assert_eq!(cs.verify_all_source_pages(&src).unwrap(), 2);

    // Compute expected 20-byte CDHash directly from slot 0 `CodeDirectory`
    let cd_off = 12 + 3 * 8;
    let cd_len =
        u32::from_be_bytes(cs.raw_superblob[cd_off + 4..cd_off + 8].try_into().unwrap()) as usize;
    let expected_cdh = &Sha256::digest(&cs.raw_superblob[cd_off..cd_off + cd_len])[..20];
    assert_eq!(&cs.cdhash, expected_cdh);

    // 1. Activate `/bin/m40_signed` via `execve_replace_image` and query via `#169 SYS_CSOPS`!
    let proc = BsdProcess::spawn_new(70, 0, Arc::clone(&vfs), false);
    let _launch = proc
        .execve_replace_image("/bin/m40_signed", &["/bin/m40_signed"], &[])
        .expect("execve valid signed Mach-O");

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let ubuf = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            4096,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_CSOPS, 0, CS_OPS_STATUS as u64, ubuf, 4),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let st_val = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(ubuf, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(st_val & (CS_VALID | CS_SIGNED | CS_RUNTIME), 0);

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_CSOPS, 70, CS_OPS_CDHASH as u64, ubuf + 32, 20),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(ubuf + 32, 20).unwrap(),
        expected_cdh
    );

    // XNU 2-step `ERANGE` 8-byte `CS_GenericBlob` length probe!
    let erange_code = Errno::Erange.code();
    assert!(
        matches!(
            router.dispatch(
                &proc,
                &bsd_frame(
                    SYS_CSOPS,
                    0,
                    CS_OPS_ENTITLEMENTS_BLOB as u64,
                    ubuf + 64,
                    8
                ),
                &mut stats
            ),
            SyscallAction::ReturnBsdError(c) if c == erange_code
        )
    );
    let hdr8 = proc.task.vm.lock().read_user_bytes(ubuf + 64, 8).unwrap();
    assert_eq!(
        u32::from_be_bytes(hdr8[0..4].try_into().unwrap()),
        CSMAGIC_EMBEDDED_ENTITLEMENTS
    );
    let ent_total = u32::from_be_bytes(hdr8[4..8].try_into().unwrap()) as usize;
    assert_eq!(ent_total, 8 + xml_ent.len());

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_CSOPS,
                0,
                CS_OPS_ENTITLEMENTS_BLOB as u64,
                ubuf + 128,
                ent_total as u64
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_xml = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf + 128 + 8, xml_ent.len())
        .unwrap();
    assert_eq!(got_xml, xml_ent);

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_CSOPS,
                0,
                CS_OPS_DER_ENTITLEMENTS_BLOB as u64,
                ubuf + 512,
                (8 + der_ent.len()) as u64
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_der = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf + 512 + 8, der_ent.len())
        .unwrap();
    assert_eq!(got_der, der_ent);

    // 2. Flip 1 bit in Page 0 of `/bin/m40_tampered` -> `execve_replace_image` MUST reject with `Errno::Ebadexec`!
    let mut tampered = signed_bin;
    tampered[200] ^= 0xFF;
    vfs.insert_file_with_mode("/bin/m40_tampered", 0o100755, tampered)
        .unwrap();
    let proc_bad = BsdProcess::spawn_new(71, 0, Arc::clone(&vfs), false);
    assert_eq!(
        proc_bad
            .execve_replace_image("/bin/m40_tampered", &["/bin/m40_tampered"], &[])
            .unwrap_err(),
        Errno::Ebadexec
    );
}
