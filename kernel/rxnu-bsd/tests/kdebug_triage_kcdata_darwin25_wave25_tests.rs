#![forbid(unsafe_code)]

//! Wave 25 Track 6 (Phase 152) — Darwin 25 (`xnu-12377.121.6`) parity tests for
//! `bsd/sys/kdebug.h`, `bsd/sys/kdebug_private.h`, `bsd/sys/kdebug_triage.h`,
//! `bsd/sys/sysctl.h`, and `osfmk/kern/kcdata.h`.

use rxnu_bsd::kdebug_consts::*;
use rxnu_bsd::stackshot_consts::*;

#[test]
fn w25_t6_kdebug_classes_match_darwin25() {
    assert_eq!(DBG_MACH, 1);
    assert_eq!(DBG_NETWORK, 2);
    assert_eq!(DBG_FSYSTEM, 3);
    assert_eq!(DBG_BSD, 4);
    assert_eq!(DBG_IOKIT, 5);
    assert_eq!(DBG_DRIVERS, 6);
    assert_eq!(DBG_TRACE, 7);
    assert_eq!(DBG_DLIL, 8);
    assert_eq!(DBG_PTHREAD, 9);
    assert_eq!(DBG_CORESTORAGE, 10);
    assert_eq!(DBG_CG, 11);
    assert_eq!(DBG_MONOTONIC, 12);
    assert_eq!(DBG_MISC, 20);
    assert_eq!(DBG_SECURITY, 30);
    assert_eq!(DBG_DYLD, 31);
    assert_eq!(DBG_QT, 32);
    assert_eq!(DBG_APPS, 33);
    assert_eq!(DBG_LAUNCHD, 34);
    assert_eq!(DBG_SILICON, 35);
    assert_eq!(DBG_PERF, 37);
    assert_eq!(DBG_IMPORTANCE, 38);
    assert_eq!(DBG_BANK, 40);
    assert_eq!(DBG_XPC, 41);
    assert_eq!(DBG_ATM, 42);
    assert_eq!(DBG_ARIADNE, 43);
    assert_eq!(DBG_DAEMON, 44);
    assert_eq!(DBG_ENERGYTRACE, 45);
    assert_eq!(DBG_DISPATCH, 46);
    assert_eq!(DBG_IMG, 49);
    assert_eq!(DBG_UMALLOC, 51);
    assert_eq!(DBG_TURNSTILE, 53);
    assert_eq!(DBG_AUDIO, 54);
    assert_eq!(DBG_MIG, 255);
}

#[test]
fn w25_t6_kdebug_debugid_encode_decode_roundtrip() {
    assert_eq!(DBG_FUNC_NONE, 0);
    assert_eq!(DBG_FUNC_START, 1);
    assert_eq!(DBG_FUNC_END, 2);
    assert_eq!(DBG_FUNC_ALL, 3);
    assert_eq!(KDBG_FUNC_MASK, 0x3);
    assert_eq!(KDBG_CLASS_SHIFT, 24);
    assert_eq!(KDBG_SUBCLASS_SHIFT, 16);
    assert_eq!(KDBG_CODE_SHIFT, 2);
    assert_eq!(KDBG_EVENTID_MASK, 0xFFFF_FFFC);

    let eid = kdbg_code(DBG_BSD, DBG_BSD_KEVENT, 0x1234);
    assert_eq!(eid, kdbg_eventid(DBG_BSD, DBG_BSD_KEVENT, 0x1234));
    let debugid = eid | DBG_FUNC_START;
    assert_eq!(kdbg_extract_eventid(debugid), eid);
    assert_eq!(kdbg_extract_class(debugid), DBG_BSD);
    assert_eq!(kdbg_extract_subclass(debugid), DBG_BSD_KEVENT);
    assert_eq!(kdbg_extract_csc(debugid), ((DBG_BSD as u16) << 8) | (DBG_BSD_KEVENT as u16));
    assert_eq!(kdbg_extract_code(debugid), 0x1234);
}

#[test]
fn w25_t6_kdebug_sysctl_ops_and_flags() {
    assert_eq!(KERN_KDENABLE, 3);
    assert_eq!(KERN_KDSETBUF, 4);
    assert_eq!(KERN_KDGETBUF, 5);
    assert_eq!(KERN_KDSETUP, 6);
    assert_eq!(KERN_KDREMOVE, 7);
    assert_eq!(KERN_KDSETREG, 8);
    assert_eq!(KERN_KDGETREG, 9);
    assert_eq!(KERN_KDREADTR, 10);
    assert_eq!(KERN_KDPIDTR, 11);
    assert_eq!(KERN_KDTHRMAP, 12);
    assert_eq!(KERN_KDPIDEX, 14);
    assert_eq!(KERN_KDSETRTCDEC, 15);
    assert_eq!(KERN_KDGETENTROPY, 16);
    assert_eq!(KERN_KDWRITETR, 17);
    assert_eq!(KERN_KDWRITEMAP, 18);
    assert_eq!(KERN_KDTEST, 19);
    assert_eq!(KERN_KDREADCURTHRMAP, 21);
    assert_eq!(KERN_KDSET_TYPEFILTER, 22);
    assert_eq!(KERN_KDBUFWAIT, 23);
    assert_eq!(KERN_KDCPUMAP, 24);
    assert_eq!(KERN_KDCPUMAP_EXT, 25);
    assert_eq!(KERN_KDSET_EDM, 26);
    assert_eq!(KERN_KDGET_EDM, 27);
    assert_eq!(KERN_KDWRITETR_V3, 28);

    assert_eq!(KDBG_INIT, 0x0001);
    assert_eq!(KDBG_NOWRAP, 0x0002);
    assert_eq!(KDBG_FREERUN, 0x0004);
    assert_eq!(KDBG_WRAPPED, 0x0008);
    assert_eq!(KDBG_PIDCHECK, 0x0010);
    assert_eq!(KDBG_MAPINIT, 0x0020);
    assert_eq!(KDBG_PIDEXCLUDE, 0x0040);
    assert_eq!(KDBG_LOCKINIT, 0x0080);
    assert_eq!(KDBG_LP64_DARWIN25, 0x0100);
    assert_eq!(KDBG_CONTINUOUS_TIME, 0x0200);
    assert_eq!(KDBG_DISABLE_COPROCS, 0x0400);
    assert_eq!(KDBG_MATCH_DISABLE, 0x0800);
    assert_eq!(
        KDBG_USERFLAGS,
        KDBG_NOWRAP | KDBG_CONTINUOUS_TIME | KDBG_DISABLE_COPROCS | KDBG_MATCH_DISABLE
    );
    assert_eq!(KDBG_TYPEFILTER_CHECK, 0x0040_0000);
    assert_eq!(KDBG_DEBUGID_64, 0x0080_0000);
    assert_eq!(KDBG_BUFINIT, 0x8000_0000);
    assert_eq!(KDBG_LP64, 0x8000_0000);
}

#[test]
fn w25_t6_ktriage_subsystems_and_helpers() {
    assert_eq!(KDBG_TRIAGE_MAX_STRINGS, 5);
    assert_eq!(KDBG_TRIAGE_MAX_STRLEN, 128);
    assert_eq!(KDBG_TRIAGE_SUBSYS_VM, 1);
    assert_eq!(KDBG_TRIAGE_SUBSYS_CLUSTER, 2);
    assert_eq!(KDBG_TRIAGE_SUBSYS_SHARED_REGION, 3);
    assert_eq!(KDBG_TRIAGE_SUBSYS_DYLD_PAGER, 4);
    assert_eq!(KDBG_TRIAGE_SUBSYS_APPLE_PROTECT_PAGER, 5);
    assert_eq!(KDBG_TRIAGE_SUBSYS_CORPSE, 6);
    assert_eq!(KDBG_TRIAGE_SUBSYS_APFS, 7);
    assert_eq!(KDBG_TRIAGE_SUBSYS_DECMPFS, 8);
    assert_eq!(KDBG_TRIAGE_SUBSYS_VM_SANITIZE, 9);
    assert_eq!(KDBG_TRIAGE_SUBSYS_MAX, KDBG_TRIAGE_SUBSYS_VM_SANITIZE);

    let id = ktriage_encode_debugid(KDBG_TRIAGE_SUBSYS_DYLD_PAGER, 0x000D);
    assert_eq!(ktriage_extract_subsystem(id), KDBG_TRIAGE_SUBSYS_DYLD_PAGER);
    assert_eq!(ktriage_extract_code(id), 0x000D);
}

#[test]
fn w25_t6_kcdata_types_and_magic_markers() {
    assert_eq!(KCDATA_TYPE_INVALID, 0x0);
    assert_eq!(KCDATA_TYPE_STRING_DESC, 0x1);
    assert_eq!(KCDATA_TYPE_UINT32_DESC, 0x2);
    assert_eq!(KCDATA_TYPE_UINT64_DESC, 0x3);
    assert_eq!(KCDATA_TYPE_INT32_DESC, 0x4);
    assert_eq!(KCDATA_TYPE_INT64_DESC, 0x5);
    assert_eq!(KCDATA_TYPE_BINDATA_DESC, 0x6);
    assert_eq!(KCDATA_TYPE_ARRAY, 0x11);
    assert_eq!(KCDATA_TYPE_TYPEDEFINTION, 0x12);
    assert_eq!(KCDATA_TYPE_TYPEDEFINITION, 0x12);
    assert_eq!(KCDATA_TYPE_CONTAINER_BEGIN, 0x13);
    assert_eq!(KCDATA_TYPE_CONTAINER_END, 0x14);
    assert_eq!(KCDATA_TYPE_ARRAY_PAD0, 0x20);
    assert_eq!(KCDATA_TYPE_ARRAY_PADF, 0x2F);
    assert_eq!(KCDATA_TYPE_LIBRARY_LOADINFO, 0x30);
    assert_eq!(KCDATA_TYPE_LIBRARY_LOADINFO64, 0x31);
    assert_eq!(KCDATA_TYPE_TIMEBASE, 0x32);
    assert_eq!(KCDATA_TYPE_MACH_ABSOLUTE_TIME, 0x33);
    assert_eq!(KCDATA_TYPE_TIMEVAL, 0x34);
    assert_eq!(KCDATA_TYPE_USECS_SINCE_EPOCH, 0x35);
    assert_eq!(KCDATA_TYPE_PID_DARWIN25, 0x36);
    assert_eq!(KCDATA_TYPE_PROCNAME, 0x37);
    assert_eq!(KCDATA_TYPE_NESTED_KCDATA, 0x38);
    assert_eq!(KCDATA_TYPE_LIBRARY_AOTINFO, 0x39);
    assert_eq!(KCDATA_TYPE_BUFFER_END, 0xF191_58ED);

    assert_eq!(KCDATA_BUFFER_BEGIN_CRASHINFO, 0xDEAD_F157);
    assert_eq!(KCDATA_BUFFER_BEGIN_STACKSHOT, 0x59A2_5807);
    assert_eq!(KCDATA_BUFFER_BEGIN_COMPRESSED, 0x434F_4D50);
    assert_eq!(KCDATA_BUFFER_BEGIN_DELTA_STACKSHOT, 0xDE17_A59A);
    assert_eq!(KCDATA_BUFFER_BEGIN_BTINFO, 0x4641_4E47);
    assert_eq!(KCDATA_BUFFER_BEGIN_OS_REASON, 0x53A2_0900);
    assert_eq!(KCDATA_BUFFER_BEGIN_XNUPOST_CONFIG, 0x1E21_C09F);
}

#[test]
fn w25_t6_stackshot_kctype_tags() {
    assert_eq!(STACKSHOT_KCTYPE_IOSTATS, 0x901);
    assert_eq!(STACKSHOT_KCTYPE_GLOBAL_MEM_STATS, 0x902);
    assert_eq!(STACKSHOT_KCCONTAINER_TASK, 0x903);
    assert_eq!(STACKSHOT_KCCONTAINER_THREAD, 0x904);
    assert_eq!(STACKSHOT_KCTYPE_TASK_SNAPSHOT, 0x905);
    assert_eq!(STACKSHOT_KCTYPE_THREAD_SNAPSHOT, 0x906);
    assert_eq!(STACKSHOT_KCTYPE_SHAREDCACHE_LOADINFO, 0x908);
    assert_eq!(STACKSHOT_KCTYPE_THREAD_NAME, 0x909);
    assert_eq!(STACKSHOT_KCTYPE_BOOTARGS, 0x90E);
    assert_eq!(STACKSHOT_KCTYPE_OSVERSION, 0x90F);
    assert_eq!(STACKSHOT_KCTYPE_KERN_PAGE_SIZE, 0x910);
    assert_eq!(STACKSHOT_KCTYPE_JETSAM_LEVEL, 0x911);
    assert_eq!(STACKSHOT_KCTYPE_DELTA_SINCE_TIMESTAMP, 0x912);
    assert_eq!(STACKSHOT_KCTYPE_KERNELCACHE_LOADINFO, 0x91C);
    assert_eq!(STACKSHOT_KCTYPE_THREAD_WAITINFO, 0x91D);
    assert_eq!(STACKSHOT_KCTYPE_ASID, 0x925);
    assert_eq!(STACKSHOT_KCTYPE_THREAD_TURNSTILEINFO, 0x929);
    assert_eq!(STACKSHOT_KCCONTAINER_PORTLABEL, 0x934);
    assert_eq!(STACKSHOT_KCTYPE_PORTLABEL, 0x935);
    assert_eq!(STACKSHOT_KCTYPE_TASK_DELTA_SNAPSHOT, 0x940);
    assert_eq!(STACKSHOT_KCTYPE_THREAD_DELTA_SNAPSHOT, 0x941);
    assert_eq!(STACKSHOT_KCTYPE_CODESIGNING_INFO, 0x946);
    assert_eq!(STACKSHOT_KCTYPE_TASK_EXEC_META, 0x957);
    assert_eq!(STACKSHOT_KCTYPE_TASK_MEMORYSTATUS, 0x958);
    assert_eq!(STACKSHOT_KCTYPE_MTEINFO_CELL, 0x959);
    assert_eq!(STACKSHOT_KCTYPE_LOCK_STATE, 0x95C);
}

#[test]
fn w25_t6_parse_kcdata_item_header_bounds_checks() {
    // Too short for header
    assert_eq!(parse_kcdata_item_header(&[0u8; 15]), None);

    // Header claims 8 bytes, buffer has only 16 + 4 = 20 bytes
    let hdr = encode_kcdata_item_header(STACKSHOT_KCTYPE_THREAD_WAITINFO, 8, 0x42);
    let mut short = Vec::from(hdr);
    short.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(parse_kcdata_item_header(&short), None);

    // Valid exact buffer: 16 + 8 = 24 bytes
    let mut valid = Vec::from(hdr);
    valid.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        parse_kcdata_item_header(&valid),
        Some((STACKSHOT_KCTYPE_THREAD_WAITINFO, 8, 0x42))
    );

    // Overflow length must safely return None
    let overflow_hdr = encode_kcdata_item_header(KCDATA_TYPE_STRING_DESC, u32::MAX, 0);
    assert_eq!(parse_kcdata_item_header(&overflow_hdr), None);

    // Zero-length BUFFER_END item succeeds with exact 16-byte buffer
    let end_hdr = encode_kcdata_item_header(KCDATA_TYPE_BUFFER_END, 0, 0);
    assert_eq!(
        parse_kcdata_item_header(&end_hdr),
        Some((KCDATA_TYPE_BUFFER_END, 0, 0))
    );
}
