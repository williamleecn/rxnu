//! Wave 24 Track 6 (Phase 145) — Darwin 25 (`xnu-12377.121.6`) parity tests for
//! `mach_exc_consts`, `coalition_persona_consts`, `work_interval_consts`, and `guarded_fd_consts`.

use rxnu_bsd::coalition_persona_consts::*;
use rxnu_bsd::guarded_fd_consts::{
    self, decode_exc_guard_code, encode_exc_guard_code, encode_exc_guard_fd_code,
    encode_exc_guard_fd_subcode, encode_exc_guard_vm_code, encode_exc_guard_vn_code,
    is_valid_guard_fd_flags, is_valid_vng_attrs, GUARD_ALL, GUARD_ALL_VALID_MASK, GUARD_CLOSE,
    GUARD_DUP, GUARD_FILEPORT, GUARD_SOCKET_IPC, GUARD_WRITE, KGUARD_EXC_CLOSE,
    KGUARD_EXC_DEALLOC_GAP, KGUARD_EXC_DUP, KGUARD_EXC_EXCHDATA, KGUARD_EXC_FD_ALL_MASK,
    KGUARD_EXC_FILEPORT, KGUARD_EXC_LARGE_ALLOCATION_TELEMETRY, KGUARD_EXC_LINK,
    KGUARD_EXC_MISMATCH, KGUARD_EXC_MTE_SYNC_FAULT, KGUARD_EXC_NOCLOEXEC,
    KGUARD_EXC_RECLAIM_ACCOUNTING_FAILURE, KGUARD_EXC_RECLAIM_COPYIO_FAILURE,
    KGUARD_EXC_RECLAIM_DEALLOCATE_FAILURE, KGUARD_EXC_RECLAIM_INDEX_FAILURE,
    KGUARD_EXC_RENAME_FROM, KGUARD_EXC_RENAME_TO, KGUARD_EXC_SEC_ACCESS_FAULT,
    KGUARD_EXC_SEC_ASYNC_ACCESS_FAULT, KGUARD_EXC_SEC_COPY_DENIED,
    KGUARD_EXC_SEC_EXEC_ON_IOPL_PAGE, KGUARD_EXC_SEC_IOPL_ON_EXEC_PAGE,
    KGUARD_EXC_SEC_SHARING_DENIED, KGUARD_EXC_SEC_UPL_WRITE_ON_EXEC_REGION,
    KGUARD_EXC_SOCKET_IPC, KGUARD_EXC_TRUNC_OTHER, KGUARD_EXC_UNLINK, KGUARD_EXC_VN_ALL_MASK,
    KGUARD_EXC_WRITE, KGUARD_EXC_WRITE_OTHER, VNG_ALL, VNG_EXCHDATA, VNG_LINK, VNG_PERMISSIONS,
    VNG_POLICY_NAME, VNG_RENAME_FROM, VNG_RENAME_TO, VNG_SYSC_GET_ATTR, VNG_SYSC_PING,
    VNG_SYSC_SET_GUARD, VNG_TRUNC_OTHER, VNG_UNLINK, VNG_WRITE_OTHER,
};
use rxnu_bsd::mach_exc_consts::*;
use rxnu_bsd::work_interval_consts::*;

#[test]
fn ptrace_opcodes_match_xnu_12377() {
    assert_eq!(PT_TRACE_ME, 0);
    assert_eq!(PT_READ_I, 1);
    assert_eq!(PT_READ_D, 2);
    assert_eq!(PT_READ_U, 3);
    assert_eq!(PT_WRITE_I, 4);
    assert_eq!(PT_WRITE_D, 5);
    assert_eq!(PT_WRITE_U, 6);
    assert_eq!(PT_CONTINUE, 7);
    assert_eq!(PT_KILL, 8);
    assert_eq!(PT_STEP, 9);
    assert_eq!(PT_ATTACH, 10);
    assert_eq!(PT_DETACH, 11);
    assert_eq!(PT_SIGEXC, 12);
    assert_eq!(PT_THUPDATE, 13);
    assert_eq!(PT_ATTACHEXC, 14);
    assert_eq!(PT_FORCEQUOTA, 30);
    assert_eq!(PT_DENY_ATTACH, 31);
    assert_eq!(PT_FIRSTMACH, 32);

    assert!(is_valid_ptrace_request(PT_TRACE_ME));
    assert!(is_valid_ptrace_request(PT_ATTACHEXC));
    assert!(is_valid_ptrace_request(PT_FORCEQUOTA));
    assert!(is_valid_ptrace_request(PT_DENY_ATTACH));
    assert!(is_valid_ptrace_request(PT_FIRSTMACH));
    assert!(is_valid_ptrace_request(PT_FIRSTMACH + 5));
    assert!(!is_valid_ptrace_request(-1));
    assert!(!is_valid_ptrace_request(15));
    assert!(!is_valid_ptrace_request(29));
}

#[test]
fn exc_guard_types_and_mach_exc_decoders_roundtrip() {
    assert_eq!(GUARD_TYPE_NONE, 0x0);
    assert_eq!(GUARD_TYPE_MACH_PORT, 0x1);
    assert_eq!(GUARD_TYPE_FD, 0x2);
    assert_eq!(GUARD_TYPE_USER, 0x3);
    assert_eq!(GUARD_TYPE_VN, 0x4);
    assert_eq!(GUARD_TYPE_VIRT_MEMORY, 0x5);
    assert_eq!(GUARD_TYPE_REJECTED_SC, 0x6);
    assert_eq!(GUARD_TYPE_FROZEN_SWAPIN, 0x7);

    assert_eq!(guarded_fd_consts::GUARD_TYPE_NONE, GUARD_TYPE_NONE);
    assert_eq!(guarded_fd_consts::GUARD_TYPE_MACH_PORT, GUARD_TYPE_MACH_PORT);
    assert_eq!(guarded_fd_consts::GUARD_TYPE_FD, GUARD_TYPE_FD);
    assert_eq!(guarded_fd_consts::GUARD_TYPE_USER, GUARD_TYPE_USER);
    assert_eq!(guarded_fd_consts::GUARD_TYPE_VN, GUARD_TYPE_VN);
    assert_eq!(
        guarded_fd_consts::GUARD_TYPE_VIRT_MEMORY,
        GUARD_TYPE_VIRT_MEMORY
    );
    assert_eq!(
        guarded_fd_consts::GUARD_TYPE_REJECTED_SC,
        GUARD_TYPE_REJECTED_SC
    );
    assert_eq!(
        guarded_fd_consts::GUARD_TYPE_FROZEN_SWAPIN,
        GUARD_TYPE_FROZEN_SWAPIN
    );

    let code = exc_guard_encode_code(GUARD_TYPE_REJECTED_SC, 0x1FFF_FFFF, 0xDEAD_BEEF);
    assert_eq!(exc_guard_decode_guard_type(code), GUARD_TYPE_REJECTED_SC as u64);
    assert_eq!(exc_guard_decode_guard_flavor(code), 0x1FFF_FFFF);
    assert_eq!(exc_guard_decode_guard_target(code), 0xDEAD_BEEF);

    let code_max = exc_guard_encode_code(0xFF, 0xFFFF_FFFF, 42);
    assert_eq!(exc_guard_decode_guard_type(code_max), 0x7);
    assert_eq!(exc_guard_decode_guard_flavor(code_max), 0x1FFF_FFFF);
    assert_eq!(exc_guard_decode_guard_target(code_max), 42);
}

#[test]
fn persona_types_ops_and_sizes_match_xnu_12377() {
    assert_eq!(PERSONA_INVALID, 0);
    assert_eq!(PERSONA_GUEST, 1);
    assert_eq!(PERSONA_MANAGED, 2);
    assert_eq!(PERSONA_PRIV, 3);
    assert_eq!(PERSONA_SYSTEM, 4);
    assert_eq!(PERSONA_DEFAULT, 5);
    assert_eq!(PERSONA_SYSTEM_PROXY, 6);
    assert_eq!(PERSONA_SYS_EXT, 7);
    assert_eq!(PERSONA_ENTERPRISE, 8);
    assert_eq!(PERSONA_TYPE_MAX, PERSONA_ENTERPRISE);
    assert_eq!(PERSONA_ID_NONE, u32::MAX);
    assert_eq!(PERSONA_INFO_V1, 1);
    assert_eq!(PERSONA_INFO_V2, 2);
    assert_eq!(KPERSONA_INFO_V1_SIZE, 344);
    assert_eq!(KPERSONA_INFO_V2_SIZE, 348);

    assert_eq!(PERSONA_OP_ALLOC, 1);
    assert_eq!(PERSONA_OP_PALLOC, 2);
    assert_eq!(PERSONA_OP_DEALLOC, 3);
    assert_eq!(PERSONA_OP_GET, 4);
    assert_eq!(PERSONA_OP_INFO, 5);
    assert_eq!(PERSONA_OP_PIDINFO, 6);
    assert_eq!(PERSONA_OP_FIND, 7);
    assert_eq!(PERSONA_OP_GETPATH, 8);
    assert_eq!(PERSONA_OP_FIND_BY_TYPE, 9);
    assert_eq!(PERSONA_MGMT_ENTITLEMENT, "com.apple.private.persona-mgmt");

    assert!(!is_valid_persona_type(PERSONA_INVALID));
    assert!(is_valid_persona_type(PERSONA_GUEST));
    assert!(is_valid_persona_type(PERSONA_ENTERPRISE));
    assert!(!is_valid_persona_type(PERSONA_TYPE_MAX + 1));

    assert!(!is_valid_persona_op(0));
    assert!(is_valid_persona_op(PERSONA_OP_ALLOC));
    assert!(is_valid_persona_op(PERSONA_OP_FIND_BY_TYPE));
    assert!(!is_valid_persona_op(10));
}

#[test]
fn coalition_types_roles_sorts_and_flag_helpers_match_xnu_12377() {
    assert_eq!(COALITION_SPAWN_ENTITLEMENT, "com.apple.private.coalition-spawn");
    assert_eq!(COALITION_CREATE_FLAGS_MASK, 0xFF3);
    assert_eq!(COALITION_TYPE_RESOURCE, 0);
    assert_eq!(COALITION_TYPE_JETSAM, 1);
    assert_eq!(COALITION_TYPE_MAX, 1);
    assert_eq!(COALITION_NUM_TYPES, 2);

    assert_eq!(COALITION_ROLE_UNDEF, 0);
    assert_eq!(COALITION_ROLE_SYSTEM, 1);
    assert_eq!(COALITION_ROLE_BACKGROUND, 2);
    assert_eq!(COALITION_ROLE_ADAPTIVE, 3);
    assert_eq!(COALITION_ROLE_INTERACTIVE, 4);
    assert_eq!(COALITION_NUM_ROLES, 5);

    assert_eq!(COALITION_TASKROLE_NONE, -1);
    assert_eq!(COALITION_ROLEMASK_ALLROLES, 0xF);
    assert_eq!(
        COALITION_ROLEMASK_UNDEF
            | COALITION_ROLEMASK_LEADER
            | COALITION_ROLEMASK_XPC
            | COALITION_ROLEMASK_EXT,
        COALITION_ROLEMASK_ALLROLES
    );

    assert_eq!(COALITION_SORT_NOSORT, 0);
    assert_eq!(COALITION_SORT_DEFAULT, 1);
    assert_eq!(COALITION_SORT_MEM_ASC, 2);
    assert_eq!(COALITION_SORT_MEM_DEC, 3);
    assert_eq!(COALITION_SORT_USER_ASC, 4);
    assert_eq!(COALITION_SORT_USER_DEC, 5);
    assert_eq!(COALITION_NUM_SORT, 6);
    assert_eq!(COALITION_INFO_PID_LIST, 5);
    assert_eq!(COALITION_EFFICIENCY_VALID_FLAGS, COALITION_FLAGS_EFFICIENT);

    let mut flags = COALITION_CREATE_FLAGS_PRIVILEGED | COALITION_CREATE_FLAGS_EFFICIENT;
    flags = coalition_create_flags_set_type(flags, COALITION_TYPE_JETSAM);
    flags = coalition_create_flags_set_role(flags, COALITION_ROLE_INTERACTIVE);
    assert_eq!(coalition_create_flags_get_type(flags), COALITION_TYPE_JETSAM);
    assert_eq!(coalition_create_flags_get_role(flags), COALITION_ROLE_INTERACTIVE);
    assert_eq!(flags & !COALITION_CREATE_FLAGS_MASK, 0);
}

#[test]
fn work_interval_flags_types_and_validators_match_xnu_12377() {
    assert_eq!(WORK_INTERVAL_FLAG_KNOWN_MASK, 0x0000_01FF);
    assert_eq!(WORK_INTERVAL_TYPE_MASK, 0xF000_0000);
    assert_eq!(WORK_INTERVAL_TYPE_CA_RENDER_SERVER, WORK_INTERVAL_TYPE_COREANIMATION);
    assert_eq!(WORK_INTERVAL_TYPE_LAST, 0xF << 28);

    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_DEFAULT));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_COREAUDIO));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_COREANIMATION));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_CA_CLIENT));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_HID_DELIVERY));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_COREMEDIA));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_ARKIT));
    assert!(is_valid_work_interval_type(WORK_INTERVAL_TYPE_FRAME_COMPOSITOR));
    assert!(!is_valid_work_interval_type(0x8 << 28));
    assert!(!is_valid_work_interval_type(WORK_INTERVAL_TYPE_LAST));

    let flags = WORK_INTERVAL_TYPE_COREAUDIO | WORK_INTERVAL_FLAG_UNRESTRICTED;
    assert_eq!(work_interval_type_of(flags), WORK_INTERVAL_TYPE_COREAUDIO);
    assert!(work_interval_allows_unrestricted(flags));
    assert!(work_interval_allows_unrestricted(WORK_INTERVAL_TYPE_CA_CLIENT));
    assert!(work_interval_allows_unrestricted(WORK_INTERVAL_TYPE_DEFAULT));
    assert!(!work_interval_allows_unrestricted(WORK_INTERVAL_TYPE_ARKIT));

    assert!(is_valid_work_interval_operation(WORK_INTERVAL_OPERATION_CREATE));
    assert!(is_valid_work_interval_operation(WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID));
    assert!(!is_valid_work_interval_operation(0));
    assert!(!is_valid_work_interval_operation(0x0C));
}

#[test]
fn guarded_fd_and_vng_flags_match_xnu_12377() {
    assert_eq!(GUARD_ALL, GUARD_ALL_VALID_MASK);
    assert_eq!(GUARD_ALL, 0x1F);
    assert_eq!(
        GUARD_CLOSE | GUARD_DUP | GUARD_SOCKET_IPC | GUARD_FILEPORT | GUARD_WRITE,
        GUARD_ALL
    );
    assert!(is_valid_guard_fd_flags(GUARD_ALL));
    assert!(!is_valid_guard_fd_flags(GUARD_ALL | (1 << 5)));

    assert_eq!(KGUARD_EXC_FD_ALL_MASK, 0x7F);
    assert_eq!(
        KGUARD_EXC_CLOSE
            | KGUARD_EXC_DUP
            | KGUARD_EXC_NOCLOEXEC
            | KGUARD_EXC_SOCKET_IPC
            | KGUARD_EXC_FILEPORT
            | KGUARD_EXC_MISMATCH
            | KGUARD_EXC_WRITE,
        KGUARD_EXC_FD_ALL_MASK
    );

    assert_eq!(VNG_ALL, 0xFF);
    assert_eq!(
        VNG_RENAME_TO
            | VNG_RENAME_FROM
            | VNG_UNLINK
            | VNG_WRITE_OTHER
            | VNG_TRUNC_OTHER
            | VNG_LINK
            | VNG_EXCHDATA
            | VNG_PERMISSIONS,
        VNG_ALL
    );
    assert!(is_valid_vng_attrs(VNG_ALL));
    assert!(!is_valid_vng_attrs(VNG_ALL | (1 << 8)));

    assert_eq!(KGUARD_EXC_VN_ALL_MASK, 0x7F);
    assert_eq!(
        KGUARD_EXC_RENAME_TO
            | KGUARD_EXC_RENAME_FROM
            | KGUARD_EXC_UNLINK
            | KGUARD_EXC_WRITE_OTHER
            | KGUARD_EXC_TRUNC_OTHER
            | KGUARD_EXC_LINK
            | KGUARD_EXC_EXCHDATA,
        KGUARD_EXC_VN_ALL_MASK
    );
    assert_eq!(VNG_SYSC_PING, 0);
    assert_eq!(VNG_SYSC_SET_GUARD, 1);
    assert_eq!(VNG_SYSC_GET_ATTR, 2);
    assert_eq!(VNG_POLICY_NAME, "vnguard");
}

#[test]
fn vm_guard_flavors_and_exc_guard_encoders_roundtrip() {
    assert_eq!(KGUARD_EXC_DEALLOC_GAP, 1);
    assert_eq!(KGUARD_EXC_RECLAIM_COPYIO_FAILURE, 2);
    assert_eq!(KGUARD_EXC_RECLAIM_INDEX_FAILURE, 4);
    assert_eq!(KGUARD_EXC_RECLAIM_DEALLOCATE_FAILURE, 8);
    assert_eq!(KGUARD_EXC_RECLAIM_ACCOUNTING_FAILURE, 9);
    assert_eq!(KGUARD_EXC_SEC_IOPL_ON_EXEC_PAGE, 10);
    assert_eq!(KGUARD_EXC_SEC_EXEC_ON_IOPL_PAGE, 11);
    assert_eq!(KGUARD_EXC_SEC_UPL_WRITE_ON_EXEC_REGION, 12);
    assert_eq!(KGUARD_EXC_LARGE_ALLOCATION_TELEMETRY, 13);
    assert_eq!(KGUARD_EXC_SEC_ACCESS_FAULT, 98);
    assert_eq!(KGUARD_EXC_SEC_ASYNC_ACCESS_FAULT, 99);
    assert_eq!(KGUARD_EXC_SEC_COPY_DENIED, 100);
    assert_eq!(KGUARD_EXC_SEC_SHARING_DENIED, 101);
    assert_eq!(KGUARD_EXC_MTE_SYNC_FAULT, 200);

    let fd_code = encode_exc_guard_fd_code(17, KGUARD_EXC_CLOSE | KGUARD_EXC_WRITE);
    assert_eq!(
        decode_exc_guard_code(fd_code),
        (GUARD_TYPE_FD, KGUARD_EXC_CLOSE | KGUARD_EXC_WRITE, 17)
    );
    assert_eq!(encode_exc_guard_fd_subcode(0xCAFE_BABE), 0xCAFE_BABE);

    let vn_code = encode_exc_guard_vn_code(1234, KGUARD_EXC_UNLINK);
    assert_eq!(
        decode_exc_guard_code(vn_code),
        (GUARD_TYPE_VN, KGUARD_EXC_UNLINK, 1234)
    );

    let vm_code = encode_exc_guard_vm_code(KGUARD_EXC_DEALLOC_GAP);
    assert_eq!(
        decode_exc_guard_code(vm_code),
        (GUARD_TYPE_VIRT_MEMORY, KGUARD_EXC_DEALLOC_GAP, 0)
    );

    let raw = encode_exc_guard_code(GUARD_TYPE_USER, 0x1234, 99);
    assert_eq!(decode_exc_guard_code(raw), (GUARD_TYPE_USER, 0x1234, 99));
    assert_eq!(exc_guard_decode_guard_type(raw), GUARD_TYPE_USER as u64);
    assert_eq!(exc_guard_decode_guard_flavor(raw), 0x1234);
    assert_eq!(exc_guard_decode_guard_target(raw), 99);
}
