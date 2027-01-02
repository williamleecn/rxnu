//! Wave 21 Track 2 (Phase 120): Integration tests verifying Darwin 25 (`xnu-12377.121.6`)
//! `osfmk/mach/mach_voucher_types.h` and publicly exported `port.h` constants in `rxnu-mach`.
//!
//! Note: `ipc_rights` is currently declared `mod ipc_rights;` (private) in `lib.rs`, which is
//! outside this track's exclusive file assignment. Once `lib.rs` re-exports the new `port.h` and
//! `exception_types.h` symbols, they can be imported directly here.

use rxnu_mach::voucher_consts::*;
use rxnu_mach::{
    MACH_PORT_RIGHT_DEAD_NAME, MACH_PORT_RIGHT_PORT_SET, MACH_PORT_RIGHT_RECEIVE,
    MACH_PORT_RIGHT_SEND, MACH_PORT_RIGHT_SEND_ONCE, MACH_PORT_TYPE_PORT_SET,
};

#[test]
fn test_voucher_attr_keys_and_well_known_helper() {
    assert_eq!(MACH_VOUCHER_ATTR_KEY_ALL, 0xFFFF_FFFF);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_NONE, 0);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_ATM, 1);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_IMPORTANCE, 2);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_BANK, 3);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_PTHPRIORITY, 4);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_USER_DATA, 7);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_BITS, MACH_VOUCHER_ATTR_KEY_USER_DATA);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_TEST, 8);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_NUM_WELL_KNOWN, MACH_VOUCHER_ATTR_KEY_TEST);

    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_ATM));
    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_IMPORTANCE));
    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_BANK));
    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_PTHPRIORITY));
    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_USER_DATA));
    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_BITS));
    assert!(is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_TEST));

    assert!(!is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_NONE));
    assert!(!is_well_known_voucher_attr_key(5));
    assert!(!is_well_known_voucher_attr_key(6));
    assert!(!is_well_known_voucher_attr_key(9));
    assert!(!is_well_known_voucher_attr_key(MACH_VOUCHER_ATTR_KEY_ALL));
}

#[test]
fn test_voucher_recipe_commands_darwin25() {
    assert_eq!(MACH_VOUCHER_ATTR_NOOP, 0);
    assert_eq!(MACH_VOUCHER_ATTR_COPY, 1);
    assert_eq!(MACH_VOUCHER_ATTR_REMOVE, 2);
    assert_eq!(MACH_VOUCHER_ATTR_SET_VALUE_HANDLE, 3);
    assert_eq!(MACH_VOUCHER_ATTR_AUTO_REDEEM, 4);
    assert_eq!(MACH_VOUCHER_ATTR_SEND_PREPROCESS, 5);
    assert_eq!(MACH_VOUCHER_ATTR_REDEEM, 10);
    assert_eq!(MACH_VOUCHER_ATTR_IMPORTANCE_SELF, 200);
    assert_eq!(MACH_VOUCHER_ATTR_USER_DATA_STORE, 211);
    assert_eq!(MACH_VOUCHER_ATTR_BITS_STORE, MACH_VOUCHER_ATTR_USER_DATA_STORE);
    assert_eq!(MACH_VOUCHER_ATTR_TEST_STORE, MACH_VOUCHER_ATTR_USER_DATA_STORE);
}

#[test]
fn test_voucher_importance_atm_bank_pthpriority_commands() {
    assert_eq!(MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL, 201);
    assert_eq!(MACH_VOUCHER_ATTR_IMPORTANCE_DROP_EXTERNAL, 202);
    assert_eq!(MACH_VOUCHER_IMPORTANCE_ATTR_ADD_EXTERNAL, 1);
    assert_eq!(MACH_VOUCHER_IMPORTANCE_ATTR_DROP_EXTERNAL, 2);

    assert_eq!(MACH_VOUCHER_ATTR_ATM_NULL, 300);
    assert_eq!(MACH_VOUCHER_ATTR_ATM_CREATE, 310);
    assert_eq!(MACH_VOUCHER_ATTR_ATM_REGISTER, 311);

    assert_eq!(MACH_VOUCHER_ATTR_BANK_NULL, 400);
    assert_eq!(MACH_VOUCHER_ATTR_BANK_CREATE, 410);

    assert_eq!(MACH_VOUCHER_ATTR_PTHPRIORITY_NULL, 500);
    assert_eq!(MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE, 510);
}

#[test]
fn test_voucher_trap_limits_and_flags() {
    assert_eq!(MACH_VOUCHER_NULL, 0);
    assert_eq!(MACH_VOUCHER_NAME_NULL, 0);
    assert_eq!(MACH_VOUCHER_ATTR_MANAGER_NULL, 0);
    assert_eq!(MACH_VOUCHER_ATTR_CONTROL_NULL, 0);

    assert_eq!(MACH_VOUCHER_RECIPE_HDR_BYTES, 16);
    assert_eq!(MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE, 5120);
    assert_eq!(MACH_VOUCHER_TRAP_STACK_LIMIT, 256);
    assert_eq!(MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX, 4096);

    assert_eq!(MACH_VOUCHER_ATTR_VALUE_MAX_NESTED, 4);
    assert_eq!(MACH_VOUCHER_ATTR_VALUE_FLAGS_NONE, 0);
    assert_eq!(MACH_VOUCHER_ATTR_VALUE_FLAGS_PERSIST, 1);
    assert_eq!(MACH_VOUCHER_ATTR_CONTROL_FLAGS_NONE, 0);
    assert_eq!(MACH_ACTIVITY_ID_COUNT_MAX, 16);
}

#[test]
fn test_voucher_selectors_and_mig_ids() {
    assert_eq!(MACH_VOUCHER_SELECTOR_CURRENT, 0);
    assert_eq!(MACH_VOUCHER_SELECTOR_EFFECTIVE, 1);

    assert_eq!(MACH_TRAP_HOST_CREATE_MACH_VOUCHER_NUM, 70);
    assert_eq!(MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE_NUM, 72);

    assert_eq!(MIG_HOST_CREATE_MACH_VOUCHER, 222);
    assert_eq!(MIG_THREAD_GET_MACH_VOUCHER, 3625);
    assert_eq!(MIG_THREAD_SET_MACH_VOUCHER, 3626);
    assert_eq!(MIG_THREAD_SWAP_MACH_VOUCHER, 3627);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT, 5400);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, 5401);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES, 5402);
    assert_eq!(MIG_MACH_VOUCHER_ATTR_COMMAND, 5403);
}

#[test]
fn test_exported_mach_port_rights_and_pset_type() {
    assert_eq!(MACH_PORT_RIGHT_SEND, 0);
    assert_eq!(MACH_PORT_RIGHT_RECEIVE, 1);
    assert_eq!(MACH_PORT_RIGHT_SEND_ONCE, 2);
    assert_eq!(MACH_PORT_RIGHT_PORT_SET, 3);
    assert_eq!(MACH_PORT_RIGHT_DEAD_NAME, 4);
    assert_eq!(MACH_PORT_TYPE_PORT_SET, 1u32 << (MACH_PORT_RIGHT_PORT_SET + 16));
}

#[test]
fn test_darwin25_port_options_guard_and_flavors() {
    use rxnu_mach::ipc_rights::*;
    use rxnu_mach::{MACH_PORT_DEAD, MACH_PORT_NULL};

    assert_eq!(MACH_PORT_NULL, 0);
    assert_eq!(MACH_PORT_DEAD, 0xFFFF_FFFF);
    assert_eq!(MACH_PORT_RIGHT_LABELH, 5);
    assert_eq!(MACH_PORT_RIGHT_NUMBER, 6);
    assert_eq!(MACH_PORT_TYPE_ALL_RIGHTS, 0x001F_0000);
    assert_eq!(MACH_PORT_TYPE_DNREQUEST, 0x8000_0000);
    assert_eq!(MACH_PORT_TYPE_SPREQUEST, 0x4000_0000);
    assert_eq!(MACH_PORT_TYPE_SPREQUEST_DELAYED, 0x2000_0000);

    assert_eq!(MACH_PORT_QLIMIT_ZERO, 0);
    assert_eq!(MACH_PORT_QLIMIT_BASIC, 5);
    assert_eq!(MACH_PORT_QLIMIT_SMALL, 16);
    assert_eq!(MACH_PORT_QLIMIT_LARGE, 1024);
    assert_eq!(MACH_PORT_QLIMIT_KERNEL, 65534);

    assert_eq!(MACH_PORT_LIMITS_INFO, 1);
    assert_eq!(MACH_PORT_RECEIVE_STATUS, 2);
    assert_eq!(MACH_PORT_DNREQUESTS_SIZE, 3);
    assert_eq!(MACH_PORT_TEMPOWNER, 4);
    assert_eq!(MACH_PORT_IMPORTANCE_RECEIVER, 5);
    assert_eq!(MACH_PORT_DENAP_RECEIVER, 6);
    assert_eq!(MACH_PORT_INFO_EXT, 7);
    assert_eq!(MACH_PORT_GUARD_INFO, 8);
    assert_eq!(MACH_PORT_SERVICE_THROTTLED, 9);

    assert_eq!(MPO_CONTEXT_AS_GUARD, 0x01);
    assert_eq!(MPO_IMMOVABLE_RECEIVE, 0x80);
    assert_eq!(MPO_ENFORCE_REPLY_PORT_SEMANTICS, 0x2000);
    assert_eq!(MPO_STRICT_SERVICE_PORT, MPO_SERVICE_PORT | MPO_ENFORCE_REPLY_PORT_SEMANTICS);
    assert_eq!(MPO_PORT_TYPE_MASK, 0x1_DC00);
    assert_eq!(MPO_ANONYMOUS_SERVICE, MACH_PORT_DEAD - 1);

    assert_eq!(GUARD_TYPE_MACH_PORT, 0x1);
    assert_eq!(MPG_STRICT, 0x01);
    assert_eq!(MPG_IMMOVABLE_RECEIVE, 0x02);
}

#[test]
fn test_darwin25_exception_types_masks_and_behaviors() {
    use rxnu_mach::ipc_rights::*;

    assert_eq!(FIRST_EXCEPTION, 1);
    assert_eq!(EXC_TYPES_COUNT, 14);
    assert_eq!(EXC_BAD_ACCESS, 1);
    assert_eq!(EXC_BAD_INSTRUCTION, 2);
    assert_eq!(EXC_ARITHMETIC, 3);
    assert_eq!(EXC_EMULATION, 4);
    assert_eq!(EXC_SOFTWARE, 5);
    assert_eq!(EXC_BREAKPOINT, 6);
    assert_eq!(EXC_SYSCALL, 7);
    assert_eq!(EXC_MACH_SYSCALL, 8);
    assert_eq!(EXC_RPC_ALERT, 9);
    assert_eq!(EXC_CRASH, 10);
    assert_eq!(EXC_RESOURCE, 11);
    assert_eq!(EXC_GUARD, 12);
    assert_eq!(EXC_CORPSE_NOTIFY, 13);

    for exc in FIRST_EXCEPTION..EXC_TYPES_COUNT {
        assert_eq!(mach_exc_type_to_mask(exc), 1u32 << exc);
    }
    assert_eq!(mach_exc_type_to_mask(0), 0);
    assert_eq!(mach_exc_type_to_mask(EXC_TYPES_COUNT), 0);
    assert_eq!(EXC_MASK_VALID, EXC_MASK_ALL | EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY);
    assert_eq!(EXC_MASK_ALL & EXC_MASK_CRASH, 0);
    assert_eq!(EXC_MASK_ALL & EXC_MASK_CORPSE_NOTIFY, 0);

    assert_eq!(EXCEPTION_DEFAULT, 1);
    assert_eq!(EXCEPTION_STATE, 2);
    assert_eq!(EXCEPTION_STATE_IDENTITY, 3);
    assert_eq!(EXCEPTION_IDENTITY_PROTECTED, 4);
    assert_eq!(EXCEPTION_STATE_IDENTITY_PROTECTED, 5);
    assert_eq!(
        MACH_EXCEPTION_MASK,
        MACH_EXCEPTION_CODES | MACH_EXCEPTION_ERRORS | MACH_EXCEPTION_BACKTRACE_PREFERRED
    );
    assert_eq!(EXC_SOFT_SIGNAL, 0x10003);
    assert_eq!(EXC_MACF_MIN, 0x20000);
    assert_eq!(EXC_MACF_MAX, 0x2FFFF);
}
