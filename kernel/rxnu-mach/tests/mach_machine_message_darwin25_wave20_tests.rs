//! Integration tests verifying Darwin 25 (`xnu-12377.121.6`) parity for
//! `osfmk/mach/kern_return.h`, `osfmk/mach/machine.h`, and `osfmk/mach/message.h`.

use rxnu_mach::types::*;
use rxnu_mach::wire::*;

#[test]
fn kern_return_0_to_57_and_max_match_darwin25() {
    assert_eq!(KERN_SUCCESS, 0);
    assert_eq!(KERN_INVALID_ADDRESS, 1);
    assert_eq!(KERN_PROTECTION_FAILURE, 2);
    assert_eq!(KERN_NO_SPACE, 3);
    assert_eq!(KERN_INVALID_ARGUMENT, 4);
    assert_eq!(KERN_FAILURE, 5);
    assert_eq!(KERN_RESOURCE_SHORTAGE, 6);
    assert_eq!(KERN_NOT_RECEIVER, 7);
    assert_eq!(KERN_NO_ACCESS, 8);
    assert_eq!(KERN_MEMORY_FAILURE, 9);
    assert_eq!(KERN_MEMORY_ERROR, 10);
    assert_eq!(KERN_ALREADY_IN_SET, 11);
    assert_eq!(KERN_NOT_IN_SET, 12);
    assert_eq!(KERN_NAME_EXISTS, 13);
    assert_eq!(KERN_ABORTED, 14);
    assert_eq!(KERN_INVALID_NAME, 15);
    assert_eq!(KERN_INVALID_TASK, 16);
    assert_eq!(KERN_INVALID_RIGHT, 17);
    assert_eq!(KERN_INVALID_VALUE, 18);
    assert_eq!(KERN_UREFS_OVERFLOW, 19);
    assert_eq!(KERN_INVALID_CAPABILITY, 20);
    assert_eq!(KERN_RIGHT_EXISTS, 21);
    assert_eq!(KERN_INVALID_HOST, 22);
    assert_eq!(KERN_MEMORY_PRESENT, 23);
    assert_eq!(KERN_MEMORY_DATA_MOVED, 24);
    assert_eq!(KERN_MEMORY_RESTART_COPY, 25);
    assert_eq!(KERN_INVALID_PROCESSOR_SET, 26);
    assert_eq!(KERN_POLICY_LIMIT, 27);
    assert_eq!(KERN_INVALID_POLICY, 28);
    assert_eq!(KERN_INVALID_OBJECT, 29);
    assert_eq!(KERN_ALREADY_WAITING, 30);
    assert_eq!(KERN_DEFAULT_SET, 31);
    assert_eq!(KERN_EXCEPTION_PROTECTED, 32);
    assert_eq!(KERN_INVALID_LEDGER, 33);
    assert_eq!(KERN_INVALID_MEMORY_CONTROL, 34);
    assert_eq!(KERN_INVALID_SECURITY, 35);
    assert_eq!(KERN_NOT_DEPRESSED, 36);
    assert_eq!(KERN_TERMINATED, 37);
    assert_eq!(KERN_LOCK_SET_DESTROYED, 38);
    assert_eq!(KERN_LOCK_UNSTABLE, 39);
    assert_eq!(KERN_LOCK_OWNED, 40);
    assert_eq!(KERN_LOCK_OWNED_SELF, 41);
    assert_eq!(KERN_SEMAPHORE_DESTROYED, 42);
    assert_eq!(KERN_RPC_SERVER_TERMINATED, 43);
    assert_eq!(KERN_RPC_TERMINATE_ORPHAN, 44);
    assert_eq!(KERN_RPC_CONTINUE_ORPHAN, 45);
    assert_eq!(KERN_NOT_SUPPORTED, 46);
    assert_eq!(KERN_NODE_DOWN, 47);
    assert_eq!(KERN_NOT_WAITING, 48);
    assert_eq!(KERN_OPERATION_TIMED_OUT, 49);
    assert_eq!(KERN_CODESIGN_ERROR, 50);
    assert_eq!(KERN_POLICY_STATIC, 51);
    assert_eq!(KERN_INSUFFICIENT_BUFFER_SIZE, 52);
    assert_eq!(KERN_DENIED, 53);
    assert_eq!(KERN_MISSING_KC, 54);
    assert_eq!(KERN_INVALID_KC, 55);
    assert_eq!(KERN_NOT_FOUND, 56);
    assert_eq!(KERN_INVALID_GUARD_OBJECT_SLOT, 57);
    assert_eq!(KERN_RETURN_MAX, 0x100);

    for code in 0..=57 {
        assert_ne!(kern_return_name(code), "KERN_UNKNOWN", "missing name for {code}");
    }
    assert_eq!(kern_return_name(52), "KERN_INSUFFICIENT_BUFFER_SIZE");
    assert_eq!(kern_return_name(57), "KERN_INVALID_GUARD_OBJECT_SLOT");
    assert_eq!(kern_return_name(58), "KERN_UNKNOWN");
    assert_eq!(KernReturn::Success.code(), KERN_SUCCESS);
    assert_eq!(KernReturn::OperationTimedOut.code(), KERN_OPERATION_TIMED_OUT);
}

#[test]
fn cpu_type_subtype_and_threadtype_constants_match_darwin25() {
    assert_eq!(CPU_ARCH_MASK, 0xFF00_0000_u32 as i32);
    assert_eq!(CPU_ARCH_ABI64, 0x0100_0000);
    assert_eq!(CPU_ARCH_ABI64_32, 0x0200_0000);

    assert_eq!(CPU_TYPE_ANY, -1);
    assert_eq!(CPU_TYPE_X86, 7);
    assert_eq!(CPU_TYPE_I386, CPU_TYPE_X86);
    assert_eq!(CPU_TYPE_X86_64, 0x0100_0007);
    assert_eq!(CPU_TYPE_ARM, 12);
    assert_eq!(CPU_TYPE_ARM64, 0x0100_000C);
    assert_eq!(CPU_TYPE_ARM64_32, 0x0200_000C);

    assert_eq!(CPU_SUBTYPE_MASK, 0xFF00_0000_u32 as i32);
    assert_eq!(CPU_SUBTYPE_LIB64, 0x8000_0000_u32 as i32);
    assert_eq!(CPU_SUBTYPE_PTRAUTH_ABI, CPU_SUBTYPE_LIB64);
    assert_eq!(CPU_SUBTYPE_X86_ALL, 3);
    assert_eq!(CPU_SUBTYPE_X86_64_ALL, 3);
    assert_eq!(CPU_SUBTYPE_X86_64_H, 8);
    assert_eq!(CPU_SUBTYPE_ARM64_ALL, 0);
    assert_eq!(CPU_SUBTYPE_ARM64_V8, 1);
    assert_eq!(CPU_SUBTYPE_ARM64E, 2);

    assert_eq!(CPU_THREADTYPE_NONE, 0);
    assert_eq!(CPU_THREADTYPE_INTEL_HTT, 1);

    assert!(is_valid_darwin25_cpu_type(CPU_TYPE_ANY));
    assert!(is_valid_darwin25_cpu_type(CPU_TYPE_X86_64));
    assert!(is_valid_darwin25_cpu_type(CPU_TYPE_ARM64));
    assert!(is_valid_darwin25_cpu_type(CPU_TYPE_ARM64_32));
    assert!(!is_valid_darwin25_cpu_type(99));
    assert!(!is_valid_darwin25_cpu_type(2));
}

#[test]
fn mach_send_rcv_and_guard_flags_match_darwin25() {
    assert_eq!(MACH_SEND_MSG, 0x0000_0001);
    assert_eq!(MACH_RCV_MSG, 0x0000_0002);
    assert_eq!(MACH_RCV_LARGE, 0x0000_0004);
    assert_eq!(MACH_RCV_LARGE_IDENTITY, 0x0000_0008);
    assert_eq!(MACH_SEND_TIMEOUT, 0x0000_0010);
    assert_eq!(MACH_SEND_OVERRIDE, 0x0000_0020);
    assert_eq!(MACH_SEND_INTERRUPT, 0x0000_0040);
    assert_eq!(MACH_SEND_NOTIFY, 0x0000_0080);
    assert_eq!(MACH_SEND_ALWAYS, 0x0001_0000);
    assert_eq!(MACH_SEND_FILTER_NONFATAL, 0x0001_0000);
    assert_eq!(MACH_SEND_TRAILER, 0x0002_0000);
    assert_eq!(MACH_SEND_NOIMPORTANCE, 0x0004_0000);
    assert_eq!(MACH_SEND_NODENAP, MACH_SEND_NOIMPORTANCE);
    assert_eq!(MACH_SEND_IMPORTANCE, 0x0008_0000);
    assert_eq!(MACH_SEND_SYNC_OVERRIDE, 0x0010_0000);
    assert_eq!(MACH_SEND_PROPAGATE_QOS, 0x0020_0000);
    assert_eq!(MACH_SEND_KERNEL, 0x0040_0000);
    assert_eq!(MACH_SEND_SYNC_BOOTSTRAP_CHECKIN, 0x0080_0000);

    assert_eq!(MACH_RCV_TIMEOUT, 0x0000_0100);
    assert_eq!(MACH_MSG_STRICT_REPLY, 0x0000_0200);
    assert_eq!(MACH_RCV_NOTIFY, 0x0000_0000);
    assert_eq!(MACH_RCV_INTERRUPT, 0x0000_0400);
    assert_eq!(MACH_RCV_VOUCHER, 0x0000_0800);
    assert_eq!(MACH_RCV_OVERWRITE, 0x0000_0000);
    assert_eq!(MACH_RCV_GUARDED_DESC, 0x0000_1000);
    assert_eq!(MACH_RCV_SYNC_WAIT, 0x0000_4000);
    assert_eq!(MACH_RCV_SYNC_PEEK, 0x0000_8000);

    assert_eq!(MACH_MSG_GUARD_FLAGS_NONE, 0x0000);
    assert_eq!(MACH_MSG_GUARD_FLAGS_IMMOVABLE_RECEIVE, 0x0001);
    assert_eq!(MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND, 0x0002);
    assert_eq!(MACH_MSG_GUARD_FLAGS_MASK, 0x0003);
}

#[test]
fn mach_rcv_trailer_sizes_match_lp64_darwin25() {
    assert_eq!(MACH_MSG_TRAILER_FORMAT_0, 0);
    assert_eq!(MACH_MSG_TRAILER_MINIMUM_SIZE, 8);
    assert_eq!(MACH_MSG_TRAILER_SEQNO_SIZE, 12);
    assert_eq!(MACH_MSG_TRAILER_SECURITY_SIZE, 20);
    assert_eq!(MACH_MSG_TRAILER_AUDIT_SIZE, 52);
    assert_eq!(MACH_MSG_TRAILER_CONTEXT_SIZE, 60);
    assert_eq!(MACH_MSG_TRAILER_MAC_SIZE, 68);
    assert_eq!(MAX_TRAILER_SIZE, 68);

    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_NULL), 8);
    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_SEQNO), 12);
    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_SENDER), 20);
    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_AUDIT), 52);
    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_CTX), 60);
    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_AV), 68);
    assert_eq!(mach_rcv_trailer_byte_size(MACH_RCV_TRAILER_LABELS), 68);

    let opts = MACH_RCV_MSG | mach_rcv_trailer_elements(MACH_RCV_TRAILER_AUDIT);
    assert_eq!(get_rcv_elements(opts), MACH_RCV_TRAILER_AUDIT);
    assert_eq!(mach_rcv_trailer_byte_size(get_rcv_elements(opts)), 52);
}

#[test]
fn mach_msgh_bits_helpers_round_trip() {
    let bits = mach_msgh_bits_set(
        MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE,
        MACH_MSG_TYPE_MOVE_SEND,
        MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS_RAISEIMP,
    );
    assert_eq!(mach_msgh_bits_remote(bits), MACH_MSG_TYPE_COPY_SEND);
    assert_eq!(mach_msgh_bits_local(bits), MACH_MSG_TYPE_MAKE_SEND_ONCE);
    assert_eq!(mach_msgh_bits_voucher(bits), MACH_MSG_TYPE_MOVE_SEND);
    assert!(mach_msgh_bits_is_complex(bits));
    assert_eq!(bits & MACH_MSGH_BITS_RAISEIMP, MACH_MSGH_BITS_RAISEIMP);
    assert_eq!(MACH_MSGH_BITS_USED, 0xB01F_1F1F);
}

#[test]
fn mach_msg_return_error_codes_match_darwin25() {
    assert_eq!(MACH_MSG_SUCCESS, 0);
    assert_eq!(MACH_SEND_INVALID_DATA, 0x1000_0002);
    assert_eq!(MACH_SEND_INVALID_DEST, 0x1000_0003);
    assert_eq!(MACH_SEND_TIMED_OUT, 0x1000_0004);
    assert_eq!(MACH_SEND_INVALID_VOUCHER, 0x1000_0005);
    assert_eq!(MACH_SEND_INTERRUPTED, 0x1000_0007);
    assert_eq!(MACH_SEND_MSG_TOO_SMALL, 0x1000_0008);
    assert_eq!(MACH_SEND_INVALID_REPLY, 0x1000_0009);
    assert_eq!(MACH_SEND_INVALID_RIGHT, 0x1000_000A);
    assert_eq!(MACH_SEND_INVALID_NOTIFY, 0x1000_000B);
    assert_eq!(MACH_SEND_INVALID_MEMORY, 0x1000_000C);
    assert_eq!(MACH_SEND_NO_BUFFER, 0x1000_000D);
    assert_eq!(MACH_SEND_TOO_LARGE, 0x1000_000E);
    assert_eq!(MACH_SEND_INVALID_TYPE, 0x1000_000F);
    assert_eq!(MACH_SEND_INVALID_HEADER, 0x1000_0010);
    assert_eq!(MACH_SEND_INVALID_TRAILER, 0x1000_0011);
    assert_eq!(MACH_SEND_INVALID_CONTEXT, 0x1000_0012);
    assert_eq!(MACH_SEND_INVALID_OPTIONS, 0x1000_0013);
    assert_eq!(MACH_SEND_MSG_FILTERED, 0x1000_0017);
    assert_eq!(MACH_SEND_AUX_TOO_SMALL, 0x1000_0018);
    assert_eq!(MACH_SEND_AUX_TOO_LARGE, 0x1000_0019);

    assert_eq!(MACH_RCV_INVALID_NAME, 0x1000_4002);
    assert_eq!(MACH_RCV_TIMED_OUT, 0x1000_4003);
    assert_eq!(MACH_RCV_TOO_LARGE, 0x1000_4004);
    assert_eq!(MACH_RCV_INTERRUPTED, 0x1000_4005);
    assert_eq!(MACH_RCV_PORT_DIED, 0x1000_4009);
    assert_eq!(MACH_RCV_HEADER_ERROR, 0x1000_400B);
    assert_eq!(MACH_RCV_BODY_ERROR, 0x1000_400C);
    assert_eq!(MACH_RCV_INVALID_TRAILER, 0x1000_400F);
    assert_eq!(MACH_RCV_INVALID_REPLY, 0x1000_4012);
    assert_eq!(MACH_RCV_INVALID_ARGUMENTS, 0x1000_4013);
}
