#![forbid(unsafe_code)]

extern crate alloc;
use rxnu_mach::wire::*;
use rxnu_mach::KernReturn;

#[test]
fn test_packed_os_notification_header64_roundtrip() {
    let reference = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let payload = encode_io_async_completion_payload(
        &reference,
        KernReturn::Success,
        &[0xCAFE_0001, 0xCAFE_0002],
    );
    // 8 (size+type) + 64 (ref) + 4 (result) + 16 (2 packed u64s) = 92 bytes!
    assert_eq!(payload.len(), 92);
    let decoded = decode_io_async_completion_payload(&payload).unwrap();
    assert_eq!(decoded.async_reference, reference);
    assert_eq!(decoded.result, 0);
    assert_eq!(decoded.args, alloc::vec![0xCAFE_0001, 0xCAFE_0002]);
}
