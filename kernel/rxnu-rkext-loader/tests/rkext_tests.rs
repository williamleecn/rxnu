#![forbid(unsafe_code)]

use rxnu_rkext_loader::*;

#[test]
fn test_reject_invalid_or_truncated_elf() {
    assert_eq!(inspect_rkext_metadata(b"short"), Err(RkextLoadError::TruncatedElf));
    assert_eq!(inspect_rkext_metadata(&[0u8; 128]), Err(RkextLoadError::InvalidElfHeader));
}
