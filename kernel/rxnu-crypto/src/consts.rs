//! Cryptographic algorithm constants (FIPS 180-4 SHA-256/512, RFC 7748/8032 Curve25519)
//! and Darwin 25 (`xnu-12377.121.6`) CodeSign, TrustCache, CoreEntitlements, Image4 & libDER
//! definitions with pure `#![no_std]` / `#![forbid(unsafe_code)]` parsers.

pub(crate) const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub(crate) const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub(crate) const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

pub(crate) const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

pub(crate) const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub(crate) const MASK51: u64 = (1u64 << 51) - 1;

pub(crate) const ED25519_L: [u64; 5] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

// ============================================================================
// Darwin 25 osfmk/kern/cs_blobs.h CodeSign Hash Types & Capability Versions
// (Verified against xnu-12377.121.6/osfmk/kern/cs_blobs.h)
// ============================================================================

/// No hash type specified (sentinel).
pub const CS_HASHTYPE_NO_HASH: u8 = 0;
/// SHA-1 hash type (`cs_blobs.h: CS_HASHTYPE_SHA1`).
pub const CS_HASHTYPE_SHA1: u8 = 1;
/// SHA-256 hash type (`cs_blobs.h: CS_HASHTYPE_SHA256`).
pub const CS_HASHTYPE_SHA256: u8 = 2;
/// Truncated SHA-256 hash type (first 20 bytes; `cs_blobs.h: CS_HASHTYPE_SHA256_TRUNCATED`).
pub const CS_HASHTYPE_SHA256_TRUNCATED: u8 = 3;
/// SHA-384 hash type (`cs_blobs.h: CS_HASHTYPE_SHA384`).
pub const CS_HASHTYPE_SHA384: u8 = 4;
/// SHA-512 hash type (RXNU extended constant).
pub const CS_HASHTYPE_SHA512: u8 = 5;

/// SHA-1 digest length in bytes (`cs_blobs.h: CS_SHA1_LEN`).
pub const CS_SHA1_LEN: usize = 20;
/// SHA-256 digest length in bytes (`cs_blobs.h: CS_SHA256_LEN`).
pub const CS_SHA256_LEN: usize = 32;
/// Truncated SHA-256 digest length in bytes (`cs_blobs.h: CS_SHA256_TRUNCATED_LEN`).
pub const CS_SHA256_TRUNCATED_LEN: usize = 20;
/// CodeDirectory hash (CDHash) length in bytes; larger hashes are truncated (`cs_blobs.h: CS_CDHASH_LEN`).
pub const CS_CDHASH_LEN: usize = 20;
/// Maximum supported CodeSign hash size in bytes (`cs_blobs.h: CS_HASH_MAX_SIZE`).
pub const CS_HASH_MAX_SIZE: usize = 48;

/// CodeDirectory version supporting scatter vectors (`cs_blobs.h: CS_SUPPORTSSCATTER`).
pub const CS_SUPPORTSSCATTER: u32 = 0x20100;
/// CodeDirectory version supporting team ID (`cs_blobs.h: CS_SUPPORTSTEAMID`).
pub const CS_SUPPORTSTEAMID: u32 = 0x20200;
/// CodeDirectory version supporting 64-bit code limit (`cs_blobs.h: CS_SUPPORTSCODELIMIT64`).
pub const CS_SUPPORTSCODELIMIT64: u32 = 0x20300;
/// CodeDirectory version supporting executable segments (`cs_blobs.h: CS_SUPPORTSEXECSEG`).
pub const CS_SUPPORTSEXECSEG: u32 = 0x20400;
/// CodeDirectory version supporting hardened runtime (`cs_blobs.h: CS_SUPPORTSRUNTIME`).
pub const CS_SUPPORTSRUNTIME: u32 = 0x20500;
/// CodeDirectory version supporting linkage signatures (`cs_blobs.h: CS_SUPPORTSLINKAGE`).
pub const CS_SUPPORTSLINKAGE: u32 = 0x20600;

/// Embedded XML entitlements magic (`cs_blobs.h: CSMAGIC_EMBEDDED_ENTITLEMENTS`).
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
/// Embedded DER-encoded entitlements magic (`cs_blobs.h: CSMAGIC_EMBEDDED_DER_ENTITLEMENTS`).
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
/// Embedded launch constraint magic (`cs_blobs.h: CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT`).
pub const CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT: u32 = 0xfade_8181;
/// SuperBlob slot index for XML entitlements (`cs_blobs.h: CSSLOT_ENTITLEMENTS`).
pub const CSSLOT_ENTITLEMENTS: u32 = 5;
/// SuperBlob slot index for DER entitlements (`cs_blobs.h: CSSLOT_DER_ENTITLEMENTS`).
pub const CSSLOT_DER_ENTITLEMENTS: u32 = 7;

// ============================================================================
// FIPS 180-4 / RFC 8439 / RFC 8032 / IEEE P1619 Canonical Sizes
// ============================================================================

pub const SHA256_DIGEST_LEN: usize = 32;
pub const SHA256_BLOCK_LEN: usize = 64;
pub const SHA384_DIGEST_LEN: usize = 48;
pub const SHA384_BLOCK_LEN: usize = 128;
pub const SHA512_DIGEST_LEN: usize = 64;
pub const SHA512_BLOCK_LEN: usize = 128;

pub const AES_BLOCK_LEN: usize = 16;
pub const AES128_XTS_KEY_LEN: usize = 32;
pub const AES256_XTS_KEY_LEN: usize = 64;

pub const CHACHA20_KEY_LEN: usize = 32;
pub const CHACHA20_NONCE_LEN: usize = 12;
pub const POLY1305_TAG_LEN: usize = 16;

pub const X25519_KEY_LEN: usize = 32;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

// ============================================================================
// Darwin 25 osfmk/kern/trustcache.h TrustCache Format & Lookup Encoding
// (Verified against xnu-12377.121.6/osfmk/kern/trustcache.h)
// ============================================================================

/// TrustCache module format version 0 (`struct trust_cache_module0`, unsorted legacy BridgeOS format).
pub const TC_VERSION_0: u32 = 0;
/// TrustCache module format version 1 (`struct trust_cache_module1`, sorted by `cdhash`).
pub const TC_VERSION_1: u32 = 1;
/// TrustCache module format version 2 sentinel (extended format beyond `trust_cache_module1`).
pub const TC_VERSION_2: u32 = 2;

/// Length of a TrustCache UUID field in bytes (`uuid_t`).
pub const TC_UUID_LEN: usize = 16;
/// Packed byte length of `struct trust_cache_module1` header (`version: u32` + `uuid: [u8; 16]` + `num_entries: u32`).
pub const TC_MODULE1_HEADER_LEN: usize = 24;
/// Packed byte length of `struct trust_cache_entry1` (`cdhash: [u8; 20]` + `hash_type: u8` + `flags: u8`).
pub const TC_ENTRY1_LEN: usize = 22;

/// Valid CDHash for `amfid` (`trustcache.h: CS_TRUST_CACHE_AMFID`).
pub const CS_TRUST_CACHE_AMFID: u8 = 0x01;

/// Bit shift for the code directory hash type byte in a TrustCache lookup result.
pub const TC_LOOKUP_HASH_TYPE_SHIFT: u32 = 16;
/// Bit mask for the code directory hash type byte in a TrustCache lookup result.
pub const TC_LOOKUP_HASH_TYPE_MASK: u32 = 0x00ff_0000;
/// Bit shift for the entry flags byte in a TrustCache lookup result.
pub const TC_LOOKUP_FLAGS_SHIFT: u32 = 8;
/// Bit mask for the entry flags byte in a TrustCache lookup result.
pub const TC_LOOKUP_FLAGS_MASK: u32 = 0x0000_ff00;
/// Bit shift for the lookup result status byte.
pub const TC_LOOKUP_RESULT_SHIFT: u32 = 0;
/// Bit mask for the lookup result status byte.
pub const TC_LOOKUP_RESULT_MASK: u32 = 0x0000_00ff;
/// Lookup result bit indicating an entry was found (`trustcache.h: TC_LOOKUP_FOUND`).
pub const TC_LOOKUP_FOUND: u32 = 1;

// ============================================================================
// Darwin 25 EXTERNAL_HEADERS/CoreEntitlements/ Versions, Types, Errors & Opcodes
// (Verified against xnu-12377.121.6/EXTERNAL_HEADERS/CoreEntitlements/*.h)
// ============================================================================

/// Invalid CoreEntitlements format version (`Entitlements.h: kCEVersionInvalid`).
pub const CE_VERSION_INVALID: i64 = 0;
/// CoreEntitlements format version 0 (`Entitlements.h: kCEVersionZero`).
pub const CE_VERSION_ZERO: i64 = 1;
/// CoreEntitlements format version 1 (`Entitlements.h: kCEVersionOne`).
pub const CE_VERSION_ONE: i64 = 2;

/// Unknown CoreEntitlements element type (`CoreEntitlements.h: kCETypeUnknown`).
pub const CE_TYPE_UNKNOWN: u32 = 0;
/// Dictionary container element type (`CoreEntitlements.h: kCETypeDictionary`).
pub const CE_TYPE_DICTIONARY: u32 = 1;
/// Ordered sequence container element type (`CoreEntitlements.h: kCETypeSequence`).
pub const CE_TYPE_SEQUENCE: u32 = 2;
/// Integer element type (`CoreEntitlements.h: kCETypeInteger`).
pub const CE_TYPE_INTEGER: u32 = 3;
/// String element type (`CoreEntitlements.h: kCETypeString`).
pub const CE_TYPE_STRING: u32 = 4;
/// Boolean element type (`CoreEntitlements.h: kCETypeBool`).
pub const CE_TYPE_BOOL: u32 = 5;
/// Raw data element type (`CoreEntitlements.h: kCETypeData`).
pub const CE_TYPE_DATA: u32 = 6;

// CoreEntitlements errors are exported as opaque `CEError_t` pointers in XNU headers;
// RXNU assigns stable numeric discriminants matching their declaration order in `Errors.h`.
/// Success (`Errors.h: kCENoError`).
pub const CE_ERR_NO_ERROR: i32 = 0;
/// API misuse (`Errors.h: kCEAPIMisuse`).
pub const CE_ERR_API_MISUSE: i32 = 1;
/// Invalid argument (`Errors.h: kCEInvalidArgument`).
pub const CE_ERR_INVALID_ARGUMENT: i32 = 2;
/// Allocation failed (`Errors.h: kCEAllocationFailed`).
pub const CE_ERR_ALLOCATION_FAILED: i32 = 3;
/// Malformed entitlements blob (`Errors.h: kCEMalformedEntitlements`).
pub const CE_ERR_MALFORMED_ENTITLEMENTS: i32 = 4;
/// Query cannot be satisfied (`Errors.h: kCEQueryCannotBeSatisfied`).
pub const CE_ERR_QUERY_CANNOT_BE_SATISFIED: i32 = 5;
/// Context not eligible for acceleration (`Errors.h: kCENotEligibleForAcceleration`).
pub const CE_ERR_NOT_ELIGIBLE_FOR_ACCELERATION: i32 = 6;

/// CoreEntitlements DERQL VM opcodes (`Entitlements.h: CEQueryOpOpcode_t`).
pub const CE_OP_NOOP: i64 = 0;
pub const CE_OP_SELECT_KEY: i64 = 1;
pub const CE_OP_SELECT_INDEX: i64 = 2;
pub const CE_OP_MATCH_STRING: i64 = 3;
pub const CE_OP_MATCH_STRING_PREFIX: i64 = 4;
pub const CE_OP_MATCH_BOOL: i64 = 5;
pub const CE_OP_STRING_VALUE_ALLOWED: i64 = 6;
pub const CE_OP_MATCH_INTEGER: i64 = 7;
pub const CE_OP_STRING_PREFIX_VALUE_ALLOWED: i64 = 8;
pub const CE_OP_SELECT_KEY_WITH_PREFIX: i64 = 9;
pub const CE_OP_INTEGER_VALUE_ALLOWED: i64 = 10;
pub const CE_OP_MATCH_TYPE: i64 = 11;
pub const CE_OP_MATCH_DATA: i64 = 12;
pub const CE_OP_MATCH_DATA_VALUE_ALLOWED: i64 = 13;
pub const CE_OP_MAX_OPERATION: i64 = 14;
pub const CE_OP_DYNAMIC: i64 = 1i64 << 62;

// ============================================================================
// Darwin 25 EXTERNAL_HEADERS/{img4,image4}/ API Versions & FourCC Tags
// (Verified against xnu-12377.121.6/EXTERNAL_HEADERS/{img4,image4}/*.h)
// ============================================================================

/// Image4 API version (`img4/api.h: IMG4_API_VERSION`).
pub const IMG4_API_VERSION: u32 = 2022_1202;
/// Image4 chip instance struct version (`img4/chip.h: IMG4_CHIP_INSTANCE_STRUCT_VERSION`).
pub const IMG4_CHIP_INSTANCE_STRUCT_VERSION: u32 = 6;
/// Image4 digest struct version (`img4/firmware.h: IMG4_DGST_STRUCT_VERSION`).
pub const IMG4_DGST_STRUCT_VERSION: u32 = 0;
/// Image4 maximum digest length in bytes (`img4/firmware.h: IMG4_DGST_MAX_LEN`).
pub const IMG4_DGST_MAX_LEN: usize = 48;
/// Image4 firmware execution context struct version (`img4/firmware.h`).
pub const IMG4_FIRMWARE_EXECUTION_CONTEXT_STRUCT_VERSION: u32 = 1;
/// Image4 nonce struct version (`img4/nonce.h: IMG4_NONCE_STRUCT_VERSION`).
pub const IMG4_NONCE_STRUCT_VERSION: u16 = 0;
/// Image4 maximum nonce length in bytes (`img4/nonce.h: IMG4_NONCE_MAX_LENGTH`).
pub const IMG4_NONCE_MAX_LENGTH: usize = 48;
/// Image4 buffer struct version (`img4/runtime.h: IMG4_BUFF_STRUCT_VERSION`).
pub const IMG4_BUFF_STRUCT_VERSION: u32 = 0;
/// Image4 runtime struct version (`img4/runtime.h: IMG4_RUNTIME_STRUCT_VERSION`).
pub const IMG4_RUNTIME_STRUCT_VERSION: u32 = 5;

/// `image4` maximum digest length in bytes (`image4/types.h: IMAGE4_DIGEST_MAX_LEN`).
pub const IMAGE4_DIGEST_MAX_LEN: usize = 64;
/// `image4` maximum nonce length in bytes (`image4/types.h: IMAGE4_NONCE_MAX_LEN`).
pub const IMAGE4_NONCE_MAX_LEN: usize = 16;
/// `image4` trust struct version (`image4/trust.h: IMAGE4_TRUST_STRUCT_VERSION`).
pub const IMAGE4_TRUST_STRUCT_VERSION: u16 = 1;
/// `image4` null coprocessor handle sentinel (`image4/types.h: IMAGE4_COPROCESSOR_HANDLE_NULL`).
pub const IMAGE4_COPROCESSOR_HANDLE_NULL: u64 = 0xffff;

/// Image4 top-level container FourCC `'IMG4'`.
pub const IMG4_TAG_IMG4: u32 = 0x494d_4734;
/// Image4 payload FourCC `'IM4P'`.
pub const IMG4_TAG_IM4P: u32 = 0x494d_3450;
/// Image4 manifest FourCC `'IM4M'`.
pub const IMG4_TAG_IM4M: u32 = 0x494d_344d;
/// Image4 restore info FourCC `'IM4R'`.
pub const IMG4_TAG_IM4R: u32 = 0x494d_3452;
/// Image4 manifest body FourCC `'MANB'`.
pub const IMG4_TAG_MANB: u32 = 0x4d41_4e42;
/// Image4 manifest properties FourCC `'MANP'`.
pub const IMG4_TAG_MANP: u32 = 0x4d41_4e50;
/// Image4 boot nonce FourCC `'BNCN'`.
pub const IMG4_TAG_BNCN: u32 = 0x424e_434e;

// ============================================================================
// Darwin 25 EXTERNAL_HEADERS/libDER/asn1Types.h & libDER.h ASN.1/DER Constants
// (Verified against xnu-12377.121.6/EXTERNAL_HEADERS/libDER/*.h)
// ============================================================================

/// ASN.1 End-of-Contents tag (`asn1Types.h: ASN1_EOC`).
pub const ASN1_EOC: u8 = 0x00;
/// ASN.1 BOOLEAN universal tag (`asn1Types.h: ASN1_BOOLEAN`).
pub const ASN1_BOOLEAN: u8 = 0x01;
/// ASN.1 INTEGER universal tag (`asn1Types.h: ASN1_INTEGER`).
pub const ASN1_INTEGER: u8 = 0x02;
/// ASN.1 BIT STRING universal tag (`asn1Types.h: ASN1_BIT_STRING`).
pub const ASN1_BIT_STRING: u8 = 0x03;
/// ASN.1 OCTET STRING universal tag (`asn1Types.h: ASN1_OCTET_STRING`).
pub const ASN1_OCTET_STRING: u8 = 0x04;
/// ASN.1 NULL universal tag (`asn1Types.h: ASN1_NULL`).
pub const ASN1_NULL: u8 = 0x05;
/// ASN.1 OBJECT IDENTIFIER universal tag (`asn1Types.h: ASN1_OBJECT_ID`).
pub const ASN1_OBJECT_ID: u8 = 0x06;
/// ASN.1 ObjectDescriptor universal tag (`asn1Types.h: ASN1_OBJECT_DESCRIPTOR`).
pub const ASN1_OBJECT_DESCRIPTOR: u8 = 0x07;
/// ASN.1 REAL universal tag (`asn1Types.h: ASN1_REAL`).
pub const ASN1_REAL: u8 = 0x09;
/// ASN.1 ENUMERATED universal tag (`asn1Types.h: ASN1_ENUMERATED`).
pub const ASN1_ENUMERATED: u8 = 0x0a;
/// ASN.1 EMBEDDED PDV universal tag (`asn1Types.h: ASN1_EMBEDDED_PDV`).
pub const ASN1_EMBEDDED_PDV: u8 = 0x0b;
/// ASN.1 UTF8String universal tag (`asn1Types.h: ASN1_UTF8_STRING`).
pub const ASN1_UTF8_STRING: u8 = 0x0c;
/// ASN.1 SEQUENCE universal tag (`asn1Types.h: ASN1_SEQUENCE`).
pub const ASN1_SEQUENCE: u8 = 0x10;
/// ASN.1 SET universal tag (`asn1Types.h: ASN1_SET`).
pub const ASN1_SET: u8 = 0x11;
/// ASN.1 NumericString universal tag (`asn1Types.h: ASN1_NUMERIC_STRING`).
pub const ASN1_NUMERIC_STRING: u8 = 0x12;
/// ASN.1 PrintableString universal tag (`asn1Types.h: ASN1_PRINTABLE_STRING`).
pub const ASN1_PRINTABLE_STRING: u8 = 0x13;
/// ASN.1 T61String universal tag (`asn1Types.h: ASN1_T61_STRING`).
pub const ASN1_T61_STRING: u8 = 0x14;
/// ASN.1 VideotexString universal tag (`asn1Types.h: ASN1_VIDEOTEX_STRING`).
pub const ASN1_VIDEOTEX_STRING: u8 = 0x15;
/// ASN.1 IA5String universal tag (`asn1Types.h: ASN1_IA5_STRING`).
pub const ASN1_IA5_STRING: u8 = 0x16;
/// ASN.1 UTCTime universal tag (`asn1Types.h: ASN1_UTC_TIME`).
pub const ASN1_UTC_TIME: u8 = 0x17;
/// ASN.1 GeneralizedTime universal tag (`asn1Types.h: ASN1_GENERALIZED_TIME`).
pub const ASN1_GENERALIZED_TIME: u8 = 0x18;
/// ASN.1 GraphicString universal tag (`asn1Types.h: ASN1_GRAPHIC_STRING`).
pub const ASN1_GRAPHIC_STRING: u8 = 0x19;
/// ASN.1 VisibleString universal tag (`asn1Types.h: ASN1_VISIBLE_STRING`).
pub const ASN1_VISIBLE_STRING: u8 = 0x1a;
/// ASN.1 GeneralString universal tag (`asn1Types.h: ASN1_GENERAL_STRING`).
pub const ASN1_GENERAL_STRING: u8 = 0x1b;
/// ASN.1 UniversalString universal tag (`asn1Types.h: ASN1_UNIVERSAL_STRING`).
pub const ASN1_UNIVERSAL_STRING: u8 = 0x1c;
/// ASN.1 BMPString universal tag (`asn1Types.h: ASN1_BMP_STRING`).
pub const ASN1_BMP_STRING: u8 = 0x1e;
/// ASN.1 high-tag-number marker (`asn1Types.h: ASN1_HIGH_TAG_NUMBER`).
pub const ASN1_HIGH_TAG_NUMBER: u8 = 0x1f;

/// One-byte ASN.1 full tag mask (`asn1Types.h: ONE_BYTE_ASN1_TAG_MASK`).
pub const ASN1_TAG_MASK: u8 = 0xff;
/// One-byte ASN.1 tag number mask (`asn1Types.h: ONE_BYTE_ASN1_TAGNUM_MASK`).
pub const ASN1_TAGNUM_MASK: u8 = 0x1f;
/// One-byte ASN.1 method (primitive/constructed) bit mask (`asn1Types.h: ONE_BYTE_ASN1_METHOD_MASK`).
pub const ASN1_METHOD_MASK: u8 = 0x20;
/// One-byte ASN.1 primitive encoding bit (`asn1Types.h: ONE_BYTE_ASN1_PRIMITIVE`).
pub const ASN1_PRIMITIVE: u8 = 0x00;
/// One-byte ASN.1 constructed encoding bit (`asn1Types.h: ONE_BYTE_ASN1_CONSTRUCTED`).
pub const ASN1_CONSTRUCTED: u8 = 0x20;

/// One-byte ASN.1 class mask (`asn1Types.h: ONE_BYTE_ASN1_CLASS_MASK`).
pub const ASN1_CLASS_MASK: u8 = 0xc0;
/// ASN.1 universal tag class (`asn1Types.h: ONE_BYTE_ASN1_UNIVERSAL`).
pub const ASN1_CLASS_UNIVERSAL: u8 = 0x00;
/// ASN.1 application tag class (`asn1Types.h: ONE_BYTE_ASN1_APPLICATION`).
pub const ASN1_CLASS_APPLICATION: u8 = 0x40;
/// ASN.1 context-specific tag class (`asn1Types.h: ONE_BYTE_ASN1_CONTEXT_SPECIFIC`).
pub const ASN1_CLASS_CONTEXT_SPECIFIC: u8 = 0x80;
/// ASN.1 private tag class (`asn1Types.h: ONE_BYTE_ASN1_PRIVATE`).
pub const ASN1_CLASS_PRIVATE: u8 = 0xc0;

/// Constructed ASN.1 SEQUENCE tag byte (`0x30`).
pub const ASN1_CONSTR_SEQUENCE: u8 = ASN1_CONSTRUCTED | ASN1_SEQUENCE;
/// Constructed ASN.1 SET tag byte (`0x31`).
pub const ASN1_CONSTR_SET: u8 = ASN1_CONSTRUCTED | ASN1_SET;

/// `libDER` return codes (`libDER.h: DERReturn`).
pub const DR_GENERIC_ERR: i32 = -1;
pub const DR_SUCCESS: i32 = 0;
pub const DR_END_OF_SEQUENCE: i32 = 1;
pub const DR_UNEXPECTED_TAG: i32 = 2;
pub const DR_DECODE_ERROR: i32 = 3;
pub const DR_UNIMPLEMENTED: i32 = 4;
pub const DR_INCOMPLETE_SEQ: i32 = 5;
pub const DR_PARAM_ERR: i32 = 6;
pub const DR_BUF_OVERFLOW: i32 = 7;

// ============================================================================
// Pure Safe `no_std` Helpers
// ============================================================================

/// Returns the digest output length in bytes for a Darwin `CS_HASHTYPE_*` code,
/// or `None` if the hash type is unknown or `CS_HASHTYPE_NO_HASH`.
pub const fn cs_hashtype_digest_len(hashtype: u8) -> Option<usize> {
    match hashtype {
        CS_HASHTYPE_SHA1 => Some(CS_SHA1_LEN),
        CS_HASHTYPE_SHA256 => Some(CS_SHA256_LEN),
        CS_HASHTYPE_SHA256_TRUNCATED => Some(CS_SHA256_TRUNCATED_LEN),
        CS_HASHTYPE_SHA384 => Some(SHA384_DIGEST_LEN),
        CS_HASHTYPE_SHA512 => Some(SHA512_DIGEST_LEN),
        _ => None,
    }
}

/// Parses a single-byte-tag ASN.1 DER TLV header from `buf`.
///
/// Returns `Some((tag, header_len, content_len))` when the encoding uses strict
/// definite length, minimal long-form length bytes, and satisfies
/// `header_len + content_len <= buf.len()` without arithmetic overflow.
/// Rejects high-tag-number tags, indefinite lengths (`0x80`), reserved length
/// byte `0xff`, non-minimal long forms, and truncated buffers.
pub fn parse_der_tlv_header(buf: &[u8]) -> Option<(u8, usize, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let tag = buf[0];
    if (tag & ASN1_TAGNUM_MASK) == ASN1_HIGH_TAG_NUMBER {
        return None;
    }
    let len_byte = buf[1];
    let (header_len, content_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else if len_byte == 0x80 || len_byte == 0xff {
        return None;
    } else {
        let num_len_bytes = (len_byte & 0x7f) as usize;
        if num_len_bytes > core::mem::size_of::<usize>() {
            return None;
        }
        let header_len = 2usize.checked_add(num_len_bytes)?;
        if buf.len() < header_len {
            return None;
        }
        if buf[2] == 0 {
            return None;
        }
        let mut content_len = 0usize;
        let mut i = 0usize;
        while i < num_len_bytes {
            content_len = content_len.checked_shl(8)?.checked_add(buf[2 + i] as usize)?;
            i += 1;
        }
        if content_len < 0x80 {
            return None;
        }
        (header_len, content_len)
    };
    let total = header_len.checked_add(content_len)?;
    if total > buf.len() {
        return None;
    }
    Some((tag, header_len, content_len))
}

/// Parses and validates a Darwin `struct trust_cache_module1` header.
///
/// Validates `version == TC_VERSION_1` (little-endian) and verifies that
/// `TC_MODULE1_HEADER_LEN + num_entries * TC_ENTRY1_LEN <= buf.len()` without
/// overflow. Returns `Some((uuid, num_entries))` on success.
pub fn parse_trust_cache_v1_header(buf: &[u8]) -> Option<([u8; TC_UUID_LEN], u32)> {
    if buf.len() < TC_MODULE1_HEADER_LEN {
        return None;
    }
    let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if version != TC_VERSION_1 {
        return None;
    }
    let mut uuid = [0u8; TC_UUID_LEN];
    uuid.copy_from_slice(&buf[4..20]);
    let num_entries = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
    let entries_bytes = (num_entries as usize).checked_mul(TC_ENTRY1_LEN)?;
    let total = TC_MODULE1_HEADER_LEN.checked_add(entries_bytes)?;
    if total > buf.len() {
        return None;
    }
    Some((uuid, num_entries))
}

/// Looks up `target_cdhash` inside a sorted Darwin TrustCache v1 module using
/// binary search.
///
/// Returns `Some((hash_type, flags))` if a matching entry is present, or `None`
/// if the header is invalid or the CDHash is absent.
pub fn lookup_trust_cache_v1_cdhash(
    buf: &[u8],
    target_cdhash: &[u8; CS_CDHASH_LEN],
) -> Option<(u8, u8)> {
    let (_uuid, num_entries) = parse_trust_cache_v1_header(buf)?;
    let mut lo = 0usize;
    let mut hi = num_entries as usize;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let offset = TC_MODULE1_HEADER_LEN + mid * TC_ENTRY1_LEN;
        let entry_cdhash = &buf[offset..offset + CS_CDHASH_LEN];
        match entry_cdhash.cmp(target_cdhash.as_slice()) {
            core::cmp::Ordering::Equal => {
                let hash_type = buf[offset + CS_CDHASH_LEN];
                let flags = buf[offset + CS_CDHASH_LEN + 1];
                return Some((hash_type, flags));
            }
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}
