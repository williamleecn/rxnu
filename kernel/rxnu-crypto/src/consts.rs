//! Cryptographic algorithm constants (FIPS 180-4 SHA-256/512, RFC 7748/8032 Curve25519).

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


