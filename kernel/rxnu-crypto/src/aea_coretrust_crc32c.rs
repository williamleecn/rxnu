#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) IEEE `CRC-32` & Castagnoli `CRC-32C`,
//! Apple Encrypted Archive (`AEA1`) header/HKDF-envelope codec, and
//! `libkern/coretrust/coretrust.h` policy & digest-agility parity.
//!
//! Reuses `crate::aes_gcm_chunklist::{aes256_gcm_decrypt_in_place, aes256_gcm_encrypt_in_place}`
//! and `crate::hkdf_sha256_derive32`.

use crate::aes_gcm_chunklist::{
    aes256_gcm_decrypt_in_place, aes256_gcm_encrypt_in_place, AesGcmAuthError,
};
use crate::hkdf_sha256_derive32;

// ============================================================================
// 1. IEEE 802.3 CRC-32 (0xEDB8_8320) & Castagnoli CRC-32C (0x82F6_3B78)
// ============================================================================

/// Reflected polynomial for IEEE 802.3 `CRC-32` (matches `libkern/crc.h`).
pub const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;
/// Reflected polynomial for Castagnoli `CRC-32C` (APFS / iSCSI / NVMe).
pub const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc32_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0usize;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_IEEE_TABLE: [u32; 256] = build_crc32_table(CRC32_IEEE_POLY);
const CRC32C_TABLE: [u32; 256] = build_crc32_table(CRC32C_POLY);

/// Streaming update for IEEE 802.3 `CRC-32`. Pass `0` initially.
#[inline]
pub fn crc32_ieee_update(crc: u32, data: &[u8]) -> u32 {
    let mut state = !crc;
    let mut i = 0usize;
    while i < data.len() {
        let idx = ((state ^ (data[i] as u32)) & 0xff) as usize;
        state = (state >> 8) ^ CRC32_IEEE_TABLE[idx];
        i += 1;
    }
    !state
}

/// Computes IEEE 802.3 `CRC-32` of `data`.
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

/// Streaming update for Castagnoli `CRC-32C`. Pass `0` initially.
#[inline]
pub fn crc32c_update(crc: u32, data: &[u8]) -> u32 {
    let mut state = !crc;
    let mut i = 0usize;
    while i < data.len() {
        let idx = ((state ^ (data[i] as u32)) & 0xff) as usize;
        state = (state >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    !state
}

/// Computes Castagnoli `CRC-32C` of `data`.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

// ============================================================================
// 2. Apple Encrypted Archive (AEA1) Header & HKDF/AES-256-GCM Envelope
// ============================================================================

/// 4-byte magic prefix for Apple Encrypted Archive containers.
pub const AEA_MAGIC: [u8; 4] = *b"AEA1";
/// Fixed wire length of the `AEA1` root header prelude.
pub const AEA_ROOT_HDR_PRELUDE_LEN: usize = 12;
/// Maximum `auth_data` length supported on the stack for zero-`alloc` AAD framing.
pub const AEA_MAX_AUTH_DATA_LEN: usize = 256;

/// AEA profile IDs stored in the low 24 bits of `profile_and_scrypt`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeaProfile {
    SignedSha256EcdsaP256 = 0,
    SymmetricHkdfSha256Hmac = 1,
    SymmetricSigned = 2,
    AsymmetricEcdheP256 = 3,
    AsymmetricSigned = 4,
    PasswordScrypt = 5,
}

impl AeaProfile {
    /// Decodes a 24-bit profile ID into an `AeaProfile`.
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::SignedSha256EcdsaP256),
            1 => Some(Self::SymmetricHkdfSha256Hmac),
            2 => Some(Self::SymmetricSigned),
            3 => Some(Self::AsymmetricEcdheP256),
            4 => Some(Self::AsymmetricSigned),
            5 => Some(Self::PasswordScrypt),
            _ => None,
        }
    }
}

/// Errors returned by `AEA1` prelude decoding or AES-256-GCM envelope ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeaError {
    TruncatedPrelude,
    BadMagic,
    UnsupportedProfile(u32),
    AuthDataTooLarge,
    AuthDataSizeMismatch,
    AuthenticationFailed,
}

/// Decoded 12-byte `AEA1` root header prelude.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeaPreludeWire {
    pub magic: [u8; 4],
    pub profile_and_scrypt: u32,
    pub auth_data_blob_size: u32,
}

impl AeaPreludeWire {
    /// Builds a valid `AEA1` prelude from profile, scrypt strength, and auth blob size.
    #[inline]
    pub const fn new(profile: AeaProfile, scrypt_strength: u8, auth_data_blob_size: u32) -> Self {
        let profile_and_scrypt = (profile as u32) | ((scrypt_strength as u32) << 24);
        Self {
            magic: AEA_MAGIC,
            profile_and_scrypt,
            auth_data_blob_size,
        }
    }

    /// Returns the low 24-bit profile identifier.
    #[inline]
    pub const fn profile_id(&self) -> u32 {
        self.profile_and_scrypt & 0x00FF_FFFF
    }

    /// Returns the decoded `AeaProfile`, if valid.
    #[inline]
    pub const fn profile(&self) -> Option<AeaProfile> {
        AeaProfile::from_u32(self.profile_id())
    }

    /// Returns the upper 8-bit `scrypt_strength`.
    #[inline]
    pub const fn scrypt_strength(&self) -> u8 {
        (self.profile_and_scrypt >> 24) as u8
    }

    /// Encodes the prelude to 12 little-endian wire bytes.
    pub const fn encode(&self) -> [u8; AEA_ROOT_HDR_PRELUDE_LEN] {
        let p = self.profile_and_scrypt.to_le_bytes();
        let s = self.auth_data_blob_size.to_le_bytes();
        [
            self.magic[0],
            self.magic[1],
            self.magic[2],
            self.magic[3],
            p[0],
            p[1],
            p[2],
            p[3],
            s[0],
            s[1],
            s[2],
            s[3],
        ]
    }

    /// Decodes and validates a 12-byte `AEA1` prelude.
    pub fn decode_and_validate(raw: &[u8]) -> Result<Self, AeaError> {
        if raw.len() < AEA_ROOT_HDR_PRELUDE_LEN {
            return Err(AeaError::TruncatedPrelude);
        }
        let magic = [raw[0], raw[1], raw[2], raw[3]];
        if magic != AEA_MAGIC {
            return Err(AeaError::BadMagic);
        }
        let profile_and_scrypt = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let auth_data_blob_size = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let profile_id = profile_and_scrypt & 0x00FF_FFFF;
        if AeaProfile::from_u32(profile_id).is_none() {
            return Err(AeaError::UnsupportedProfile(profile_id));
        }
        Ok(Self {
            magic,
            profile_and_scrypt,
            auth_data_blob_size,
        })
    }
}

/// Derives `(root_key, auth_key, root_nonce96)` from an `AEA1` 32-byte main key
/// and `profile_and_scrypt` field using domain-separated `HKDF-SHA256`.
#[allow(non_snake_case)]
pub fn derive_aea_Symmetric_keys(
    main_key: &[u8; 32],
    profile_and_scrypt: u32,
) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let salt = profile_and_scrypt.to_le_bytes();
    let root_key = hkdf_sha256_derive32(&salt, main_key, b"AEA_RK");
    let auth_key = hkdf_sha256_derive32(&salt, main_key, b"AEA_AK");
    let nonce_full = hkdf_sha256_derive32(&salt, main_key, b"AEA_RN");
    let mut root_nonce = [0u8; 12];
    root_nonce.copy_from_slice(&nonce_full[..12]);
    (root_key, auth_key, root_nonce)
}

fn build_aea_aad(
    prelude: &AeaPreludeWire,
    auth_data: &[u8],
) -> Result<([u8; AEA_ROOT_HDR_PRELUDE_LEN + AEA_MAX_AUTH_DATA_LEN], usize), AeaError> {
    if auth_data.len() > AEA_MAX_AUTH_DATA_LEN {
        return Err(AeaError::AuthDataTooLarge);
    }
    if prelude.auth_data_blob_size as usize != auth_data.len() {
        return Err(AeaError::AuthDataSizeMismatch);
    }
    let mut aad = [0u8; AEA_ROOT_HDR_PRELUDE_LEN + AEA_MAX_AUTH_DATA_LEN];
    aad[..AEA_ROOT_HDR_PRELUDE_LEN].copy_from_slice(&prelude.encode());
    aad[AEA_ROOT_HDR_PRELUDE_LEN..AEA_ROOT_HDR_PRELUDE_LEN + auth_data.len()]
        .copy_from_slice(auth_data);
    Ok((aad, AEA_ROOT_HDR_PRELUDE_LEN + auth_data.len()))
}

/// Seals an `AEA1` root header payload in place with `AES-256-GCM`,
/// authenticating `prelude || auth_data` as AAD.
pub fn seal_aea_root_header_gcm(
    main_key: &[u8; 32],
    prelude: &AeaPreludeWire,
    auth_data: &[u8],
    header_buf: &mut [u8],
) -> Result<[u8; 16], AeaError> {
    if prelude.profile().is_none() {
        return Err(AeaError::UnsupportedProfile(prelude.profile_id()));
    }
    let (aad, aad_len) = build_aea_aad(prelude, auth_data)?;
    let (root_key, _auth_key, nonce) =
        derive_aea_Symmetric_keys(main_key, prelude.profile_and_scrypt);
    Ok(aes256_gcm_encrypt_in_place(
        &root_key,
        &nonce,
        &aad[..aad_len],
        header_buf,
    ))
}

/// Opens and authenticates an `AEA1` root header payload in place with
/// `AES-256-GCM`. Zeroes `header_buf` on authentication failure.
pub fn open_aea_root_header_gcm(
    main_key: &[u8; 32],
    prelude: &AeaPreludeWire,
    auth_data: &[u8],
    header_buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AeaError> {
    if prelude.profile().is_none() {
        return Err(AeaError::UnsupportedProfile(prelude.profile_id()));
    }
    let (aad, aad_len) = build_aea_aad(prelude, auth_data)?;
    let (root_key, _auth_key, nonce) =
        derive_aea_Symmetric_keys(main_key, prelude.profile_and_scrypt);
    aes256_gcm_decrypt_in_place(&root_key, &nonce, &aad[..aad_len], header_buf, tag)
        .map_err(|AesGcmAuthError::AuthenticationFailed| AeaError::AuthenticationFailed)
}

// ============================================================================
// 3. Apple libkern/coretrust/coretrust.h Policy & Digest-Agility Parity
// ============================================================================

/// Matches `XNU_SUPPORTS_CORETRUST_AMFI` in `coretrust.h`.
pub const XNU_SUPPORTS_CORETRUST_AMFI: u32 = 1;
/// Matches `XNU_SUPPORTS_CORETRUST_LOCAL_SIGNING` in `coretrust.h`.
pub const XNU_SUPPORTS_CORETRUST_LOCAL_SIGNING: u32 = 1;
/// Matches `XNU_SUPPORTS_CORETRUST_PROVISIONING_PROFILE` in `coretrust.h`.
pub const XNU_SUPPORTS_CORETRUST_PROVISIONING_PROFILE: u32 = 1;
/// Matches `XNU_SUPPORTS_CORETRUST_MULTI_STEP_AMFI` in `coretrust.h`.
pub const XNU_SUPPORTS_CORETRUST_MULTI_STEP_AMFI: u32 = 1;

/// CoreTrust digest-type bitmask values supporting hash agility selection.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoreTrustDigestType {
    Sha1 = 1,
    Sha224 = 2,
    Sha256 = 4,
    Sha384 = 8,
    Sha512 = 16,
}

impl CoreTrustDigestType {
    /// Returns the bitmask bit for this digest type.
    #[inline]
    pub const fn bit(self) -> u32 {
        self as u32
    }

    /// Selects the strongest digest type present in `mask` (hash agility).
    #[inline]
    pub const fn strongest_in_mask(mask: u32) -> Option<Self> {
        if (mask & (Self::Sha512 as u32)) != 0 {
            Some(Self::Sha512)
        } else if (mask & (Self::Sha384 as u32)) != 0 {
            Some(Self::Sha384)
        } else if (mask & (Self::Sha256 as u32)) != 0 {
            Some(Self::Sha256)
        } else if (mask & (Self::Sha224 as u32)) != 0 {
            Some(Self::Sha224)
        } else if (mask & (Self::Sha1 as u32)) != 0 {
            Some(Self::Sha1)
        } else {
            None
        }
    }

    /// Returns whether this digest meets Darwin 25 minimum security (`>= SHA-256`).
    #[inline]
    pub const fn is_darwin25_strong(self) -> bool {
        (self as u32) >= (Self::Sha256 as u32)
    }
}

/// Bitflag wrapper mirroring Apple `CoreTrustPolicyFlags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoreTrustPolicyFlags(pub u64);

impl CoreTrustPolicyFlags {
    pub const BASIC: Self = Self(1 << 0);
    pub const IPHONE_DEVELOPER: Self = Self(1 << 1);
    pub const IPHONE_DISTRIBUTION: Self = Self(1 << 2);
    pub const IPHONE_APP_PROD: Self = Self(1 << 3);
    pub const IPHONE_APP_DEV: Self = Self(1 << 4);
    pub const XROS_APP_PROD: Self = Self(1 << 5);
    pub const XROS_APP_DEV: Self = Self(1 << 6);
    pub const TVOS_APP_PROD: Self = Self(1 << 7);
    pub const TVOS_APP_DEV: Self = Self(1 << 8);
    pub const TEST_FLIGHT_PROD: Self = Self(1 << 9);
    pub const TEST_FLIGHT_DEV: Self = Self(1 << 10);
    pub const MFI_AUTHV3: Self = Self(1 << 11);
    pub const MAC_PLATFORM: Self = Self(1 << 12);
    pub const MAC_PLATFORM_G2: Self = Self(1 << 13);
    pub const DEVELOPER_ID: Self = Self(1 << 14);
    pub const MAC_APP_STORE: Self = Self(1 << 15);
    pub const PROVISIONING_PROFILE: Self = Self(1 << 16);
    pub const IMG4: Self = Self(1 << 17);
    pub const BAA: Self = Self(1 << 18);

    /// Mirrors `coretrust_appstore_policy` from `coretrust.h`.
    pub const APPSTORE_POLICY: Self = Self(
        Self::IPHONE_APP_PROD.0
            | Self::IPHONE_APP_DEV.0
            | Self::XROS_APP_PROD.0
            | Self::XROS_APP_DEV.0
            | Self::TVOS_APP_PROD.0
            | Self::TVOS_APP_DEV.0
            | Self::TEST_FLIGHT_PROD.0
            | Self::TEST_FLIGHT_DEV.0
            | Self::MAC_APP_STORE.0,
    );

    /// Mirrors `coretrust_profile_validated_policy` from `coretrust.h`.
    pub const PROFILE_VALIDATED_POLICY: Self =
        Self(Self::IPHONE_DEVELOPER.0 | Self::IPHONE_DISTRIBUTION.0);

    /// Mirrors `coretrust_local_signing_policy` from `coretrust.h`.
    pub const LOCAL_SIGNING_POLICY: Self = Self(Self::BASIC.0);

    /// Mirrors `coretrust_provisioning_profile_policy` from `coretrust.h`.
    pub const PROVISIONING_PROFILE_POLICY: Self = Self(Self::PROVISIONING_PROFILE.0);

    /// Combines two policy flag sets.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if any bit in `other` is present in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
}

/// AMFI trust-tier classification derived from `CoreTrustPolicyFlags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreTrustAmfiTier {
    Platform,
    AppStore,
    DeveloperId,
    ProfileValidated,
    ProvisioningProfile,
    LocalSigning,
    Untrusted,
}

/// Classifies `flags` into its highest-privilege AMFI trust tier.
pub const fn classify_coretrust_amfi_tier(flags: CoreTrustPolicyFlags) -> CoreTrustAmfiTier {
    if flags.intersects(CoreTrustPolicyFlags::MAC_PLATFORM)
        || flags.intersects(CoreTrustPolicyFlags::MAC_PLATFORM_G2)
        || flags.intersects(CoreTrustPolicyFlags::IMG4)
    {
        CoreTrustAmfiTier::Platform
    } else if flags.intersects(CoreTrustPolicyFlags::APPSTORE_POLICY) {
        CoreTrustAmfiTier::AppStore
    } else if flags.intersects(CoreTrustPolicyFlags::DEVELOPER_ID) {
        CoreTrustAmfiTier::DeveloperId
    } else if flags.intersects(CoreTrustPolicyFlags::PROFILE_VALIDATED_POLICY) {
        CoreTrustAmfiTier::ProfileValidated
    } else if flags.intersects(CoreTrustPolicyFlags::PROVISIONING_PROFILE_POLICY) {
        CoreTrustAmfiTier::ProvisioningProfile
    } else if flags.intersects(CoreTrustPolicyFlags::LOCAL_SIGNING_POLICY) {
        CoreTrustAmfiTier::LocalSigning
    } else {
        CoreTrustAmfiTier::Untrusted
    }
}
