#![forbid(unsafe_code)]

//! Apple APFS Reference Keybag (`kb_locker_t` / `keybag_entry_t`) and
//! Per-File Content Protection (`wrapped_crypto_state_t`) wire specification.

use alloc::vec::Vec;

pub use crate::consts::{
    PROTECTION_CLASS_A, PROTECTION_CLASS_B, PROTECTION_CLASS_C, PROTECTION_CLASS_D,
    PROTECTION_CLASS_DIR_NONE, PROTECTION_CLASS_F, PROTECTION_CLASS_M,
};

/// Current APFS keybag format version (`APFS_KEYBAG_VERSION`).
pub const APFS_KEYBAG_VERSION: u16 = 2;

/// Maximum keydata payload size inside a volume keybag entry (`APFS_VOL_KEYBAG_ENTRY_MAX_SIZE`).
pub const APFS_VOL_KEYBAG_ENTRY_MAX_SIZE: usize = 512;

/// Fixed UUID identifying a FileVault Personal Recovery Key (`EBC6C064-0000-11AA-AA11-00306543ECAC`).
pub const APFS_FV_PERSONAL_RECOVERY_KEY_UUID: [u8; 16] = [
    0xEB, 0xC6, 0xC0, 0x64, 0x00, 0x00, 0x11, 0xAA,
    0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Keybag entry tags (`ke_tag` values from the Apple APFS Reference).
pub const KB_TAG_UNKNOWN: u16 = 0;
pub const KB_TAG_RESERVED_1: u16 = 1;
pub const KB_TAG_VOLUME_KEY: u16 = 2;
pub const KB_TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;
pub const KB_TAG_VOLUME_PASSPHRASE_HINT: u16 = 4;
pub const KB_TAG_WRAPPING_M_KEY: u16 = 5;
pub const KB_TAG_VOLUME_M_KEY: u16 = 6;
pub const KB_TAG_RESERVED_F8: u16 = 0xF8;

/// Bitmask covering the effective protection class inside `cp_flags` / `persistent_class`.
pub const CP_EFFECTIVE_CLASSMASK: u32 = 0x0000_001F;

/// Software crypto identifier (`CRYPTO_SW_ID`).
pub const CRYPTO_SW_ID: u64 = 4;

/// Maximum wrapped key length inside `wrapped_crypto_state_t`.
pub const APFS_CP_MAX_WRAPPEDKEYSIZE: usize = 128;

/// Serialized byte size of `KbLockerHeader` (`kl_version(2) + kl_nkeys(2) + kl_nbytes(4) + pad(8)`).
pub const KB_LOCKER_HEADER_SIZE: usize = 16;

/// Serialized byte size of `KeybagEntryHeader` (`ke_uuid(16) + ke_tag(2) + ke_keylen(2) + pad(4)`).
pub const KEYBAG_ENTRY_HEADER_SIZE: usize = 24;

/// Serialized header byte size of `WrappedCryptoStateWire` before the wrapped key bytes.
pub const WRAPPED_CRYPTO_STATE_HEADER_SIZE: usize = 20;

/// Errors returned by APFS keybag / crypto state wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeybagSpecError {
    /// Input buffer was shorter than the required header or declared payload length.
    Truncated,
    /// Declared keydata length exceeds `APFS_VOL_KEYBAG_ENTRY_MAX_SIZE`.
    EntryKeyTooLarge,
    /// Declared wrapped key length exceeds `APFS_CP_MAX_WRAPPEDKEYSIZE`.
    WrappedKeyTooLarge,
}

/// On-disk header of an APFS keybag locker (`kb_locker_t`, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KbLockerHeader {
    pub kl_version: u16,
    pub kl_nkeys: u16,
    pub kl_nbytes: u32,
}

impl KbLockerHeader {
    pub fn encode_le(&self) -> [u8; KB_LOCKER_HEADER_SIZE] {
        let mut out = [0u8; KB_LOCKER_HEADER_SIZE];
        out[0..2].copy_from_slice(&self.kl_version.to_le_bytes());
        out[2..4].copy_from_slice(&self.kl_nkeys.to_le_bytes());
        out[4..8].copy_from_slice(&self.kl_nbytes.to_le_bytes());
        // Bytes 8..16 are reserved zero padding.
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, KeybagSpecError> {
        if buf.len() < KB_LOCKER_HEADER_SIZE {
            return Err(KeybagSpecError::Truncated);
        }
        Ok(Self {
            kl_version: u16::from_le_bytes([buf[0], buf[1]]),
            kl_nkeys: u16::from_le_bytes([buf[2], buf[3]]),
            kl_nbytes: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

/// On-disk header of a single APFS keybag entry (`keybag_entry_t`, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeybagEntryHeader {
    pub ke_uuid: [u8; 16],
    pub ke_tag: u16,
    pub ke_keylen: u16,
}

impl KeybagEntryHeader {
    pub fn encode_le(&self) -> [u8; KEYBAG_ENTRY_HEADER_SIZE] {
        let mut out = [0u8; KEYBAG_ENTRY_HEADER_SIZE];
        out[0..16].copy_from_slice(&self.ke_uuid);
        out[16..18].copy_from_slice(&self.ke_tag.to_le_bytes());
        out[18..20].copy_from_slice(&self.ke_keylen.to_le_bytes());
        // Bytes 20..24 are reserved zero padding.
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, KeybagSpecError> {
        if buf.len() < KEYBAG_ENTRY_HEADER_SIZE {
            return Err(KeybagSpecError::Truncated);
        }
        let mut ke_uuid = [0u8; 16];
        ke_uuid.copy_from_slice(&buf[0..16]);
        let ke_keylen = u16::from_le_bytes([buf[18], buf[19]]);
        if (ke_keylen as usize) > APFS_VOL_KEYBAG_ENTRY_MAX_SIZE {
            return Err(KeybagSpecError::EntryKeyTooLarge);
        }
        Ok(Self {
            ke_uuid,
            ke_tag: u16::from_le_bytes([buf[16], buf[17]]),
            ke_keylen,
        })
    }

    /// Encodes this header followed by `keydata`, enforcing `APFS_VOL_KEYBAG_ENTRY_MAX_SIZE`.
    pub fn encode_entry_le(&self, keydata: &[u8]) -> Result<Vec<u8>, KeybagSpecError> {
        if keydata.len() > APFS_VOL_KEYBAG_ENTRY_MAX_SIZE {
            return Err(KeybagSpecError::EntryKeyTooLarge);
        }
        if keydata.len() != self.ke_keylen as usize {
            return Err(KeybagSpecError::Truncated);
        }
        let mut out = Vec::with_capacity(KEYBAG_ENTRY_HEADER_SIZE + keydata.len());
        out.extend_from_slice(&self.encode_le());
        out.extend_from_slice(keydata);
        Ok(out)
    }

    /// Decodes a `KeybagEntryHeader` and borrows its `ke_keylen` payload slice from `buf`.
    pub fn decode_entry_le(buf: &[u8]) -> Result<(Self, &[u8]), KeybagSpecError> {
        let hdr = Self::decode_le(buf)?;
        let end = KEYBAG_ENTRY_HEADER_SIZE
            .checked_add(hdr.ke_keylen as usize)
            .ok_or(KeybagSpecError::Truncated)?;
        if buf.len() < end {
            return Err(KeybagSpecError::Truncated);
        }
        Ok((hdr, &buf[KEYBAG_ENTRY_HEADER_SIZE..end]))
    }
}

/// On-disk wire representation of `wrapped_crypto_state_t` (little-endian).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedCryptoStateWire {
    pub major_version: u16,
    pub minor_version: u16,
    pub cpflags: u32,
    pub persistent_class: u32,
    pub key_os_version: u32,
    pub key_revision: u16,
    pub key_len: u16,
    pub wrapped_key: Vec<u8>,
}

impl WrappedCryptoStateWire {
    /// Returns the effective protection class masked by `CP_EFFECTIVE_CLASSMASK`.
    #[inline]
    pub const fn effective_class(&self) -> u32 {
        self.persistent_class & CP_EFFECTIVE_CLASSMASK
    }

    pub fn encode_le(&self) -> Result<Vec<u8>, KeybagSpecError> {
        if self.wrapped_key.len() > APFS_CP_MAX_WRAPPEDKEYSIZE {
            return Err(KeybagSpecError::WrappedKeyTooLarge);
        }
        if self.wrapped_key.len() != self.key_len as usize {
            return Err(KeybagSpecError::Truncated);
        }
        let mut out = Vec::with_capacity(WRAPPED_CRYPTO_STATE_HEADER_SIZE + self.wrapped_key.len());
        out.extend_from_slice(&self.major_version.to_le_bytes());
        out.extend_from_slice(&self.minor_version.to_le_bytes());
        out.extend_from_slice(&self.cpflags.to_le_bytes());
        out.extend_from_slice(&self.persistent_class.to_le_bytes());
        out.extend_from_slice(&self.key_os_version.to_le_bytes());
        out.extend_from_slice(&self.key_revision.to_le_bytes());
        out.extend_from_slice(&self.key_len.to_le_bytes());
        out.extend_from_slice(&self.wrapped_key);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<(Self, usize), KeybagSpecError> {
        if buf.len() < WRAPPED_CRYPTO_STATE_HEADER_SIZE {
            return Err(KeybagSpecError::Truncated);
        }
        let key_len = u16::from_le_bytes([buf[18], buf[19]]);
        if (key_len as usize) > APFS_CP_MAX_WRAPPEDKEYSIZE {
            return Err(KeybagSpecError::WrappedKeyTooLarge);
        }
        let total = WRAPPED_CRYPTO_STATE_HEADER_SIZE + (key_len as usize);
        if buf.len() < total {
            return Err(KeybagSpecError::Truncated);
        }
        Ok((
            Self {
                major_version: u16::from_le_bytes([buf[0], buf[1]]),
                minor_version: u16::from_le_bytes([buf[2], buf[3]]),
                cpflags: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
                persistent_class: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
                key_os_version: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
                key_revision: u16::from_le_bytes([buf[16], buf[17]]),
                key_len,
                wrapped_key: buf[WRAPPED_CRYPTO_STATE_HEADER_SIZE..total].to_vec(),
            },
            total,
        ))
    }
}
