#![forbid(unsafe_code)]

//! Wave 30 Track 3 (Phase 184): Authoritative Apple IOKit Storage, Networking,
//! Audio, Graphics & HID Family Property Keys, Matching & UserClient Spec Parity
//! (`xnu-12377.121.6` / Darwin 25 conventions).
//!
//! Pure-Rust, `#![no_std]`-compatible (`extern crate alloc`) constants and
//! XML serialization / validation helpers for `IORegistry` consumers such as
//! `DiskArbitration`, `DiskImages2`, `diskutil`, `networksetup`, and HID/Audio daemons.

use alloc::string::String;
use core::fmt::Write;

// ============================================================================
// IOStorageFamily: Class Names (`IOMedia`, `IOStorage`, `IOPartitionScheme`)
// ============================================================================

pub const IO_STORAGE_CLASS: &str = "IOStorage";
pub const IO_MEDIA_CLASS: &str = "IOMedia";
pub const IO_BLOCK_STORAGE_DRIVER_CLASS: &str = "IOBlockStorageDriver";
pub const IO_BLOCK_STORAGE_DEVICE_CLASS: &str = "IOBlockStorageDevice";
pub const IO_PARTITION_SCHEME_CLASS: &str = "IOPartitionScheme";
pub const IO_GUID_PARTITION_SCHEME_CLASS: &str = "IOGUIDPartitionScheme";
pub const IO_FDISK_PARTITION_SCHEME_CLASS: &str = "IOFDiskPartitionScheme";
pub const IO_APPLE_PARTITION_SCHEME_CLASS: &str = "IOApplePartitionScheme";

// ============================================================================
// IOStorageFamily: Canonical `IOMedia` & `IOBSD` IORegistry Property Keys
// ============================================================================

pub const K_IO_MEDIA_CONTENT_KEY: &str = "Content";
pub const K_IO_MEDIA_CONTENT_HINT_KEY: &str = "Content Hint";
pub const K_IO_MEDIA_EJECTABLE_KEY: &str = "Ejectable";
pub const K_IO_MEDIA_LEAF_KEY: &str = "Leaf";
pub const K_IO_MEDIA_PREFERRED_BLOCK_SIZE_KEY: &str = "Preferred Block Size";
pub const K_IO_MEDIA_REMOVABLE_KEY: &str = "Removable";
pub const K_IO_MEDIA_SIZE_KEY: &str = "Size";
pub const K_IO_MEDIA_UUID_KEY: &str = "UUID";
pub const K_IO_MEDIA_WHOLE_KEY: &str = "Whole";
pub const K_IO_MEDIA_WRITABLE_KEY: &str = "Writable";
pub const K_IO_MEDIA_OPEN_KEY: &str = "Open";
pub const K_IO_MEDIA_BSD_UNIT_KEY: &str = "BSD Unit";

pub const K_IO_BSD_NAME_KEY: &str = "BSD Name";
pub const K_IO_BSD_MAJOR_KEY: &str = "BSD Major";
pub const K_IO_BSD_MINOR_KEY: &str = "BSD Minor";
pub const K_IO_BSD_UNIT_KEY: &str = "BSD Unit";

// ============================================================================
// IOStorageFamily: `Protocol Characteristics` & `Device Characteristics`
// ============================================================================

pub const K_IO_PROPERTY_PROTOCOL_CHARACTERISTICS_KEY: &str = "Protocol Characteristics";
pub const K_IO_PROPERTY_PHYSICAL_INTERCONNECT_KEY: &str = "Physical Interconnect";
pub const K_IO_PROPERTY_PHYSICAL_INTERCONNECT_LOCATION_KEY: &str =
    "Physical Interconnect Location";
pub const K_IO_PROPERTY_DEVICE_CHARACTERISTICS_KEY: &str = "Device Characteristics";
pub const K_IO_PROPERTY_VENDOR_NAME_KEY: &str = "Vendor Name";
pub const K_IO_PROPERTY_PRODUCT_NAME_KEY: &str = "Product Name";
pub const K_IO_PROPERTY_PRODUCT_REVISION_LEVEL_KEY: &str = "Product Revision Level";
pub const K_IO_PROPERTY_MEDIUM_TYPE_KEY: &str = "Medium Type";

pub const K_IO_MEDIUM_TYPE_SOLID_STATE: &str = "Solid State";
pub const K_IO_MEDIUM_TYPE_ROTATIONAL: &str = "Rotational";
pub const K_IO_PHYSICAL_INTERCONNECT_VIRTUAL_INTERFACE: &str = "Virtual Interface";
pub const K_IO_PHYSICAL_INTERCONNECT_LOCATION_INTERNAL: &str = "Internal";
pub const K_IO_PHYSICAL_INTERCONNECT_LOCATION_EXTERNAL: &str = "External";
pub const K_IO_PHYSICAL_INTERCONNECT_PCI_EXPRESS: &str = "PCI-Express";
pub const K_IO_PHYSICAL_INTERCONNECT_SATA: &str = "SATA";
pub const K_IO_PHYSICAL_INTERCONNECT_USB: &str = "USB";
pub const K_IO_PHYSICAL_INTERCONNECT_NVME: &str = "NVMe";
pub const K_IO_PHYSICAL_INTERCONNECT_APPLE_FABRIC: &str = "Apple Fabric";

// ============================================================================
// IONetworkingFamily: Class Names, Keys & Link Status Constants
// ============================================================================

pub const IO_NETWORK_CONTROLLER_CLASS: &str = "IONetworkController";
pub const IO_NETWORK_INTERFACE_CLASS: &str = "IONetworkInterface";
pub const IO_ETHERNET_CONTROLLER_CLASS: &str = "IOEthernetController";
pub const IO_ETHERNET_INTERFACE_CLASS: &str = "IOEthernetInterface";

pub const K_IO_MAC_ADDRESS_KEY: &str = "IOMACAddress";
pub const K_IO_BUILTIN_KEY: &str = "IOBuiltin";
pub const K_IO_INTERFACE_TYPE_KEY: &str = "IOInterfaceType";
pub const K_IO_INTERFACE_UNIT_KEY: &str = "IOInterfaceUnit";
pub const K_IO_INTERFACE_NAME_PREFIX_KEY: &str = "IOInterfaceNamePrefix";
pub const K_IO_PRIMARY_INTERFACE_KEY: &str = "IOPrimaryInterface";
pub const K_IO_MAX_TRANSFER_UNIT_KEY: &str = "IOMaxTransferUnit";
pub const K_IO_MEDIA_ADDRESS_LENGTH_KEY: &str = "IOMediaAddressLength";
pub const K_IO_MEDIA_HEADER_LENGTH_KEY: &str = "IOMediaHeaderLength";
pub const K_IO_LINK_SPEED_KEY: &str = "IOLinkSpeed";
pub const K_IO_LINK_STATUS_KEY: &str = "IOLinkStatus";
pub const K_IO_ACTIVE_PACKET_FILTERS_KEY: &str = "IOActivePacketFilters";
pub const K_IO_NETWORK_DATA_KEY: &str = "IONetworkData";

/// `IOLinkStatus` bit flags (`IONetworkController.h`).
pub const K_IO_NETWORK_LINK_VALID: u32 = 0x1;
pub const K_IO_NETWORK_LINK_ACTIVE: u32 = 0x2;

/// BSD interface type (`net/if_types.h`) for Ethernet.
pub const IFT_ETHER: u8 = 6;
pub const IO_ETHERNET_MTU_DEFAULT: u32 = 1500;
pub const IO_ETHERNET_ADDR_LEN: u32 = 6;
pub const IO_ETHERNET_HDR_LEN: u32 = 14;

// ============================================================================
// IOHIDFamily, IOAudioFamily & IOGraphicsFamily
// ============================================================================

pub const IO_HID_SYSTEM_CLASS: &str = "IOHIDSystem";
pub const IO_HID_DEVICE_CLASS: &str = "IOHIDDevice";
pub const IO_HID_EVENT_SERVICE_CLASS: &str = "IOHIDEventService";
pub const IO_AUDIO_DEVICE_CLASS: &str = "IOAudioDevice";
pub const IO_AUDIO_ENGINE_CLASS: &str = "IOAudioEngine";
pub const IO_FRAMEBUFFER_CLASS: &str = "IOFramebuffer";
pub const IO_GRAPHICS_DEVICE_CLASS: &str = "IOGraphicsDevice";
pub const IO_DISPLAY_CLASS: &str = "IODisplay";

pub const K_IO_HID_TRANSPORT_KEY: &str = "Transport";
pub const K_IO_HID_VENDOR_ID_KEY: &str = "VendorID";
pub const K_IO_HID_VENDOR_ID_SOURCE_KEY: &str = "VendorIDSource";
pub const K_IO_HID_PRODUCT_ID_KEY: &str = "ProductID";
pub const K_IO_HID_VERSION_NUMBER_KEY: &str = "VersionNumber";
pub const K_IO_HID_MANUFACTURER_KEY: &str = "Manufacturer";
pub const K_IO_HID_PRODUCT_KEY: &str = "Product";
pub const K_IO_HID_SERIAL_NUMBER_KEY: &str = "SerialNumber";
pub const K_IO_HID_COUNTRY_CODE_KEY: &str = "CountryCode";
pub const K_IO_HID_LOCATION_ID_KEY: &str = "LocationID";
pub const K_IO_HID_DEVICE_USAGE_PAIRS_KEY: &str = "DeviceUsagePairs";
pub const K_IO_HID_PRIMARY_USAGE_PAGE_KEY: &str = "PrimaryUsagePage";
pub const K_IO_HID_PRIMARY_USAGE_KEY: &str = "PrimaryUsage";
pub const K_IO_HID_REPORT_INTERVAL_KEY: &str = "ReportInterval";
pub const K_IO_HID_REPORT_DESCRIPTOR_KEY: &str = "ReportDescriptor";
pub const K_IO_HID_BUILT_IN_KEY: &str = "Built-In";
pub const K_IO_HID_DEFAULT_BEHAVIOR_KEY: &str = "HIDDefaultBehavior";

pub const K_IO_AUDIO_ENGINE_STATE_KEY: &str = "IOAudioEngineState";
pub const K_IO_AUDIO_SAMPLE_RATE_KEY: &str = "IOAudioSampleRate";
pub const K_IO_AUDIO_ENGINE_NUM_SAMPLE_FRAMES_PER_BUFFER_KEY: &str =
    "IOAudioEngineNumSampleFramesPerBuffer";

/// `IOHIDSystem` / `IOHIDLib` `IOServiceOpen` UserClient connect types.
pub const IO_HID_PARAM_CONNECT_TYPE: u32 = 1;
pub const IO_HID_EVENT_SYSTEM_CONNECT_TYPE: u32 = 3;

/// Canonical list of built-in Darwin IOKit family class names covered by this module.
pub const KNOWN_IOKIT_FAMILY_CLASSES: &[&str] = &[
    IO_STORAGE_CLASS,
    IO_MEDIA_CLASS,
    IO_BLOCK_STORAGE_DRIVER_CLASS,
    IO_BLOCK_STORAGE_DEVICE_CLASS,
    IO_PARTITION_SCHEME_CLASS,
    IO_GUID_PARTITION_SCHEME_CLASS,
    IO_FDISK_PARTITION_SCHEME_CLASS,
    IO_APPLE_PARTITION_SCHEME_CLASS,
    IO_NETWORK_CONTROLLER_CLASS,
    IO_NETWORK_INTERFACE_CLASS,
    IO_ETHERNET_CONTROLLER_CLASS,
    IO_ETHERNET_INTERFACE_CLASS,
    IO_HID_SYSTEM_CLASS,
    IO_HID_DEVICE_CLASS,
    IO_HID_EVENT_SERVICE_CLASS,
    IO_AUDIO_DEVICE_CLASS,
    IO_AUDIO_ENGINE_CLASS,
    IO_FRAMEBUFFER_CLASS,
    IO_GRAPHICS_DEVICE_CLASS,
    IO_DISPLAY_CLASS,
];

/// Returns `true` if `class_name` is a known Apple IOKit Storage, Networking,
/// HID, Audio, or Graphics family class name.
#[inline]
pub fn is_known_iokit_family_class(class_name: &str) -> bool {
    KNOWN_IOKIT_FAMILY_CLASSES.contains(&class_name)
}

// ============================================================================
// Pure Builder / Validator & OSSerialize XML Helpers
// ============================================================================

/// Canonical `IOMedia` `IORegistry` property set consumed by
/// `DiskArbitration`, `DiskImages2`, and `diskutil`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoMediaRegistryProps {
    pub bsd_name: String,
    pub bsd_major: u32,
    pub bsd_minor: u32,
    pub bsd_unit: u32,
    pub content: String,
    pub content_hint: String,
    pub preferred_block_size: u64,
    pub size_bytes: u64,
    pub uuid: Option<String>,
    pub ejectable: bool,
    pub removable: bool,
    pub leaf: bool,
    pub whole: bool,
    pub writable: bool,
    pub open: bool,
}

impl IoMediaRegistryProps {
    /// Validates core Darwin `IOMedia` invariants:
    /// - `bsd_name` is non-empty and starts with `"disk"`
    /// - `preferred_block_size` is a power of two `>= 512`
    /// - `size_bytes` is non-zero and a multiple of `preferred_block_size`
    /// - optional `uuid` (when present) is non-empty printable ASCII
    pub fn validate_iomedia_props(&self) -> bool {
        if self.bsd_name.is_empty() || !self.bsd_name.starts_with("disk") {
            return false;
        }
        if self.preferred_block_size < 512 || !self.preferred_block_size.is_power_of_two() {
            return false;
        }
        if self.size_bytes == 0 || (self.size_bytes % self.preferred_block_size) != 0 {
            return false;
        }
        if let Some(ref uuid) = self.uuid {
            if uuid.is_empty() || !uuid.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
                return false;
            }
        }
        true
    }

    /// Serializes these `IOMedia` properties as canonical OSSerialize XML `<dict>`.
    pub fn to_osserialize_xml(&self) -> String {
        let mut out = String::from("<dict>");
        push_xml_string(&mut out, K_IO_BSD_NAME_KEY, &self.bsd_name);
        push_xml_u64(&mut out, K_IO_BSD_MAJOR_KEY, self.bsd_major as u64, 32);
        push_xml_u64(&mut out, K_IO_BSD_MINOR_KEY, self.bsd_minor as u64, 32);
        push_xml_u64(&mut out, K_IO_BSD_UNIT_KEY, self.bsd_unit as u64, 32);
        push_xml_string(&mut out, K_IO_MEDIA_CONTENT_KEY, &self.content);
        push_xml_string(&mut out, K_IO_MEDIA_CONTENT_HINT_KEY, &self.content_hint);
        push_xml_bool(&mut out, K_IO_MEDIA_EJECTABLE_KEY, self.ejectable);
        push_xml_bool(&mut out, K_IO_MEDIA_LEAF_KEY, self.leaf);
        push_xml_bool(&mut out, K_IO_MEDIA_OPEN_KEY, self.open);
        push_xml_u64(
            &mut out,
            K_IO_MEDIA_PREFERRED_BLOCK_SIZE_KEY,
            self.preferred_block_size,
            64,
        );
        push_xml_bool(&mut out, K_IO_MEDIA_REMOVABLE_KEY, self.removable);
        push_xml_u64(&mut out, K_IO_MEDIA_SIZE_KEY, self.size_bytes, 64);
        if let Some(ref uuid) = self.uuid {
            push_xml_string(&mut out, K_IO_MEDIA_UUID_KEY, uuid);
        }
        push_xml_bool(&mut out, K_IO_MEDIA_WHOLE_KEY, self.whole);
        push_xml_bool(&mut out, K_IO_MEDIA_WRITABLE_KEY, self.writable);
        out.push_str("</dict>");
        out
    }
}

/// Formats a 6-byte IEEE 802 MAC address as an OSSerialize `<data>...</data>`
/// base64 element suitable for `IOMACAddress`.
pub fn format_iokit_mac_data_xml(mac: &[u8; 6]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(21);
    out.push_str("<data>");
    for chunk in mac.chunks_exact(3) {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64[(n & 0x3F) as usize] as char);
    }
    out.push_str("</data>");
    out
}

fn push_xml_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

fn push_xml_key(out: &mut String, key: &str) {
    out.push_str("<key>");
    push_xml_escaped(out, key);
    out.push_str("</key>");
}

fn push_xml_string(out: &mut String, key: &str, value: &str) {
    push_xml_key(out, key);
    out.push_str("<string>");
    push_xml_escaped(out, value);
    out.push_str("</string>");
}

fn push_xml_bool(out: &mut String, key: &str, value: bool) {
    push_xml_key(out, key);
    out.push_str(if value { "<true/>" } else { "<false/>" });
}

fn push_xml_u64(out: &mut String, key: &str, value: u64, size_bits: u32) {
    push_xml_key(out, key);
    let _ = write!(out, "<integer size=\"{}\">{}</integer>", size_bits, value);
}
