//! VirtIO-Input (`VirtIO 1.2 §5.8`, PCIe `1af4:1052`), Intel VT-d DMA `eventq`,
//! and Darwin `IOHIDSystem` Event Ring Constants (`Stage M10..M49` — `v8.4.0`).

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_KEYBOARD_MODERN_DEV_ID: u16 = 0x1052;
pub const VIRTIO_INPUT_MODERN_DEV_ID: u16 = 0x1052;

// Intel VT-d IOMMU Domain & IOVA Layout (`dev_idx == 0` uses DID=2 @ 0xD010_0000; `dev_idx >= 1` uses DID=8+ @ +64KiB)
pub const VIRTIO_HID_VTD_DOMAIN_ID: u16 = 2;
pub const VIRTIO_HID_EXTRA_VTD_DOMAIN_BASE: u16 = 8;
pub const VIRTIO_HID_IOVA_BASE: u64 = 0x0000_0000_D010_0000;
pub const VIRTIO_HID_IOVA_STRIDE: u64 = 0x0001_0000;

pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

// `virtio_input_config_select` (`VirtIO 1.2 §5.8.4`)
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

// Linux/VirtIO Evdev Event Types
pub const HID_EV_SYN: u16 = 0x00;
pub const HID_EV_KEY: u16 = 0x01;
pub const HID_EV_REL: u16 = 0x02;
pub const HID_EV_ABS: u16 = 0x03;

// Key, Button, Relative, and Absolute Axis Codes
pub const KEY_R: u16 = 19;
pub const KEY_X: u16 = 45;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_TOUCH: u16 = 0x14A;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const VIRTIO_TABLET_DEFAULT_ABS_MAX: i32 = 32767;
pub const HID_DEFAULT_SCREEN_WIDTH: u32 = 1280;
pub const HID_DEFAULT_SCREEN_HEIGHT: u32 = 800;
