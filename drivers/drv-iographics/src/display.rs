//! macOS 15.2 Display IORegistry hierarchy: EDID parsing/synthesis, `IODisplayConnect`,
//! `AppleDisplay`, `IODisplayWrangler`, and `IoDisplayWranglerUserClient`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rio_kit::{
    CountSpec, MethodArgs, MethodSpec, ServiceInstance, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;

const fn wrangler_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: true,
    }
}

static WRANGLER_METHODS: [MethodSpec; 17] = [
    wrangler_method(0), wrangler_method(1), wrangler_method(2), wrangler_method(3),
    wrangler_method(4), wrangler_method(5), wrangler_method(6), wrangler_method(7),
    wrangler_method(8), wrangler_method(9), wrangler_method(10), wrangler_method(11),
    wrangler_method(12), wrangler_method(13), wrangler_method(14), wrangler_method(15),
    wrangler_method(16),
];

/// Decoded VESA EDID 1.3/1.4 identity fields matching Apple's `IODisplay::parseEdid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParsedEdidIdentity {
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial_number: u32,
    pub width_cm: u8,
    pub height_cm: u8,
    pub checksum_valid: bool,
}

/// Parses 16-bit BE manufacturer ID (`[8..10]`), LE product ID (`[10..12]`), LE serial (`[12..16]`),
/// physical dimensions in cm (`[21]`, `[22]`), and base-block 128-byte checksum validity.
pub fn parse_edid_identity(edid: &[u8]) -> ParsedEdidIdentity {
    if edid.len() < 23 {
        return ParsedEdidIdentity::default();
    }
    let vendor_id = u16::from_be_bytes([edid[8], edid[9]]);
    let product_id = u16::from_le_bytes([edid[10], edid[11]]);
    let serial_number = u32::from_le_bytes([edid[12], edid[13], edid[14], edid[15]]);
    let width_cm = edid[21];
    let height_cm = edid[22];
    let checksum_valid = edid.len() >= EDID_BLOCK_SIZE
        && edid[..EDID_BLOCK_SIZE]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b))
            == 0;
    ParsedEdidIdentity {
        vendor_id,
        product_id,
        serial_number,
        width_cm,
        height_cm,
        checksum_valid,
    }
}

/// Synthesizes a valid checksummed 128-byte VESA EDID 1.3 block for backends that lack raw EDID.
pub fn synthesize_default_edid_128(
    width: u32,
    height: u32,
    refresh_hz: u32,
    name: &str,
) -> [u8; EDID_BLOCK_SIZE] {
    let mut edid = [0u8; EDID_BLOCK_SIZE];
    edid[0..8].copy_from_slice(&EDID_HEADER);

    let mfg: u16 = (((b'R' - b'@') as u16) << 10)
        | (((b'X' - b'@') as u16) << 5)
        | ((b'N' - b'@') as u16);
    edid[8..10].copy_from_slice(&mfg.to_be_bytes());
    edid[10..12].copy_from_slice(&0x1520u16.to_le_bytes());
    edid[12..16].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    edid[16] = 1;
    edid[17] = 36;
    edid[18] = 1;
    edid[19] = 3;
    edid[20] = 0x80;
    let w_cm = ((width.max(320) * 10) / 378).clamp(10, 200) as u8;
    let h_cm = ((height.max(200) * 10) / 378).clamp(10, 200) as u8;
    edid[21] = w_cm;
    edid[22] = h_cm;
    edid[23] = 120;
    edid[24] = 0x0A;

    let h_active = width.clamp(320, 4095);
    let h_blank = 160u32;
    let v_active = height.clamp(200, 4095);
    let v_blank = 45u32;
    let hz = refresh_hz.clamp(24, 240);
    let pclk_10khz = (((h_active as u64 + h_blank as u64)
        * (v_active as u64 + v_blank as u64)
        * (hz as u64))
        / 10_000)
        .clamp(1, 0xFFFF) as u16;
    edid[54..56].copy_from_slice(&pclk_10khz.to_le_bytes());
    edid[56] = (h_active & 0xFF) as u8;
    edid[57] = (h_blank & 0xFF) as u8;
    edid[58] = ((((h_active >> 8) & 0x0F) << 4) | ((h_blank >> 8) & 0x0F)) as u8;
    edid[59] = (v_active & 0xFF) as u8;
    edid[60] = (v_blank & 0xFF) as u8;
    edid[61] = ((((v_active >> 8) & 0x0F) << 4) | ((v_blank >> 8) & 0x0F)) as u8;
    edid[62] = 48;
    edid[63] = 32;
    edid[64] = (3 << 4) | 6;
    edid[66] = ((w_cm as u32) * 10 & 0xFF) as u8;
    edid[67] = ((h_cm as u32) * 10 & 0xFF) as u8;
    edid[68] = (((((w_cm as u32) * 10) >> 8) & 0x0F) << 4
        | ((((h_cm as u32) * 10) >> 8) & 0x0F)) as u8;
    edid[71] = 0x1E;

    edid[75] = 0xFC;
    let label_bytes = name.as_bytes();
    let max_len = 13usize;
    let copy_len = label_bytes.len().min(max_len);
    for i in 0..max_len {
        edid[77 + i] = if i < copy_len {
            let b = label_bytes[i];
            if (0x20..=0x7E).contains(&b) { b } else { b' ' }
        } else if i == copy_len {
            b'\n'
        } else {
            b' '
        };
    }

    edid[93] = 0xFD;
    edid[95] = 50;
    edid[96] = hz.max(60).min(240) as u8;
    edid[97] = 30;
    edid[98] = 160;
    edid[99] = 60;
    edid[111] = 0x10;

    let sum: u8 = edid[..127].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    edid[127] = 0u8.wrapping_sub(sum);
    edid
}

/// `IODisplayConnect` intermediate registry node bridging `IOFramebuffer` and `AppleDisplay`.
pub struct IoDisplayConnectService {
    io_name: String,
    custom_props: IrqSpinLock<BTreeMap<String, OsValue>>,
}

impl IoDisplayConnectService {
    pub fn new(io_name: &str) -> Arc<Self> {
        Arc::new(Self {
            io_name: io_name.to_string(),
            custom_props: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    pub fn default_display0() -> Arc<Self> {
        Self::new("display0")
    }
}

impl ServiceInstance for IoDisplayConnectService {
    fn class_name(&self) -> &'static str {
        "IODisplayConnect"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(&self.io_name));
        for (k, v) in self.custom_props.lock().iter() {
            out.insert(k, v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        let mut g = self.custom_props.lock();
        for (k, v) in entries {
            g.insert(k.clone(), v.clone());
        }
        Ok(())
    }
}

/// `AppleDisplay` service attached under `IODisplayConnect`, exposing EDID identity and
/// `IODisplayParameters` brightness controls.
pub struct AppleDisplayService {
    edid: Vec<u8>,
    identity: ParsedEdidIdentity,
    connect_flags: u32,
    prefs_key: String,
    brightness: AtomicU32,
}

impl AppleDisplayService {
    pub fn new(edid: Vec<u8>, connect_flags: u32, prefs_key: String) -> Arc<Self> {
        let identity = parse_edid_identity(&edid);
        Arc::new(Self {
            edid,
            identity,
            connect_flags,
            prefs_key,
            brightness: AtomicU32::new(DISPLAY_MAX_BRIGHTNESS),
        })
    }

    pub fn from_mode_fallback(
        width: u32,
        height: u32,
        refresh_hz: u32,
        name: &str,
        connect_flags: u32,
        prefs_key: String,
    ) -> Arc<Self> {
        let edid = synthesize_default_edid_128(width, height, refresh_hz, name).to_vec();
        Self::new(edid, connect_flags, prefs_key)
    }

    #[inline]
    pub fn identity(&self) -> ParsedEdidIdentity {
        self.identity
    }

    #[inline]
    pub fn edid(&self) -> &[u8] {
        &self.edid
    }

    #[inline]
    pub fn brightness(&self) -> u32 {
        self.brightness.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_brightness(&self, val: u32) {
        self.brightness
            .store(val.min(DISPLAY_MAX_BRIGHTNESS), Ordering::Release);
    }

    fn extract_brightness(val: &OsValue) -> Option<u32> {
        match val {
            OsValue::Number { value, .. } => Some((*value as u32).min(DISPLAY_MAX_BRIGHTNESS)),
            OsValue::Dict(_) => val
                .dict_get("value")
                .and_then(OsValue::as_u64)
                .map(|v| (v as u32).min(DISPLAY_MAX_BRIGHTNESS)),
            _ => None,
        }
    }
}

impl ServiceInstance for AppleDisplayService {
    fn class_name(&self) -> &'static str {
        "AppleDisplay"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IODisplay", "IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let br = self.brightness();
        out.insert("IODisplayEDID", OsValue::Data(self.edid.clone()));
        out.insert("DisplayVendorID", OsValue::u32(self.identity.vendor_id as u32));
        out.insert(
            "DisplayProductID",
            OsValue::u32(self.identity.product_id as u32),
        );
        out.insert(
            "DisplaySerialNumber",
            OsValue::u32(self.identity.serial_number),
        );
        out.insert(
            "IODisplayConnectFlags",
            OsValue::Data(self.connect_flags.to_le_bytes().to_vec()),
        );
        out.insert("IODisplayPrefsKey", OsValue::string(&self.prefs_key));

        let brightness_entry = OsValue::Dict(vec![
            ("min".to_string(), OsValue::u32(0)),
            ("max".to_string(), OsValue::u32(DISPLAY_MAX_BRIGHTNESS)),
            ("value".to_string(), OsValue::u32(br)),
        ]);
        let linear_entry = OsValue::Dict(vec![
            ("min".to_string(), OsValue::u32(0)),
            ("max".to_string(), OsValue::u32(DISPLAY_MAX_BRIGHTNESS)),
            ("value".to_string(), OsValue::u32(br)),
        ]);
        let commit_entry = OsValue::Dict(vec![("reg".to_string(), OsValue::u32(0))]);
        out.insert(
            "IODisplayParameters",
            OsValue::Dict(vec![
                ("brightness".to_string(), brightness_entry),
                ("linear-brightness".to_string(), linear_entry),
                ("commit".to_string(), commit_entry),
            ]),
        );
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(_) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        if let Some(params) = props.dict_get("IODisplayParameters") {
            if let Some(b) = params
                .dict_get("brightness")
                .or_else(|| params.dict_get("linear-brightness"))
                .and_then(Self::extract_brightness)
            {
                self.set_brightness(b);
            }
            return Ok(());
        }
        if let Some(b) = props
            .dict_get("brightness")
            .or_else(|| props.dict_get("linear-brightness"))
            .and_then(Self::extract_brightness)
        {
            self.set_brightness(b);
            return Ok(());
        }
        Ok(())
    }
}

struct WranglerCore {
    attached_framebuffers: IrqSpinLock<Vec<u64>>,
    power_state: AtomicU32,
    activity_ticks: AtomicU64,
    graphics_flags: AtomicU32,
    custom_props: IrqSpinLock<BTreeMap<String, OsValue>>,
    notify_ports: IrqSpinLock<Vec<(u32, Arc<IpcPort>, u64)>>,
}

impl WranglerCore {
    fn apply_properties(&self, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        if let Some(OsValue::Bool(idle)) = props.dict_get("IORequestIdle") {
            let next = if *idle {
                0
            } else {
                DISPLAY_WRANGLER_MAX_POWER_STATE
            };
            self.power_state.store(next, Ordering::Release);
            self.activity_ticks.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(state) = props.dict_get("DevicePowerState").and_then(OsValue::as_u64) {
            self.power_state.store(
                (state as u32).min(DISPLAY_WRANGLER_MAX_POWER_STATE),
                Ordering::Release,
            );
        }
        if let Some(flags) = props.dict_get("IOGraphicsFlags").and_then(OsValue::as_u64) {
            self.graphics_flags.store(flags as u32, Ordering::Release);
        }
        let mut g = self.custom_props.lock();
        for (k, v) in entries {
            g.insert(k.clone(), v.clone());
        }
        Ok(())
    }
}

/// System-wide `IODisplayWrangler` coordinating attached framebuffers and display power state.
pub struct IoDisplayWranglerService {
    core: Arc<WranglerCore>,
}

impl IoDisplayWranglerService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(WranglerCore {
                attached_framebuffers: IrqSpinLock::new(Vec::new()),
                power_state: AtomicU32::new(DISPLAY_WRANGLER_MAX_POWER_STATE),
                activity_ticks: AtomicU64::new(0),
                graphics_flags: AtomicU32::new(0),
                custom_props: IrqSpinLock::new(BTreeMap::new()),
                notify_ports: IrqSpinLock::new(Vec::new()),
            }),
        })
    }

    pub fn attach_framebuffer(&self, entry_id: u64) {
        let mut g = self.core.attached_framebuffers.lock();
        if !g.contains(&entry_id) {
            g.push(entry_id);
        }
    }

    pub fn attached_framebuffers(&self) -> Vec<u64> {
        self.core.attached_framebuffers.lock().clone()
    }

    #[inline]
    pub fn power_state(&self) -> u32 {
        self.core.power_state.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_power_state(&self, state: u32) {
        self.core
            .power_state
            .store(state.min(DISPLAY_WRANGLER_MAX_POWER_STATE), Ordering::Release);
    }

    #[inline]
    pub fn report_activity(&self) -> u64 {
        self.core.activity_ticks.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn activity_ticks(&self) -> u64 {
        self.core.activity_ticks.load(Ordering::Acquire)
    }
}

impl ServiceInstance for IoDisplayWranglerService {
    fn class_name(&self) -> &'static str {
        "IODisplayWrangler"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let cur = self.power_state();
        out.insert("IOName", OsValue::string("IODisplayWrangler"));
        out.insert(
            "IOPowerManagement",
            OsValue::Dict(vec![
                ("CurrentPowerState".to_string(), OsValue::u32(cur)),
                (
                    "MaxPowerState".to_string(),
                    OsValue::u32(DISPLAY_WRANGLER_MAX_POWER_STATE),
                ),
                ("DevicePowerState".to_string(), OsValue::u32(cur)),
            ]),
        );
        out.insert(
            "IOGraphicsFlags",
            OsValue::u32(self.core.graphics_flags.load(Ordering::Acquire)),
        );
        for (k, v) in self.core.custom_props.lock().iter() {
            out.insert(k, v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.apply_properties(props)
    }

    /// Permits UID `88` (`_windowserver`) and any caller / `connect_type` to open `IODisplayWrangler`.
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(IoDisplayWranglerUserClient {
            core: Arc::clone(&self.core),
        }))
    }
}

/// `IOUserClient` for `IODisplayWrangler` supporting UID `88` `WindowServer` activity & power properties.
pub struct IoDisplayWranglerUserClient {
    core: Arc<WranglerCore>,
}

impl UserClient for IoDisplayWranglerUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &WRANGLER_METHODS
    }

    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        self.core.activity_ticks.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        self.core
            .notify_ports
            .lock()
            .push((notify_type, port, refcon));
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.apply_properties(props)
    }
}
