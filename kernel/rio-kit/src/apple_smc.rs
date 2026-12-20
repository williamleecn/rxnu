//! Authentic IOKit `AppleSMC` service & `AppleSMCClient` (`IOUserClient`) implementation
//! servicing selector `2` (`kSMCHandleYPCEvent`) with 80-byte LP64 `SMCKeyData_t` wire structs.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, Ordering};

use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::{
    CountSpec, MethodArgs, MethodSpec, ServiceInstance, SizeSpec, TaskCredentials, UserClient,
};

pub const APPLE_SMC_CLIENT_CLASS_NAME: &str = "AppleSMCClient";
pub const SMC_PARAM_STRUCT_SIZE: usize = 80;

pub const K_SMC_USER_CLIENT_OPEN: u32 = 0;
pub const K_SMC_USER_CLIENT_CLOSE: u32 = 1;
pub const K_SMC_HANDLE_YPC_EVENT: u32 = 2;

pub const K_SMC_READ_KEY: u8 = 5;
pub const K_SMC_WRITE_KEY: u8 = 6;
pub const K_SMC_GET_KEY_COUNT: u8 = 7;
pub const K_SMC_GET_KEY_FROM_INDEX: u8 = 8;
pub const K_SMC_GET_KEY_INFO: u8 = 9;

pub const K_SMC_SUCCESS: u8 = 0;
pub const K_SMC_KEY_NOT_FOUND: u8 = 132;
pub const K_SMC_KEY_NOT_WRITABLE: u8 = 134;

const KEY_TC0P: u32 = 0x5443_3050; // 'TC0P'
const KEY_F0AC: u32 = 0x4630_4163; // 'F0Ac'
const KEY_BATP: u32 = 0x4241_5450; // 'BATP'
const KEY_NUM: u32 = 0x234B_4559; // '#KEY'
const KEY_OSK0: u32 = 0x4F53_4B30; // 'OSK0'
const KEY_OSK1: u32 = 0x4F53_4B31; // 'OSK1'

const TYPE_SP78: u32 = 0x7370_3738; // 'sp78'
const TYPE_FPE2: u32 = 0x6670_6532; // 'fpe2'
const TYPE_FLAG: u32 = 0x666C_6167; // 'flag'
const TYPE_UI32: u32 = 0x7569_3332; // 'ui32'
const TYPE_CH8S: u32 = 0x6368_382A; // 'ch8*'

const BUILTIN_KEYS: [u32; 6] = [KEY_TC0P, KEY_F0AC, KEY_BATP, KEY_NUM, KEY_OSK0, KEY_OSK1];
const OSK0_BYTES: &[u8; 32] = b"ourhardworkbythesewordsguardedpl";
const OSK1_BYTES: &[u8; 32] = b"easeontsteal(c)AppleComputerInc\0";

static SMC_FAN0_RPM: AtomicU16 = AtomicU16::new(2150);

static APPLE_SMC_METHODS: [MethodSpec; 3] = [
    MethodSpec {
        selector: K_SMC_USER_CLIENT_OPEN,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_SMC_USER_CLIENT_CLOSE,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_SMC_HANDLE_YPC_EVENT,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(SMC_PARAM_STRUCT_SIZE),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(SMC_PARAM_STRUCT_SIZE),
        allow_async: false,
    },
];

pub struct AppleSmcService;

impl AppleSmcService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl Default for AppleSmcService {
    fn default() -> Self {
        Self
    }
}

impl ServiceInstance for AppleSmcService {
    fn class_name(&self) -> &'static str {
        "AppleSMC"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOUserClientClass", OsValue::string(APPLE_SMC_CLIENT_CLASS_NAME));
    }

    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(AppleSmcUserClient {
            is_root: creds.is_root,
        }))
    }
}

pub struct AppleSmcUserClient {
    is_root: bool,
}

fn lookup_smc_key(key: u32) -> Option<(u32, u8, [u8; 32], u32)> {
    let mut data = [0u8; 32];
    match key {
        KEY_TC0P => {
            data[0..2].copy_from_slice(&0x2A80u16.to_be_bytes());
            Some((TYPE_SP78, 0x80, data, 2))
        }
        KEY_F0AC => {
            let fpe2 = SMC_FAN0_RPM.load(Ordering::Acquire).saturating_mul(4);
            data[0..2].copy_from_slice(&fpe2.to_be_bytes());
            Some((TYPE_FPE2, 0xC0, data, 2))
        }
        KEY_BATP => {
            data[0] = 1;
            Some((TYPE_FLAG, 0x80, data, 1))
        }
        KEY_NUM => {
            data[0..4].copy_from_slice(&(BUILTIN_KEYS.len() as u32).to_be_bytes());
            Some((TYPE_UI32, 0x80, data, 4))
        }
        KEY_OSK0 => Some((TYPE_CH8S, 0x80, *OSK0_BYTES, 32)),
        KEY_OSK1 => Some((TYPE_CH8S, 0x80, *OSK1_BYTES, 32)),
        _ => None,
    }
}

impl UserClient for AppleSmcUserClient {
    fn client_class_name(&self) -> &'static str {
        APPLE_SMC_CLIENT_CLASS_NAME
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &APPLE_SMC_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_SMC_USER_CLIENT_OPEN | K_SMC_USER_CLIENT_CLOSE => Ok(()),
            K_SMC_HANDLE_YPC_EVENT => {
                if args.struct_in.len() != SMC_PARAM_STRUCT_SIZE {
                    return Err(KernReturn::IoBadArgument);
                }
                let mut out = [0u8; SMC_PARAM_STRUCT_SIZE];
                out.copy_from_slice(args.struct_in);
                let key = u32::from_le_bytes(args.struct_in[0..4].try_into().unwrap());
                let cmd = args.struct_in[42];
                match cmd {
                    K_SMC_READ_KEY | K_SMC_GET_KEY_INFO => {
                        if let Some((dtype, attrs, bytes, dsize)) = lookup_smc_key(key) {
                            out[28..32].copy_from_slice(&dsize.to_le_bytes());
                            out[32..36].copy_from_slice(&dtype.to_le_bytes());
                            out[36] = attrs;
                            out[40] = K_SMC_SUCCESS;
                            if cmd == K_SMC_READ_KEY {
                                out[48..80].copy_from_slice(&bytes);
                            }
                        } else {
                            out[40] = K_SMC_KEY_NOT_FOUND;
                        }
                    }
                    K_SMC_GET_KEY_COUNT => {
                        out[28..32].copy_from_slice(&4u32.to_le_bytes());
                        out[32..36].copy_from_slice(&TYPE_UI32.to_le_bytes());
                        out[40] = K_SMC_SUCCESS;
                        out[48..52].copy_from_slice(&(BUILTIN_KEYS.len() as u32).to_be_bytes());
                    }
                    K_SMC_GET_KEY_FROM_INDEX => {
                        let idx = u32::from_le_bytes(args.struct_in[44..48].try_into().unwrap()) as usize;
                        if let Some(&k) = BUILTIN_KEYS.get(idx) {
                            out[0..4].copy_from_slice(&k.to_le_bytes());
                            out[40] = K_SMC_SUCCESS;
                        } else {
                            out[40] = K_SMC_KEY_NOT_FOUND;
                        }
                    }
                    K_SMC_WRITE_KEY => {
                        if !self.is_root || key != KEY_F0AC {
                            out[40] = K_SMC_KEY_NOT_WRITABLE;
                        } else {
                            let raw_fpe2 = u16::from_be_bytes([args.struct_in[48], args.struct_in[49]]);
                            let rpm = (raw_fpe2 / 4).clamp(800, 6500);
                            SMC_FAN0_RPM.store(rpm, Ordering::Release);
                            out[40] = K_SMC_SUCCESS;
                        }
                    }
                    _ => return Err(KernReturn::IoBadArgument),
                }
                args.struct_out.clear();
                args.struct_out.extend_from_slice(&out);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}
