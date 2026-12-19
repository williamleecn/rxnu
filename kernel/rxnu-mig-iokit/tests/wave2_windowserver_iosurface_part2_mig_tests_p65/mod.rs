//! Shared test helpers for `wave2_windowserver_iosurface_part2_mig_tests`.

use rio_kit::*;
use alloc::vec;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub(crate) static MOCK_IOSURFACE_METHODS: [MethodSpec; 5] = [
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 13,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 34,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 35,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 99,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
];

pub(crate) struct MockIoSurfaceUserClient;

impl MockIoSurfaceUserClient {
    fn emit_client_data(sid: u32, struct_out: &mut Vec<u8>) {
        let mut out = vec![0u8; 0xE8];
        out[0x18..0x1C].copy_from_slice(&sid.to_le_bytes());
        out[0x1C..0x20].copy_from_slice(&8192u32.to_le_bytes());
        out[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
        out[0x24..0x28].copy_from_slice(&32u32.to_le_bytes());
        out[0x28..0x2C].copy_from_slice(&256u32.to_le_bytes());
        out[0x30..0x34].copy_from_slice(&0x4247_5241u32.to_le_bytes());
        out[0x38..0x3C].copy_from_slice(&1u32.to_le_bytes());
        struct_out.extend_from_slice(&out);
    }
}

impl UserClient for MockIoSurfaceUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &MOCK_IOSURFACE_METHODS
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 => {
                args.scalars_out.extend_from_slice(&[7, 8192, 256, 2]);
                Self::emit_client_data(7, args.struct_out);
                Ok(())
            }
            13 => {
                if args.scalars_in.is_empty() && args.struct_in.is_empty() {
                    let mut lim = [0u8; 0x18];
                    lim[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
                    args.struct_out.extend_from_slice(&lim);
                } else {
                    let sid = args.scalars_in[0] & 0xFFFF_FFFF;
                    args.scalars_out.push(0x494F_5350_0000_0000 | sid);
                }
                Ok(())
            }
            35 => {
                let sid = args.scalars_in.first().copied().unwrap_or(0) & 0xFFFF_FFFF;
                if sid == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                args.scalars_out.push(0x494F_5350_0000_0000 | sid);
                Ok(())
            }
            34 => {
                let tok = args.scalars_in.first().copied().unwrap_or(0);
                if (tok & 0xFFFF_FFFF_0000_0000) != 0x494F_5350_0000_0000 {
                    return Err(KernReturn::IoNotFound);
                }
                let sid = (tok & 0xFFFF_FFFF) as u32;
                args.scalars_out.extend_from_slice(&[sid as u64, 8192, 256, 2]);
                Self::emit_client_data(sid, args.struct_out);
                Ok(())
            }
            99 => {
                args.scalars_out.extend_from_slice(&[0x1111, 0x2222]);
                args.struct_out.extend_from_slice(b"VAR_OUTPUT_NO_RETCODE_OK");
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        let sid = memory_type & 0x3FFF_FFFF;
        if sid != 7 {
            return Err(KernReturn::IoNotFound);
        }
        let frames = if (memory_type & 0x8000_0000) != 0 {
            vec![0xA700_8000]
        } else if (memory_type & 0x4000_0000) != 0 {
            vec![0xA700_9000]
        } else {
            vec![0xA700_0000, 0xA700_1000]
        };
        Ok(SharedMemGrant::new(frames, true))
    }
}

pub(crate) struct MockIoSurfaceRootSvc;

impl ServiceInstance for MockIoSurfaceRootSvc {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }
    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOSurfaceVersion", OsValue::u32(372));
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(MockIoSurfaceUserClient))
    }
}

pub(crate) struct MockDisplayWranglerSvc;

impl ServiceInstance for MockDisplayWranglerSvc {
    fn class_name(&self) -> &'static str {
        "IODisplayWrangler"
    }
}
