#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `hid_user_clients.rs`.

use super::*;

/// Connect type `1` (`kIOHIDParamConnectType`): `IOHIDParamUserClient` for HID parameter read/write.
pub struct IoHidParamUserClient {
    pub(crate) core: Arc<HidCore>,
}

impl UserClient for IoHidParamUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOHIDParamUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &HID_PARAM_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let key_bytes = match args.struct_in.iter().position(|&b| b == 0) {
            Some(pos) => &args.struct_in[..pos],
            None => args.struct_in,
        };
        let key = core::str::from_utf8(key_bytes).map_err(|_| KernReturn::IoBadArgument)?;
        if key.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }

        match selector {
            K_IOHID_PARAM_GET => {
                let st = self.core.state.lock();
                let val = st.params.get(key).ok_or(KernReturn::IoNotFound)?;
                match val {
                    OsValue::Number { value, .. } => {
                        args.scalars_out.push(*value);
                        args.struct_out.extend_from_slice(&value.to_le_bytes());
                    }
                    OsValue::Bool(b) => {
                        args.scalars_out.push(u64::from(*b));
                        args.struct_out.push(u8::from(*b));
                    }
                    OsValue::Str(s) | OsValue::Symbol(s) => {
                        args.struct_out.extend_from_slice(s.as_bytes());
                    }
                    OsValue::Data(d) => {
                        args.struct_out.extend_from_slice(d);
                    }
                    _ => return Err(KernReturn::IoUnsupported),
                }
                Ok(())
            }
            K_IOHID_PARAM_SET => {
                let val = args
                    .scalars_in
                    .first()
                    .copied()
                    .ok_or(KernReturn::IoBadArgument)?;
                self.core
                    .state
                    .lock()
                    .params
                    .insert(key.to_string(), OsValue::u64(val));
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        let mut st = self.core.state.lock();
        for (k, v) in entries {
            st.params.insert(k.clone(), v.clone());
        }
        Ok(())
    }
}
